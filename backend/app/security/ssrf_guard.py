"""SSRF protection, port restriction, DNS-rebinding IP pinning, and safe HTTP wrapper.

Core private/reserved IP blocking and redirect-hop revalidation adapted from
security-scanner (MIT License, Copyright (c) 2026 Toske-Programer).
"""

from __future__ import annotations

import ipaddress
import socket
from contextlib import contextmanager
from dataclasses import dataclass
from typing import Any
from urllib.parse import urljoin, urlparse

import requests
import urllib3.util.connection as urllib3_cn

from app.core.exceptions import CyberShieldError

ALLOWED_SCHEMES = frozenset({"http", "https"})
ALLOWED_PORTS = frozenset({80, 443})
MAX_REDIRECTS = 5
MAX_RESPONSE_BYTES = 2 * 1024 * 1024

FORBIDDEN_HOSTNAMES = frozenset(
    {
        "localhost",
        "ip6-localhost",
        "ip6-loopback",
        "broadcasthost",
        "metadata.google.internal",
        "metadata",
    }
)

FORBIDDEN_SUFFIXES = (
    ".localhost",
    ".local",
    ".lan",
    ".intranet",
    ".internal",
    ".corp",
    ".home",
    ".private",
)

_V4_METADATA_NET = ipaddress.ip_network("169.254.0.0/16")
_V6_METADATA_NET = ipaddress.ip_network("fe80::/10")

_V4_FORBIDDEN_NETS = tuple(
    ipaddress.ip_network(n)
    for n in (
        "0.0.0.0/8",
        "10.0.0.0/8",
        "100.64.0.0/10",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "172.16.0.0/12",
        "192.0.0.0/24",
        "192.0.2.0/24",
        "192.168.0.0/16",
        "198.18.0.0/15",
        "198.51.100.0/24",
        "203.0.113.0/24",
        "224.0.0.0/4",
        "240.0.0.0/4",
        "255.255.255.255/32",
    )
)

_V6_FORBIDDEN_NETS = tuple(
    ipaddress.ip_network(n)
    for n in (
        "::/128",
        "::1/128",
        "::ffff:0:0/96",
        "64:ff9b::/96",
        "100::/64",
        "2001:db8::/32",
        "fc00::/7",
        "fe80::/10",
        "ff00::/8",
    )
)


class UnsafeTargetError(CyberShieldError):
    """Raised when a target URL violates SSRF, scheme, port, or DNS-rebinding policy."""

    def __init__(self, message: str) -> None:
        super().__init__(message, status_code=400, error_code="unsafe_target")


@dataclass(frozen=True)
class ValidatedTarget:
    url: str
    scheme: str
    hostname: str
    port: int
    pinned_ip: str


def is_metadata_ip(ip_str: str) -> bool:
    """Always block link-local / cloud metadata endpoints even in controlled lab mode."""
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return True
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return is_metadata_ip(str(ip.ipv4_mapped))
    if isinstance(ip, ipaddress.IPv4Address):
        return ip in _V4_METADATA_NET
    return ip in _V6_METADATA_NET


def is_forbidden_ip(ip_str: str, *, allow_lab_private: bool = False) -> bool:
    """Return True if IP is private, loopback, link-local, metadata, or reserved."""
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return True

    if is_metadata_ip(ip_str):
        return True

    if allow_lab_private:
        # In controlled lab mode, loopback/RFC1918 are allowed, but metadata & multicast stay blocked
        return ip.is_multicast or ip.is_unspecified

    if (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    ):
        return True

    if isinstance(ip, ipaddress.IPv4Address):
        return any(ip in net for net in _V4_FORBIDDEN_NETS)

    mapped = ip.ipv4_mapped
    if mapped is not None:
        return is_forbidden_ip(str(mapped), allow_lab_private=allow_lab_private)

    return any(ip in net for net in _V6_FORBIDDEN_NETS)


def resolve_target_ips(hostname: str, port: int) -> list[str]:
    """Resolve all unique IPv4/IPv6 addresses for hostname."""
    try:
        infos = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
    except (socket.gaierror, socket.herror, UnicodeError):
        return []
    seen: list[str] = []
    for info in infos:
        ip_str = str(info[4][0]).split("%", 1)[0]
        if ip_str not in seen:
            seen.append(ip_str)
    return seen


def validate_and_resolve_target(
    url: str,
    *,
    allow_lab_targets: bool = False,
) -> ValidatedTarget:
    """Validate URL scheme, port, hostname, DNS resolution, and return pinned IP."""
    if not url or not isinstance(url, str):
        raise UnsafeTargetError("Empty or invalid URL.")

    candidate = url.strip()
    if any(ch.isspace() for ch in candidate):
        raise UnsafeTargetError("URL must not contain whitespace.")

    try:
        parsed = urlparse(candidate)
    except Exception as exc:
        raise UnsafeTargetError("Cannot parse target URL.") from exc

    scheme = (parsed.scheme or "").lower()
    if scheme not in ALLOWED_SCHEMES:
        raise UnsafeTargetError(f"Scheme '{scheme}' is not allowed; only http and https are permitted.")

    if parsed.username or parsed.password:
        raise UnsafeTargetError("Embedded URL credentials are not allowed.")

    hostname = (parsed.hostname or "").strip().lower().rstrip(".")
    if not hostname:
        raise UnsafeTargetError("Target URL is missing a hostname.")

    try:
        port = parsed.port or (443 if scheme == "https" else 80)
    except ValueError as exc:
        raise UnsafeTargetError("Invalid target port.") from exc

    if not allow_lab_targets and port not in ALLOWED_PORTS:
        raise UnsafeTargetError(f"Port {port} is restricted; only ports 80 and 443 are permitted.")

    if not allow_lab_targets:
        if hostname in FORBIDDEN_HOSTNAMES:
            raise UnsafeTargetError(f"Hostname '{hostname}' is forbidden.")
        if any(hostname.endswith(sfx) for sfx in FORBIDDEN_SUFFIXES):
            raise UnsafeTargetError(f"Internal hostname '{hostname}' is forbidden.")

    # Check IP literal directly first
    try:
        literal = ipaddress.ip_address(hostname)
        if is_forbidden_ip(str(literal), allow_lab_private=allow_lab_targets):
            raise UnsafeTargetError(f"Target IP {literal} is forbidden (private/loopback/metadata).")
        return ValidatedTarget(
            url=candidate,
            scheme=scheme,
            hostname=hostname,
            port=port,
            pinned_ip=str(literal),
        )
    except ValueError:
        pass

    ips = resolve_target_ips(hostname, port)
    if not ips:
        raise UnsafeTargetError(f"Cannot resolve hostname '{hostname}'.")

    for ip_str in ips:
        if is_forbidden_ip(ip_str, allow_lab_private=allow_lab_targets):
            raise UnsafeTargetError(
                f"Hostname '{hostname}' resolved to forbidden IP {ip_str}."
            )

    return ValidatedTarget(
        url=candidate,
        scheme=scheme,
        hostname=hostname,
        port=port,
        pinned_ip=ips[0],
    )


@contextmanager
def _pinned_dns_connection(hostname: str, pinned_ip: str):
    """Pin DNS resolution to the validated IP during HTTP socket connection (anti-DNS-rebinding)."""
    orig_create_connection = urllib3_cn.create_connection

    def pinned_create_connection(address, *args: Any, **kwargs: Any):
        host, port = address
        target_host = pinned_ip if str(host).lower().rstrip(".") == hostname else host
        return orig_create_connection((target_host, port), *args, **kwargs)

    urllib3_cn.create_connection = pinned_create_connection
    try:
        yield
    finally:
        urllib3_cn.create_connection = orig_create_connection


def safe_get(
    session: requests.Session,
    url: str,
    *,
    timeout: int = 10,
    max_redirects: int = MAX_REDIRECTS,
    allow_lab_targets: bool = False,
    max_bytes: int = MAX_RESPONSE_BYTES,
    **kwargs: Any,
) -> requests.Response:
    """Fetch a URL safely, validating and DNS-pinning every redirect hop."""
    kwargs.pop("allow_redirects", None)
    current_url = url
    history: list[requests.Response] = []

    while True:
        target = validate_and_resolve_target(current_url, allow_lab_targets=allow_lab_targets)

        with _pinned_dns_connection(target.hostname, target.pinned_ip):
            resp = session.get(
                current_url,
                timeout=timeout,
                allow_redirects=False,
                stream=True,
                **kwargs,
            )
            # Enforce bounded response read to prevent huge-body DoS
            if resp.raw is not None or resp._content is False:
                chunks: list[bytes] = []
                read_bytes = 0
                for chunk in resp.iter_content(chunk_size=65536):
                    if not chunk:
                        continue
                    read_bytes += len(chunk)
                    if read_bytes > max_bytes:
                        resp.close()
                        raise UnsafeTargetError(
                            f"Target response exceeded {max_bytes} bytes safety limit."
                        )
                    chunks.append(chunk)
                resp._content = b"".join(chunks)

        if max_redirects == 0:
            resp.history = history
            return resp

        if resp.status_code not in (301, 302, 303, 307, 308):
            resp.history = history
            return resp

        location = resp.headers.get("Location")
        if not location:
            resp.history = history
            return resp

        if len(history) >= max_redirects:
            raise requests.exceptions.TooManyRedirects(
                f"Exceeded {max_redirects} redirects starting from {url}"
            )

        history.append(resp)
        current_url = urljoin(current_url, location)
