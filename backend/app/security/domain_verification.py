"""Domain ownership verification via meta tag, well-known file, or DNS TXT.

Adapted from security-scanner (MIT License, Copyright (c) 2026 Toske-Programer).
"""

from __future__ import annotations

import secrets
from dataclasses import dataclass
from urllib.parse import urlparse

import certifi
import dns.resolver
import requests
from bs4 import BeautifulSoup

from app.security.ssrf_guard import UnsafeTargetError, safe_get

META_NAMES = ("cybershield-verify", "scanner-verify")
WELL_KNOWN_PATHS = ("/.well-known/cybershield-verify.txt", "/.well-known/scanner-verify.txt")
DNS_PREFIXES = ("_cybershield-verify", "_scanner-verify")


@dataclass(frozen=True)
class VerificationCheckResult:
    ok: bool
    method: str
    reason: str


def generate_verification_token() -> str:
    """Generate a high-entropy domain verification challenge token."""
    return f"cybershield-verify-{secrets.token_hex(16)}"


def _new_session() -> requests.Session:
    s = requests.Session()
    s.verify = certifi.where()
    s.headers.update({"User-Agent": "CyberShield-Verifier/1.0"})
    return s


def verify_domain_ownership(
    target_url: str,
    expected_token: str,
    method: str,
    *,
    allow_lab_targets: bool = False,
) -> VerificationCheckResult:
    """Verify that the caller controls the target domain using meta, file, or dns."""
    parsed = urlparse(target_url)
    scheme = (parsed.scheme or "https").lower()
    netloc = parsed.netloc
    hostname = (parsed.hostname or "").lower()
    if not netloc or not hostname:
        return VerificationCheckResult(ok=False, method=method, reason="Invalid target URL.")

    session = _new_session()

    if method == "meta":
        try:
            resp = safe_get(
                session,
                f"{scheme}://{netloc}/",
                timeout=10,
                allow_lab_targets=allow_lab_targets,
            )
        except (UnsafeTargetError, requests.RequestException) as exc:
            return VerificationCheckResult(ok=False, method=method, reason=str(exc))

        soup = BeautifulSoup(resp.text, "html.parser")
        for meta_name in META_NAMES:
            tag = soup.find("meta", attrs={"name": meta_name})
            if tag and str(tag.get("content") or "").strip() == expected_token:
                return VerificationCheckResult(
                    ok=True,
                    method="meta",
                    reason=f"Verified via <meta name='{meta_name}'> tag.",
                )
        return VerificationCheckResult(
            ok=False,
            method="meta",
            reason="Verification meta tag not found or token mismatched.",
        )

    if method == "file":
        for wk_path in WELL_KNOWN_PATHS:
            try:
                resp = safe_get(
                    session,
                    f"{scheme}://{netloc}{wk_path}",
                    timeout=10,
                    allow_lab_targets=allow_lab_targets,
                )
            except (UnsafeTargetError, requests.RequestException):
                continue
            if resp.status_code == 200 and resp.text.strip() == expected_token:
                return VerificationCheckResult(
                    ok=True,
                    method="file",
                    reason=f"Verified via {wk_path}.",
                )
        return VerificationCheckResult(
            ok=False,
            method="file",
            reason="Verification challenge file missing or token mismatched.",
        )

    if method == "dns":
        resolver = dns.resolver.Resolver()
        resolver.lifetime = 5.0
        for prefix in DNS_PREFIXES:
            qname = f"{prefix}.{hostname}"
            try:
                answers = resolver.resolve(qname, "TXT")
            except Exception:
                continue
            for rdata in answers:
                txt = "".join(
                    s.decode("utf-8", errors="replace") if isinstance(s, bytes) else str(s)
                    for s in getattr(rdata, "strings", [])
                ).strip()
                if not txt:
                    txt = str(rdata).strip('"').strip()
                if txt == expected_token:
                    return VerificationCheckResult(
                        ok=True,
                        method="dns",
                        reason=f"Verified via DNS TXT record {qname}.",
                    )
        return VerificationCheckResult(
            ok=False,
            method="dns",
            reason="Matching verification DNS TXT record not found.",
        )

    return VerificationCheckResult(
        ok=False,
        method=method,
        reason=f"Unsupported verification method: {method!r}. Expected meta, file, or dns.",
    )
