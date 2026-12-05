"""Passive live website security checks using SSRF-safe & DNS-pinned requests.

Checks HTTP security headers, TLS/HTTPS, cookie flags, CORS, DNS SPF/DMARC,
exposed sensitive paths (with signature validation), and server header leakage.
Selected check patterns adapted from security-scanner (MIT, Copyright (c) 2026 Toske-Programer).
"""

from __future__ import annotations

import logging
import socket
import ssl
from datetime import datetime, timezone
from urllib.parse import urlparse

import certifi
import dns.resolver
import requests

from app.integrations.base import AdapterResult, ScanExecutionContext, ScannerAdapter
from app.security.ssrf_guard import UnsafeTargetError, safe_get, validate_and_resolve_target
from app.services.finding_normalizer import (
    NormalizedFinding,
    compute_fingerprint,
    make_meta_finding,
)

logger = logging.getLogger(__name__)

_SECURITY_HEADERS = (
    ("strict-transport-security", "high", "Missing HSTS Header", "Enforce HTTPS with Strict-Transport-Security: max-age=31536000; includeSubDomains."),
    ("content-security-policy", "high", "Missing Content-Security-Policy Header", "Define a restrictive Content-Security-Policy to mitigate XSS and script injection."),
    ("x-frame-options", "medium", "Missing X-Frame-Options Header", "Set X-Frame-Options: DENY or SAMEORIGIN (or CSP frame-ancestors) to prevent clickjacking."),
    ("x-content-type-options", "medium", "Missing X-Content-Type-Options Header", "Set X-Content-Type-Options: nosniff to prevent MIME-type sniffing."),
    ("referrer-policy", "low", "Missing Referrer-Policy Header", "Set Referrer-Policy: strict-origin-when-cross-origin or no-referrer."),
    ("permissions-policy", "low", "Missing Permissions-Policy Header", "Set Permissions-Policy to disable unneeded browser APIs."),
)

_SENSITIVE_PROBES = (
    ("/.env", "high", "Exposed .env File", lambda b: "=" in b and ("DB_" in b or "SECRET" in b or "API_KEY" in b or "PASSWORD" in b) and "<html" not in b.lower()),
    ("/.git/HEAD", "critical", "Exposed Git Repository (.git/HEAD)", lambda b: b.strip().startswith(("ref: refs/", "0", "1", "2", "3", "4", "5", "6", "7", "8", "9", "a", "b", "c", "d", "e", "f")) and len(b.strip()) < 200 and "<html" not in b.lower()),
    ("/package.json", "low", "Exposed package.json Manifest", lambda b: '"dependencies"' in b and b.lstrip().startswith("{")),
)


def _new_session() -> requests.Session:
    s = requests.Session()
    s.verify = certifi.where()
    s.headers.update({"User-Agent": "CyberShield-PassiveScanner/1.0"})
    return s


def _make_web_finding(
    *,
    rule_id: str,
    title: str,
    description: str,
    severity: str,
    confidence: str,
    category: str,
    target_url: str,
    evidence: str,
    remediation: str,
    cwe: str | None = None,
) -> NormalizedFinding:
    fp = compute_fingerprint(
        scanner_source="web_passive",
        rule_id=rule_id,
        file_path=target_url,
        line_number=None,
        cwe=cwe,
        category=category,
    )
    return NormalizedFinding(
        id=f"web-{fp[:12]}",
        scanner_source="web_passive",
        rule_id=rule_id,
        title=title,
        description=description,
        severity=severity,
        confidence=confidence,
        category=category,
        cwe=cwe,
        file_path=target_url,
        line_number=None,
        evidence=evidence,
        remediation_guidance=remediation,
        fingerprint=fp,
        validation_status="confirmed",
    )


class WebPassiveAdapter(ScannerAdapter):
    """Non-intrusive passive live website checks with strict SSRF & DNS-pinning guards."""

    name = "web_passive"
    supported_sources = ("url",)

    def run(self, ctx: ScanExecutionContext) -> AdapterResult:
        if not ctx.target_url:
            return AdapterResult(
                scanner_name=self.name,
                status="failed",
                findings=[
                    make_meta_finding(
                        scanner_source=self.name,
                        kind="scan-error",
                        title="Target URL missing for web_passive",
                        description="Project does not specify a target URL.",
                        recommendation="Provide an authorized http/https target URL.",
                    )
                ],
                error_message="Target URL missing.",
            )

        if not ctx.authorization_confirmed:
            return AdapterResult(
                scanner_name=self.name,
                status="skipped",
                findings=[
                    make_meta_finding(
                        scanner_source=self.name,
                        kind="not-configured",
                        title="Explicit authorization required before scanning live URL",
                        description="User authorization confirmation was not recorded for this live URL scan.",
                        recommendation="Confirm target ownership/authorization before launching scan.",
                        file_path=ctx.target_url,
                    )
                ],
                error_message="Authorization not confirmed.",
            )

        allow_lab = ctx.settings.controlled_lab_mode
        try:
            validated = validate_and_resolve_target(ctx.target_url, allow_lab_targets=allow_lab)
        except UnsafeTargetError as exc:
            return AdapterResult(
                scanner_name=self.name,
                status="failed",
                error_message=str(exc),
                findings=[
                    make_meta_finding(
                        scanner_source=self.name,
                        kind="scan-error",
                        title="Target URL blocked by SSRF guard",
                        description=str(exc),
                        recommendation="Provide a valid public http/https URL (or enable CONTROLLED_LAB_MODE for local labs).",
                        file_path=ctx.target_url,
                    )
                ],
            )

        session = _new_session()
        findings: list[NormalizedFinding] = []
        try:
            resp = safe_get(session, ctx.target_url, timeout=10, allow_lab_targets=allow_lab)
        except (UnsafeTargetError, requests.RequestException) as exc:
            return AdapterResult(
                scanner_name=self.name,
                status="failed",
                error_message=str(exc),
                findings=[
                    make_meta_finding(
                        scanner_source=self.name,
                        kind="scan-error",
                        title="Failed to reach target URL safely",
                        description=str(exc)[:500],
                        recommendation="Verify target availability and DNS configuration.",
                        file_path=ctx.target_url,
                    )
                ],
            )

        final_url = resp.url or ctx.target_url
        parsed_final = urlparse(final_url)
        is_https = parsed_final.scheme.lower() == "https"
        lower_headers = {k.lower(): v for k, v in resp.headers.items()}

        # 1. HTTPS check
        if not is_https:
            findings.append(
                _make_web_finding(
                    rule_id="web.tls.no-https",
                    title="Site Served Over Unencrypted HTTP",
                    description="The final landing URL uses plain HTTP without redirecting to HTTPS.",
                    severity="high",
                    confidence="high",
                    category="transport-security",
                    target_url=final_url,
                    evidence=f"Final URL scheme: {parsed_final.scheme}",
                    remediation="Serve all traffic over HTTPS with a valid TLS certificate and 301 redirect HTTP to HTTPS.",
                    cwe="CWE-319",
                )
            )
        else:
            findings.extend(self._check_tls(validated.hostname, validated.pinned_ip, validated.port, final_url))

        # 2. HTTP security headers
        for hdr, sev, title, rem in _SECURITY_HEADERS:
            if hdr == "strict-transport-security" and not is_https:
                continue
            if hdr not in lower_headers:
                findings.append(
                    _make_web_finding(
                        rule_id=f"web.headers.missing-{hdr}",
                        title=title,
                        description=f"Response from {final_url} omitted the {hdr} security header.",
                        severity=sev,
                        confidence="high",
                        category="http-headers",
                        target_url=final_url,
                        evidence=f"Missing header: {hdr}",
                        remediation=rem,
                        cwe="CWE-693",
                    )
                )

        # 3. Server technology leakage
        for leak_hdr in ("server", "x-powered-by", "x-aspnet-version"):
            val = lower_headers.get(leak_hdr, "").strip()
            if val and any(ch.isdigit() for ch in val):
                findings.append(
                    _make_web_finding(
                        rule_id=f"web.config.version-disclosure-{leak_hdr}",
                        title=f"Server Version Disclosure ({leak_hdr})",
                        description=f"Header {leak_hdr} exposes software version details: {val}",
                        severity="low",
                        confidence="high",
                        category="configuration",
                        target_url=final_url,
                        evidence=f"{leak_hdr}: {val}",
                        remediation=f"Configure your web server or framework to suppress or minimize the {leak_hdr} header.",
                        cwe="CWE-200",
                    )
                )

        # 4. Cookie flags
        raw_cookies: list[str] = []
        if hasattr(resp.raw, "headers") and hasattr(resp.raw.headers, "getlist"):
            raw_cookies = list(resp.raw.headers.getlist("Set-Cookie"))
        elif "set-cookie" in lower_headers:
            raw_cookies = [lower_headers["set-cookie"]]

        for idx, cookie_hdr in enumerate(raw_cookies):
            cookie_name = cookie_hdr.split("=", 1)[0].strip() or f"cookie-{idx}"
            lower_c = cookie_hdr.lower()
            missing_flags: list[str] = []
            if "httponly" not in lower_c:
                missing_flags.append("HttpOnly")
            if is_https and "secure" not in lower_c:
                missing_flags.append("Secure")
            if "samesite" not in lower_c:
                missing_flags.append("SameSite")
            if missing_flags:
                findings.append(
                    _make_web_finding(
                        rule_id=f"web.cookies.insecure-{cookie_name}",
                        title=f"Cookie '{cookie_name}' Missing Security Attributes",
                        description=f"Cookie '{cookie_name}' is missing: {', '.join(missing_flags)}.",
                        severity="medium" if "HttpOnly" in missing_flags or "Secure" in missing_flags else "low",
                        confidence="high",
                        category="cookies",
                        target_url=final_url,
                        evidence=f"Set-Cookie: {cookie_name}=... (missing {', '.join(missing_flags)})",
                        remediation="Add HttpOnly, Secure, and SameSite=Lax/Strict attributes to sensitive cookies.",
                        cwe="CWE-614",
                    )
                )

        # 5. CORS check (including safe Origin probe)
        acao = lower_headers.get("access-control-allow-origin", "").strip()
        acac = lower_headers.get("access-control-allow-credentials", "").strip().lower()
        if acao == "*":
            findings.append(
                _make_web_finding(
                    rule_id="web.cors.wildcard-origin",
                    title="Permissive CORS Policy (Access-Control-Allow-Origin: *)",
                    description="The server returns Access-Control-Allow-Origin: * allowing any origin to read responses.",
                    severity="high" if acac == "true" else "medium",
                    confidence="high",
                    category="cors",
                    target_url=final_url,
                    evidence=f"Access-Control-Allow-Origin: {acao}",
                    remediation="Restrict Access-Control-Allow-Origin to an explicit allowlist of trusted origins.",
                    cwe="CWE-942",
                )
            )
        else:
            try:
                probe_resp = safe_get(
                    session,
                    final_url,
                    timeout=8,
                    allow_lab_targets=allow_lab,
                    headers={"Origin": "https://untrusted-origin.example"},
                )
                probe_acao = probe_resp.headers.get("Access-Control-Allow-Origin", "").strip()
                probe_acac = probe_resp.headers.get("Access-Control-Allow-Credentials", "").strip().lower()
                if probe_acao == "https://untrusted-origin.example":
                    findings.append(
                        _make_web_finding(
                            rule_id="web.cors.arbitrary-origin-reflection",
                            title="CORS Reflects Arbitrary Origin Header",
                            description="The server echoes arbitrary Origin headers in Access-Control-Allow-Origin.",
                            severity="high" if probe_acac == "true" else "medium",
                            confidence="high",
                            category="cors",
                            target_url=final_url,
                            evidence=f"Reflected Origin: {probe_acao}; Allow-Credentials: {probe_acac or 'unset'}",
                            remediation="Validate Origin against an explicit trusted allowlist instead of reflecting it dynamically.",
                            cwe="CWE-942",
                        )
                    )
            except (UnsafeTargetError, requests.RequestException):
                pass

        # 6. Exposed-file passive probes (signature verified)
        origin = f"{parsed_final.scheme}://{parsed_final.netloc}"
        for path_suffix, sev, title, matcher in _SENSITIVE_PROBES:
            if ctx.cancel_event.is_set():
                break
            probe_url = f"{origin}{path_suffix}"
            try:
                f_resp = safe_get(session, probe_url, timeout=6, allow_lab_targets=allow_lab)
                if f_resp.status_code == 200 and matcher(f_resp.text[:4096]):
                    findings.append(
                        _make_web_finding(
                            rule_id=f"web.exposure.{path_suffix.strip('/').replace('/', '-').replace('.', '')}",
                            title=title,
                            description=f"Passive probe confirmed accessible sensitive resource at {probe_url}.",
                            severity=sev,
                            confidence="high",
                            category="exposure",
                            target_url=probe_url,
                            evidence=f"HTTP 200 with matching content signature at {path_suffix}",
                            remediation=f"Block public web access to {path_suffix} in server configuration and rotate any exposed secrets.",
                            cwe="CWE-538",
                        )
                    )
            except (UnsafeTargetError, requests.RequestException):
                continue

        # 7. DNS SPF & DMARC checks (skip for bare IP / localhost lab targets)
        if not allow_lab or "." in validated.hostname:
            findings.extend(self._check_dns(validated.hostname, final_url))

        return AdapterResult(
            scanner_name=self.name,
            status="completed",
            findings=findings,
            exit_code=0,
        )

    def _check_tls(self, hostname: str, pinned_ip: str, port: int, target_url: str) -> list[NormalizedFinding]:
        results: list[NormalizedFinding] = []
        ctx = ssl.create_default_context(cafile=certifi.where())
        try:
            with socket.create_connection((pinned_ip, port), timeout=8) as sock:
                with ctx.wrap_socket(sock, server_hostname=hostname) as tls_sock:
                    cert = tls_sock.getpeercert()
                    proto = tls_sock.version() or ""
                    if proto in ("TLSv1", "TLSv1.1", "SSLv3"):
                        results.append(
                            _make_web_finding(
                                rule_id="web.tls.deprecated-protocol",
                                title=f"Deprecated TLS Protocol Negotiated ({proto})",
                                description=f"Server negotiated {proto}, which is deprecated and insecure.",
                                severity="high",
                                confidence="high",
                                category="transport-security",
                                target_url=target_url,
                                evidence=f"Negotiated protocol: {proto}",
                                remediation="Disable TLS 1.0/1.1 and enforce TLS 1.2 or TLS 1.3.",
                                cwe="CWE-326",
                            )
                        )
                    if cert and "notAfter" in cert:
                        exp = datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z").replace(
                            tzinfo=timezone.utc
                        )
                        days_left = (exp - datetime.now(timezone.utc)).days
                        if days_left < 0:
                            results.append(
                                _make_web_finding(
                                    rule_id="web.tls.expired-cert",
                                    title="Expired TLS Certificate",
                                    description=f"TLS certificate expired {abs(days_left)} day(s) ago.",
                                    severity="critical",
                                    confidence="high",
                                    category="transport-security",
                                    target_url=target_url,
                                    evidence=f"notAfter: {cert['notAfter']}",
                                    remediation="Renew and deploy a valid TLS certificate.",
                                    cwe="CWE-295",
                                )
                            )
                        elif days_left <= 14:
                            results.append(
                                _make_web_finding(
                                    rule_id="web.tls.expiring-soon",
                                    title="TLS Certificate Expiring Soon",
                                    description=f"TLS certificate expires in {days_left} day(s).",
                                    severity="medium",
                                    confidence="high",
                                    category="transport-security",
                                    target_url=target_url,
                                    evidence=f"notAfter: {cert['notAfter']}",
                                    remediation="Renew the TLS certificate before expiration.",
                                )
                            )
        except ssl.SSLCertVerificationError as exc:
            results.append(
                _make_web_finding(
                    rule_id="web.tls.invalid-cert",
                    title="Invalid or Untrusted TLS Certificate",
                    description=f"TLS certificate verification failed: {exc}",
                    severity="high",
                    confidence="high",
                    category="transport-security",
                    target_url=target_url,
                    evidence=str(exc)[:300],
                    remediation="Install a valid certificate signed by a trusted CA matching the hostname.",
                    cwe="CWE-295",
                )
            )
        except OSError:
            pass
        return results

    def _check_dns(self, hostname: str, target_url: str) -> list[NormalizedFinding]:
        if hostname in {"localhost", "host.docker.internal"} or "." not in hostname:
            return []
        results: list[NormalizedFinding] = []
        resolver = dns.resolver.Resolver()
        resolver.lifetime = 4.0

        try:
            txt_records = [
                "".join(s.decode("utf-8", errors="replace") for s in r.strings)
                for r in resolver.resolve(hostname, "TXT")
            ]
            if not any(t.lower().startswith("v=spf1") for t in txt_records):
                results.append(
                    _make_web_finding(
                        rule_id="web.dns.missing-spf",
                        title="Missing SPF DNS Record",
                        description=f"Domain {hostname} has no v=spf1 TXT record.",
                        severity="low",
                        confidence="medium",
                        category="dns",
                        target_url=target_url,
                        evidence=f"No v=spf1 TXT record at {hostname}",
                        remediation="Publish an SPF TXT record defining authorized mail senders.",
                    )
                )
        except Exception:
            pass

        try:
            dmarc_records = [
                "".join(s.decode("utf-8", errors="replace") for s in r.strings)
                for r in resolver.resolve(f"_dmarc.{hostname}", "TXT")
            ]
            if not any(t.lower().startswith("v=dmarc1") for t in dmarc_records):
                raise ValueError("no dmarc")
        except dns.resolver.NXDOMAIN:
            results.append(
                _make_web_finding(
                    rule_id="web.dns.missing-dmarc",
                    title="Missing DMARC DNS Record",
                    description=f"Domain _dmarc.{hostname} has no DMARC policy record.",
                    severity="low",
                    confidence="medium",
                    category="dns",
                    target_url=target_url,
                    evidence=f"NXDOMAIN for _dmarc.{hostname}",
                    remediation="Publish a DMARC TXT record (e.g. v=DMARC1; p=quarantine;) at _dmarc.",
                )
            )
        except Exception:
            pass

        return results
