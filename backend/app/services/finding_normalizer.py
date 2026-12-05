"""Normalised Finding Engine, Deduplication, Confidence Scoring, Ignore Rules, and Coverage Tracking.

Selected normalisation, confidence, ignore, path-rebasing, and coverage patterns are
adapted from ai-patchlab (MIT License, Copyright (c) 2026 elfrost) and
security-audit-skill (MIT License, Copyright (c) 2025-2026 Cloudflare, Inc.).
"""

from __future__ import annotations

import hashlib
from dataclasses import asdict, dataclass, field, replace
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from pathspec import PathSpec
from pathspec.patterns.gitwildmatch import GitWildMatchPattern

SEVERITIES = ("critical", "high", "medium", "low", "informational")
SEVERITY_RANK = {sev: idx for idx, sev in enumerate(SEVERITIES)}

CONFIDENCES = ("high", "medium", "low")
CONFIDENCE_RANK = {conf: idx for idx, conf in enumerate(CONFIDENCES)}

VALIDATION_STATUSES = ("confirmed", "needs_validation", "rejected", "unverified")
COVERAGE_STATUSES = ("ran", "partial", "error", "not_run")
COVERAGE_RANK = {st: idx for idx, st in enumerate(COVERAGE_STATUSES)}

SUPPORTED_SCANNERS = ("semgrep", "trivy", "gitleaks", "web_passive", "zap")

_HIGH_FP_SEMGREP_RULES = frozenset(
    {
        "logger-credential-leak",
        "sqlalchemy-execute-raw-query",
        "formatted-sql-query",
        "avoid-sqlalchemy-text",
        "asyncpg-sqli",
        "github-actions-mutable-action-tag",
    }
)

_NAMED_SECRET_RULES = frozenset(
    {
        "aws-access-token",
        "algolia-api-key",
        "discord-client-id",
        "dropbox-api-token",
        "gcp-api-key",
        "github-pat",
        "jwt",
        "linkedin-client-id",
        "private-key",
        "slack-user-token",
        "slack-webhook-url",
        "stripe-access-token",
    }
)

_PLACEHOLDER_MARKERS = (
    "your-",
    "your_",
    "yourapi",
    "yourtoken",
    "changeme",
    "change-me",
    "change_me",
    "placeholder",
    "example",
    "dummy",
    "sample",
    "insert-",
    "insert_",
    "replace-me",
    "replace_me",
    "replaceme",
    "test-",
    "test_",
    "sk-test",
    "todo",
    "fake",
    "notreal",
    "redacted",
)


@dataclass(frozen=True)
class NormalizedFinding:
    """Common normalized finding contract across all CyberShield scanners."""

    id: str
    scanner_source: str
    rule_id: str
    title: str
    description: str
    severity: str
    confidence: str
    category: str
    file_path: str
    line_number: int | None
    evidence: str
    remediation_guidance: str
    fingerprint: str
    cwe: str | None = None
    owasp: str | None = None
    references: tuple[str, ...] = ()
    validation_status: str = "unverified"
    detected_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    is_meta: bool = False

    def __post_init__(self) -> None:
        if self.severity not in SEVERITIES:
            raise ValueError(f"Unsupported severity: {self.severity}")
        if self.confidence not in CONFIDENCES:
            raise ValueError(f"Unsupported confidence: {self.confidence}")
        if self.validation_status not in VALIDATION_STATUSES:
            raise ValueError(f"Unsupported validation_status: {self.validation_status}")

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["references"] = list(self.references)
        data["detected_at"] = self.detected_at.isoformat()
        return data


@dataclass(frozen=True)
class ToolCoverageRow:
    """Explicit execution status for one scanner."""

    scanner_name: str
    status: str
    detail: str
    meta_finding_ids: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if self.status not in COVERAGE_STATUSES:
            raise ValueError(f"Unsupported coverage status: {self.status}")


def map_severity(raw_severity: str | int | None, scanner_source: str = "") -> str:
    """Map heterogeneous tool severities onto CyberShield's 5 canonical levels."""
    if raw_severity is None:
        return "informational"

    val = str(raw_severity).strip().upper()
    if scanner_source == "semgrep":
        return {
            "CRITICAL": "critical",
            "ERROR": "high",
            "HIGH": "high",
            "WARNING": "medium",
            "MEDIUM": "medium",
            "LOW": "low",
            "INFO": "informational",
            "INFORMATIONAL": "informational",
        }.get(val, "low")

    if scanner_source == "zap":
        return {
            "3": "high",
            "HIGH": "high",
            "2": "medium",
            "MEDIUM": "medium",
            "1": "low",
            "LOW": "low",
            "0": "informational",
            "INFO": "informational",
            "INFORMATIONAL": "informational",
        }.get(val, "informational")

    return {
        "CRITICAL": "critical",
        "HIGH": "high",
        "ERROR": "high",
        "MEDIUM": "medium",
        "MODERATE": "medium",
        "WARNING": "medium",
        "LOW": "low",
        "INFO": "informational",
        "INFORMATIONAL": "informational",
        "UNKNOWN": "informational",
    }.get(val, "informational")


def score_confidence(
    *,
    scanner_source: str,
    rule_id: str = "",
    raw_confidence: str = "",
    secret_hint: str = "",
    vulnerability_id: str = "",
    is_meta: bool = False,
    meta_kind: str = "",
) -> str:
    """Determine normalized finding confidence without magic inline strings."""
    if is_meta:
        if meta_kind in {"scan-error", "json-parse-error", "command-error", "timeout"}:
            return "medium"
        return "high"

    if raw_confidence:
        norm = raw_confidence.strip().lower()
        if norm in CONFIDENCES:
            return norm

    if scanner_source == "semgrep":
        if any(marker in rule_id for marker in _HIGH_FP_SEMGREP_RULES):
            return "low"
        return "medium"

    if scanner_source == "gitleaks":
        lower_hint = secret_hint.strip().lower()
        if lower_hint and any(marker in lower_hint for marker in _PLACEHOLDER_MARKERS):
            return "low"
        if rule_id in _NAMED_SECRET_RULES:
            return "high"
        return "medium"

    if scanner_source == "trivy":
        if vulnerability_id.upper().startswith(("CVE-", "GHSA-")):
            return "high"
        return "medium"

    return "medium"


def rebase_finding_path(file_path: str, workspace_root: Path) -> str:
    """Rebase absolute/OS-specific scanner file paths to clean POSIX repo-relative paths."""
    if not file_path:
        return ""
    if file_path.startswith(("http://", "https://")):
        return file_path
    try:
        candidate = Path(file_path)
        resolved_root = workspace_root.resolve()
        if candidate.is_absolute():
            resolved = candidate.resolve()
            if resolved == resolved_root:
                return "."
            return resolved.relative_to(resolved_root).as_posix()
    except (OSError, ValueError):
        pass
    return file_path.replace("\\", "/").lstrip("./")


def compute_fingerprint(
    *,
    scanner_source: str,
    rule_id: str,
    file_path: str,
    line_number: int | None,
    cwe: str | None = None,
    category: str = "general",
) -> str:
    """Generate a deterministic stable fingerprint for a finding."""
    raw = "|".join(
        [
            scanner_source.lower(),
            rule_id.lower(),
            (cwe or "").lower(),
            category.lower(),
            file_path.replace("\\", "/").lower(),
            str(line_number or 0),
        ]
    )
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:32]


def _dedup_bucket_key(f: NormalizedFinding) -> str:
    """Consolidation key uniting identical defects across scanners without merging distinct issues."""
    norm_path = f.file_path.replace("\\", "/").lower()
    line = f.line_number or 0
    if f.is_meta:
        return f"meta|{f.scanner_source}|{f.rule_id}|{norm_path}"
    if f.category == "secret" and norm_path:
        return f"secret|{norm_path}|{line}"
    if f.cwe and norm_path and line > 0:
        return f"cwe|{f.cwe.upper()}|{norm_path}|{line}"
    if f.category == "dependency":
        return f"dep|{f.rule_id.lower()}|{norm_path}"
    return f"rule|{f.scanner_source}|{f.rule_id.lower()}|{norm_path}|{line}"


def deduplicate_findings(findings: list[NormalizedFinding]) -> list[NormalizedFinding]:
    """Consolidate duplicate findings while preserving every source's rule IDs, references, and evidence."""
    grouped: dict[str, list[NormalizedFinding]] = {}
    for item in findings:
        key = _dedup_bucket_key(item)
        grouped.setdefault(key, []).append(item)

    consolidated: list[NormalizedFinding] = []
    for group in grouped.values():
        if len(group) == 1:
            consolidated.append(group[0])
            continue

        # Sort by highest severity (lowest rank), highest confidence (lowest rank), then scanner name
        ordered = sorted(
            group,
            key=lambda x: (
                SEVERITY_RANK[x.severity],
                CONFIDENCE_RANK[x.confidence],
                x.scanner_source,
                x.rule_id,
            ),
        )
        primary = ordered[0]
        sources = sorted({f.scanner_source for f in ordered})
        rules = sorted({f"{f.scanner_source}:{f.rule_id}" for f in ordered})

        merged_refs: list[str] = []
        seen_refs: set[str] = set()
        for f in ordered:
            for ref in f.references:
                if ref and ref not in seen_refs:
                    seen_refs.add(ref)
                    merged_refs.append(ref)

        evidence_parts: list[str] = []
        seen_evidence: set[str] = set()
        for f in ordered:
            snippet = f"[{f.scanner_source} / {f.rule_id}] {f.evidence or f.description}".strip()
            if snippet not in seen_evidence:
                seen_evidence.add(snippet)
                evidence_parts.append(snippet)

        combined_evidence = "\n".join(evidence_parts)
        if len(ordered) > 1:
            combined_evidence = (
                f"Consolidated from {len(ordered)} detections ({', '.join(rules)}):\n{combined_evidence}"
            )

        consolidated.append(
            replace(
                primary,
                scanner_source=",".join(sources),
                evidence=combined_evidence,
                references=tuple(merged_refs),
            )
        )

    return sorted(
        consolidated,
        key=lambda x: (
            x.is_meta,
            SEVERITY_RANK[x.severity],
            CONFIDENCE_RANK[x.confidence],
            x.file_path,
            x.line_number or 0,
        ),
    )


def apply_ignore_rules(
    findings: list[NormalizedFinding],
    patterns: list[str],
) -> list[NormalizedFinding]:
    """Exclude non-meta findings whose file_path matches gitignore-style patterns."""
    cleaned = [p.strip() for p in patterns if p.strip() and not p.strip().startswith("#")]
    if not cleaned:
        return list(findings)

    spec = PathSpec.from_lines(GitWildMatchPattern, cleaned)
    kept: list[NormalizedFinding] = []
    for item in findings:
        if item.is_meta or not item.file_path:
            kept.append(item)
            continue
        if not spec.match_file(item.file_path.replace("\\", "/")):
            kept.append(item)
    return kept


def make_meta_finding(
    *,
    scanner_source: str,
    kind: str,
    title: str,
    description: str,
    recommendation: str,
    file_path: str = ".",
) -> NormalizedFinding:
    """Create a scanner-infrastructure finding (not-installed, error, partial-coverage)."""
    rule_id = f"{scanner_source}-{kind}"
    return NormalizedFinding(
        id=rule_id,
        scanner_source=scanner_source,
        rule_id=rule_id,
        title=title,
        description=description[:2000],
        severity="informational",
        confidence=score_confidence(scanner_source=scanner_source, is_meta=True, meta_kind=kind),
        category="scanner-coverage",
        file_path=file_path,
        line_number=None,
        evidence=description[:2000],
        remediation_guidance=recommendation,
        fingerprint=compute_fingerprint(
            scanner_source=scanner_source,
            rule_id=rule_id,
            file_path=file_path,
            line_number=None,
            category="scanner-coverage",
        ),
        validation_status="confirmed",
        is_meta=True,
    )


def build_scan_coverage(
    findings: list[NormalizedFinding],
    executed_scanners: tuple[str, ...] = SUPPORTED_SCANNERS,
) -> list[ToolCoverageRow]:
    """Compute per-scanner coverage status so failures never look like clean scans."""
    by_tool: dict[str, list[NormalizedFinding]] = {s: [] for s in executed_scanners}
    for f in findings:
        if f.is_meta and f.scanner_source in by_tool:
            by_tool[f.scanner_source].append(f)

    rows: list[ToolCoverageRow] = []
    for tool in executed_scanners:
        metas = by_tool[tool]
        if not metas:
            rows.append(
                ToolCoverageRow(
                    scanner_name=tool,
                    status="ran",
                    detail="Completed scan without coverage errors.",
                )
            )
            continue

        def _meta_status(rid: str) -> str:
            if rid.endswith(("-not-installed", "-disabled", "-not-applicable")):
                return "not_run"
            if rid.endswith(("-scan-error", "-json-parse-error", "-command-error", "-timeout")):
                return "error"
            return "partial"

        worst = max(metas, key=lambda m: COVERAGE_RANK[_meta_status(m.rule_id)])
        rows.append(
            ToolCoverageRow(
                scanner_name=tool,
                status=_meta_status(worst.rule_id),
                detail=worst.title,
                meta_finding_ids=tuple(m.rule_id for m in metas),
            )
        )
    return rows


def normalize_semgrep_payload(payload: dict[str, Any], workspace_root: Path) -> list[NormalizedFinding]:
    """Convert raw Semgrep JSON output into NormalizedFinding records."""
    findings: list[NormalizedFinding] = []
    results = payload.get("results") or []
    for idx, rec in enumerate(results):
        if not isinstance(rec, dict):
            continue
        rule_id = str(rec.get("check_id") or "semgrep-rule")
        extra = rec.get("extra") if isinstance(rec.get("extra"), dict) else {}
        metadata = extra.get("metadata") if isinstance(extra.get("metadata"), dict) else {}
        raw_path = str(rec.get("path") or "")
        file_path = rebase_finding_path(raw_path, workspace_root)
        start = rec.get("start") if isinstance(rec.get("start"), dict) else {}
        line = int(start["line"]) if isinstance(start.get("line"), int) else None

        cwe_val = metadata.get("cwe")
        if isinstance(cwe_val, list) and cwe_val:
            cwe = str(cwe_val[0]).split(":")[0].strip()
        elif isinstance(cwe_val, str) and cwe_val.strip():
            cwe = cwe_val.split(":")[0].strip()
        else:
            cwe = None

        owasp_val = metadata.get("owasp")
        if isinstance(owasp_val, list) and owasp_val:
            owasp = str(owasp_val[0])
        elif isinstance(owasp_val, str) and owasp_val.strip():
            owasp = owasp_val
        else:
            owasp = None

        refs = metadata.get("references")
        ref_tuple = tuple(str(r) for r in refs if r) if isinstance(refs, list) else ()
        evidence = str(extra.get("lines") or "").strip()
        if evidence == "requires login":
            evidence = ""
        message = str(extra.get("message") or "Semgrep rule matched.")
        remediation = str(extra.get("fix") or metadata.get("remediation") or "Review and remediate the flagged code pattern.")

        category = "secret" if "secret" in rule_id.lower() else "sast"
        fp = compute_fingerprint(
            scanner_source="semgrep",
            rule_id=rule_id,
            file_path=file_path,
            line_number=line,
            cwe=cwe,
            category=category,
        )
        findings.append(
            NormalizedFinding(
                id=f"semgrep-{fp[:12]}-{idx}",
                scanner_source="semgrep",
                rule_id=rule_id,
                title=rule_id.split(".")[-1].replace("-", " ").title(),
                description=message,
                severity=map_severity(extra.get("severity"), "semgrep"),
                confidence=score_confidence(
                    scanner_source="semgrep",
                    rule_id=rule_id,
                    raw_confidence=str(metadata.get("confidence") or ""),
                ),
                category=category,
                cwe=cwe,
                owasp=owasp,
                file_path=file_path,
                line_number=line,
                evidence=evidence or message,
                remediation_guidance=remediation,
                references=ref_tuple,
                fingerprint=fp,
                validation_status="confirmed",
            )
        )

    errors = payload.get("errors") or []
    if isinstance(errors, list) and errors:
        findings.append(
            make_meta_finding(
                scanner_source="semgrep",
                kind="partial-coverage",
                title=f"Semgrep reported {len(errors)} file/rule execution error(s)",
                description="Some rules or files failed or timed out during Semgrep execution.",
                recommendation="Review timed-out files manually or increase Semgrep timeout.",
            )
        )
    return findings


def normalize_trivy_payload(payload: dict[str, Any], workspace_root: Path) -> list[NormalizedFinding]:
    """Convert raw Trivy `fs` JSON output into NormalizedFinding records."""
    findings: list[NormalizedFinding] = []
    results = payload.get("Results") or []
    for res in results:
        if not isinstance(res, dict):
            continue
        target = rebase_finding_path(str(res.get("Target") or ""), workspace_root)

        for idx, vuln in enumerate(res.get("Vulnerabilities") or []):
            if not isinstance(vuln, dict):
                continue
            vuln_id = str(vuln.get("VulnerabilityID") or "trivy-vuln")
            pkg = str(vuln.get("PkgName") or "unknown")
            installed = str(vuln.get("InstalledVersion") or "")
            fixed = str(vuln.get("FixedVersion") or "")
            primary_url = str(vuln.get("PrimaryURL") or "")
            cwe_ids = vuln.get("CweIDs")
            cwe = str(cwe_ids[0]) if isinstance(cwe_ids, list) and cwe_ids else None
            refs = tuple(str(r) for r in (vuln.get("References") or [])[:5] if r)
            if primary_url and primary_url not in refs:
                refs = (primary_url, *refs)

            desc = str(vuln.get("Description") or f"{pkg} {installed} is vulnerable ({vuln_id}).")
            evidence = f"Package {pkg}=={installed}" + (f" (fixed in {fixed})" if fixed else "")
            remediation = (
                f"Upgrade {pkg} from {installed} to {fixed}."
                if fixed
                else f"Review advisory {vuln_id} for {pkg} and apply vendor mitigations."
            )
            fp = compute_fingerprint(
                scanner_source="trivy",
                rule_id=vuln_id,
                file_path=target,
                line_number=None,
                cwe=cwe,
                category="dependency",
            )
            findings.append(
                NormalizedFinding(
                    id=f"trivy-vuln-{fp[:12]}-{idx}",
                    scanner_source="trivy",
                    rule_id=vuln_id,
                    title=str(vuln.get("Title") or f"{vuln_id} in {pkg}"),
                    description=desc,
                    severity=map_severity(vuln.get("Severity"), "trivy"),
                    confidence=score_confidence(
                        scanner_source="trivy",
                        rule_id=vuln_id,
                        vulnerability_id=vuln_id,
                    ),
                    category="dependency",
                    cwe=cwe,
                    file_path=target,
                    line_number=None,
                    evidence=evidence,
                    remediation_guidance=remediation,
                    references=refs,
                    fingerprint=fp,
                    validation_status="confirmed",
                )
            )

        for idx, misc in enumerate(res.get("Misconfigurations") or []):
            if not isinstance(misc, dict):
                continue
            rule_id = str(misc.get("ID") or misc.get("AVDID") or "trivy-misconfig")
            cause = misc.get("CauseMetadata") if isinstance(misc.get("CauseMetadata"), dict) else {}
            line = int(cause["StartLine"]) if isinstance(cause.get("StartLine"), int) else None
            primary_url = str(misc.get("PrimaryURL") or "")
            fp = compute_fingerprint(
                scanner_source="trivy",
                rule_id=rule_id,
                file_path=target,
                line_number=line,
                category="misconfiguration",
            )
            findings.append(
                NormalizedFinding(
                    id=f"trivy-cfg-{fp[:12]}-{idx}",
                    scanner_source="trivy",
                    rule_id=rule_id,
                    title=str(misc.get("Title") or rule_id),
                    description=str(misc.get("Description") or misc.get("Message") or ""),
                    severity=map_severity(misc.get("Severity"), "trivy"),
                    confidence=score_confidence(scanner_source="trivy", rule_id=rule_id),
                    category="misconfiguration",
                    file_path=target,
                    line_number=line,
                    evidence=str(misc.get("Message") or misc.get("Title") or ""),
                    remediation_guidance=str(
                        misc.get("Resolution") or "Review and harden the flagged configuration."
                    ),
                    references=(primary_url,) if primary_url else (),
                    fingerprint=fp,
                    validation_status="confirmed",
                )
            )

        for idx, sec in enumerate(res.get("Secrets") or []):
            if not isinstance(sec, dict):
                continue
            rule_id = str(sec.get("RuleID") or "trivy-secret")
            line = int(sec["StartLine"]) if isinstance(sec.get("StartLine"), int) else None
            fp = compute_fingerprint(
                scanner_source="trivy",
                rule_id=rule_id,
                file_path=target,
                line_number=line,
                cwe="CWE-798",
                category="secret",
            )
            findings.append(
                NormalizedFinding(
                    id=f"trivy-sec-{fp[:12]}-{idx}",
                    scanner_source="trivy",
                    rule_id=rule_id,
                    title=str(sec.get("Title") or f"Secret detected: {rule_id}"),
                    description="Potential hardcoded secret detected in filesystem scan (redacted).",
                    severity=map_severity(sec.get("Severity") or "HIGH", "trivy"),
                    confidence=score_confidence(scanner_source="trivy", rule_id=rule_id),
                    category="secret",
                    cwe="CWE-798",
                    file_path=target,
                    line_number=line,
                    evidence=f"Redacted secret match for rule {rule_id} at line {line or 0}.",
                    remediation_guidance="Revoke/rotate the credential and load it from environment variables or a secret manager.",
                    fingerprint=fp,
                    validation_status="confirmed",
                )
            )
    return findings


def normalize_gitleaks_payload(records: list[dict[str, Any]], workspace_root: Path) -> list[NormalizedFinding]:
    """Convert raw redacted Gitleaks JSON array into NormalizedFinding records."""
    findings: list[NormalizedFinding] = []
    for idx, rec in enumerate(records):
        if not isinstance(rec, dict):
            continue
        rule_id = str(rec.get("RuleID") or "secret")
        file_path = rebase_finding_path(str(rec.get("File") or ""), workspace_root)
        line = int(rec["StartLine"]) if isinstance(rec.get("StartLine"), int) else None
        description = str(rec.get("Description") or "Potential hardcoded secret detected.")
        match_redacted = str(rec.get("Match") or rec.get("Secret") or "REDACTED")
        # Never store unredacted secrets even if an unredacted test fixture is passed in
        safe_evidence = "REDACTED" if "REDACTED" not in match_redacted else match_redacted[:200]
        fp = compute_fingerprint(
            scanner_source="gitleaks",
            rule_id=rule_id,
            file_path=file_path,
            line_number=line,
            cwe="CWE-798",
            category="secret",
        )
        findings.append(
            NormalizedFinding(
                id=f"gitleaks-{fp[:12]}-{idx}",
                scanner_source="gitleaks",
                rule_id=rule_id,
                title=f"Exposed secret ({rule_id})",
                description=description,
                severity="high",
                confidence=score_confidence(scanner_source="gitleaks", rule_id=rule_id),
                category="secret",
                cwe="CWE-798",
                owasp="A07:2021",
                file_path=file_path,
                line_number=line,
                evidence=f"Rule {rule_id}: {safe_evidence}",
                remediation_guidance="Revoke and rotate the credential immediately, remove it from source, and use environment variables.",
                fingerprint=fp,
                validation_status="confirmed",
            )
        )
    return findings
