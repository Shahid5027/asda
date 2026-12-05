"""Phase 4 tests for finding normalization, severity mapping, deduplication, ignore rules, and coverage."""

from __future__ import annotations

from pathlib import Path

from app.services.finding_normalizer import (
    apply_ignore_rules,
    build_scan_coverage,
    deduplicate_findings,
    make_meta_finding,
    map_severity,
    normalize_gitleaks_payload,
    normalize_semgrep_payload,
    normalize_trivy_payload,
)


def test_severity_mapping_across_scanners():
    assert map_severity("ERROR", "semgrep") == "high"
    assert map_severity("WARNING", "semgrep") == "medium"
    assert map_severity("INFO", "semgrep") == "informational"
    assert map_severity("CRITICAL", "trivy") == "critical"
    assert map_severity("UNKNOWN", "trivy") == "informational"
    assert map_severity("3", "zap") == "high"
    assert map_severity("0", "zap") == "informational"


def test_normalizes_semgrep_trivy_and_gitleaks_to_common_model(tmp_path: Path):
    semgrep_raw = {
        "results": [
            {
                "check_id": "python.lang.security.audit.subprocess-shell-true",
                "path": str(tmp_path / "src" / "runner.py"),
                "start": {"line": 18},
                "extra": {
                    "severity": "ERROR",
                    "message": "Subprocess call with shell=True",
                    "lines": "subprocess.run(cmd, shell=True)",
                    "metadata": {
                        "cwe": ["CWE-78: Improper Neutralization"],
                        "owasp": ["A03:2021 - Injection"],
                        "references": ["https://cwe.mitre.org/data/definitions/78.html"],
                    },
                },
            }
        ],
        "errors": [],
    }
    trivy_raw = {
        "Results": [
            {
                "Target": "requirements.txt",
                "Vulnerabilities": [
                    {
                        "VulnerabilityID": "CVE-2024-1234",
                        "PkgName": "requests",
                        "InstalledVersion": "2.25.0",
                        "FixedVersion": "2.32.3",
                        "Severity": "HIGH",
                        "Title": "Redirect leak",
                        "PrimaryURL": "https://avd.aquasec.com/nvd/cve-2024-1234",
                    }
                ],
                "Misconfigurations": [
                    {
                        "ID": "DS002",
                        "Title": "Image user should not be root",
                        "Severity": "HIGH",
                        "Resolution": "Add USER appuser",
                        "CauseMetadata": {"StartLine": 1},
                    }
                ],
                "Secrets": [
                    {
                        "RuleID": "github-pat",
                        "Severity": "CRITICAL",
                        "StartLine": 4,
                        "Title": "GitHub Personal Access Token",
                    }
                ],
            }
        ]
    }
    gitleaks_raw = [
        {
            "RuleID": "github-pat",
            "Description": "GitHub Personal Access Token",
            "File": str(tmp_path / "requirements.txt"),
            "StartLine": 4,
            "Match": "REDACTED",
            "Secret": "REDACTED",
        }
    ]

    all_findings = [
        *normalize_semgrep_payload(semgrep_raw, tmp_path),
        *normalize_trivy_payload(trivy_raw, tmp_path),
        *normalize_gitleaks_payload(gitleaks_raw, tmp_path),
    ]
    assert len(all_findings) == 5
    for f in all_findings:
        assert f.id
        assert f.fingerprint
        assert f.file_path in {"src/runner.py", "requirements.txt"}

    # Deduplicate overlapping secret on requirements.txt:4 (Trivy critical + Gitleaks high)
    deduped = deduplicate_findings(all_findings)
    assert len(deduped) == 4
    secret_finding = [f for f in deduped if f.category == "secret"][0]
    assert secret_finding.severity == "critical"
    assert "gitleaks" in secret_finding.scanner_source
    assert "trivy" in secret_finding.scanner_source
    assert "Consolidated from 2 detections" in secret_finding.evidence


def test_ignore_rules_preserve_meta_findings_and_coverage(tmp_path: Path):
    semgrep_raw = {
        "results": [
            {
                "check_id": "python.test.rule",
                "path": str(tmp_path / "tests" / "fixture.py"),
                "start": {"line": 3},
                "extra": {"severity": "WARNING", "message": "Fixture issue"},
            }
        ],
        "errors": [],
    }
    findings = normalize_semgrep_payload(semgrep_raw, tmp_path)
    meta = make_meta_finding(
        scanner_source="trivy",
        kind="not-installed",
        title="Trivy not installed",
        description="Trivy binary missing",
        recommendation="Install Trivy",
    )
    combined = [*findings, meta]
    filtered = apply_ignore_rules(combined, ["tests/**"])
    assert len(filtered) == 1
    assert filtered[0].is_meta is True

    cov = build_scan_coverage(combined, ("semgrep", "trivy", "gitleaks"))
    cov_map = {c.scanner_name: c.status for c in cov}
    assert cov_map["semgrep"] == "ran"
    assert cov_map["trivy"] == "not_run"
    assert cov_map["gitleaks"] == "ran"
