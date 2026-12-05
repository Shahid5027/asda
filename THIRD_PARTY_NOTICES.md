# Third-Party Notices

CyberShield reuses selected permissively licensed source modules and orchestrates standalone open-source security tools. All original copyright notices and licences are preserved and documented below.

---

## 1. Reused MIT-Licensed Code Components

### `ai-patchlab`
- **Source Archive:** `download/inspect/ai-patchlab-main.zip`
- **Licence:** MIT License (`Copyright (c) 2026 elfrost`)
- **Reused / Adapted Concepts & Modules:**
  - `scanner/models.py` (Normalized `Finding` schema)
  - `scanner/coverage.py` (Scanner coverage tracking)
  - `scanner/confidence.py` (Rule confidence scoring)
  - `scanner/paths.py` (POSIX repo-relative path rebasing)
  - `scanner/ignore.py` (Gitignore-style finding suppression)
  - `scanner/tools/requirements_sanitizer.py` (Safe static requirements sanitization)
  - `scanner/scanners/{semgrep,trivy,gitleaks}.py` (JSON report normalization logic)

### `security-scanner` ("Web Security Scanner")
- **Source Archive:** `download/inspect/security-scanner-master.zip`
- **Licence (Code Only):** MIT License (`Copyright (c) 2026 Toske-Programer (Web Security Scanner contributors)`)
- **Non-Reused / Excluded Content:** Editorial blog articles, `PRIRUCNIK*.md`, privacy/terms text (CC BY-NC 4.0 per `CONTENT-LICENSE.md`), and project branding/trademarks (`LICENSE-NOTES.md`) are **NOT** included in CyberShield.
- **Reused / Adapted MIT Python Modules:**
  - `security_utils.py` (SSRF protection & `safe_get` wrapper)
  - `verification.py` (Domain ownership verification via `<meta>`, `/.well-known/`, DNS TXT)
  - Selected passive web checks from `checks/` (`headers_check.py`, `ssl_check.py`, `dns_check.py`, `cors_check.py`, `cookies_check.py`, `files_check.py`)

### `security-audit-skill` (Cloudflare)
- **Source Archive:** `download/inspect/security-audit-skill-main.zip`
- **Licence:** MIT License (`Copyright (c) 2025-2026 Cloudflare, Inc.`)
- **Reused / Adapted Artifacts:**
  - `skills/security-audit/report-schema.json` (Validation verdicts `confirmed`, `needs_validation`, `rejected` and source-to-sink trace schema)
  - Audit methodology & evidence verification principles from `skills/security-audit/SKILL.md` and guides

---

## 2. Standalone Open-Source Security Tools (Executed Externally)

| Tool | Licence | Integration Method | Notes |
|---|---|---|---|
| **Semgrep** (`semgrep/semgrep` `1.187.0`) | LGPL-2.1-or-later | External CLI / isolated Docker container | Offline SAST ruleset (`--network=none --metrics=off`); not linked into Python packages. |
| **Trivy** (`aquasec/trivy` `0.77.0`) | Apache License 2.0 | External CLI / isolated Docker container | Offline SCA & IaC filesystem scan (`--offline-scan --skip-db-update --network=none`). |
| **Gitleaks** (`zricethezav/gitleaks` `v8.30.1`) | MIT License | External CLI / isolated Docker container | Secret detection invoked with `--redact=100 --network=none`. |
| **OWASP ZAP** (`ghcr.io/zaproxy/zaproxy:stable` `2.17.1`) | Apache License 2.0 | External CLI / isolated Docker container | Baseline Automation Framework live URL scan gated by explicit authorization & domain verification. |
| **Strix** (`strix-main`) | Apache License 2.0 | Modular safety-gated stub (`strix_adapter.py`) | Disabled by default (`STRIX_ENABLED=false`) until dedicated egress-allowlist firewall isolation is provisioned. |

## 3. Notable Python / JS Libraries

- **Backend (`backend/requirements.txt`):** FastAPI, SQLAlchemy, Alembic, Pydantic v2, httpx, requests, dnspython, BeautifulSoup4, unidiff, pathspec, fpdf2, defusedxml.
- **Frontend (`frontend/package.json`):** Next.js `15.5.29`, React 19, TypeScript, Tailwind CSS, Lucide Icons.
