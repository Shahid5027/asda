# CYBERSHIELD — MVP SCOPE & HACKATHON DEMONSTRATION PLAN

---

## 1. Guiding Principle

For a hackathon demonstration, CyberShield must deliver an **end-to-end, honest, visually polished, and demonstrably safe** loop:
> **Upload ZIP or Enter Authorized URL → Detect Stack → Run Deterministic Scanners → Normalised Findings & Risk Score → AI Explanations & Proposed Patches → Explicit User Approval → Isolated Patch & Rescan Verification → Download Secured ZIP & Report.**

We intentionally exclude heavyweight or unvalidatable features from the MVP so every demonstrated capability works reliably and truthfully.

---

## 2. MVP Scope (Hackathon Ready) vs. Post-MVP Roadmap

| Capability Area | Hackathon MVP (Build & Demo Now) | Post-MVP / Future Roadmap |
|---|---|---|
| **Inputs** | • Upload project `.zip` (with zip-slip & bomb protection)<br>• Submit live URL (with SSRF guard + domain ownership check / local lab toggle) | • GitHub/GitLab OAuth repository import & PR creation<br>• OpenAPI / GraphQL spec upload for API DAST<br>• Scheduled recurring scans |
| **Stack Detection** | • Deterministic file/manifest/header fingerprinting (Python, JS/TS/Node, Go, Java, Docker, Terraform, HTML) | • Deep framework version & SBOM dependency graph visualization |
| **Static & Secret Scanning** | • **Semgrep** (SAST, pre-bundled OSS rulesets)<br>• **Trivy `fs`** (`vuln` SCA + `misconfig` IaC/Docker)<br>• **Gitleaks `dir`** (`--redact=100` secrets)<br>• Per-tool coverage reporting (`ran`/`partial`/`error`) | • Cross-file taint analysis / custom organization Semgrep rules<br>• Container image & Kubernetes live cluster scanning |
| **Dynamic Scanning** | • Fast HTTP/TLS/header/DNS/CORS/cookie posture checks (from `security-scanner-master`)<br>• **OWASP ZAP Baseline** (Docker AF YAML passive + safe baseline checks) | • Full OWASP ZAP authenticated active scan (`spiderAjax` + login scripts)<br>• **Strix** autonomous AI penetration testing worker (`OPTIONAL FUTURE MODULE`) |
| **Analysis & Scoring** | • Unified `Finding` normalization & cross-tool deduplication<br>• Deterministic Risk Score (0–100 + Grade A–F)<br>• Plain-English AI vulnerability explanations & prioritization via OpenRouter | • Historical trend analytics across commits/scans<br>• Custom suppression/dismissal corpus (like `ai-patchlab` `verdicts.json`) |
| **AI Remediation & Patching** | • OpenRouter diff proposals for **high-confidence, statically verifiable code/config flaws** (e.g., SQLi parameterization, `shell=False`, wildcard CORS, missing SRI, hardcoded secret → `os.environ`, insecure Dockerfile/header configs)<br>• Explicit **manual-review-only** badge for complex business-logic/arch findings<br>• Per-finding User Approval UI (before/after diff) | • Multi-file architectural refactoring<br>• Running project unit-test suites inside isolated language-specific test sandboxes<br>• Direct GitHub Pull Request generation |
| **Verification & Rollback** | • Snapshot backup before patching<br>• Apply approved patches in isolated workspace<br>• Syntax check + targeted Semgrep/Trivy/Gitleaks rescan<br>• Auto-rollback on failure + Before/After score comparison | • Dynamic DAST verification against ephemeral staging preview environments |
| **Output & Persistence** | • Downloadable **secured `.zip`**<br>• Interactive UI + downloadable JSON/Markdown/HTML vulnerability & remediation report<br>• **SQLite** database (SQLAlchemy models ready for PostgreSQL) | • Managed **PostgreSQL** + S3/object storage + multi-user RBAC & SSO + PDF export (`fpdf2`) |

---

## 3. Honest Auto-Remediation Boundaries

Per `w.md`: *"Do not claim that every vulnerability can be automatically fixed. Only implement fixes that can be validated."*

- **Eligible for MVP Auto-Patch + Validation:**
  - Localized SAST code defects detected by Semgrep (e.g., `subprocess(..., shell=True)`, string-concatenated SQL queries, insecure `yaml.load`, weak hash `md5`/`sha1` for passwords, wildcard `CORS`, missing `HttpOnly`/`Secure` cookie flags).
  - Secret removal (replacing literal secret with environment variable lookup + `.env.example` placeholder—while warning the user that **key rotation is still mandatory**!).
  - Localized Dockerfile/IaC misconfigurations (e.g., adding non-root `USER`, pinning unpinned base tags where deterministic).
- **Marked `Manual Remediation Required` (Explanation + Guidance Only, No Blind Auto-Patch):**
  - Complex authentication/authorization/IDOR design flaws across multiple modules.
  - Breaking major-version dependency upgrades flagged by Trivy (propose target fixed version in guidance; avoid blindly bumping major versions without running the user's test suite).
  - Infrastructure/DNS/TLS issues found by live URL scans (e.g., missing DMARC, expired TLS cert, WAF headers on reverse proxy—cannot be fixed inside the uploaded static ZIP unless IaC/server config is present).

---

## 4. Practical Hackathon Demo Script (5-Minute Walkthrough)

1. **Seed Vulnerable Demo Project (`demo-vulnerable-app.zip`):** A small realistic web app (e.g., Python FastAPI or Node Express + `Dockerfile` + `requirements.txt`/`package.json`) containing:
   - 1 SQL injection or `subprocess(..., shell=True)` SAST issue (Semgrep)
   - 1 exposed dummy API token (Gitleaks, redacted)
   - 1 vulnerable dependency version in `requirements.txt` (Trivy)
   - 1 insecure `Dockerfile` running as root (Trivy)
2. **Upload & Scan (30–60s):** Upload ZIP in Next.js UI → show detected stack + live tool progress (`Gitleaks: ran`, `Semgrep: ran`, `Trivy: ran`) → display Security Score (e.g., **42 / 100 — Grade D**).
3. **Inspect & Triage:** Show deduplicated findings with OpenRouter plain-English explanations, severity badges, and affected file/line snippets. Notice the Trivy dependency CVE is clearly labeled *Manual Upgrade Recommended* while code/Dockerfile fixes show *Patch Proposal Ready*.
4. **Approve & Verify:** Review before/after diffs for the code & Dockerfile fixes → click **Approve Selected Fixes** → backend snapshots workspace, applies patches, runs syntax check + Semgrep/Trivy rescan → shows **Verified Fixed** and improved score (e.g., **84 / 100 — Grade B**), plus demonstrates **Rollback** button.
5. **Live URL Demo (Controlled Local Target):** Point URL scanner at a locally hosted test instance (in controlled lab mode) or verified domain to show SSRF blocking on `http://169.254.169.254/latest/meta-data/` alongside fast HTTP header/TLS + ZAP Baseline findings.
6. **Export:** Download the patched **Secured ZIP** and full **Before/After Vulnerability & Remediation Report**.
