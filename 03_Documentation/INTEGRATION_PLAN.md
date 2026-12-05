# CYBERSHIELD — INTEGRATION PLAN & FINAL ARCHITECTURAL DECISIONS

---

## 1. Exact Answers to Final Decision Questions (Section 9)

### 1. Which single repository, if any, should serve as the base?
**None.** No single repository should serve as the application base:
- `PatchPilot-main` is a Python SWE-bench research harness.
- `security-scanner-master` is a live-URL-only Supabase/Lemon-Squeezy SaaS monolith (`api.py`).
- `ai-patchlab-main` has only a stub `src/main.py` and CLI scanner scripts without a web API, database models, or real AI patching.
- `strix-main` is an autonomous offensive pentesting CLI/TUI, not a ZIP-upload + deterministic-scan + patch-approval platform.

### 2. Should we build our own application from scratch?
**Yes — build CyberShield's FastAPI backend controller, Next.js frontend, database schema, and AI remediation/verification pipeline from scratch**, while **importing selected MIT-licensed modules** from `ai-patchlab-main` and `security-scanner-master` and running `semgrep`, `trivy`, `gitleaks`, and `zaproxy` as isolated standalone containers.

### 3. Which repositories should remain independent?
Run as **independent, unmodified standalone tools** inside separate ephemeral Docker containers:
- `semgrep-develop` (SAST)
- `trivy-main` (SCA + IaC/config)
- `gitleaks-master` (Secrets)
- `zaproxy-main` (DAST)
- *(Post-MVP)* `strix-main` (Optional autonomous AI pentester)

### 4. Which repositories contain overlapping features?
- **Secret Scanning:** `gitleaks-master`, `trivy-main` (`--scanners secret`), `semgrep-develop` (OSS secrets rules), `strix-main` (bundles Gitleaks v8.30.1), and `ai-patchlab-main` (wraps Gitleaks + Trivy). **Resolution:** Use `gitleaks dir --redact=100` as primary secret scanner and Trivy `vuln,misconfig` (deduplicating any overlap if Trivy `secret` is enabled).
- **Web/DAST Scanning:** `zaproxy-main`, `security-scanner-master` (`checks/*`), `security-testing-toolkit-main` (`vuln-scanner.js`), and `strix-main` (Caido + nuclei/sqlmap). **Resolution:** Discard `security-testing-toolkit-main`; use `security-scanner-master`'s fast HTTP/TLS/header/DNS checks for instant baseline + `zaproxy-main` Automation Framework for full DAST; defer `strix-main` post-MVP.
- **Scanner Orchestration:** `ai-patchlab-main` (`scanner/`) vs `security-scanner-master` (`scanner.py`). **Resolution:** Complementary, not conflicting—`ai-patchlab-main` handles static code/repo tools (`semgrep`, `trivy`, `gitleaks`), while `security-scanner-master` handles live-URL HTTP/TLS/DNS checks.
- **Patching / LLM Wrappers:** `PatchPilot-main` vs `ai-patchlab-main` (`patch_suggestions.py`) vs `strix-main`. **Resolution:** None provides safe, multi-language security auto-patching with rollback; build CyberShield's OpenRouter remediation + validation service directly.

### 5. Which tools should be integrated first?
**Phase 1 (MVP Core):**
1. **Gitleaks** (`gitleaks dir --redact=100`) — fastest, zero DB setup, immediate high-value findings.
2. **Semgrep** (`semgrep scan --json`) — multi-language SAST across 37 languages.
3. **Trivy** (`trivy fs --scanners vuln,misconfig --format json`) — SCA dependency CVEs + IaC/Dockerfile misconfigs.
4. **Selected `security-scanner-master` modules** (`security_utils.py`, `verification.py`, and fast HTTP/TLS/header/DNS checks) — instant safe live-URL scanning.
5. **OWASP ZAP Baseline / AF YAML** (Dockerized) — standard DAST for authorized live URLs.

### 6. Which tools should be postponed?
- **`strix-main`:** Postpone to Phase 2/Post-MVP (`OPTIONAL FUTURE MODULE`) due to heavy Kali image, `NET_ADMIN`/`NET_RAW`, high LLM cost/latency, and active exploitation risk.
- **OWASP ZAP Full Active Spider/Attack + Authenticated Browser Flows (`spiderAjax`):** Postpone deep authenticated active scans to post-MVP; use ZAP Baseline / passive+light active AF plan for hackathon MVP speed.
- **`ai-patchlab-main`'s `fingerprint/` module:** Postpone unless template-matching against a curated repo fingerprint DB becomes needed.

### 7. Which tools should not be used?
- **`PatchPilot-main`** (`DISCARD` — SWE-bench Python-only harness requiring privileged DinD).
- **`security-testing-toolkit-main`** (`DISCARD` — broken `package.json`, hardcoded third-party target, naive checks).
- **`kaniko-main`** (`DISCARD` — missing from workspace and unnecessary container-build infrastructure).

### 8. What dependencies must be installed? (When implementation begins)
- **Host / Runtime Infra:** Docker Engine + Docker Compose (Linux containers), Python 3.11+ (3.12 recommended), Node.js 20+ (for Next.js frontend).
- **Pre-pulled / Built Worker Images:** `semgrep/semgrep` (with local OSS ruleset), `aquasec/trivy` (with cached `trivy-db`), `zricethezav/gitleaks` (from `gitleaks-master/Dockerfile`), `ghcr.io/zaproxy/zaproxy:stable`.
- **Backend Python Packages (`requirements.txt`):** `fastapi`, `uvicorn[standard]`, `pydantic`, `pydantic-settings`, `sqlalchemy`, `alembic`, `aiosqlite` (and `psycopg[binary]` for Postgres), `httpx` / `requests`, `dnspython`, `beautifulsoup4`, `certifi`, `python-multipart`, `docker` (if controller orchestrates sibling containers cleanly via dedicated proxy/API—never inside untrusted containers), `unidiff` / `diff-match-patch`, `pytest`.
- **Frontend Node Packages:** `next`, `react`, `react-dom`, `typescript`, `tailwindcss`, `lucide-react` (or similar UI icons), diff viewer component.

### 9. What API keys are genuinely required?
- **Required for MVP AI features:** `OPENROUTER_API_KEY` (single unified key for explanation, prioritization, and patch proposals via OpenRouter-compatible OpenAI SDK/HTTP client).
- **NOT required for core deterministic scanning:** Semgrep OSS, Trivy OSS, Gitleaks, OWASP ZAP, and `security-scanner-master` HTTP/DNS/SSL checks all work **with zero API keys** (offline/local rulesets and public Trivy DB).
- **Optional / Post-MVP:** Separate provider keys (OpenAI/Anthropic) only if bypassing OpenRouter for Strix; NVD/GitHub token if Trivy DB pulls hit GitHub Container Registry rate limits.

### 10. What should the exact development sequence be?
1. **Scaffold Monorepo & Data Layer:** Create `backend/` (FastAPI + SQLite/SQLAlchemy schema) and `frontend/` (Next.js + TS + Tailwind).
2. **Safe Ingestion & Guards:** Implement ZIP unpacker (zip-slip/bomb protection), tech-stack detector, and copy `security_utils.py` + `verification.py` from `security-scanner-master`.
3. **Normalized Schema & Worker Runner:** Port `Finding`, `coverage.py`, `confidence.py`, and JSON parsers from `ai-patchlab-main`; build Docker worker runner with strict `--network=none`, `--cap-drop=ALL`, non-root, memory/CPU/timeout limits.
4. **Static Scanners Integration:** Wire Gitleaks (`--redact=100`), Semgrep (offline OSS rules), and Trivy (`vuln,misconfig`), plus cross-tool deduplication and Risk Score calculation.
5. **Live URL Scanners Integration:** Wire fast passive HTTP/TLS/header/DNS checks (using `safe_get()`) and Dockerized OWASP ZAP Baseline/AF plan (gated by explicit authorization + SSRF checks).
6. **AI Remediation Engine (OpenRouter):** Build redacted prompt pipeline returning structured JSON (`explanation`, `priority_rationale`, `auto_fixable`, `unified_diff`, `confidence`) using `security-audit-skill-main`'s evidence structure.
7. **Approval, Isolated Patching, Verification & Export:** Implement snapshot backup, user approval endpoint, patch application in temp workspace, syntax check + targeted scanner rescan, automatic rollback on failure, before/after score diff, and secured-ZIP + JSON/Markdown/HTML report download.
8. **Frontend UI & Demo Polish:** Build upload/URL flow, live scan status + coverage table, interactive diff approval modal, before/after comparison view, and remediation history.

---

## 2. Dependency & Integration Order Diagram

```mermaid
flowchart TD
    S1["1. FastAPI + SQLite Schema + Next.js Scaffold"] --> S2["2. Safe ZIP Unpacker & SSRF/Domain Guard"]
    S2 --> S3["3. Finding Model, Coverage Tracker & Docker Worker Runner"]
    S3 --> S4["4. Gitleaks + Semgrep + Trivy Containers"]
    S3 --> S5["5. Fast HTTP/TLS Checks + OWASP ZAP Container"]
    S4 --> S6["6. Deduplication & Risk Scoring Engine"]
    S5 --> S6
    S6 --> S7["7. OpenRouter AI Explanation & Diff Generator"]
    S7 --> S8["8. Explicit User Approval + Patch/Rescan/Rollback + ZIP Export"]
    S8 --> S9["9. Frontend Dashboard & Hackathon Demo Verification"]
```
