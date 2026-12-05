# CYBERSHIELD — MASTER REPOSITORY AUDIT

> **Audit Scope & Mode:** Read-only source-code audit of all downloaded repositories in the workspace. No repositories were modified, merged, installed, or executed, and no external targets were scanned.

---

## 1. Repository Inventory Verification

Per the audit specification, 11 repositories were expected inside `01_Repositories/`. Inspection of the workspace revealed:

1. **`01_Repositories/` does not exist.** Instead, the downloaded archives are stored unextracted as `.zip` files under `download/inspect/` (6 archives) and `download/Scanner/` (4 archives). All inspections were performed directly in memory against the source files inside those archives without extracting or writing outside `03_Documentation/`.
2. **10 of 11 repositories are present.**
3. **1 repository is MISSING:** `kaniko-main` is absent from `01_Repositories/`, `download/inspect/`, and `download/Scanner/`. Per audit rules, no substitute project was assumed and its source-level capabilities are marked `NOT VERIFIED`.

| # | Expected Repository | Workspace Status | Archive Path | Entries | Latest Archive Entry |
|---|---|---|---|---:|---|
| 1 | `security-testing-toolkit-main` | PRESENT (ZIP) | `download/inspect/security-testing-toolkit-main.zip` | 61 | 2025-11-24 |
| 2 | `ai-patchlab-main` | PRESENT (ZIP) | `download/inspect/ai-patchlab-main.zip` | 402 | 2026-12-01 |
| 3 | `security-audit-skill-main` | PRESENT (ZIP) | `download/inspect/security-audit-skill-main.zip` | 25 | 2026-09-14 |
| 4 | `security-scanner-master` | PRESENT (ZIP) | `download/inspect/security-scanner-master.zip` | 255 | 2026-11-05 |
| 5 | `PatchPilot-main` | PRESENT (ZIP) | `download/inspect/PatchPilot-main.zip` | 62 | 2025-06-05 |
| 6 | `zaproxy-main` | PRESENT (ZIP) | `download/Scanner/zaproxy-main.zip` | 2,593 | 2026-12-04 |
| 7 | `strix-main` | PRESENT (ZIP) | `download/inspect/strix-main.zip` | 666 | 2026-12-03 |
| 8 | `kaniko-main` | **MISSING** | — | — | — |
| 9 | `gitleaks-master` | PRESENT (ZIP) | `download/Scanner/gitleaks-master.zip` | 576 | 2026-10-23 |
| 10 | `semgrep-develop` | PRESENT (ZIP) | `download/Scanner/semgrep-develop.zip` | 16,283 | 2026-12-02 |
| 11 | `trivy-main` | PRESENT (ZIP) | `download/Scanner/trivy-main.zip` | 5,092 | 2026-12-03 |

*(Note: `.git/` is not present inside the individual ZIP archives, so Git commit histories are unavailable; archive entry timestamps are reported above as observed.)*

---

## 2. Detailed Repository Audits

### 2.1 `PatchPilot-main`

- **A. Project Identity**
  - **Problem & Actual Purpose:** Academic research framework (ICML 2025, `arXiv:2502.02747`, UCSB SURFI Lab) for automated software bug fixing evaluated on **SWE-bench** / SWE-bench Verified Python repositories. It takes a GitHub issue (`problem_statement`) and a SWE-bench instance ID, reproduces a PoC, localizes buggy files/functions/lines, generates candidate patches, runs test suites/PoCs, and refines patches.
  - **Languages & Frameworks:** Python (`openai`, `anthropic`, `litellm`, `libcst`, `swebench`, `datasets`, `docker`, `fuzzysearch`, `aiolimiter`, `transformers`, `vllm`, `torch`). Target codebase support is Python-only (`filter_none_python`).
  - **Entry Points:** Multi-stage CLI scripts: `patchpilot/reproduce/reproduce.py`, `patchpilot/fl/localize.py`, `patchpilot/repair/repair.py`, `patchpilot/reproduce/verify.py`, `patchpilot/reproduce/formal_verification.py`.
  - **Classification:** Research CLI pipeline / benchmark harness (not a web service or security scanner).

- **B. Technical Architecture**
  - **Directory Structure:** `patchpilot/reproduce/`, `patchpilot/fl/`, `patchpilot/repair/`, `patchpilot/model_zoo/`, `patchpilot/util/`, `get_repo_structure/`, `setup_result/` (contains two 43 MB JSON maps: `tasks_map.json`, `verified_tasks_map.json`), `useful_scripts/`.
  - **Execution Model:** Orchestrates SWE-bench Docker containers (`swebench/sweb.eval.x86_64.<instance_id>`) via `docker.from_env()` in `patchpilot/util/utils_for_swe.py`. Requires `--privileged -v /var/run/docker.sock:/var/run/docker.sock` (Docker-in-Docker) as documented in `README.md`.
  - **External APIs & Config:** OpenAI, Anthropic, DeepSeek, LiteLLM, vLLM/HuggingFace (`ANTHROPIC_API_KEY`, `OPENAI_API_KEY`, etc.).
  - **OS / Docker:** Linux container (`3rdn4/patchpilot_verified:v1`) with Conda (`patchpilot` env) and Docker socket access.

- **C. Actual Security Capabilities**
  - SAST: **NOT SUPPORTED** (0 security rules; only `libcst` AST parsing for SWE-bench localization).
  - DAST: **NOT SUPPORTED**
  - SCA: **NOT SUPPORTED**
  - Secret scanning: **NOT SUPPORTED**
  - Configuration scanning: **NOT SUPPORTED**
  - Penetration testing: **NOT SUPPORTED**
  - AI-based analysis: **PARTIAL** (LLM fault localization `LLMFL` & PoC generation from issue text, not security vulnerability discovery).
  - AI-generated fixes: **PARTIAL** (generates Python patches for SWE-bench bug descriptions, not security findings).
  - Fix application: **SUPPORTED** (git diff application inside SWE-bench containers via `repair.py` / `postprocess_data.py`).
  - Verification & rescanning: **PARTIAL** (runs SWE-bench unit tests, PoC scripts, and experimental CrossHair symbolic execution in `formal_verification.py`, not security rescans).
  - Report generation: **NOT SUPPORTED** (outputs SWE-bench prediction JSONL / patch logs).

- **D. Integration Possibilities & Deep-Dive Verdict**
  - Cannot run against arbitrary uploaded ZIPs or live URLs without major rewriting; tightly coupled to `swebench` dataset schemas and prebuilt `swebench/sweb.eval.x86_64.*` images.
  - **Deep-Dive Answer (`PatchPilot`):** **Cannot serve as the foundation** for CyberShield. Only minor conceptual patterns (e.g., `litellm_model.py` or `libcst` context extraction / `formal_verification.py` ideas) are reference-worthy, and even those are tightly bound to SWE-bench.

- **E. Project Health**
  - **Licence:** MIT License (UCSB SURFI Lab, 2025).
  - **Security & Operational Concerns:** Requires `--privileged` Docker and host `/var/run/docker.sock`, runs LLM-generated PoC Python scripts inside containers (`run_poc`), and bundles ~86 MB of static SWE-bench JSON metadata.

---

### 2.2 `ai-patchlab-main`

- **A. Project Identity**
  - **Problem & Actual Purpose:** Local repository security scanner orchestrator and web-template fingerprint matcher (`pyproject.toml`: `ai-patchlab` v0.1.0, Python >=3.11). Runs real CLI scanners (`semgrep`, `gitleaks`, `trivy`, `pip-audit`) plus an opt-in local AI review hook, normalizes results into a unified `Finding` model, enriches findings with deterministic recommendations and static example patch suggestions, and writes JSON + Markdown reports.
  - **Languages & Frameworks:** Python >=3.11 (`pydantic`, `pydantic-settings`, `httpx`, `loguru`, `pathspec`, `python-dotenv`, `aiomysql`; `pytest`, `ruff`, `black` for dev).
  - **Entry Points:** `scanner/run_scan.py` (CLI `--repo` or `--url` public git clone, `--min-severity`, `--ignore-file`), `fingerprint/run_index.py`, `fingerprint/run_match.py`, `scanner/run_verdict_check.py`, `scanner/run_orphan_check.py`. Note: `src/main.py` is only a scaffold stub with `# TODO` placeholders.
  - **Classification:** CLI toolkit & Python library (no web server/API/UI yet).

- **B. Technical Architecture**
  - **Main Modules:**
    - `scanner/models.py`: Immutable `Finding` dataclass (`id`, `tool`, `severity`, `title`, `description`, `file`, `line`, `recommendation`, `confidence`, `patch_before`, `patch_after`, `remediation_explanation`, `is_meta`).
    - `scanner/tools/*_runner.py` & `scanner/scanners/*.py`: Subprocess adapters (`shell=False`) for `semgrep` (`--config auto --json`), `gitleaks` (uses deprecated `detect --no-git` without `--redact`), `trivy` (`trivy fs --scanners vuln,misconfig --format json`), `pip-audit` (runs in empty scratch dir via `requirements_sanitizer.py` to avoid executing `setup.py`/build hooks!), and `ai_review` (disabled by default per ADR-010; runs local `AI_REVIEW_COMMAND` only).
    - `scanner/confidence.py` & `scanner/coverage.py`: Rule-based/corpus-calibrated confidence (`high`/`medium`/`low`) and explicit per-tool execution status (`ran`, `partial`, `error`, `not_run`) so missing/crashed tools never look like "0 findings".
    - `scanner/recommendations.py` & `scanner/remediation/patch_suggestions.py`: Deterministic pattern matching over normalized findings (9 hardcoded patterns: Stripe/API keys, GitHub PAT, SQLi, `subprocess(..., shell=True)`, wildcard CORS, credential logging, missing SRI, dynamic `import_module`, unsafe JS format logging).
    - `scanner/report.py` & `scanner/report_markdown.py`: JSON and Markdown report generation.
    - `fingerprint/web_probe.py` & `fingerprint/matchers/`: Capped streaming HTTP fetcher (`httpx`, honours `robots.txt`, max redirects 3, byte cap) and template/asset-hash matcher against a local fingerprint DB.
  - **Docker / OS:** No Dockerfile; cross-platform Python (includes Windows WinGet/user-Scripts executable lookup fallbacks).
  - **Tests:** Extensive unit test suite in `tests/` (20+ `test_*.py` files covering scanners, confidence, coverage, patch suggestions, path rebasing, and fingerprint matchers).

- **C. Actual Security Capabilities**
  - SAST: **SUPPORTED** (via Semgrep subprocess wrapper).
  - DAST: **NOT SUPPORTED** (only passive static-asset fingerprinting in `fingerprint/web_probe.py`).
  - SCA: **SUPPORTED** (via Trivy `vuln` + `pip-audit` subprocess wrappers).
  - Secret scanning: **SUPPORTED** (via Gitleaks subprocess wrapper).
  - Configuration scanning: **SUPPORTED** (via Trivy `misconfig` subprocess wrapper).
  - Penetration testing: **NOT SUPPORTED**
  - AI-based analysis: **PARTIAL** (`ai_review.py` only parses JSON from a user-supplied local command; disabled by default; no built-in LLM client).
  - AI-generated fixes: **NOT SUPPORTED** (`patch_suggestions.py` returns **static, canned example snippets**, not tailored fixes generated from target source code).
  - Fix application: **NOT SUPPORTED**
  - Verification & rescanning: **NOT SUPPORTED**
  - Report generation: **SUPPORTED** (JSON + Markdown with coverage summary).

- **D. Integration Possibilities & Deep-Dive Verdict**
  - Can run locally or inside Docker as a Python module/subprocess; outputs clean JSON; scans local extracted directories and public git URLs (`git_source.py`), not ZIP archives directly and not live DAST vulnerability scanning.
  - **Deep-Dive Answer (`AI PatchLab`):** No real LLM remediation exists yet—`src/main.py` is a stub and `patch_suggestions.py` is static regex-matched examples. However, its **`scanner/` normalization schema (`Finding`), tool runners (`semgrep_runner`, `trivy_runner`, `gitleaks_runner`, `pip_audit_runner` + `requirements_sanitizer`), `coverage.py`, `confidence.py`, and `tests/` are high-quality, directly reusable components**.

- **E. Project Health**
  - **Licence:** MIT License (`LICENSE`).
  - **Notes:** Actively documented via `DECISIONS.md` (ADR-001 through ADR-017). Note that `gitleaks_runner.py` uses `gitleaks detect --no-git` (deprecated in Gitleaks v8 in favour of `gitleaks dir`) and does not pass `--redact`. `fingerprint/web_probe.py` checks URL schemes and `robots.txt` but lacks private-IP/SSRF DNS-resolution blocking.

---

### 2.3 `security-audit-skill-main`

- **A. Project Identity**
  - **Problem & Actual Purpose:** Cloudflare's coding-agent skill (`security-audit`) that guides AI coding agents through a 6-phase defensive, source-first security audit (Reconnaissance, Coverage-led Hunting, Candidate Validation, Structured Output, Independent Record Verification, Target-neutral Reporting).
  - **Languages & Frameworks:** Markdown prompt specifications + JSON Schema (`report-schema.json`) + Node.js CommonJS (`node:fs`, `node:test`) validation scripts (`validate-coverage-ledger.cjs`, `validate-findings.cjs`).
  - **Entry Point:** `skills/security-audit/SKILL.md` (loaded by coding agents); validators invoked via Node.js CLI.
  - **Classification:** Agent Skill (documentation/workflow specification + schema validator CLI), NOT a standalone application or runtime service.

- **B. Technical Architecture**
  - **Structure:** `skills/security-audit/SKILL.md`, 14 domain methodology guides (`ATTACK-CLASSES.md`, `WEB-PROTOCOL-AND-AUTH.md`, `AI-AND-LLM.md`, `CLOUD-AND-DEPLOYMENT.md`, `HUNTING.md`, `RECONNAISSANCE.md`, `VALIDATION-AND-REPORTING.md`, etc.), `report-schema.json` (strict contract for `confirmed`, `needs_validation`, `rejected` findings with `entrypoint -> propagation -> sink` trace and reproduction steps), `validate-coverage-ledger.cjs`, `validate-findings.cjs`, and unit tests (`*.test.cjs`) with terminal-control character sanitization and symlink/nonblock safe file opening (`O_NOFOLLOW | O_NONBLOCK`).
  - **Execution Model:** Executed by an AI coding agent environment supporting subagent delegation (`parent`, `research` agent, `general` agent) and OS-enforced sandboxing.

- **C. Actual Security Capabilities**
  - SAST / DAST / SCA / Secrets / Config / Pentesting: **NOT SUPPORTED** as standalone automated software (all hunting/validation is performed manually/agentically by the host coding agent following the Markdown playbooks).
  - AI-based analysis: **PARTIAL** (provides structured agent methodology, coverage ledger, and strict schema validation, but requires a host coding agent runtime).
  - AI-generated fixes / Fix application / Rescanning: **NOT SUPPORTED** (`remediation.strategy` in schema is descriptive guidance only).
  - Report generation: **PARTIAL** (defines `report-schema.json` and validates `findings.json` / `coverage-ledger.json`).

- **D. Integration Possibilities & Deep-Dive Verdict**
  - **Deep-Dive Answer (`Cloudflare Security Audit Skill`):** It is an **installable coding-agent skill**, not a standalone application or API service. Its `report-schema.json` (evidence-backed `confirmed` / `needs_validation` / `rejected` taxonomy and `trace` structure), `SKILL.md` sandbox rules, and `ATTACK-CLASSES.md` checklists can be reused as prompt/schema design references for CyberShield's AI analysis & validation stage.

- **E. Project Health**
  - **Licence:** MIT License (Cloudflare, Inc., 2025–2026). Very clean, tested (`node:test`), zero third-party npm dependencies.

---

### 2.4 `security-scanner-master`

- **A. Project Identity**
  - **Problem & Actual Purpose:** "Web Security Scanner" — a live-URL web security posture, misconfiguration, malware-indicator, and GDPR/SEO/TLS/DNS SaaS application (deployed on Hugging Face Spaces + Vercel/Supabase + Lemon Squeezy billing).
  - **Languages & Frameworks:** Python 3.14-slim (`Dockerfile`), FastAPI (`0.136.3`), Uvicorn (`0.48.0`), Pydantic (`2.13.4`), `requests`, `dnspython`, `beautifulsoup4`, `supabase`, `psycopg[binary]`, `fpdf2`. Frontend is static HTML/CSS/JS (`index.html`, `account.html`, `pricing.html`, `blog-*.html`, Serbian + English).
  - **Entry Points:** `api.py` (4,100+ line FastAPI app), `scanner.py` (CLI/library orchestrator `SCAN_DEADLINE_SECONDS = 180`), `malware_scanner/main.py`.

- **B. Technical Architecture**
  - **Main Modules:**
    - `security_utils.py`: Centralized SSRF guard (`safe_get()`, `is_safe_target()`, `assert_safe_target()`), blocking localhost/loopback/private/CGNAT/link-local/cloud-metadata IPs and internal host suffixes, re-validating on each redirect hop (`MAX_REDIRECTS = 5`).
    - `verification.py`: Domain ownership verification via `<meta name="scanner-verify">`, `/.well-known/scanner-verify.txt`, or `_scanner-verify.<domain>` DNS TXT record.
    - `scanner.py` + `checks/*.py` (31 modules): Checks SSL/TLS, HTTP security headers, DNS/WHOIS, exposed files/admin paths, cookies, CORS, redirects, CMS/WPScan-lite, JS libs/JWT, open ports, subdomain takeover, GDPR/SEO/accessibility/performance, and basic reflected XSS/SQL-error checks (`vuln_check.py`).
    - `malware_scanner/`: Safe HTML/JS malware checks (obfuscation, webshell indicators, cryptojacking, iframes, drive-by, external scripts) + full checks.
    - `risk_engine.py`: Severity weights, estimated fix difficulty map, and "Top 5 priorities" prioritization.
    - `db.py` + `migrations/*.sql`: Supabase PostgreSQL client with salted SHA-256 PII hashing (`PII_HASH_SALT`).
    - `pdf_report.py`: Pure-Python `fpdf2` PDF export.
  - **Docker:** `Dockerfile` (non-root `appuser` UID 1000, port 7860, `python:3.14-slim`).

- **C. Actual Security Capabilities**
  - SAST: **NOT SUPPORTED** (live HTTP target scanner only; `js_check.py` inspects fetched public JS).
  - DAST: **SUPPORTED** (HTTP headers, TLS, DNS, CORS, cookies, exposed files, basic reflection/SQL-error probes, malware checks).
  - SCA: **PARTIAL** (`checks/dependency_check.py` only checks 4 hardcoded frontend JS libraries—`jquery`, `angular`, `bootstrap`, `lodash`—on live pages/CDNs; does not scan project manifests/lockfiles).
  - Secret scanning: **PARTIAL** (checks exposed `.env`/backup URLs and inline public JS patterns via `disclosure_check.py`/`js_check.py`, not source repo secret scanning).
  - Configuration scanning: **PARTIAL** (live HTTP/TLS/DNS/CORS/cookie/email security posture, not IaC/Dockerfiles/Terraform).
  - Penetration testing: **NOT SUPPORTED** (non-destructive posture & light reflection probes only).
  - AI-based analysis / AI-generated fixes / Fix application / Verification rescanning: **NOT SUPPORTED**
  - Report generation: **SUPPORTED** (JSON + `fpdf2` PDF).

- **D. Integration Possibilities & Deep-Dive Verdict**
  - Exposes FastAPI endpoints (`/scan`, `/scan/request/...`, `/malware-scan`, `/api/scan/{scan_id}/pdf`), runs in Docker, returns JSON, tests live URLs. Cannot accept ZIPs or scan local source directories.
  - **Deep-Dive Answer (`Security Scanner`):** Its full `api.py` is tightly coupled to Supabase, Lemon Squeezy billing, and Serbian/English static HTML SaaS pages—do **not** reuse `api.py` as a whole. However, **`security_utils.py` (SSRF protection), `verification.py` (domain ownership verification), and selected `checks/*.py` / `scanner.py` (lightweight HTTP/TLS/header/DNS posture checks) are clean, MIT-licensed, and directly reusable**.

- **E. Project Health**
  - **Licence:** Dual-split: **MIT** for all Python/SQL/JS/CSS/Docker code (`LICENSE`, `LICENSE-NOTES.md`); **CC BY-NC 4.0** for editorial/blog content (`CONTENT-LICENSE.md`, trademark excluded). We must NOT reuse any editorial HTML/Markdown content.
  - **Concerns:** `api.py` is a 4,100+ line monolith; `checks/dependency_check.py` has only 4 hardcoded JS library CVEs; `Dockerfile` pins `python:3.14-slim` and `fastapi==0.136.3` / `pydantic==2.13.4` (very bleeding-edge/unusual pins—verify compatibility if reused).

---

### 2.5 `security-testing-toolkit-main`

- **A. Project Identity**
  - **Problem & Actual Purpose:** A mixed Node.js bug-bounty helper & Blind XSS collector server (`index.js` + `cli.js` + `security-suite.js`), appearing to combine an Express/MongoDB Blind XSS receiver (derived from ezXSS concepts per `ARCHITECTURE.md`) with simple HTTP scripts (`vuln-scanner.js`, `form-tester.js`, `header-analyzer.js`) and a near-duplicate `*.delen.js` variant of those files.
  - **Languages & Frameworks:** JavaScript / Node.js (`axios`, `cheerio`, `moment`, `pdfkit`, plus `express`, `mongoose`, `helmet`, `cors`, `winston`, `commander` imported in `index.js`/`cli.js`—note `express`/`mongoose`/`helmet`/`winston`/`commander` are **not even declared** in `package.json`!).
  - **Entry Points:** `index.js` (Express server), `security-suite.js` (CLI wrapper spawning `vuln-scanner.js`, `form-tester.js`, `header-analyzer.js`), `cli.js`.

- **B. Technical Architecture**
  - **Structure:** Flat root directory with duplicate implementations (`index.js` vs `index.delen.js`, `cli.js` vs `cli.delen.js`, `utils/verifier.js` vs `utils/delenVerifier.js`, etc.), `routes/`, `models/`, `__tests__/`, `public/index.html`, `dashboard.html`.
  - **Execution Model:** Spawns `node <script>` subprocesses (`security-suite.js`) or runs an Express server requiring MongoDB (`mongodb://localhost:27017/advanced_blind_xss`). No Dockerfile.

- **C. Actual Security Capabilities**
  - SAST / SCA / Secret scanning / Config scanning / AI analysis / AI fixes / Fix application / Verification rescanning: **NOT SUPPORTED**
  - DAST: **PARTIAL** (naive GET parameter reflection `response.data.includes(payload)` in `vuln-scanner.js`, header presence checks in `header-analyzer.js`, form probing in `form-tester.js`).
  - Penetration testing: **PARTIAL** (generates obfuscated Blind XSS callback payloads).
  - Report generation: **PARTIAL** (`report-generator.js` / `pdfkit`).

- **D. Integration Possibilities & Deep-Dive Verdict**
  - **Deep-Dive Answer (`Security Testing Toolkit`):** It does **not** integrate real external scanners (`semgrep`, `trivy`, `zap`, `gitleaks`). It only wraps its own 3 tiny scripts (`vuln-scanner.js`, `form-tester.js`, `header-analyzer.js`). Worse, **`vuln-scanner.js` hardcodes a real third-party domain (`https://redcare-apotheke.ch`) in `TARGETS`**, `package.json` is missing dependencies imported by `index.js`, and the codebase duplicates files (`*.delen.js`). Completely superseded by OWASP ZAP and `security-scanner-master`.

- **E. Project Health**
  - **Licence:** MIT License (2025 Nox).
  - **Critical Concerns:** Hardcoded external target URL in `vuln-scanner.js`; missing `dependencies` in `package.json`; naive reflection-based XSS/SQLi checks prone to false positives; duplicated `delen` modules; requires MongoDB for Express server.

---

### 2.6 `strix-main`

- **A. Project Identity**
  - **Problem & Actual Purpose:** Autonomous AI penetration-testing agent framework (`strix-agent` v1.8.0, `usestrix/strix`) that orchestrates multi-agent AI hackers inside a Kali Linux Docker sandbox with an intercepting HTTP proxy (Caido), headless Chromium browser, shell tools, and security binaries to dynamically test web apps, APIs, and local source repos and validate vulnerabilities via PoCs.
  - **Languages & Frameworks:** Python >=3.12 (`openai-agents[litellm]`, `openai`, `litellm`, `pydantic`, `docker`, `caido-sdk-client`, `cvss`, `reportlab`, `pypdf`, `cryptography`) + Go (`strix/interface/tui` Bubbletea TUI) + Vite frontend (`strix/interface/viewer/frontend`).
  - **Entry Point:** `strix` CLI (`strix.interface.main:main`), `strix/core/runner.py` (`run_strix_scan`).

- **B. Technical Architecture**
  - **Main Modules:** `strix/agents/` (Jinja system/scope prompts), `strix/core/` (`runner.py`, `agents.py`, `execution.py`, `action_approvals.py`, `inputs.py`), `strix/runtime/` (`docker_client.py`, `backends.py`, `caido_bootstrap.py`, `session_manager.py`), `strix/tools/` (`proxy/`, `reporting/tool.py`, `mcp/`, `shell/`, `agent_browser/`, `apply_patch/`), `strix/skills/` (83 markdown security playbooks for frameworks/protocols/cloud), `strix/llm/` (context compaction, budget, request logging).
  - **Docker Execution Model (`containers/Dockerfile` & `strix/runtime/docker_client.py`):** Builds a heavy `kalilinux/kali-rolling` container bundling Go tools (`httpx`, `vulnx`, `gospider`, `interactsh-client`, `govulncheck`, `katana`, `gitleaks`), Kali packages (`nmap`, `sqlmap`, `nuclei`, `subfinder`, `naabu`, `ffuf`, `chromium`), `caido-cli` proxy, and passwordless `sudo` for user `pentester`. `StrixDockerSandboxClient` adds `CAP_NET_ADMIN` and `CAP_NET_RAW`, maps `host.docker.internal:host-gateway`, and optionally sets `STRIX_DOCKER_SANDBOX_NETWORK` and `STRIX_SANDBOX_MEM_LIMIT`.
  - **LLM Requirements:** Supports OpenAI, Anthropic, Bedrock, Ollama, and custom OpenAI-compatible/LiteLLM routes (including OpenRouter via `litellm` / `LLM_API_KEY` + base URL). Also supports optional second `DEDUPE_*` model for report deduplication.
  - **Safety Restrictions:** Implements `ActionApprovalGuard` (`strix/core/action_approvals.py`)—an LLM prefilter + human-approval gate on `exec_command`, `write_stdin`, `repeat_request`, `call_mcp`, `apply_patch` checking categories `deletes_data`, `changes_target`, `disrupts_service`—plus `reporting/tool.py` path-traversal rejection and CVSS validation. **However**, container defaults do not enforce SSRF private-IP blocking (in fact, `host.docker.internal` is explicitly added so it can hit host services) and `pentester` has `NOPASSWD:ALL` sudo inside the sandbox.
  - **Output Format:** Structured vulnerability reports (`create_vulnerability_report` with CVSS vector, PoC, `code_locations` including `fix_before`/`fix_after` fields) + PDF/Markdown/run directory logs.

- **C. Actual Security Capabilities**
  - SAST: **PARTIAL** (whitebox source-aware analysis via LLM reading mounted `/workspace` + `opengrep` rules in container, not deterministic full SAST).
  - DAST: **SUPPORTED** (via `nuclei`, `sqlmap`, `ffuf`, `httpx`, `katana`, `caido` proxy, Chromium browser).
  - SCA: **PARTIAL** (`govulncheck` / `vulnx` / `dependency_cve_scanning.md` skill via agent shell).
  - Secret scanning: **SUPPORTED** (bundles `gitleaks` v8.30.1 in container).
  - Configuration scanning: **PARTIAL** (agent-driven checks, no dedicated IaC policy engine like Trivy).
  - Penetration testing: **SUPPORTED** (core purpose: autonomous multi-agent PoC exploitation).
  - AI-based analysis: **SUPPORTED** (core multi-agent LLM orchestration).
  - AI-generated fixes: **PARTIAL** (`code_locations` supports `fix_before`/`fix_after` advisory snippets, no automated patch-apply/rollback workflow).
  - Fix application & Verification rescanning: **NOT SUPPORTED** (focused on offensive PoC discovery, though `fix_verification.md` skill exists for re-testing).
  - Report generation: **SUPPORTED** (JSON/Markdown/PDF with CVSS & deduplication).

- **D. Integration Possibilities & Deep-Dive Verdict**
  - **Deep-Dive Answer (`Strix`):** Can run as an isolated subprocess/Docker worker in headless CLI mode (`strix -n ...`) with LiteLLM/OpenRouter. However, it is heavyweight (Kali image, `NET_ADMIN`/`NET_RAW`, high LLM cost/latency, active exploitation risk). Ideal as an **OPTIONAL FUTURE MODULE** for opt-in "Autonomous AI Penetration Testing" post-MVP, NOT for the synchronous MVP scan pipeline.

- **E. Project Health**
  - **Licence:** Apache License 2.0 (`LICENSE`, `pyproject.toml`). Actively maintained (v1.8.0, Dec 2026 timestamps, strict mypy/ruff/pyright/bandit tooling). Note: bundles Scarf/PostHog telemetry (`strix/telemetry/`).

---

### 2.7 `zaproxy-main` (OWASP ZAP)

- **A. Project Identity**
  - **Problem & Actual Purpose:** Industry-standard open-source Dynamic Application Security Testing (DAST) web application & API security scanner and intercepting proxy.
  - **Languages & Frameworks:** Java 17 (`build.gradle.kts`, Gradle) + Python automation scripts (`docker/zap-baseline.py`, `zap-full-scan.py`, `zap-api-scan.py`) + Go/Node/community add-ons.
  - **Entry Points:** `zap.sh` (`-daemon`, `-cmd`, `-autorun <plan.yaml>`), Docker packaged scripts (`zap-baseline.py`, `zap-full-scan.py`, `zap-api-scan.py`), and HTTP REST/JSON API (`API.java`).
  - **Classification:** Standalone service / CLI / Dockerized DAST engine.

- **B. Technical Architecture**
  - **Main Modules:** `zap/src/main/java/...` (core proxy, passive/active scanners, spider, API in `org.zaproxy.zap.extension.api.API`), `docker/` (`Dockerfile-stable`, `Dockerfile-weekly`, `Dockerfile-bare`, `integration_tests/configs/plans/*.yaml`), `python/scripts/`.
  - **Docker Support:** First-class. `Dockerfile-stable` builds on `debian:bookworm-slim` + OpenJDK 17 + `python3` + `zaproxy` PyPI client + `firefox-esr`/`xvfb` running as non-root `zap` (UID 1000).
  - **Integration Methods (Deep-Dive):**
    1. **Automation Framework (`-cmd -autorun plan.yaml`):** Declarative YAML jobs (context, authentication, spider/spiderAjax, passiveScan, activeScan, report generation to JSON/HTML/SARIF) executed cleanly in a one-shot ephemeral container (`af_plan_tests.sh`). **Best method for CyberShield.**
    2. **Packaged Docker Scripts (`zap-baseline.py`, `zap-api-scan.py`, `zap-full-scan.py`):** Good for quick baseline/OpenAPI/GraphQL scans with `-J report.json`.
    3. **Daemon + REST API (`-daemon` + `zapv2` Python client):** Useful for long-lived interactive sessions, but requires lifecycle/API-key management per tenant.

- **C. Actual Security Capabilities**
  - SAST / SCA / Secret scanning / Config scanning (IaC): **NOT SUPPORTED** (passive scan rules detect leaked secrets/errors in HTTP responses only).
  - DAST: **SUPPORTED** (spidering, AJAX spider, passive & active scanners, OpenAPI/SOAP/GraphQL API scanning).
  - Penetration testing: **PARTIAL** (automated active vulnerability scanning, not autonomous multi-step AI chaining).
  - AI-based analysis / AI-generated fixes / Fix application / Verification rescanning: **NOT SUPPORTED** (can re-run DAST against patched staging URL).
  - Report generation: **SUPPORTED** (JSON, XML, HTML, Markdown, SARIF via Automation Framework / API).

- **D. Integration Possibilities**
  - Runs cleanly in Docker as an isolated worker; JSON output (`-J` or AF `report` job) parses cleanly; tests authorized live URLs and OpenAPI/GraphQL specs. Does not scan ZIP/source code.

- **E. Project Health**
  - **Licence:** Apache License 2.0. Extremely mature, active (`2026-12-04` timestamps), industry standard. Caveat: full active scans are slow and noisy, and ZAP containers need significant RAM (~1–2 GB+) and strict outbound SSRF network controls (never let ZAP target internal Docker/VPC/cloud-metadata IPs!).

---

### 2.8 `semgrep-develop`

- **A. Project Identity**
  - **Problem & Actual Purpose:** Fast, multi-language Static Application Security Testing (SAST) engine that matches semantic AST patterns across 37 programming languages and IaC formats.
  - **Languages & Frameworks:** OCaml (`src/`, `libs/`, `languages/` — compiled to static `semgrep-core` binary) + Python >=3.10 CLI wrapper (`cli/src/semgrep/`, v1.187.0, `click`, `jsonschema`, `ruamel.yaml`, `opentelemetry`).
  - **Entry Point:** `semgrep` CLI (`semgrep scan ...`).
  - **Classification:** CLI / Dockerized SAST engine.

- **B. Technical Architecture**
  - **Language Coverage (`languages/`):** 37 directories observed: `bash`, `cairo`, `circom`, `cpp`, `csharp`, `dart`, `dockerfile`, `fga`, `go`, `hack`, `html`, `java`, `javascript`, `json`, `jsonnet`, `julia`, `kotlin`, `lisp`, `lua`, `move_on_aptos`, `move_on_sui`, `objc`, `ocaml`, `php`, `promql`, `protobuf`, `python`, `r`, `regexp`, `ruby`, `rust`, `scala`, `solidity`, `swift`, `terraform`, `typescript`, `yaml`.
  - **CLI & JSON Output (`cli/src/semgrep/commands/scan.py`):** Supports `--config <path|ruleset>`, `--json` / `--json-output`, `--sarif` / `--sarif-output`, `--metrics=off`, `--no-git-ignore` (vital when scanning extracted ZIPs without `.git`!).
  - **Docker:** Multi-stage `Dockerfile` compiles static `semgrep-core` on Alpine and copies into a minimal Alpine Python runtime image (`semgrep/semgrep`).

- **C. Actual Security Capabilities**
  - SAST: **SUPPORTED** (semantic pattern & single-file dataflow across 37 languages; note `README.md` explicitly states Community Edition is single-file/intra-procedural, while cross-file taint & Pro rules require commercial Semgrep AppSec Platform).
  - DAST / Penetration testing / AI analysis / AI fixes / Fix application / Verification: **NOT SUPPORTED** in OSS CLI (Semgrep Assistant AI is cloud/proprietary).
  - SCA / Secret scanning / Config scanning: **PARTIAL** (Community rules cover Dockerfile/Terraform/YAML patterns and basic secret patterns; full Semgrep Supply Chain / Secrets Pro features are gated behind Semgrep AppSec Platform).
  - Report generation: **SUPPORTED** (JSON, SARIF, text).

- **D. Integration Possibilities**
  - Ideal subprocess / Docker worker (`docker run --rm --network=none ... semgrep scan --config /rules --json --metrics=off /target`). Pre-bundling local OSS rulesets avoids outbound network calls to `semgrep.dev` in air-gapped worker containers!

- **E. Project Health**
  - **Licence:** **LGPL-2.1-or-later** (`LICENSE`, `cli/pyproject.toml`). Running Semgrep as an external CLI subprocess / Docker container does **not** trigger copyleft obligations on CyberShield's proprietary/MIT FastAPI backend (unlike statically linking its OCaml internals). Very actively maintained (`v1.187.0`, Dec 2026).

---

### 2.9 `trivy-main`

- **A. Project Identity**
  - **Problem & Actual Purpose:** Comprehensive open-source security scanner for filesystems, git repositories, container images, Kubernetes, SBOMs, vulnerabilities (SCA), misconfigurations (IaC), secrets, and licenses.
  - **Languages & Frameworks:** Go (`go 1.27.0`, `pkg/commands/`, `pkg/fanal/`, `pkg/iac/`, `pkg/result/`, `pkg/types/`).
  - **Entry Point:** `trivy` CLI (`trivy fs`, `trivy repo`, `trivy config`, `trivy server`, etc.).
  - **Classification:** CLI / Client-Server RPC service / Dockerized scanner.

- **B. Technical Architecture**
  - **Main Modules (`pkg/commands/`):** `artifact/fs.go`, `artifact/run.go`, `server/run.go`, `flag/scan_flags.go`, `pkg/types/report.go` (structured `Report` with `Results` classes: `os-pkgs`, `lang-pkgs`, `config`, `secret`, `license`, `crypto`).
  - **CLI Usage for CyberShield:** `trivy fs --scanners vuln,misconfig,secret --format json --output report.json <extracted_zip_dir>` (or `--skip-db-update` with a centrally synced `trivy-db` cache volume, or `trivy server` RPC mode so isolated workers don't need direct internet access to download vulnerability DBs!).
  - **Docker:** Official minimal Alpine image (`Dockerfile`: `FROM alpine:3.24.3`).

- **C. Actual Security Capabilities**
  - SAST: **NOT SUPPORTED**
  - DAST: **NOT SUPPORTED**
  - SCA: **SUPPORTED** (`--scanners vuln` across lockfiles/manifests for npm, pip/Poetry/uv, Go, Maven/Gradle, Cargo, Ruby, Composer, NuGet, etc.).
  - Secret scanning: **SUPPORTED** (`--scanners secret`).
  - Configuration scanning: **SUPPORTED** (`--scanners misconfig` via OPA/Rego `trivy-checks` for Dockerfile, Terraform, K8s, Helm, CloudFormation, YAML).
  - Penetration testing / AI analysis / AI fixes / Fix application / Verification: **NOT SUPPORTED**
  - Report generation: **SUPPORTED** (JSON, SARIF, CycloneDX/SPDX SBOM, table).

- **D. Integration Possibilities**
  - Trivial to integrate via subprocess or isolated Docker worker; clean JSON schema (`types.Report`); supports scanning extracted ZIP directories (`trivy fs`) without executing any package install scripts!

- **E. Project Health**
  - **Licence:** Apache License 2.0 (`LICENSE`). Extremely active (`Dec 2026`), huge ecosystem, clean Go binary. Operational note: `trivy-db` (~50–100 MB+) must be cached/updated cleanly via a shared read-only DB volume or `trivy server` so offline scan workers work reliably.

---

### 2.10 `gitleaks-master`

- **A. Project Identity**
  - **Problem & Actual Purpose:** Fast secret detection engine for source directories, Git commit history, stdin, and pre-commit hooks using regex + Shannon entropy + allowlists.
  - **Languages & Frameworks:** Go (`go 1.24.11`, `spf13/cobra`, `wasilibs/go-re2`, `BobuSumisu/aho-corasick`).
  - **Entry Point:** `gitleaks` CLI (`gitleaks dir`, `gitleaks git`, `gitleaks stdin`; legacy `detect`/`protect` are deprecated & hidden in `cmd/detect.go`).
  - **Classification:** Standalone CLI / Dockerized secret scanner.

- **C. Technical & Security Capabilities (`B` & `C` combined)**
  - **Architecture:** `cmd/root.go`, `cmd/directory.go` (`dir` subcommand), `config/gitleaks.toml` (hundreds of provider rules in `cmd/generate/config/rules/`), `detect/`, `report/finding.go`, `report/json.go`.
  - **CLI & Redaction (`cmd/root.go`, `report/finding.go`):**
    - `gitleaks dir --report-format json --report-path out.json --redact=100 --no-banner --exit-code 0 <dir>`
    - **Critical finding:** `--redact` defaults to `0` (unredacted secrets written to JSON!). Passing `--redact` or `--redact=100` calls `Finding.Redact(100)` which replaces `Secret`, `Match`, and `Line` occurrences with `"REDACTED"`. We **must** enforce `--redact=100` in CyberShield so raw customer secrets never reach our database, logs, or LLM prompts!
    - Also supports `--max-target-megabytes`, `--max-archive-depth` (default `0`), `--timeout`, and `--follow-symlinks=false` (default).
  - **Capabilities:** Secret scanning **SUPPORTED**; SAST/DAST/SCA/Config/Pentest/AI/Fix/Verification **NOT SUPPORTED**; Report generation **SUPPORTED** (JSON, CSV, JUnit, SARIF).

- **D. Integration Possibilities & E. Project Health**
  - Tiny Alpine Docker image (`Dockerfile`), single static Go binary, zero runtime dependencies, MIT License (`LICENSE`), actively maintained (`Oct 2026`). Directly scans extracted ZIP directories without needing `.git`.

---

### 2.11 `kaniko-main` (**MISSING**)

- **Verification Status:** **MISSING from workspace.** Not present in `01_Repositories/` (directory absent), `download/inspect/`, or `download/Scanner/`.
- **Capabilities:** All source-level fields are **NOT VERIFIED** due to missing repository archive.
- **Architectural Assessment (based on missing status & platform requirements):** Per `w.md` Section 4: *"Determine whether it provides any actual value to our MVP. We do not want unnecessary build infrastructure."* Kaniko is an OCI container image builder (typically used to build container images from Dockerfiles inside Kubernetes without a Docker daemon). CyberShield's MVP scans uploaded source ZIPs and authorized live URLs, applies validated source patches, rescans, and exports a secured ZIP—it does **not** build untrusted user Dockerfiles into container images. Building untrusted Dockerfiles on hackathon infrastructure would also add unnecessary build infrastructure and attack surface. Therefore, its absence does not block MVP; it should be **DISCARDED** (or marked `NOT VERIFIED / MISSING — DO NOT INCLUDE IN MVP`).

---

## 3. Deep-Dive Answers Summary (Section 4)

| Target | Key Audit Finding |
|---|---|
| **PatchPilot** | Academic SWE-bench Python bug-fix benchmark (`swebench` + `--privileged` DinD). **Not** usable as our platform base or security scanner. |
| **Security Scanner** | Full FastAPI SaaS (`api.py` 4.1k lines) coupled to Supabase/Lemon Squeezy. Do not adopt as base, **do reuse** `security_utils.py` (SSRF guard), `verification.py` (domain proof), and selected HTTP/TLS/DNS checks. |
| **Security Testing Toolkit** | Small Node.js bug-bounty/Blind-XSS app with hardcoded external URL (`redcare-apotheke.ch`), missing `package.json` deps, and duplicated `*.delen.js` files. **No** external scanner integrations. Discard. |
| **AI PatchLab** | **No** LLM remediation yet (`src/main.py` is a stub; `patch_suggestions.py` is 9 static examples; `ai_review.py` is disabled by default). **Do reuse** its normalized `Finding` model, subprocess runners (`semgrep`, `trivy`, `gitleaks`, `pip-audit` + `requirements_sanitizer`), `coverage.py`, and `confidence.py`. |
| **Cloudflare Security Audit Skill** | Installable Markdown coding-agent skill + Node.js JSON schema validators (`report-schema.json`, `validate-findings.cjs`), not a runnable service. Reuse schema/prompt ideas only. |
| **Strix** | Autonomous Kali+Caido+Playwright AI pentest agent (`openai-agents[litellm]`, `CAP_NET_ADMIN`/`NET_RAW`). Too heavy/risky for MVP; ideal as **OPTIONAL FUTURE MODULE**. |
| **OWASP ZAP** | Best integrated via Docker (`Dockerfile-stable` / `ghcr.io/zaproxy/zaproxy:stable`) using **Automation Framework YAML plans** (`-cmd -autorun plan.yaml`) or `zap-baseline.py` inside a network-isolated container. |
| **Semgrep** | LGPL-2.1-or-later CLI (`semgrep scan --config <local_rules> --json --no-git-ignore`) across 37 languages. Run via isolated Docker worker (`--network=none`) with pre-bundled OSS rulesets. |
| **Trivy** | Apache 2.0 Go CLI (`trivy fs --scanners vuln,misconfig,secret --format json`). Covers SCA, IaC/config, and secrets without executing package scripts. Cache DB externally for offline workers. |
| **Gitleaks** | MIT Go CLI (`gitleaks dir --report-format json --redact=100 --exit-code 0`). Must pass `--redact=100` so secrets don't leak into logs/AI prompts. |
| **Kaniko** | **MISSING** from workspace (`NOT VERIFIED`). Unnecessary container-build infrastructure for MVP. |
