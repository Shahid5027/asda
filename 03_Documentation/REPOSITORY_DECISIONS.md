# CYBERSHIELD — REPOSITORY DECISIONS

Every downloaded (and expected) repository is assigned one explicit architectural decision using the required decision taxonomy, backed by source-code evidence.

---

## Summary Decision Table

| # | Repository | Decision | Role in CyberShield |
|---|---|---|---|
| 1 | `ai-patchlab-main` | **REUSE SELECTED COMPONENTS** | Source-scan adapter patterns (`semgrep`, `trivy`, `gitleaks`, `pip-audit`), `Finding` schema, `coverage.py`, `confidence.py`, `requirements_sanitizer.py`. |
| 2 | `security-scanner-master` | **REUSE SELECTED COMPONENTS** | `security_utils.py` (SSRF protection), `verification.py` (domain ownership proof), and lightweight HTTP/TLS/header/DNS checks. |
| 3 | `semgrep-develop` | **RUN AS STANDALONE TOOL** | Primary multi-language SAST engine inside isolated `--network=none` Docker worker. |
| 4 | `trivy-main` | **RUN AS STANDALONE TOOL** | Primary SCA (dependency CVE) and IaC/misconfiguration scanner inside isolated Docker worker. |
| 5 | `gitleaks-master` | **RUN AS STANDALONE TOOL** | Primary secret scanner (`gitleaks dir --redact=100`) inside isolated Docker worker. |
| 6 | `zaproxy-main` | **RUN AS STANDALONE TOOL** | Primary DAST scanner for authorized live URLs via Automation Framework YAML in isolated Docker worker. |
| 7 | `strix-main` | **OPTIONAL FUTURE MODULE** | Post-MVP autonomous AI penetration testing worker in gated Kali sandbox with explicit authorization & strict egress rules. |
| 8 | `security-audit-skill-main` | **REUSE SELECTED COMPONENTS** | Reference JSON contract (`report-schema.json`: `confirmed` / `needs_validation` / `rejected`, trace structure) and audit prompt methodology. |
| 9 | `PatchPilot-main` | **DISCARD** | SWE-bench Python bug-fixing research harness; incompatible with multi-language web security & unsafe `--privileged` DinD model. |
| 10 | `security-testing-toolkit-main` | **DISCARD** | Broken `package.json`, duplicated `*.delen.js` code, naive reflection scanner, hardcoded external target URL (`redcare-apotheke.ch`). |
| 11 | `kaniko-main` | **DISCARD** *(Missing / Not Verified)* | Absent from workspace (`NOT VERIFIED`); unnecessary container-image-building infrastructure for CyberShield MVP. |

*(Note: **No** repository is rated `REUSE AS BASE` or `INTEGRATE AS MODULE` in full—CyberShield's FastAPI backend controller and Next.js frontend must be built cleanly from scratch so security boundaries, job management, AI remediation, approval gates, and rollback are first-class.)*

---

## Detailed Technical Justifications

### 1. `ai-patchlab-main` — **REUSE SELECTED COMPONENTS**
- **Why not `REUSE AS BASE`:** `src/main.py` is an empty template stub (`# TODO`), there is no HTTP API/job queue/UI, `patch_suggestions.py` only serves 9 static hardcoded examples, and `ai_review.py` is a disabled local CLI hook.
- **Why `REUSE SELECTED COMPONENTS`:** `scanner/models.py` (`Finding`), `scanner/coverage.py` (explicit `ran`/`partial`/`error`/`not_run` accounting), `scanner/confidence.py`, `scanner/paths.py`, `scanner/ignore.py`, `scanner/tools/requirements_sanitizer.py` (prevents `pip-audit` from executing untrusted `setup.py`/editable builds), and the JSON parsers in `scanner/scanners/{semgrep,trivy,gitleaks,dependency_scan}.py` are well-tested (`tests/test_*.py`), MIT-licensed, and directly accelerate our FastAPI scanner-adapter and normalization layer.
- **Required Fix on Reuse:** Update `gitleaks_runner.py` from deprecated `gitleaks detect --no-git` to `gitleaks dir --redact=100` and execute runners inside isolated Docker workers rather than directly on the API host.

### 2. `security-scanner-master` — **REUSE SELECTED COMPONENTS**
- **Why not `REUSE AS BASE`:** `api.py` (4,100+ lines) is tightly coupled to Supabase, Lemon Squeezy commercial billing, and Serbian/English static HTML pages (`CONTENT-LICENSE.md` is CC BY-NC 4.0 and branding is excluded from MIT). It also has no ZIP scanning, SAST, SCA lockfile scanning, or remediation workflow.
- **Why `REUSE SELECTED COMPONENTS`:** Under its MIT code licence, `security_utils.py` provides battle-tested SSRF defense (`safe_get()`, `is_safe_target()`, `assert_safe_target()`, private/CGNAT/link-local/metadata IP blocking + redirect-hop validation), `verification.py` provides three domain-ownership verification methods (`<meta>`, `/.well-known/scanner-verify.txt`, DNS TXT), and `checks/` (headers, SSL, DNS, CORS, cookies, exposed files) give instant, fast (<15 s) live-URL posture results alongside heavier OWASP ZAP scans.

### 3. `semgrep-develop` — **RUN AS STANDALONE TOOL**
- **Justification:** Supports 37 languages (`languages/`), emits structured JSON/SARIF, and compiles cleanly into an Alpine container. Because its licence is **LGPL-2.1-or-later**, running it as an external CLI process in an isolated `--network=none` Docker container keeps CyberShield cleanly decoupled from LGPL linking concerns while giving deterministic SAST coverage. Must pre-bundle OSS rulesets and pass `--metrics=off --no-git-ignore`.

### 4. `trivy-main` — **RUN AS STANDALONE TOOL**
- **Justification:** Apache 2.0 Go binary (`trivy fs --scanners vuln,misconfig,secret --format json`) handles dependency CVEs across major ecosystems (npm, Python, Go, Java, Rust, PHP, Ruby) AND IaC/config misconfigurations (Dockerfile, Terraform, Kubernetes, YAML) without executing any project build or install scripts. Run inside an isolated Docker worker with a pre-synced read-only `trivy-db` cache (or `trivy server`).

### 5. `gitleaks-master` — **RUN AS STANDALONE TOOL**
- **Justification:** MIT Go binary (`gitleaks dir --report-format json --redact=100 --no-banner --exit-code 0`) is fast, lightweight, handles hundreds of credential signatures + entropy checks, and enforces native `--redact=100` so raw secrets are never persisted or sent to LLMs.

### 6. `zaproxy-main` — **RUN AS STANDALONE TOOL**
- **Justification:** Apache 2.0 industry-standard DAST engine. Running official ZAP containers (`Dockerfile-stable` / `ghcr.io/zaproxy/zaproxy:stable`) via **Automation Framework YAML plans** (`zap.sh -cmd -autorun plan.yaml`) or `zap-baseline.py` gives reproducible JSON reports for authorized live URLs without embedding JVM/Java 17 dependencies inside our Python backend.

### 7. `strix-main` — **OPTIONAL FUTURE MODULE**
- **Justification:** Apache 2.0 autonomous AI pentester (`openai-agents[litellm]`, Kali rolling container with `caido-cli`, `nuclei`, `sqlmap`, `ffuf`, `nmap`, Chromium). While impressive for deep autonomous exploitation + PoC validation, it requires heavy Kali containers, `CAP_NET_ADMIN`/`CAP_NET_RAW`, substantial LLM token budgets, and strict target-scope/egress sandboxing. Postpone until after the core deterministic + AI-patch-and-verify MVP is solid.

### 8. `security-audit-skill-main` — **REUSE SELECTED COMPONENTS**
- **Justification:** MIT-licensed coding-agent skill (Markdown playbooks + `report-schema.json` + Node.js schema validators), not a runtime engine. Reuse its evidence-grounded finding schema (`confirmed` / `needs_validation` / `rejected`, `trace` of `entrypoint -> propagation -> sink`) and audit checklists to structure CyberShield's AI analysis prompts and triage logic.

### 9. `PatchPilot-main` — **DISCARD**
- **Justification:** Academic SWE-bench benchmark pipeline (MIT) hardcoded to `swebench` GitHub issue datasets (`tasks_map.json`), Python-only AST localization, and `--privileged -v /var/run/docker.sock:/var/run/docker.sock` containers. Contains zero security scanning, zero DAST/SCA/secrets capability, and cannot scan arbitrary uploaded web projects or live URLs.

### 10. `security-testing-toolkit-main` — **DISCARD**
- **Justification:** Incomplete, unmaintained hobby/bug-bounty repo: `package.json` omits dependencies imported by `index.js` (`express`, `mongoose`, `helmet`, `winston`, `commander`), duplicates files (`*.delen.js`), uses naive `response.data.includes(payload)` checks, and hardcodes a third-party domain (`https://redcare-apotheke.ch`) directly in `vuln-scanner.js`. Fully superseded by OWASP ZAP and `security-scanner-master` checks.

### 11. `kaniko-main` — **DISCARD** *(Missing / Not Verified)*
- **Justification:** Archive is completely missing from the workspace (`NOT VERIFIED`). Even conceptually, Kaniko builds OCI container images inside Kubernetes; CyberShield MVP analyzes source code and live URLs and outputs patched source ZIPs rather than building untrusted user Dockerfiles into container images.
