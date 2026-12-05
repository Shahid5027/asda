# CYBERSHIELD — FINAL PLATFORM ARCHITECTURE

## 1. Architectural Strategy

No single audited repository provides an end-to-end, safe, multi-language ZIP + live-URL scanning, AI-assisted remediation, approval-gated patching, and verification platform. CyberShield therefore uses a **custom-built modular controller** (**Next.js + TypeScript + Tailwind CSS** frontend and **Python FastAPI** backend) that orchestrates **standalone industry-standard security engines in isolated Docker workers** while reusing battle-tested utility/adapter components from `ai-patchlab-main`, `security-scanner-master`, and `security-audit-skill-main`.

---

## 2. End-to-End Architecture Diagram

```mermaid
flowchart LR
    U["User"] --> FE["Frontend (Next.js + TypeScript + Tailwind CSS)"]
    FE -->|"HTTPS / REST + Auth Token"| BE["Backend Controller (Python FastAPI + Job Manager)"]

    subgraph INGEST["Safe Target Ingestion & Guards"]
        direction TB
        ZIP["Safe ZIP Unpacker (Path Traversal & Bomb Guard)"]
        SSRF["SSRF & Domain Ownership Guard (security_utils + verification)"]
        TECH["Tech Stack Detector (Files, Manifests, HTTP Headers)"]
    end

    BE --> INGEST

    subgraph ADAPTERS["Modular Scanner Adapters (Python)"]
        direction TB
        AD_SAST["Semgrep Adapter"]
        AD_SCA["Trivy Adapter"]
        AD_SEC["Gitleaks Adapter"]
        AD_WEB["HTTP Posture Adapter"]
        AD_DAST["OWASP ZAP Adapter"]
    end

    INGEST --> ADAPTERS

    subgraph WORKERS["Docker-Isolated Ephemeral Workers (Non-Root, Capped RAM/CPU)"]
        direction TB
        W_SEM["Semgrep Container (--network=none)"]
        W_TRI["Trivy Container (Read-only DB Cache, --network=none)"]
        W_GIT["Gitleaks Container (--redact=100, --network=none)"]
        W_POST["Passive/HTTP Check Worker (SSRF-enforced)"]
        W_ZAP["OWASP ZAP Container (AF YAML, Egress-filtered)"]
    end

    AD_SAST --> W_SEM
    AD_SCA --> W_TRI
    AD_SEC --> W_GIT
    AD_WEB --> W_POST
    AD_DAST --> W_ZAP

    WORKERS -->|"JSON / SARIF Reports + Tool Coverage"| NORM["Normalised Findings & Deduplicator"]
    NORM --> RISK["Risk & Prioritisation Engine (Severity, Confidence, Score)"]
    RISK --> AI["AI Remediation Service (OpenRouter + Redacted Context)"]
    AI -->|"Proposed Diffs + Plain-English Explanation"| APPR["User Approval Gate (Explicit Per-Fix Approval)"]
    APPR -->|"Approved Patches + Snapshot Backup"| PATCH["Isolated Patching Workspace"]
    PATCH -->|"Syntax/Lint Check + Targeted Rescan"| VER["Verification Engine (Before/After Score & Rollback on Fail)"]
    VER --> EXP["Export Service (Secured ZIP + Vulnerability Report)"]
    EXP --> FE

    DB[("SQLite (MVP) / PostgreSQL (Prod)\nScans, Findings, Coverage, Approvals, Patch History")]
    BE <--> DB
    NORM --> DB
    APPR --> DB
    VER --> DB
```

---

## 3. Component Provenance Classification

### Category 1: Existing Repository Components (Selected Code Reused)

| Component | Source Repository | Licence | What We Reuse & Adapt |
|---|---|---|---|
| **Normalized `Finding` Model & Tool Parsers** | `ai-patchlab-main` (`scanner/models.py`, `scanner/scanners/{semgrep,trivy,gitleaks,dependency_scan}.py`) | MIT | Unified finding schema (`id`, `tool`, `severity`, `confidence`, `file`, `line`, `is_meta`), tool JSON parsers, and path rebasing (`scanner/paths.py`). |
| **Coverage & Confidence Engine** | `ai-patchlab-main` (`scanner/coverage.py`, `scanner/confidence.py`, `scanner/tools/requirements_sanitizer.py`) | MIT | Explicit per-scanner coverage accounting (`ran`/`partial`/`error`/`not_run`) so failed scanners never look like "0 issues", plus confidence calibration and manifest sanitization. |
| **SSRF Guard & Domain Ownership Verifier** | `security-scanner-master` (`security_utils.py`, `verification.py`) | MIT | Centralized `safe_get()`, `is_safe_target()`, private/metadata IP + redirect-hop blocking, and 3-way domain ownership proof (`<meta>`, `/.well-known/scanner-verify.txt`, DNS TXT). |
| **Lightweight Web Posture Checks** | `security-scanner-master` (`checks/headers_check.py`, `ssl_check.py`, `cors_check.py`, `cookies_check.py`, `dns_check.py`, `disclosure_check.py`) | MIT | Fast (<15s) HTTP/TLS/header/DNS checks to complement heavy DAST scans. |
| **Finding Verification Contract & Prompts** | `security-audit-skill-main` (`report-schema.json`, `ATTACK-CLASSES.md`) | MIT | Evidence-grounded triage states (`confirmed`, `needs_validation`, `rejected`) and `entrypoint -> propagation -> sink` prompt structure for AI triage. |

### Category 2: Existing Standalone Tools (Executed Unmodified in Isolated Containers)

| Tool | Source Repository | Licence | Execution Role |
|---|---|---|---|
| **Semgrep CLI** | `semgrep-develop` | LGPL-2.1-or-later | Multi-language SAST across 37 languages using pre-bundled OSS rulesets (`--metrics=off --json --no-git-ignore`). |
| **Trivy CLI** | `trivy-main` | Apache 2.0 | SCA (`vuln` across lockfiles/manifests) + IaC/Dockerfile/K8s misconfiguration (`misconfig`) + secondary secret scan (`trivy fs --format json`). |
| **Gitleaks CLI** | `gitleaks-master` | MIT | Primary secret detection (`gitleaks dir --report-format json --redact=100 --exit-code 0`). |
| **OWASP ZAP** | `zaproxy-main` | Apache 2.0 | DAST against authorized live URLs using Automation Framework YAML (`-cmd -autorun plan.yaml`) or `zap-baseline.py` JSON output. |
| **Strix** *(Post-MVP Only)* | `strix-main` | Apache 2.0 | Optional future autonomous AI pentesting worker (`OPTIONAL FUTURE MODULE`) for verified staging targets. |

### Category 3: Components We Must Build Ourselves

1. **Frontend Web Application (Next.js + TypeScript + Tailwind CSS):**
   - ZIP upload & live-URL submission wizard (including domain ownership verification UI).
   - Real-time scan job progress & per-tool coverage banner (`ran`/`partial`/`error`).
   - Consolidated vulnerability explorer with deduplicated findings, plain-English AI explanations, security score gauge, and before/after diff review.
   - Explicit per-finding **Approve / Reject** patch workflow, verification rescan view, rollback control, and secured-ZIP / report download.
2. **Backend Controller & Job Orchestrator (Python FastAPI):**
   - REST API (`/api/scans`, `/api/scans/{id}/findings`, `/api/scans/{id}/remediate`, `/api/scans/{id}/approve`, `/api/scans/{id}/verify`, `/api/scans/{id}/export`).
   - Authentication & authorization middleware (scan ownership, API/session auth, rate limiting).
   - Safe ZIP ingestion pipeline (size caps, zip-slip path traversal protection, decompression ratio/bomb limits, symlink stripping).
   - Language/framework auto-detector (inspecting manifests, file extensions, Dockerfiles, and HTTP headers/HTML).
   - Async job queue & Docker worker launcher (strictly without mounting `/var/run/docker.sock` inside untrusted containers).
3. **Deduplication & Risk Scoring Engine:**
   - Cross-tool deduplication (e.g., matching Gitleaks + Trivy secrets or Semgrep + Trivy findings by normalized file, line range, and rule/CWE class).
   - Unified CyberShield Risk Score (0–100 + letter grade) combining deterministic severity, confidence, and exploitability.
4. **AI Remediation & Validation Pipeline (OpenRouter-Compatible):**
   - Deterministic rule-first triage (never ask an LLM to "invent" scanner detections from scratch when deterministic scanners cover them).
   - Secret-redacted context builder (ensures Gitleaks/masked secrets are stripped before sending code snippets to OpenRouter).
   - Structured diff generator (`unified diff` / `before` & `after` + rationale + validation eligibility flag—explicitly marking findings `manual_review_required` when safe auto-patching isn't verifiable).
   - Isolated patching & verification engine: creates snapshot backup, applies approved patch in disposable workspace, runs syntax/parse checks + targeted scanner re-run (`semgrep`/`trivy`/`gitleaks`), compares before/after findings, and auto-rolls back if syntax breaks or the finding persists.
5. **Persistence Layer (SQLite MVP → PostgreSQL Production):**
   - SQLAlchemy / Alembic models compatible with both SQLite (hackathon local dev) and PostgreSQL (production) storing `users`, `scans`, `tool_coverages`, `findings`, `patch_proposals`, `approvals`, `remediation_runs`, and `audit_logs`.

---

## 4. Execution & AI Design Principles

- **Zero Untrusted Code Execution on Host:** Uploaded projects are extracted into an isolated job volume and mounted **read-only** (`:ro`) into `--network=none` scanner containers during scanning. `npm install`, `pip install`, `setup.py`, and user scripts are never executed.
- **Deterministic First, AI Second:** Semgrep, Trivy, Gitleaks, and ZAP provide grounded evidence. OpenRouter LLMs are used strictly for (1) noise/false-positive triage notes, (2) developer-friendly explanations and prioritization, and (3) minimal unified-diff patch proposals.
- **No Unvalidated Auto-Fixes:** Every patch requires explicit user approval, applies against a backed-up workspace copy, and undergoes deterministic syntax + rescan verification before producing the downloadable secured ZIP.
