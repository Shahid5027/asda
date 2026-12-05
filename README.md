# CyberShield

Modular, AI-assisted website security auditing, findings normalization, and verification-gated remediation platform.

## Core Capabilities

- **Source Code Archive Audits:** Safe ZIP ingestion (zip-slip, drive-letter, symlink, encryption, and decompression-bomb enforcement) and static multi-stack technology detection.
- **Deterministic Isolated Scanning:** Orchestrates containerized Semgrep (SAST), Trivy (SCA/IaC offline DB + checks), and Gitleaks (`--redact=100` secrets) with `--network=none`, `--cap-drop=ALL`, `--security-opt=no-new-privileges:true`, and non-root execution.
- **Live Website Security Scanning:** SSRF & DNS-rebinding guarded passive HTTP/TLS/CORS/cookies/DNS inspection plus verified-domain OWASP ZAP baseline scanning.
- **Unified Normalization & Audit Refinement:** Cross-scanner deduplication, confidence scoring, `Entrypoint -> Propagation -> Sink` source-to-sink tracing, validation states (`confirmed`, `needs_validation`, `rejected`, `remediated`), and false-positive suppression.
- **OpenRouter AI Advisory & Patch Proposals:** Prompt-injection fenced, secret-redacted explanations and reviewable unified diffs (`POST /explain`, `POST /propose-patch`). AI proposals **never** modify code automatically.
- **Human-in-the-Loop Verification & Rollback:** Explicit operator approval snapshots SHA-256 backups, tests patches in isolated staging copies, executes non-executing syntax checks plus container rescan verification, and automatically/manually rolls back on failure.
- **Reports & Secured Export:** Downloadable JSON reports, `fpdf2` PDF reports, and sanitized secured project ZIP exports with verified remediation summaries.

## Quick Start (Windows PowerShell)

1. **Configure Environment:** Copy `.env.example` to `.env` (optionally set `OPENROUTER_API_KEY` for AI explanation/patch synthesis; all deterministic scanners work offline without an API key).
2. **Start Docker Desktop** (required for isolated Semgrep, Trivy, Gitleaks, and ZAP workers; images: `semgrep/semgrep:latest`, `aquasec/trivy:latest`, `zricethezav/gitleaks:latest`, `ghcr.io/zaproxy/zaproxy:stable`).
3. **Start Backend:**
   ```powershell
   backend\.venv\Scripts\uvicorn.exe app.main:app --app-dir backend --host 127.0.0.1 --port 8000
   ```
4. **Start Frontend:**
   ```powershell
   cd frontend
   npm run build
   npm run start
   ```
   Open `http://127.0.0.1:3000`.

## Verification Commands

- **Backend Full Test Suite:** `backend\.venv\Scripts\pytest.exe -v backend/tests`
- **Frontend Lint & Production Build:** `cd frontend; npm run lint; npm run build`

## Documentation

- [Project Status](PROJECT_STATUS.md)
- [Architecture](docs/ARCHITECTURE.md)
- [API Reference](docs/API.md)
- [Security Model](docs/SECURITY.md)
- [Development & Demo Guide](docs/DEVELOPMENT.md)
- [Third-Party Notices](THIRD_PARTY_NOTICES.md)
