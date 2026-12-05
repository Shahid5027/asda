# CyberShield Development & Operations Guide

## Prerequisites
- **Python:** 3.12+ (isolated venv configured at `backend/.venv`)
- **Node.js & npm:** Node 24+ / npm 11+
- **Docker Desktop:** Running Linux engine for isolated scanner workers

## Installation (Clean Setup)

### Backend
```powershell
cd backend
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\alembic.exe upgrade head
```

### Pull Isolated Scanner Images & Pre-Warm Offline Trivy Cache
```powershell
docker pull semgrep/semgrep:latest
docker pull aquasec/trivy:latest
docker pull zricethezav/gitleaks:latest
docker pull ghcr.io/zaproxy/zaproxy:stable
docker run --rm -v "${PWD}\storage\trivy-cache:/root/.cache/trivy" aquasec/trivy:latest image --download-db-only
```

### Frontend
```powershell
cd frontend
npm ci
```

## Startup Commands

### Local Development
- **Backend API:** `backend\.venv\Scripts\uvicorn.exe app.main:app --app-dir backend --host 127.0.0.1 --port 8000 --reload`
- **Frontend UI:** `cd frontend; npm run dev` (runs on `http://127.0.0.1:3000`)

### Production / Local Smoke Run
- **Backend:** `backend\.venv\Scripts\uvicorn.exe app.main:app --app-dir backend --host 127.0.0.1 --port 8000`
- **Frontend:** `cd frontend; npm run build; npm run start`

### Docker Compose
```powershell
docker compose up --build
```

## End-to-End Demo Workflow
1. Open `http://127.0.0.1:3000/scans/new`.
2. Upload a `.zip` codebase archive (or register an authorized live URL and complete domain ownership verification).
3. Select desired isolated scanners (`semgrep`, `trivy`, `gitleaks`, etc.) and launch the scan.
4. Watch real-time job progress and open **Findings** to inspect normalized vulnerabilities, scanner coverage (`ran` / `partial` / `not_run` / `error`), `Entrypoint -> Propagation -> Sink` trace, validation controls, and **Generate AI Explanation**.
5. Click **Propose Patch** on a code finding to review a non-destructive unified diff in **Patch Review**.
6. Click **Approve & Verify in Sandbox** to stage, syntax-check, run isolated container rescan verification, and promote (or roll back on failure / via **Roll Back to Backup**).
7. Open **Reports** or **Projects** to download the JSON report, PDF report, or **Secured ZIP** containing verified patches and `CYBERSHIELD_REMEDIATION_SUMMARY.md/.json`.

## Test Commands
- **Full Backend Pytest Suite:** `backend\.venv\Scripts\pytest.exe -v backend/tests`
- **Frontend Lint & Build:** `cd frontend; npm run lint; npm run build`

## Environment Variables
Copy `.env.example` to `.env`:
- `OPENROUTER_API_KEY` / `OPENROUTER_MODEL`: Optional OpenRouter credentials for AI explanation & patch drafting (deterministic scanning works without them).
- `DOCKER_EXECUTION_ENABLED=true`: Enables Docker worker containers.
- `CONTROLLED_LAB_MODE=false`: Keep `false` in production; set `true` only when deliberately scanning local HTTP/HTTPS lab targets (cloud metadata ranges remain blocked).
- `STRIX_ENABLED=false`: Autonomous pentesting remains disabled by safety policy until dedicated egress-allowlist firewall isolation is provisioned.

## Known Limitations
- Patch generation applies to local uploaded source archives (not external live-URL runtime/header findings or raw secret findings, which require external secret rotation and env-var refactoring).
- Host syntax checks run locally for `.py`, `.json`, and `.xml`/`.svg` (pure static AST/JSON/XML parsing, zero code execution); other languages rely on isolated scanner rescan verification.
- Autonomous Strix pentesting is intentionally stubbed (`not_run`) because local Docker Desktop bridge networking lacks an enforced egress-allowlist firewall sidecar.
