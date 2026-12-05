# CyberShield Architecture

## 1. Overview

CyberShield is a modular, AI-assisted website security auditing and remediation platform built as a cleanly separated monorepo:

```
asda/ (CyberShield root)
├── frontend/               # Next.js (App Router) + React + TypeScript + Tailwind CSS + Lucide
├── backend/                # Python 3.12+ FastAPI API, orchestration, security guards, SQLAlchemy/Alembic
│   ├── app/
│   │   ├── api/            # Versioned REST endpoints (/api/v1/...)
│   │   ├── core/           # Config, logging, DB session, exceptions
│   │   ├── models/         # SQLAlchemy ORM models (SQLite dev / PostgreSQL compatible)
│   │   ├── schemas/        # Pydantic v2 request/response schemas
│   │   ├── security/       # Safe ZIP extractor, SSRF guard, domain verifier, secret redactor
│   │   ├── services/       # Stack detection, finding normalisation, dedup, scoring, patch/export
│   │   ├── integrations/   # Modular adapters (Semgrep, Trivy, Gitleaks, Passive Web, ZAP, OpenRouter, Strix stub)
│   │   └── workers/        # Isolated scan runner & job lifecycle manager
│   └── tests/              # Pytest unit & integration suite
├── integrations/           # External scanner configs, rulesets, ZAP Automation Framework templates
│   ├── semgrep/
│   ├── trivy/
│   ├── gitleaks/
│   ├── zap/
│   └── ai/
├── workers/                # Container worker definitions / Dockerfiles
├── storage/                # Runtime uploads, extracted workspaces, reports, backups (gitignored)
├── docs/                   # Architecture, API, Security, Development guides
├── scripts/                # Dev startup & verification scripts
├── 03_Documentation/       # Preserved initial repository audit deliverables
├── download/               # Preserved reference repository ZIP archives
├── docker-compose.yml
├── .env.example
├── .gitignore
├── PROJECT_STATUS.md
├── THIRD_PARTY_NOTICES.md
└── README.md
```

## 2. Core Architectural Rules

1. **No Monoliths:** Frontend, FastAPI controller, scanner adapters, worker runner, AI explanation/patch generation, and isolated patch application are decoupled services.
2. **Deterministic Scanning First:** Semgrep (SAST), Trivy (SCA + IaC/config), Gitleaks (secrets with `--redact=100`), passive HTTP/TLS/DNS checks, and OWASP ZAP (DAST) provide reproducible findings normalized into one schema with explicit per-tool `ScanCoverage`.
3. **Never Execute Untrusted Target Code on Host:** Uploaded archives are validated against zip-slip, symlinks, and decompression bombs, mounted read-only into isolated workers when scanning, and never subjected to `pip install` or `npm install`.
4. **AI Separation & Safety:** OpenRouter explains findings and generates unified-diff proposals using only sanitized/redacted evidence. Patches are **never** auto-applied; explicit user approval triggers isolated patching, syntax/rescan validation, and automatic rollback on failure.
5. **Reused Components vs. Standalone Tools:**
   - **Reused MIT Modules:** Selected modules from `ai-patchlab-main` (`Finding`, `coverage`, `confidence`, `ignore`, `paths`, `requirements_sanitizer`, JSON parsers), `security-scanner-master` (`security_utils`, `verification`, passive checks), and `security-audit-skill-main` (`report-schema.json` concepts & evidence states `confirmed`/`needs_validation`/`rejected`).
   - **Independent Standalone Tools:** Semgrep, Trivy, Gitleaks, OWASP ZAP.
   - **Optional Future Module:** Strix (`integrations/strix_adapter.py` modular stub; disabled until strict scope, egress-allowlist firewall, and per-target authorization gates are verified).
   - **Discarded:** PatchPilot, security-testing-toolkit, Kaniko.

## 3. Dataflow Pipeline

1. **Ingestion (`security/zip_extractor.py`, `security/ssrf_guard.py`, `security/domain_verification.py`):** Safely extracts ZIP uploads into `storage/projects/<id>/workspace` or registers verified live web targets.
2. **Stack Detection (`services/stack_detector.py`):** Infers languages, frameworks, package manifests, and IaC targets statically without executing project code.
3. **Isolated Orchestration (`workers/orchestrator.py`, `workers/container_runner.py`):** Dispatches selected adapters (`semgrep`, `trivy`, `gitleaks`, `web_passive`, `zap`, opt-in safety-gated `strix` stub) inside constrained Docker containers.
4. **Normalization, Trace & Coverage (`services/finding_normalizer.py`, `services/audit_refinement.py`):** Normalizes findings, deduplicates across tools, extracts deterministic `Entrypoint -> Propagation -> Sink` traces, tracks per-tool `ScanCoverage`, and supports validation/suppression state transitions.
5. **OpenRouter AI Advisory & Proposal (`integrations/openrouter_client.py`, `services/ai_explainer.py`, `services/patch_generator.py`):** Generates sanitized explanations and validated single-file `PatchProposal` diffs without mutating workspaces.
6. **Verified Application, Rollback & Export (`services/patch_applier.py`, `services/project_exporter.py`, `services/report_exporter.py`):** Stages approved diffs in isolated copies, runs static syntax checks + container rescan verification, promotes or rolls back cleanly using SHA-256 backups, and exports JSON/PDF audit reports alongside sanitized Secured ZIP archives.

