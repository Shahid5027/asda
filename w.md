# MASTER DEVELOPMENT PROMPT — CYBERSHIELD

You are the lead software architect, senior full-stack developer, application security engineer, DevOps engineer, and QA engineer responsible for building **CyberShield**, a modular AI-powered website security auditing and remediation platform.

Your responsibility is to BUILD the actual working product, not just create plans, mockups, documentation, or placeholder implementations.

Follow every phase in this document sequentially. Complete, test, and verify each phase before moving to the next.

---

# 1. CORE OBJECTIVE

Build a professional security platform that allows users to:

1. Upload a website/project as a ZIP file.
2. Submit a live website URL that they own or are authorised to test.
3. Automatically identify the technology stack, programming languages, frameworks, and dependencies.
4. Scan source code, dependencies, configuration files, secrets, and authorised live websites.
5. Detect, categorise, deduplicate, and prioritise vulnerabilities.
6. Generate an understandable security report with evidence.
7. Use AI to explain vulnerabilities and propose fixes.
8. Review proposed fixes through a before/after diff.
9. Explicitly approve or reject each fix.
10. Apply approved fixes in an isolated environment.
11. Validate changes through testing and rescanning.
12. Roll back failed changes.
13. Download the secured project ZIP and final security report.

The application must be genuinely functional. Do not use fake scan results, hardcoded vulnerability counts, simulated progress presented as real, or fabricated security scores.

---

# 2. REPOSITORY AUDIT DECISIONS

The following decisions have already been made after inspecting the downloaded repositories.

Do not repeat the entire audit or blindly merge repositories.

## REUSE SELECTED COMPONENTS

### ai-patchlab
Reuse selected components where appropriate:
- Finding data model.
- Coverage tracking.
- Confidence scoring.
- Path utilities.
- Ignore rules.
- Requirements sanitisation.
- Semgrep, Trivy and Gitleaks JSON parsers.

Do not use its application as the main platform. Its main entry point is incomplete and its patch examples are canned.

### security-scanner
Reuse selected MIT-licensed modules only:
- SSRF protection utilities.
- Domain verification.
- HTTP/TLS checks.
- DNS checks.
- Security header checks.
- CORS checks.
- Cookie checks.
- Exposed-file checks.

Inspect individual file licences before copying anything. Do not copy the entire SaaS application, branding, or non-commercial components.

### Cloudflare security audit skill
Reuse its audit methodology, evidence-grounded finding schema, report structure, and Node validators.

Use evidence states such as:
- confirmed
- needs_validation
- rejected

Support vulnerability tracing:

entrypoint → propagation → dangerous sink

This is an audit methodology, not a standalone scanner.

## RUN AS INDEPENDENT TOOLS

### Semgrep
- Static application security testing.
- Use its CLI.
- Parse JSON/SARIF output.
- Support multiple programming languages.

### Trivy
- Dependency vulnerability scanning.
- Infrastructure-as-code scanning.
- Configuration and misconfiguration scanning.
- Run against extracted project files without executing or installing the uploaded application.
- Use a controlled vulnerability database/cache.

### Gitleaks
- Primary secret detection tool.
- Always use `--redact=100`.
- Never store or transmit raw secret values to the AI model.

### OWASP ZAP
- Authorised live website scanning.
- Begin with baseline/passive scanning.
- Use Automation Framework configuration where appropriate.
- Active testing must require explicit authorisation and strict scope controls.

## OPTIONAL FUTURE MODULE

### Strix
Do not integrate Strix into the initial MVP.

It is an autonomous penetration-testing framework with additional system capabilities and operational risks.

Reserve a modular integration point for it. Add it only after the core product is stable, with strict target scope, permissions, container isolation, network restrictions, and execution limits.

## DO NOT USE

- PatchPilot: unrelated academic SWE-bench pipeline.
- security-testing-toolkit: incomplete and unsuitable for the platform.
- Kaniko: unnecessary for this project; do not spend time integrating it.

Do not install every repository as an application dependency. Reuse only approved components and run scanners as separate tools.

Respect the original licence of every reused component. Keep a `THIRD_PARTY_NOTICES.md` file.

---

# 3. TECHNOLOGY STACK

Use the following stack unless a genuine technical incompatibility requires a documented alternative.

## Frontend
- Next.js
- React
- TypeScript
- Tailwind CSS
- Lucide icons
- Professional responsive interface
- A proper diff viewer for patch review

## Backend
- Python 3.12+
- FastAPI
- Pydantic
- SQLAlchemy
- Alembic
- SQLite initially
- PostgreSQL-compatible database architecture
- Uvicorn

## Integrations
- Semgrep
- Trivy
- Gitleaks
- OWASP ZAP
- Docker
- OpenRouter API for AI capabilities

## Supporting libraries
- HTTPX
- dnspython
- BeautifulSoup
- Certifi
- python-multipart
- unidiff
- pytest

Choose compatible stable dependency versions and pin them.

Do not add unnecessary libraries.

---

# 4. ARCHITECTURE

Build a modular monorepo.

Suggested structure:

CyberShield/
│
├── frontend/
│   ├── src/
│   ├── components/
│   ├── app/
│   └── ...
│
├── backend/
│   ├── app/
│   │   ├── api/
│   │   ├── core/
│   │   ├── models/
│   │   ├── schemas/
│   │   ├── services/
│   │   ├── security/
│   │   ├── integrations/
│   │   └── workers/
│   ├── tests/
│   └── ...
│
├── integrations/
│   ├── semgrep/
│   ├── trivy/
│   ├── gitleaks/
│   ├── zap/
│   ├── ai/
│   └── ...
│
├── workers/
│
├── storage/
│
├── docs/
│
├── scripts/
│
├── docker-compose.yml
├── .env.example
├── .gitignore
├── PROJECT_STATUS.md
└── README.md

You may improve this structure if necessary, but maintain clear separation between frontend, backend, scanner integrations, workers, and storage.

## Architectural requirements

- Frontend must communicate with backend APIs.
- Backend must orchestrate scan jobs.
- Scanner integrations must be independent adapters.
- All scanner outputs must be converted into one normalised Finding format.
- Support job states, progress, failures, and scan coverage.
- AI must be a separate service.
- Patch generation must be separate from patch application.
- All security-sensitive operations must be isolated and auditable.

Do not create one giant Python file or tightly coupled monolithic implementation.

---

# 5. DEVELOPMENT RULES

These rules apply throughout every phase.

1. Do not skip phases.
2. Do not start the next phase until the current phase passes its completion criteria.
3. Do not replace working functionality with placeholders.
4. Do not fabricate successful test results.
5. Do not hide errors or silently swallow exceptions.
6. Do not use hardcoded demo data in actual scan workflows.
7. Do not execute uploaded project code on the host machine.
8. Do not expose secrets in logs, reports, frontend responses, or AI prompts.
9. Do not automatically apply AI-generated patches.
10. Do not claim a vulnerability is fixed until it has been verified.
11. Do not change unrelated files unnecessarily.
12. Preserve existing working code when modifying it.
13. Use environment variables for credentials and configuration.
14. Write tests alongside implementation.
15. Keep documentation updated.
16. Use meaningful names, type hints, error handling, and structured logging.
17. Ensure the frontend is responsive and professional.
18. If a feature cannot be implemented safely, document the blocker instead of creating a fake implementation.

## Mandatory progress tracking

Maintain `PROJECT_STATUS.md` at the project root.

For every phase, record:
- Status: NOT STARTED / IN PROGRESS / BLOCKED / COMPLETED.
- Implemented features.
- Files created or modified.
- Dependencies added.
- Commands executed.
- Tests executed and actual results.
- Known bugs.
- Security concerns.
- Remaining tasks.
- Exact next step.

Also maintain:
- `docs/ARCHITECTURE.md`
- `docs/API.md`
- `docs/SECURITY.md`
- `docs/DEVELOPMENT.md`
- `THIRD_PARTY_NOTICES.md`

Never mark a phase completed without evidence.

---

# 6. PHASE-BY-PHASE IMPLEMENTATION

Execute these phases in the given order.

## PHASE 0 — ENVIRONMENT AND REPOSITORY INSPECTION

Before writing application code:

1. Inspect the current workspace.
2. Identify the downloaded repository archives and extracted directories.
3. Check available Python, Node.js, Git, and Docker versions.
4. Inspect the relevant source files from approved repositories.
5. Confirm licence information for reused files.
6. Identify missing tools and dependencies.
7. Check whether any existing project files must be preserved.
8. Create an initial implementation plan.

Do not assume a repository exists just because it was previously downloaded.

Create:
- `PROJECT_STATUS.md`
- `docs/ARCHITECTURE.md`
- `THIRD_PARTY_NOTICES.md`

Completion criteria:
- Workspace inspected.
- Tool availability documented.
- Reuse decisions recorded.
- Project structure agreed upon.

Then proceed to Phase 1.

## PHASE 1 — PROJECT FOUNDATION

Build the application foundation.

### Backend
- Initialise FastAPI.
- Configure application settings.
- Configure SQLAlchemy.
- Set up SQLite.
- Create database models.
- Add health-check endpoint.
- Add structured logging.
- Add centralised exception handling.
- Configure CORS safely.
- Add API versioning.

### Frontend
- Initialise Next.js with TypeScript.
- Configure Tailwind.
- Create application layout.
- Create navigation/sidebar.
- Create responsive dashboard shell.
- Create API client.
- Add loading, error, and empty states.

### Database
Create initial models for:
- Project
- Scan
- Finding
- ScanJob
- ScanCoverage
- PatchProposal
- PatchApproval
- AuditLog

Use proper relationships, timestamps, and indexes.

### Infrastructure
- Add `.env.example`.
- Add `.gitignore`.
- Add Docker Compose where appropriate.
- Add development instructions.

Completion criteria:
- Frontend starts.
- Backend starts.
- Database initialises.
- Health endpoint works.
- Frontend can communicate with backend.
- Basic tests pass.

Do not begin scanner implementation until this phase is verified.

## PHASE 2 — PROJECT UPLOAD AND SAFE EXTRACTION

Implement ZIP upload functionality.

Requirements:
- Upload ZIP files.
- Validate file type and size.
- Generate unique project IDs.
- Store uploads safely.
- Extract files into isolated project directories.
- Prevent ZIP path traversal.
- Reject dangerous symlink entries.
- Prevent decompression bombs.
- Limit file count, nesting, and extracted size.
- Reject suspicious archive structures.
- Never execute uploaded files.
- Provide upload progress and meaningful error messages.

Create:
- Upload API.
- Project management API.
- Safe extraction service.
- Upload validation tests.

Completion criteria:
- Valid project ZIP uploads successfully.
- Extracted files remain inside the assigned project directory.
- Malicious archive tests are rejected.
- No uploaded application code executes.

## PHASE 3 — TECHNOLOGY STACK DETECTION

Automatically detect:

- Programming languages.
- Frameworks.
- Package managers.
- Dependency manifests.
- Build systems.
- Configuration files.
- Infrastructure-as-code files.
- Common web technologies.

Examples:
- Python / Django / Flask / FastAPI
- JavaScript / TypeScript
- React / Next.js / Node.js
- PHP / Laravel
- Java / Spring
- Go
- Rust
- Ruby / Rails
- .NET

Use file signatures and manifests rather than executing project code.

Display detected technologies in the frontend.

Completion criteria:
- Multiple test projects correctly identify their technology stacks.
- Unknown technologies are handled gracefully.
- Detection results are stored in the database.

## PHASE 4 — NORMALISED FINDING ENGINE

Build the common vulnerability data model before integrating multiple scanners.

Every finding should support:

- Unique ID.
- Scanner source.
- Rule ID.
- Title.
- Description.
- Severity.
- Confidence.
- Category.
- CWE where available.
- OWASP mapping where available.
- File path.
- Line number.
- Evidence.
- Remediation guidance.
- References.
- Fingerprint.
- Validation status.
- Detection timestamp.

Severity levels:
- Critical
- High
- Medium
- Low
- Informational

Implement:
- Finding normalisation.
- Deduplication.
- Confidence scoring.
- Severity mapping.
- Ignore rules.
- Scan coverage tracking.
- Scanner error reporting.

Do not invent a security score.

If a security score is later introduced, explain its formula and distinguish scan coverage from actual security.

Completion criteria:
- Different sample scanner outputs convert into the same model.
- Duplicate findings are consolidated without losing source evidence.
- Tests cover severity mapping and deduplication.

## PHASE 5 — SCANNER WORKER AND DOCKER ISOLATION

Build the scanner execution infrastructure.

Requirements:
- Independent scanner adapters.
- Worker orchestration.
- Scan job queue.
- Job status tracking.
- Progress reporting.
- Timeouts.
- Resource limits.
- Standardised output handling.
- Scanner failure handling.
- Cancellation support where practical.

Security requirements:
- Run scanner containers as non-root.
- Never use privileged containers.
- Never expose the Docker socket to untrusted scanner containers.
- Use read-only source mounts wherever possible.
- Use `--network=none` for source-only scans.
- Restrict CPU, memory, process count, and execution time.
- Keep scanner output separate from application storage.
- Do not execute uploaded package scripts or project build scripts.

Create a controlled container runner. The trusted backend may orchestrate containers through a controlled interface, but untrusted containers must never receive unrestricted Docker control.

Completion criteria:
- A worker can execute a test scanner.
- Job lifecycle works.
- Resource and timeout limits are enforced.
- Scanner failures do not crash the backend.

## PHASE 6 — STATIC ANALYSIS WITH SEMGREP

Integrate Semgrep as an independent scanner.

Requirements:
- Run Semgrep CLI in an isolated worker.
- Support multiple languages.
- Use suitable security rulesets.
- Parse JSON or SARIF.
- Convert results into the normalised Finding model.
- Preserve file locations and evidence.
- Handle unsupported languages and scanner failures.
- Display results in the frontend.

Do not claim complete language coverage.

Completion criteria:
- Scan actual uploaded test projects.
- Detect known test vulnerabilities.
- Display real findings.
- Correctly handle projects with no findings.

## PHASE 7 — DEPENDENCY AND CONFIGURATION SCANNING WITH TRIVY

Integrate Trivy.

Support:
- Dependency vulnerabilities.
- Misconfigured files.
- Infrastructure-as-code scanning.
- Relevant configuration risks.

Use filesystem scanning without installing or executing the uploaded project.

Use a controlled vulnerability database/cache.

Requirements:
- Parse JSON results.
- Map CVEs and severity.
- Preserve package/version information.
- Deduplicate findings.
- Track scan errors and coverage.

Completion criteria:
- Detect vulnerable test dependencies.
- Detect test configuration problems.
- Correctly display CVE information and remediation versions when available.

## PHASE 8 — SECRET DETECTION WITH GITLEAKS

Integrate Gitleaks as the primary secrets scanner.

MANDATORY COMMAND REQUIREMENT:

Use an equivalent of:

`gitleaks dir --report-format json --report-path out.json --redact=100 --no-banner --exit-code 0 <project-directory>`

Adapt syntax only if the installed Gitleaks version requires it, and document the actual command.

Critical requirements:
- Always force full redaction.
- Never store raw secret values.
- Never expose secret values in API responses.
- Never send raw secrets to OpenRouter.
- Store only safe metadata, fingerprints, rule IDs, and redacted evidence.
- Protect reports and logs.

Completion criteria:
- Detect test secrets.
- Redact sensitive values completely.
- Verify no raw secret is stored in the database, logs, or AI prompts.

## PHASE 9 — LIVE WEBSITE SECURITY SCANNING

Allow users to submit a live website URL.

IMPORTANT: Only scan websites the user owns or has explicit permission to test.

### Target validation
- Validate URL schemes.
- Reject localhost.
- Reject private IP addresses.
- Reject link-local addresses.
- Reject cloud metadata endpoints.
- Resolve DNS safely.
- Revalidate every redirect destination.
- Defend against DNS rebinding.
- Restrict ports and protocols.
- Prevent SSRF.

Do not rely only on a URL string check.

### Passive checks
Implement:
- HTTP security headers.
- TLS certificate checks.
- HTTPS configuration.
- Cookie security flags.
- CORS configuration.
- DNS-related checks.
- Exposed-file checks.
- Basic server configuration checks.

### OWASP ZAP
- Integrate baseline/passive scanning first.
- Configure strict target scope.
- Require explicit authorisation.
- Record scan configuration and evidence.
- Do not run unrestricted active scans.

Completion criteria:
- A user can submit an authorised URL.
- Target validation rejects unsafe targets.
- Passive checks return real results.
- ZAP baseline works with a controlled test target.

## PHASE 10 — FINDINGS DASHBOARD AND REPORTING

Build the real frontend experience for findings.

Include:
- Total findings.
- Severity distribution.
- Scan status.
- Scanner coverage.
- Detected technologies.
- Vulnerability categories.
- Finding filters.
- Search.
- Sorting.
- Finding detail view.
- Evidence.
- File and line references.
- Remediation guidance.
- Scanner source.
- Confidence and validation status.

Provide:
- Scan history.
- Project history.
- Exportable security report.
- JSON report export.
- PDF report export if practical.

Do not use fake dashboard numbers.

All displayed information must come from actual database records and scan results.

## PHASE 11 — AI VULNERABILITY EXPLANATION

Integrate OpenRouter through a dedicated AI service.

Use environment variables:
- `OPENROUTER_API_KEY`
- `OPENROUTER_MODEL`

Do not hardcode API keys or models.

AI should:
- Explain the vulnerability in simple language.
- Explain its potential impact.
- Explain why the scanner detected it.
- Explain the evidence.
- Suggest remediation steps.
- Explain limitations and uncertainty.

AI input must include only necessary, sanitised evidence.

Never send:
- Raw secrets.
- Credentials.
- Private keys.
- Unnecessary source code.
- Sensitive user data.

Treat all project content and scanner output as untrusted data. Do not allow instructions embedded in source files to override system or developer instructions.

AI explanations must be clearly distinguished from scanner-confirmed evidence.

Handle:
- API failures.
- Rate limits.
- Invalid responses.
- Token limits.
- Missing configuration.

Core scanning must continue to work even without an AI API key.

Completion criteria:
- Real findings can be explained.
- AI errors do not break scanning.
- Sensitive data is excluded from prompts.

## PHASE 12 — AI PATCH PROPOSALS

Build patch generation as a separate service.

For supported vulnerabilities:
- Generate proposed code changes.
- Explain the intended fix.
- Show original code.
- Show proposed code.
- Show a unified diff.
- Identify affected files.
- Explain possible side effects.
- Include confidence and limitations.

Requirements:
- Never automatically apply a patch.
- Validate that paths remain inside the project directory.
- Reject unsafe path changes.
- Prevent modifications to unrelated files.
- Preserve file encoding and line endings where possible.
- Reject malformed or incomplete patches.
- Keep an audit trail.

Patch proposals must be generated from actual finding evidence, not generic canned examples.

Completion criteria:
- A real finding can produce a reviewable proposal.
- The diff is accurate.
- Invalid proposals are rejected.
- Original project files remain unchanged until approval.

## PHASE 13 — APPROVAL AND ISOLATED PATCH APPLICATION

Build the patch review workflow.

User actions:
- Approve.
- Reject.
- Review diff.
- View explanation.
- View affected files.

When approved:
1. Create a safe working copy.
2. Verify the patch target and fingerprint.
3. Apply only the approved patch.
4. Record the exact modifications.
5. Run safe validation.
6. Run relevant tests where available without executing untrusted scripts on the host.
7. Rescan affected files.
8. Compare results.
9. Keep the change only if validation passes.
10. Roll back if validation fails.

Do not automatically execute arbitrary package scripts, build commands, or project code.

Use a controlled isolated environment for any necessary validation.

Maintain:
- Approval history.
- Patch history.
- Before/after hashes.
- Validation results.
- Rollback records.

Completion criteria:
- Explicit approval is required.
- Rejected patches are never applied.
- Failed patches can be rolled back.
- A successful patch has verifiable evidence.

## PHASE 14 — SECURED PROJECT EXPORT

Allow users to download:
- Secured project ZIP.
- Security report.
- Patch summary.
- Scan summary.

Requirements:
- Export only the intended project files.
- Prevent path traversal.
- Exclude internal database files, credentials, API keys, temporary scanner output, and private application data.
- Preserve original project structure.
- Include a remediation summary.
- Clearly identify which fixes were applied and verified.

Completion criteria:
- Exported ZIP extracts successfully.
- No internal secrets or application data are included.
- Exported project matches the approved modifications.

## PHASE 15 — ADVANCED SECURITY AUDIT AND STRIX PREPARATION

Only begin this phase after the previous phases are stable.

Use Cloudflare audit methodology to improve:
- Evidence quality.
- Source-to-sink tracing.
- Validation states.
- Finding confidence.
- False-positive handling.

Prepare a modular Strix adapter, but do not enable unrestricted autonomous pentesting.

Before enabling Strix:
- Establish explicit target ownership verification.
- Enforce strict target scope.
- Use dedicated isolated containers.
- Restrict network egress.
- Restrict capabilities.
- Apply CPU, memory, and execution limits.
- Record every action.
- Require explicit user authorisation.
- Prevent access to unrelated networks and infrastructure.

If these controls cannot be implemented safely, leave Strix disabled and document the reason.

## PHASE 16 — FINAL QA, SECURITY REVIEW AND DEMO READINESS

Perform a complete application review.

### Functional testing
Test:
- Upload.
- Extraction.
- Technology detection.
- All scanner integrations.
- Finding normalisation.
- Deduplication.
- Scan history.
- AI explanation.
- Patch proposals.
- Approval/rejection.
- Patch application.
- Rollback.
- Export.

### Security testing
Test:
- ZIP path traversal.
- Malicious archives.
- Symlinks.
- Decompression bombs.
- SSRF.
- Redirect-based SSRF.
- DNS rebinding protections.
- Secret leakage.
- API authorisation.
- Unsafe patch paths.
- Container isolation.
- Resource exhaustion.
- Sensitive logs.

### Frontend QA
- Responsive layout.
- Loading states.
- Empty states.
- Error handling.
- Accessibility.
- No broken navigation.
- No fake data.
- No dead buttons.
- No placeholder functionality presented as complete.

### Final documentation
Update:
- README.md
- PROJECT_STATUS.md
- docs/ARCHITECTURE.md
- docs/API.md
- docs/SECURITY.md
- docs/DEVELOPMENT.md
- THIRD_PARTY_NOTICES.md

Provide:
- Installation instructions.
- Environment setup.
- Docker instructions.
- Startup commands.
- Test commands.
- Demo workflow.
- Known limitations.

Completion criteria:
- All critical workflows pass.
- No known critical security issue is left undocumented.
- The application can be started from a clean setup using the documented instructions.
- Demo uses actual scan results.

---

# 7. USER INTERFACE DESIGN DIRECTION

The interface must look like a serious professional cybersecurity product.

Avoid:
- Generic AI-generated dashboard layouts.
- Excessive gradients.
- Neon colours.
- Unnecessary animations.
- Emoji icons.
- Excessively rounded cards.
- Fake charts.
- Fake terminal output.
- Unnecessary decorative elements.

Use:
- Clean typography.
- Consistent spacing.
- Restrained colours.
- Clear hierarchy.
- Professional tables.
- Meaningful severity indicators.
- Real scan progress.
- Useful empty states.
- Responsive layouts.
- Consistent icons.

The product should feel like a real security engineering platform, not a template.

Suggested navigation:
- Overview
- Projects
- New Scan
- Findings
- Patch Review
- Scan History
- Reports
- Settings

Design for usability and information density.

---

# 8. REQUIRED PRODUCT WORKFLOW

The final product should follow this workflow:

USER
  |
  v
UPLOAD ZIP OR ENTER AUTHORISED URL
  |
  v
VALIDATE INPUT AND TARGET
  |
  v
DETECT TECHNOLOGY STACK
  |
  v
CREATE SCAN JOB
  |
  v
RUN SELECTED SCANNERS
  |
  +---- Semgrep
  |
  +---- Trivy
  |
  +---- Gitleaks
  |
  +---- OWASP ZAP (authorised URL)
  |
  v
NORMALISE AND DEDUPLICATE FINDINGS
  |
  v
CALCULATE COVERAGE AND RISK PRIORITY
  |
  v
DISPLAY SECURITY REPORT
  |
  v
AI EXPLAINS FINDINGS
  |
  v
GENERATE PATCH PROPOSALS
  |
  v
USER REVIEWS BEFORE/AFTER DIFF
  |
  +---- REJECT
  |
  +---- APPROVE
          |
          v
    ISOLATED PATCH APPLICATION
          |
          v
    VALIDATION AND RESCAN
          |
          +---- FAIL → ROLLBACK
          |
          +---- PASS
                  |
                  v
          EXPORT SECURED PROJECT

---

# 9. IMPORTANT IMPLEMENTATION STRATEGY

Do not try to build every feature in one enormous code-generation step.

You must work phase by phase, but this entire document is your master instruction.

For each phase:

1. Read the relevant existing files.
2. Understand the current implementation.
3. Identify dependencies.
4. Implement the phase.
5. Write tests.
6. Execute tests.
7. Fix failures.
8. Check for regressions.
9. Update documentation.
10. Update `PROJECT_STATUS.md`.
11. Summarise what was completed.
12. Only then proceed to the next phase.

Do not stop after producing a plan. Begin Phase 0 and continue through the phases in sequence.

If you encounter a blocker:
- Record it.
- Explain why it blocks progress.
- Attempt a safe resolution.
- Do not fake completion.
- Continue with independent tasks only if doing so does not violate phase dependencies.

If context or session limits interrupt work, update `PROJECT_STATUS.md` before stopping. On the next run, read that file and continue from the first incomplete task. Do not restart completed phases unnecessarily.

## FINAL INSTRUCTION

Build CyberShield as a working, secure, modular product.

Prioritise correctness, security, maintainability, and demonstrable functionality over speed or the number of features.

**Start with Phase 0 now. Do not ask me to approve every individual phase. Proceed autonomously within these requirements, and stop only when blocked by a decision, permission, or resource that genuinely requires my input.**