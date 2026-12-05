# CyberShield API Documentation

Base Prefix: `/api/v1`

## Phase 1 Endpoints

### `GET /api/v1/health`
Returns backend service status, version, environment, and database connectivity verification.

**Response (`200 OK`):**
```json
{
  "status": "ok",
  "service": "cybershield-backend",
  "version": "0.1.0",
  "environment": "development",
  "database": "connected",
  "timestamp": "2026-12-05T00:00:00Z"
}
```

### `GET /api/v1/system/status`
Returns non-secret operational configuration summary (upload limits, scanner integration status, AI configuration state without exposing API keys).

### `GET /api/v1/projects`
Lists projects stored in the database ordered by creation time descending.

### `GET /api/v1/projects/{project_id}`
Returns details for a specific project (`404` if not found).

### `POST /api/v1/projects/upload`
`multipart/form-data` with required `.zip` `file` and optional `name`.
Streams upload to disk up to `MAX_UPLOAD_BYTES`, computes SHA-256, runs safe extraction enforcing path traversal, symlink, file count, nesting depth, compression ratio, and extracted byte limits, and runs static technology stack detection (`detected_stack`). Returns `201 Created`.

### `POST /api/v1/projects/url`
Registers an authorized live website target (`url`, `name`, `authorization_confirmed: true`), enforcing SSRF, port, scheme, DNS resolution, and private/metadata IP blocking. Generates a per-project domain verification challenge token (`meta`, `file`, `dns`). Returns `201 Created`.

### `POST /api/v1/projects/{project_id}/verify-domain`
Verifies domain ownership using `method` (`"meta" | "file" | "dns"`) via SSRF-safe & DNS-pinned fetches and sets `domain_verified = true` upon success.

### `POST /api/v1/projects/{project_id}/detect-stack`
Re-runs static technology stack detection on an existing extracted workspace and persists `detected_stack`.

### `DELETE /api/v1/projects/{project_id}`
Deletes project metadata and safely removes the project's isolated directory inside `STORAGE_ROOT`.

### `GET /api/v1/scans`
Lists scan records ordered by creation time descending.

### `POST /api/v1/scans`
Queues and dispatches an asynchronous scan (`202 Accepted`) for `project_id`, creating per-scanner `ScanJob` entries.

### `GET /api/v1/scans/{scan_id}`
Returns detailed scan state, per-scanner job progress/exit codes, and `ScanCoverage` rows (`ran`, `partial`, `error`, `not_run`).

### `GET /api/v1/scans/{scan_id}/findings`
Returns normalized, deduplicated findings for a scan (`include_meta=false` by default). Supports `severity`, `category`, `scanner_source`, `search`, `sort_by`, and `sort_dir`.

### `GET /api/v1/scans/{scan_id}/report.json`
Exports a structured JSON security report containing project metadata, detected stack, severity distribution, scanner coverage, findings, and remediation summary.

### `GET /api/v1/scans/{scan_id}/report.pdf`
Exports a formatted PDF security audit report generated via `fpdf2`.

### `POST /api/v1/scans/{scan_id}/cancel`
Signals cooperative cancellation to an active scan and terminates running worker containers.

### `POST /api/v1/findings/{finding_id}/explain`
Generates and persists a structured OpenRouter AI advisory explanation (`ai_explanation`) for a finding using strictly redacted evidence and bounded untrusted-data fencing (`<untrusted_finding_data>`). Code snippets are omitted for secret findings, raw API keys are never transmitted, and missing-key/rate-limit/invalid-response errors degrade cleanly (`503`/`429`/`502`).

### `POST /api/v1/findings/{finding_id}/propose-patch`
Generates and persists a non-destructive `PatchProposal` (`status: "pending"`) for a local source finding without altering any workspace files. Validates single-file target safety, preserves EOL style, verifies the snippet matches verbatim, and validates the generated `unified_diff` via `unidiff.PatchSet`. Disallows secret findings, meta findings, path traversal, and unrelated-file modifications (`422`).

### `GET /api/v1/findings/{finding_id}/patches`
Lists patch proposals created for a specific finding.

### `GET /api/v1/scans/{scan_id}/patches`
Lists patch proposals belonging to a scan, ordered newest first.

### `GET /api/v1/patches`
Lists recent patch proposals across scans (optional `scan_id` and `status` filters).

### `GET /api/v1/patches/{proposal_id}`
Returns detailed patch proposal content, unified diff, before/after snippets, and approval/validation history.

### `POST /api/v1/patches/{proposal_id}/approve`
Records explicit operator approval (`reviewer`, `comment`), snapshots a SHA-256 verified backup of the target file, applies the diff in an isolated staging copy, runs non-executing syntax checks + isolated Docker scanner rescan (`Semgrep`/`Trivy`/`Gitleaks`), promotes the change ONLY if validation and rescan both succeed (`status: "verified"`), or automatically rolls back to the verified backup (`status: "rolled_back"`).

### `POST /api/v1/patches/{proposal_id}/reject`
Records explicit operator rejection (`status: "rejected"`) and leaves all workspace files unmodified.

### `POST /api/v1/patches/{proposal_id}/rollback`
Restores the original target file verbatim from the immutable backup snapshot and logs rollback evidence (`status: "rolled_back"`).

### `GET /api/v1/projects/{project_id}/remediation-summary`
Returns the sanitized scan and patch remediation summary JSON for a project (verified fixes, non-applied proposals, and scan finding totals).

### `GET /api/v1/projects/{project_id}/export.zip`
Streams a sanitized secured project ZIP containing only intended project workspace files (strictly excluding symlinks, traversal paths, `.git`, `.db`/`.sqlite`, `.env*` secrets except examples, private keys, and internal temp directories) together with `CYBERSHIELD_REMEDIATION_SUMMARY.json` and `CYBERSHIELD_REMEDIATION_SUMMARY.md`.

### `PATCH /api/v1/findings/{finding_id}/audit-state`
Updates finding validation state (`confirmed`, `needs_validation`, `rejected`, `unverified`, `remediated`), confidence (`high`/`medium`/`low`), and false-positive suppression flag/reason, recalculating active `Scan` severity totals and writing `AuditLog`.

### `POST /api/v1/findings/{finding_id}/trace`
Computes or refreshes the deterministic Cloudflare-style `Entrypoint -> Propagation -> Sink` trace (`source_to_sink_trace`) for a finding without executing user code.

### `GET /api/v1/system/strix-status`
Evaluates and reports all 9 safety gates governing the disabled-by-default Strix modular pentesting stub (`enabled`, `safe_to_enable`, and per-control gate details).
