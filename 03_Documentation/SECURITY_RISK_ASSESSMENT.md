# CYBERSHIELD — SECURITY RISK ASSESSMENT

> CyberShield is a security platform that ingests untrusted code archives and scans external URLs. If the platform itself is compromised—or abused as an attack proxy—it becomes a high-value target. This document covers **(1) risks introduced by the audited repositories/tools** and **(2) mandatory platform security controls** required before implementation.

---

## 1. Risks Observed in Audited Repositories

| Source | Observed Risk / Vulnerability Pattern | Mitigation in CyberShield |
|---|---|---|
| **`PatchPilot-main`** | `README.md` requires `docker run --privileged -v /var/run/docker.sock:/var/run/docker.sock`; `utils_for_swe.py` executes LLM-generated Python PoCs inside containers. | **DISCARD PatchPilot.** Never run privileged containers or mount `docker.sock` into worker containers. |
| **`strix-main`** | `StrixDockerSandboxClient` adds `CAP_NET_ADMIN`, `CAP_NET_RAW`, and `host.docker.internal:host-gateway`; `Dockerfile` gives `pentester` `NOPASSWD:ALL` sudo; no built-in private-IP SSRF filter. | **Defer post-MVP.** If ever enabled, run on a dedicated isolated egress VLAN with firewall rules dropping RFC1918/link-local/host-gateway traffic. |
| **`gitleaks-master`** / **`ai-patchlab-main`** | Gitleaks `--redact` defaults to `0` (raw secret emitted in JSON); `ai-patchlab-main`'s `gitleaks_runner.py` invokes `detect --no-git` without `--redact`. | **Always pass `--redact=100`** to `gitleaks dir` and apply post-scan secret scrubbing before storing findings or sending context to OpenRouter. |
| **`ai-patchlab-main`** (`pip_audit_runner.py` & `web_probe.py`) | Untrusted `requirements.txt` lines (e.g., `-e .`, local paths, URLs) can trigger `pip` code execution—solved via `requirements_sanitizer.py`. `web_probe.py` checks `http/https` + `robots.txt` but lacks DNS/private-IP SSRF blocking. | **Do not run `pip`/`npm` installs** on uploaded projects; rely on Trivy `fs` static lockfile parsing. Wrap all outbound URL probes with `security-scanner-master/security_utils.py`. |
| **`security-testing-toolkit-main`** | `vuln-scanner.js` hardcodes an unauthorized third-party website (`redcare-apotheke.ch`) and `index.js` enables permissive `cors()`. | **DISCARD.** Never hardcode external targets or run unauthenticated active scans. |
| **`semgrep-develop` / `trivy-main` / `zaproxy-main`** | Semgrep `--config auto` phones home to `semgrep.dev`; Trivy attempts DB pulls if uncached; ZAP active scanner can attack internal/private networks or trigger DoS on targets. | Bundle Semgrep OSS rules locally (`--metrics=off --network=none`), mount read-only `trivy-db` (`--skip-db-update --network=none`), and enforce egress firewall + domain ownership proof before ZAP scans. |
| **Untrusted Input Files / Terminal Output** | ANSI/terminal escape injection or symlink traversal in scanner filenames (addressed in `security-audit-skill-main/validate-findings.cjs`). | Normalize/sanitize all extracted file paths and escape control characters in API logs and UI rendering. |

---

## 2. Mandatory Platform Security Controls (Section 7 Checklist)

### 2.1 ZIP Upload Security
1. **ZIP Path Traversal ("Zip Slip") Protection:**
   - Reject any archive entry with absolute paths (`/` or `C:\`), drive letters, null bytes, or `..` path components.
   - Resolve `os.path.realpath(dest_file)` and assert it starts with `os.path.realpath(extract_root) + os.sep`.
   - **Reject or skip symlinks and special files** (check `ZipInfo.external_attr` UNIX mode `S_ISLNK` / `S_ISFIFO` / device bits) so an archive cannot plant a symlink pointing to `/etc/passwd` or outside the workspace for scanners to follow.
2. **ZIP Decompression Bomb Protection:**
   - Cap upload size (e.g., **50 MB** compressed MVP limit), max extracted size (e.g., **250 MB**), max entry count (e.g., **10,000 files**), max compression ratio (e.g., **50:1**), and max single file size (e.g., **10 MB**).
   - Stream entries incrementally with a running extracted-byte counter rather than calling `zipfile.extractall()` blindly (note: `ZipInfo.file_size` headers can be spoofed, so count actual decompressed bytes during streaming read!).
   - Reject nested archives or leave `--max-archive-depth=0` in Gitleaks.
3. **Safe Handling of Uploaded Files:**
   - Store uploads in non-executable job directories outside web roots, named by UUID (never trust original filename).
   - Never serve uploaded files directly via FastAPI `StaticFiles`.
   - Enforce job TTL cleanup (e.g., auto-delete raw source workspaces after retention window).

### 2.2 Live URL & SSRF Protection
4. **Strict SSRF Protection:**
   - Reuse and enforce `security-scanner-master/security_utils.py` (`is_safe_target()`, `safe_get()`): allow only `http`/`https`, reject `localhost` / `.local` / `.internal` / `.lan`, resolve DNS and block all RFC1918 (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), loopback (`127.0.0.0/8`, `::1`), CGNAT (`100.64.0.0/10`), and link-local/cloud metadata (`169.254.0.0/16`, `fe80::/10`, `169.254.169.254`).
   - Re-validate every HTTP redirect hop (`MAX_REDIRECTS <= 5`) and pin the resolved IP at socket connection time where possible to prevent **DNS rebinding** (TOCTOU between DNS check and HTTP request/ZAP execution).
5. **Network Restrictions for Live Scanners (ZAP / HTTP Checks):**
   - Run ZAP inside a dedicated Docker bridge network with host/container iptables/egress rules blocking RFC1918, loopback, Docker bridge gateway, and `169.254.169.254` metadata endpoints (unless an explicit `CONTROLLED_LAB_MODE` allowlist is enabled in a local dev lab).
   - Enforce per-request timeouts, response-size caps (`MAX_RESPONSE_BYTES`), and overall scan wall-clock deadlines (e.g., 180s–300s).

### 2.3 Container & Execution Isolation
6. **Docker Isolation & Resource Limits:**
   - Run each scanner invocation in an ephemeral container with `--rm`, `--read-only` root filesystem (writable `/tmp` tmpfs only), `--cap-drop=ALL`, `--security-opt=no-new-privileges:true`, non-root `--user`, `--pids-limit=128`, `--memory=1g` (2g for ZAP), and `--cpus=1.0`.
   - Mount extracted project workspaces **read-only (`:ro`)** during scanning.
7. **No Privileged Containers by Default:**
   - `--privileged` is strictly forbidden across all MVP and production workers.
8. **No Docker Socket Exposure:**
   - Never mount `/var/run/docker.sock` inside any scanner worker, patched workspace, or frontend container. Even the backend controller should use a tightly scoped worker runner or non-root Docker proxy/socket access isolated from untrusted code.
9. **No Arbitrary Shell Execution:**
   - Always invoke subprocesses/Docker commands with argument lists (`subprocess.run([...], shell=False)`). Never interpolate filenames, URLs, rule IDs, or branch names into shell strings.
10. **No Automatic Execution of Package Scripts:**
    - Never run `npm install`, `yarn`, `pip install`, `python setup.py`, `make`, or `postinstall` hooks on uploaded ZIPs. Use Trivy `fs` static manifest/lockfile parsing only.

### 2.4 Data, Secret, AI & Remediation Safety
11. **Secret Redaction:**
    - Run Gitleaks with `--redact=100`.
    - Run an application-level regex/entropy scrubber over code snippets, diffs, logs, and error messages **before** writing to SQLite/PostgreSQL or calling OpenRouter.
    - Store `OPENROUTER_API_KEY` and signing keys only in server environment variables; never echo keys to responses or frontend bundles.
12. **Prompt Injection & AI Guardrails:**
    - Treat uploaded source code, HTTP responses, and scanner messages as **untrusted data** inside OpenRouter prompts (clear XML/delimiter fencing + schema-constrained JSON output).
    - Restrict AI patch proposals to minimal unified diffs touching only the affected file(s) inside the project root (reject `..` or absolute paths in diffs, matching `strix/tools/reporting/tool.py` path validation).
13. **Patch Validation, Backup & Rollback:**
    - Before applying any approved patch, create an immutable snapshot copy (or local git commit) of the original workspace.
    - Apply diffs using strict line/context matching (`patch` / Python `unidiff` applier) inside an isolated disposable workspace.
    - Validate syntax/structure (`ast.parse` for Python, JSON/YAML/Dockerfile lint or `tsc --noEmit` syntax check where safe without running user scripts) AND re-run the relevant deterministic scanner (`semgrep` / `trivy` / `gitleaks`) on the patched file(s).
    - If patch application fails, syntax breaks, or the targeted vulnerability still triggers, **automatically roll back** to the snapshot and report `verification_failed`—never silently ship a broken ZIP.

### 2.5 Authentication, Authorization & Active Testing Consent
14. **Authentication & Authorization for Scans:**
    - Require authenticated user sessions (JWT/session cookies) for creating, viewing, approving patches on, and exporting scans; enforce strict tenant/owner ID checks (`scan.owner_id == current_user.id`) on every endpoint.
15. **Explicit Permission Before Active Testing of Live Targets:**
    - Require both:
      1. Explicit signed/recorded user authorization attestation ("I own or have written authorization to test this target" with timestamp, IP/hash, and target domain), AND
      2. **Mandatory technical domain ownership verification** before running active DAST (`zaproxy`), reusing `security-scanner-master/verification.py` (`<meta name="scanner-verify">`, `/.well-known/scanner-verify.txt`, or `_scanner-verify` DNS TXT).
    - Unverified URLs may at most be blocked outright or limited strictly to non-intrusive passive header checks if policy allows—**never** run ZAP active attacks against unverified third-party domains.
