"use client";

import React, { useState } from "react";
import Link from "next/link";
import {
  ArrowRight,
  CheckCircle2,
  FileArchive,
  Globe,
  Play,
  ShieldCheck,
  UploadCloud,
} from "lucide-react";
import {
  apiClient,
  DomainVerifyResponse,
  ProjectUploadResponse,
  ProjectUrlCreateResponse,
  ScanDetailResponse,
} from "@/lib/api";
import { ErrorState } from "@/components/StatusStates";

export default function NewScanPage() {
  const [mode, setMode] = useState<"zip" | "url">("zip");
  const [projectName, setProjectName] = useState("");
  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const [progress, setProgress] = useState<number>(0);
  const [uploading, setUploading] = useState(false);

  const [targetUrl, setTargetUrl] = useState("");
  const [authConfirmed, setAuthConfirmed] = useState(false);
  const [registeringUrl, setRegisteringUrl] = useState(false);
  const [urlResult, setUrlResult] = useState<ProjectUrlCreateResponse | null>(null);
  const [verifyMethod, setVerifyMethod] = useState<"meta" | "file" | "dns">("file");
  const [verifyResult, setVerifyResult] = useState<DomainVerifyResponse | null>(null);
  const [verifying, setVerifying] = useState(false);

  const [error, setError] = useState<string | null>(null);
  const [uploaded, setUploaded] = useState<ProjectUploadResponse | null>(null);
  const [scanDetail, setScanDetail] = useState<ScanDetailResponse | null>(null);
  const [scanning, setScanning] = useState(false);

  const handleUpload = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!selectedFile) {
      setError("Select a .zip archive before submitting.");
      return;
    }
    setUploading(true);
    setProgress(0);
    setError(null);
    setUploaded(null);
    setUrlResult(null);
    setScanDetail(null);

    try {
      const res = await apiClient.uploadProjectZip(selectedFile, projectName, setProgress);
      setUploaded(res);
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : "Failed to upload ZIP archive");
    } finally {
      setUploading(false);
    }
  };

  const handleRegisterUrl = async (e: React.FormEvent) => {
    e.preventDefault();
    setRegisteringUrl(true);
    setError(null);
    setUploaded(null);
    setUrlResult(null);
    setVerifyResult(null);
    setScanDetail(null);
    try {
      const res = await apiClient.registerUrlProject({
        url: targetUrl,
        name: projectName || undefined,
        authorization_confirmed: authConfirmed,
      });
      setUrlResult(res);
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : "Failed to register target URL");
    } finally {
      setRegisteringUrl(false);
    }
  };

  const handleVerifyDomain = async () => {
    if (!urlResult) return;
    setVerifying(true);
    setError(null);
    try {
      const res = await apiClient.verifyProjectDomain(urlResult.project.id, verifyMethod);
      setVerifyResult(res);
      setUrlResult({ ...urlResult, project: res.project });
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : "Domain verification request failed");
    } finally {
      setVerifying(false);
    }
  };

  const handleRunScan = async (projectId: string, confirmed = false) => {
    setScanning(true);
    setError(null);
    try {
      const created = await apiClient.createScan({
        project_id: projectId,
        authorization_confirmed: confirmed,
      });
      setScanDetail(created);
      const scanId = created.scan.id;

      for (let i = 0; i < 180; i += 1) {
        await new Promise((r) => setTimeout(r, 800));
        const latest = await apiClient.getScan(scanId);
        setScanDetail(latest);
        if (["completed", "failed", "cancelled"].includes(latest.scan.status)) {
          break;
        }
      }
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : "Failed to run security scan");
    } finally {
      setScanning(false);
    }
  };

  return (
    <div className="space-y-6 reveal-in">
      <header className="pb-5 border-b border-border space-y-1.5">
        <p className="font-mono text-[11px] uppercase tracking-[0.14em] text-muted">
          03 // Target Intake
        </p>
        <h1 className="text-2xl lg:text-3xl font-semibold tracking-tight text-foreground">
          New Security Audit
        </h1>
        <p className="text-xs text-muted">
          Ingest a codebase ZIP archive (validated offline) or register an authorized live website URL.
        </p>
      </header>

      {/* Segmented Mode Selector */}
      <div className="inline-flex border border-border bg-surface-subtle">
        <button
          type="button"
          onClick={() => {
            setMode("zip");
            setError(null);
          }}
          className={`inline-flex items-center gap-2 px-4 py-2 text-xs font-mono uppercase tracking-wider border-r border-border transition-colors ${
            mode === "zip"
              ? "bg-primary text-primary-foreground font-medium"
              : "text-muted hover:text-foreground"
          }`}
        >
          <FileArchive className="h-3.5 w-3.5" />
          <span>Archive (.zip)</span>
        </button>
        <button
          type="button"
          onClick={() => {
            setMode("url");
            setError(null);
          }}
          className={`inline-flex items-center gap-2 px-4 py-2 text-xs font-mono uppercase tracking-wider transition-colors ${
            mode === "url"
              ? "bg-primary text-primary-foreground font-medium"
              : "text-muted hover:text-foreground"
          }`}
        >
          <Globe className="h-3.5 w-3.5" />
          <span>Authorized URL</span>
        </button>
      </div>

      {mode === "zip" ? (
        <form
          onSubmit={(e) => void handleUpload(e)}
          className="border border-border bg-surface p-6 space-y-5 max-w-2xl"
        >
          <div>
            <label htmlFor="project-name" className="block font-mono text-[11px] uppercase tracking-wider text-muted mb-2">
              Project Name (optional)
            </label>
            <input
              id="project-name"
              type="text"
              value={projectName}
              onChange={(e) => setProjectName(e.target.value)}
              placeholder="e.g. storefront-api"
              className="w-full border border-border bg-background px-3 py-2 text-sm text-foreground placeholder:text-muted/60 focus:outline-none focus:border-accent"
            />
          </div>

          <div>
            <label htmlFor="zip-file" className="block font-mono text-[11px] uppercase tracking-wider text-muted mb-2">
              Archive Payload (.zip)
            </label>
            <label
              htmlFor="zip-file"
              className="flex flex-col items-center justify-center border border-dashed border-border-strong bg-background/60 hover:border-accent p-7 cursor-pointer transition-colors"
            >
              <UploadCloud className="h-5 w-5 text-accent mb-2.5" />
              <span className="text-xs font-medium text-foreground">
                {selectedFile ? selectedFile.name : "Select .zip archive to extract safely"}
              </span>
              <span className="text-[11px] text-muted mt-1.5 font-mono">
                {selectedFile
                  ? `${(selectedFile.size / 1024).toFixed(1)} KB`
                  : "Max 50 MB · traversal, symlinks & bombs blocked"}
              </span>
              <input
                id="zip-file"
                type="file"
                accept=".zip,application/zip"
                className="sr-only"
                onChange={(e) => setSelectedFile(e.target.files?.[0] ?? null)}
              />
            </label>
          </div>

          {uploading && (
            <div className="space-y-1.5">
              <div className="flex justify-between text-[11px] font-mono text-muted">
                <span>Uploading and inspecting archive entries...</span>
                <span>{progress}%</span>
              </div>
              <div className="h-1 w-full bg-background overflow-hidden">
                <div className="h-full bg-accent transition-all" style={{ width: `${progress}%` }} />
              </div>
            </div>
          )}

          <button
            type="submit"
            disabled={uploading || !selectedFile}
            className="inline-flex items-center gap-2 bg-primary text-primary-foreground px-4 py-2 text-xs font-medium hover:opacity-90 disabled:opacity-40 disabled:cursor-not-allowed"
          >
            <FileArchive className="h-3.5 w-3.5" />
            <span>{uploading ? "Extracting Workspace..." : "Upload & Extract Safely"}</span>
          </button>
        </form>
      ) : (
        <form
          onSubmit={(e) => void handleRegisterUrl(e)}
          className="border border-border bg-surface p-6 space-y-5 max-w-2xl"
        >
          <div>
            <label htmlFor="target-url" className="block font-mono text-[11px] uppercase tracking-wider text-muted mb-2">
              Target Origin URL (http / https)
            </label>
            <input
              id="target-url"
              type="url"
              required
              value={targetUrl}
              onChange={(e) => setTargetUrl(e.target.value)}
              placeholder="https://example.com"
              className="w-full border border-border bg-background px-3 py-2 text-sm text-foreground font-mono placeholder:text-muted/60 focus:outline-none focus:border-accent"
            />
          </div>

          <div>
            <label htmlFor="url-name" className="block font-mono text-[11px] uppercase tracking-wider text-muted mb-2">
              Project Label (optional)
            </label>
            <input
              id="url-name"
              type="text"
              value={projectName}
              onChange={(e) => setProjectName(e.target.value)}
              placeholder="e.g. production-web"
              className="w-full border border-border bg-background px-3 py-2 text-sm text-foreground placeholder:text-muted/60 focus:outline-none focus:border-accent"
            />
          </div>

          <label className="flex items-start gap-3 text-xs text-muted border border-border bg-background p-3.5">
            <input
              type="checkbox"
              checked={authConfirmed}
              onChange={(e) => setAuthConfirmed(e.target.checked)}
              className="mt-0.5 accent-accent"
            />
            <span className="leading-relaxed">
              I confirm that I own or hold explicit written authorization to scan this target. SSRF
              controls block private networks, loopback hosts, DNS rebinding, and cloud metadata.
            </span>
          </label>

          <button
            type="submit"
            disabled={registeringUrl || !authConfirmed || !targetUrl}
            className="inline-flex items-center gap-2 bg-primary text-primary-foreground px-4 py-2 text-xs font-medium hover:opacity-90 disabled:opacity-40"
          >
            <Globe className="h-3.5 w-3.5" />
            <span>{registeringUrl ? "Validating Target..." : "Register Authorized Target"}</span>
          </button>
        </form>
      )}

      {error && <ErrorState title="Validation / operation failed" message={error} />}

      {uploaded && (
        <div className="border border-border border-l-2 border-l-ok bg-surface p-5 max-w-2xl space-y-4">
          <div className="flex items-center gap-2 text-xs font-mono uppercase tracking-wider text-ok">
            <CheckCircle2 className="h-4 w-4" />
            <span>Workspace extracted &amp; indexed</span>
          </div>
          <dl className="grid grid-cols-2 gap-y-2 gap-x-4 text-xs font-mono border-y border-border py-3">
            <dt className="text-muted">Project ID</dt>
            <dd className="text-foreground truncate">{uploaded.project.id}</dd>
            <dt className="text-muted">Files</dt>
            <dd className="tabular-nums text-foreground">{uploaded.extracted_files}</dd>
            <dt className="text-muted">Bytes</dt>
            <dd className="tabular-nums text-foreground">
              {uploaded.total_extracted_bytes.toLocaleString()}
            </dd>
            <dt className="text-muted">SHA-256</dt>
            <dd className="truncate text-foreground">{uploaded.project.archive_sha256}</dd>
          </dl>
          <div className="space-y-2 text-xs">
            <div className="font-mono text-[11px] uppercase tracking-wider text-muted">
              Detected Technology Stack
            </div>
            <div className="flex flex-wrap gap-1.5">
              {[
                ...(uploaded.project.detected_stack?.languages ?? []),
                ...(uploaded.project.detected_stack?.frameworks ?? []),
                ...(uploaded.project.detected_stack?.web_technologies ?? []),
                ...(uploaded.project.detected_stack?.package_managers ?? []),
              ].length === 0 ? (
                <span className="font-mono text-muted">No known stack signatures detected</span>
              ) : (
                [
                  ...(uploaded.project.detected_stack?.languages ?? []),
                  ...(uploaded.project.detected_stack?.frameworks ?? []),
                  ...(uploaded.project.detected_stack?.web_technologies ?? []),
                  ...(uploaded.project.detected_stack?.package_managers ?? []),
                ].map((tag) => (
                  <span
                    key={tag}
                    className="border border-border bg-background px-2 py-0.5 font-mono text-[11px] text-foreground"
                  >
                    {tag}
                  </span>
                ))
              )}
            </div>
          </div>
          <div className="flex items-center gap-4 pt-1">
            <button
              type="button"
              disabled={scanning}
              onClick={() => void handleRunScan(uploaded.project.id, false)}
              className="inline-flex items-center gap-1.5 bg-primary text-primary-foreground px-3.5 py-2 text-xs font-medium hover:opacity-90 disabled:opacity-40"
            >
              <Play className="h-3.5 w-3.5" />
              <span>{scanning ? "Executing Scanners..." : "Run Isolated Scan"}</span>
            </button>
            <Link href="/projects" className="font-mono text-xs text-muted hover:text-foreground">
              View Projects &rarr;
            </Link>
          </div>
        </div>
      )}

      {urlResult && (
        <div className="border border-border bg-surface p-5 max-w-2xl space-y-4">
          <div className="flex items-center justify-between gap-3">
            <div className="flex items-center gap-2 text-sm font-medium text-foreground">
              <ShieldCheck className="h-4 w-4 text-accent" />
              <span className="font-mono text-xs break-all">{urlResult.project.target_url}</span>
            </div>
            <span
              className={`font-mono text-[10px] uppercase px-2 py-0.5 border ${
                urlResult.project.domain_verified
                  ? "border-ok/40 text-ok"
                  : "border-accent/40 text-accent"
              }`}
            >
              {urlResult.project.domain_verified ? "Verified" : "Unverified"}
            </span>
          </div>

          <div className="text-xs text-muted space-y-2.5 border-t border-border pt-3">
            <p>
              Verify domain ownership before running OWASP ZAP active/baseline scans (passive
              HTTP/TLS/DNS inspection runs immediately upon registration):
            </p>
            <div className="flex flex-wrap items-center gap-2">
              <select
                value={verifyMethod}
                onChange={(e) => setVerifyMethod(e.target.value as "meta" | "file" | "dns")}
                className="border border-border bg-background px-2.5 py-1.5 text-xs font-mono text-foreground"
              >
                <option value="file">Well-known file (/.well-known/cybershield-verify.txt)</option>
                <option value="meta">HTML meta tag (cybershield-verify)</option>
                <option value="dns">DNS TXT (_cybershield-verify)</option>
              </select>
              <button
                type="button"
                disabled={verifying}
                onClick={() => void handleVerifyDomain()}
                className="border border-border-strong bg-surface-subtle px-3 py-1.5 font-mono text-[11px] uppercase tracking-wider text-foreground hover:border-foreground"
              >
                {verifying ? "Checking..." : "Verify Ownership"}
              </button>
            </div>
            <pre className="bg-background border border-border p-3 font-mono text-[11px] text-foreground overflow-x-auto">
              {JSON.stringify(urlResult.instructions[verifyMethod], null, 2)}
            </pre>
            {verifyResult && (
              <p className={verifyResult.verified ? "text-ok font-mono" : "text-accent font-mono"}>
                {verifyResult.reason}
              </p>
            )}
          </div>

          <button
            type="button"
            disabled={scanning}
            onClick={() => void handleRunScan(urlResult.project.id, true)}
            className="inline-flex items-center gap-1.5 bg-primary text-primary-foreground px-3.5 py-2 text-xs font-medium hover:opacity-90 disabled:opacity-40"
          >
            <Play className="h-3.5 w-3.5" />
            <span>{scanning ? "Executing Scan..." : "Run Live Target Scan"}</span>
          </button>
        </div>
      )}

      {scanDetail && (
        <div className="border border-border bg-surface p-5 max-w-2xl space-y-3">
          <div className="flex items-center justify-between border-b border-border pb-2.5">
            <h2 className="font-mono text-xs uppercase tracking-wider text-foreground">
              Scan Execution // {scanDetail.scan.status}
            </h2>
            <span className="font-mono text-xs tabular-nums text-muted">
              {scanDetail.scan.total_findings} findings
            </span>
          </div>
          <div className="divide-y divide-border border border-border bg-background">
            {scanDetail.jobs.map((job) => (
              <div
                key={job.id}
                className="flex items-center justify-between px-3 py-2 text-xs font-mono"
              >
                <span className="text-foreground">{job.scanner_name}</span>
                <span className="text-muted uppercase">{job.status}</span>
                <span className="text-foreground tabular-nums">{job.progress_pct}%</span>
              </div>
            ))}
          </div>
          {scanDetail.scan.status === "completed" && (
            <Link
              href={`/findings?scanId=${scanDetail.scan.id}`}
              className="inline-flex items-center gap-1.5 font-mono text-xs text-accent hover:underline pt-1"
            >
              <span>Inspect Normalized Findings &amp; Coverage</span>
              <ArrowRight className="h-3.5 w-3.5" />
            </Link>
          )}
        </div>
      )}
    </div>
  );
}
