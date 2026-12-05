"use client";

import React, { Suspense, useCallback, useEffect, useMemo, useState } from "react";
import Link from "next/link";
import { useSearchParams } from "next/navigation";
import { ArrowRight, Bot, Download, GitPullRequestDraft, Loader2, Search, X } from "lucide-react";
import {
  apiClient,
  FindingSummary,
  PatchProposalSummary,
  ScanDetailResponse,
  ScanSummary,
} from "@/lib/api";
import { EmptyState, ErrorState, LoadingState } from "@/components/StatusStates";

const SEVERITY_TOKEN: Record<string, string> = {
  critical: "border-critical/50 text-critical",
  high: "border-accent/50 text-accent",
  medium: "border-warn/50 text-warn",
  low: "border-border-strong text-muted",
  informational: "border-border text-muted",
};

function FindingsContent() {
  const searchParams = useSearchParams();
  const initialScanId = searchParams.get("scanId") || "";

  const [scans, setScans] = useState<ScanSummary[]>([]);
  const [selectedScanId, setSelectedScanId] = useState(initialScanId);
  const [detail, setDetail] = useState<ScanDetailResponse | null>(null);
  const [findings, setFindings] = useState<FindingSummary[]>([]);
  const [selectedFinding, setSelectedFinding] = useState<FindingSummary | null>(null);

  const [severityFilter, setSeverityFilter] = useState("");
  const [categoryFilter, setCategoryFilter] = useState("");
  const [scannerFilter, setScannerFilter] = useState("");
  const [searchQuery, setSearchQuery] = useState("");
  const [sortBy, setSortBy] = useState("severity");
  const [sortDir, setSortDir] = useState("asc");
  const [includeSuppressed, setIncludeSuppressed] = useState(false);

  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [explainingId, setExplainingId] = useState<string | null>(null);
  const [explainError, setExplainError] = useState<string | null>(null);
  const [patchingId, setPatchingId] = useState<string | null>(null);
  const [patchError, setPatchError] = useState<string | null>(null);
  const [createdProposal, setCreatedProposal] = useState<PatchProposalSummary | null>(null);
  const [updatingAudit, setUpdatingAudit] = useState(false);

  const fetchScanBundle = useCallback(
    async (scanId: string) => {
      const [d, f] = await Promise.all([
        apiClient.getScan(scanId),
        apiClient.getScanFindings(scanId, {
          includeSuppressed,
          severity: severityFilter || undefined,
          category: categoryFilter || undefined,
          scannerSource: scannerFilter || undefined,
          search: searchQuery || undefined,
          sortBy,
          sortDir,
        }),
      ]);
      setDetail(d);
      setFindings(f);
      setSelectedFinding((prev) => (prev ? f.find((item) => item.id === prev.id) ?? null : null));
    },
    [categoryFilter, includeSuppressed, scannerFilter, searchQuery, severityFilter, sortBy, sortDir]
  );

  const loadInitial = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const list = await apiClient.listScans();
      setScans(list);
      const targetId = initialScanId || list[0]?.id || "";
      setSelectedScanId(targetId);
      if (targetId) {
        await fetchScanBundle(targetId);
      } else {
        setDetail(null);
        setFindings([]);
      }
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : "Failed to load findings");
    } finally {
      setLoading(false);
    }
  }, [fetchScanBundle, initialScanId]);

  useEffect(() => {
    void loadInitial();
  }, [loadInitial]);

  const categories = useMemo(() => {
    const map: Record<string, number> = {};
    for (const f of findings) {
      map[f.category] = (map[f.category] || 0) + 1;
    }
    return Object.entries(map).sort((a, b) => b[1] - a[1]);
  }, [findings]);

  const stackTags = useMemo(() => {
    const stk = detail?.project?.detected_stack;
    if (!stk) return [];
    return [
      ...(stk.languages ?? []),
      ...(stk.frameworks ?? []),
      ...(stk.web_technologies ?? []),
    ];
  }, [detail]);

  const handleExplainFinding = useCallback(async (findingId: string) => {
    setExplainingId(findingId);
    setExplainError(null);
    try {
      const updated = await apiClient.explainFinding(findingId);
      setFindings((prev) => prev.map((item) => (item.id === updated.id ? updated : item)));
      setSelectedFinding((prev) => (prev?.id === updated.id ? updated : prev));
    } catch (err: unknown) {
      setExplainError(
        err instanceof Error ? err.message : "Failed to generate AI explanation."
      );
    } finally {
      setExplainingId(null);
    }
  }, []);

  const handleProposePatch = useCallback(async (findingId: string) => {
    setPatchingId(findingId);
    setPatchError(null);
    setCreatedProposal(null);
    try {
      const proposal = await apiClient.proposeFindingPatch(findingId);
      setCreatedProposal(proposal);
    } catch (err: unknown) {
      setPatchError(
        err instanceof Error ? err.message : "Failed to generate patch proposal."
      );
    } finally {
      setPatchingId(null);
    }
  }, []);

  const handleAuditUpdate = useCallback(
    async (findingId: string, body: { validation_status?: string; confidence?: string }) => {
      setUpdatingAudit(true);
      try {
        const updated = await apiClient.updateFindingAuditState(findingId, body);
        if (selectedScanId) {
          await fetchScanBundle(selectedScanId);
        }
        setSelectedFinding((prev) => (prev?.id === updated.id ? updated : prev));
      } finally {
        setUpdatingAudit(false);
      }
    },
    [fetchScanBundle, selectedScanId]
  );

  return (
    <div className="space-y-6 reveal-in">
      <header className="flex flex-col lg:flex-row lg:items-end justify-between gap-4 pb-5 border-b border-border">
        <div className="space-y-1.5">
          <p className="font-mono text-[11px] uppercase tracking-[0.14em] text-muted">
            04 // Evidence &amp; Triage
          </p>
          <h1 className="text-2xl lg:text-3xl font-semibold tracking-tight text-foreground">
            Findings Explorer
          </h1>
          <p className="text-xs text-muted">
            Normalized vulnerability telemetry, tool coverage accounting, and source-to-sink evidence.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {scans.length > 0 && (
            <select
              aria-label="Select scan"
              value={selectedScanId}
              onChange={(e) => {
                const sid = e.target.value;
                setSelectedScanId(sid);
                void fetchScanBundle(sid);
              }}
              className="border border-border bg-surface px-3 py-1.5 text-xs font-mono text-foreground"
            >
              {scans.map((s) => (
                <option key={s.id} value={s.id}>
                  {s.id.slice(0, 8)} · {s.status} ({s.total_findings} findings)
                </option>
              ))}
            </select>
          )}
          {selectedScanId && (
            <>
              <a
                href={apiClient.getJsonReportUrl(selectedScanId)}
                className="inline-flex items-center gap-1.5 border border-border-strong bg-surface px-2.5 py-1.5 font-mono text-[11px] text-foreground hover:border-foreground"
              >
                <Download className="h-3 w-3" />
                <span>JSON</span>
              </a>
              <a
                href={apiClient.getPdfReportUrl(selectedScanId)}
                className="inline-flex items-center gap-1.5 border border-border-strong bg-surface px-2.5 py-1.5 font-mono text-[11px] text-foreground hover:border-foreground"
              >
                <Download className="h-3 w-3" />
                <span>PDF</span>
              </a>
            </>
          )}
        </div>
      </header>

      {loading && <LoadingState label="Loading scan findings and coverage..." />}
      {!loading && error && <ErrorState message={error} onRetry={() => void loadInitial()} />}

      {!loading && !error && scans.length === 0 && (
        <EmptyState
          title="No scan findings yet"
          description="Upload a project ZIP or submit an authorized target URL in New Audit to inspect normalized findings."
        />
      )}

      {!loading && !error && detail && (
        <div className="space-y-5">
          {/* Border-joined Severity Strip */}
          <div className="grid grid-cols-3 md:grid-cols-6 border border-border bg-surface divide-y md:divide-y-0 md:divide-x divide-border">
            {[
              { key: "", label: "Total", value: detail.scan.total_findings, tone: "text-foreground" },
              { key: "critical", label: "Critical", value: detail.scan.critical_count, tone: "text-critical" },
              { key: "high", label: "High", value: detail.scan.high_count, tone: "text-accent" },
              { key: "medium", label: "Medium", value: detail.scan.medium_count, tone: "text-warn" },
              { key: "low", label: "Low", value: detail.scan.low_count, tone: "text-foreground" },
              { key: "informational", label: "Info", value: detail.scan.info_count, tone: "text-muted" },
            ].map((card) => (
              <button
                key={card.label}
                type="button"
                onClick={() => setSeverityFilter((prev) => (prev === card.key ? "" : card.key))}
                className={`p-3.5 text-left transition-colors ${
                  severityFilter === card.key ? "bg-surface-subtle" : "hover:bg-surface-subtle/60"
                }`}
              >
                <div className="font-mono text-[10px] uppercase tracking-wider text-muted">
                  {card.label}
                </div>
                <div className={`mt-1 text-xl font-mono font-medium tabular-nums ${card.tone}`}>
                  {card.value}
                </div>
              </button>
            ))}
          </div>

          {/* Coverage, Detected Stack & Categories */}
          <div className="grid grid-cols-1 lg:grid-cols-3 border border-border bg-surface divide-y lg:divide-y-0 lg:divide-x divide-border">
            <div className="p-3.5">
              <div className="font-mono text-[10px] uppercase tracking-wider text-muted mb-2">
                Scanner Coverage
              </div>
              <div className="flex flex-wrap gap-1.5">
                {detail.coverages.map((cov) => (
                  <span
                    key={cov.id}
                    title={cov.detail}
                    className="border border-border bg-background px-2 py-1 text-[11px] font-mono inline-flex items-center gap-1.5"
                  >
                    <span className="text-foreground">{cov.scanner_name}</span>
                    <span
                      className={
                        cov.status === "ran"
                          ? "text-ok uppercase"
                          : cov.status === "error"
                            ? "text-critical uppercase"
                            : "text-accent uppercase"
                      }
                    >
                      {cov.status}
                    </span>
                  </span>
                ))}
              </div>
            </div>

            <div className="p-3.5">
              <div className="font-mono text-[10px] uppercase tracking-wider text-muted mb-2">
                Detected Technologies
              </div>
              <div className="flex flex-wrap gap-1.5">
                {stackTags.length === 0 ? (
                  <span className="text-xs font-mono text-muted">
                    {detail.project?.source_type === "url" ? "Live Web Target" : "None detected"}
                  </span>
                ) : (
                  stackTags.map((t) => (
                    <span
                      key={t}
                      className="border border-border bg-background px-2 py-0.5 font-mono text-[11px] text-foreground"
                    >
                      {t}
                    </span>
                  ))
                )}
              </div>
            </div>

            <div className="p-3.5">
              <div className="font-mono text-[10px] uppercase tracking-wider text-muted mb-2">
                Categories
              </div>
              <div className="flex flex-wrap gap-1.5">
                {categories.length === 0 ? (
                  <span className="text-xs font-mono text-muted">No active categories</span>
                ) : (
                  categories.map(([cat, count]) => (
                    <button
                      type="button"
                      key={cat}
                      onClick={() => setCategoryFilter((prev) => (prev === cat ? "" : cat))}
                      className={`border px-2 py-0.5 font-mono text-[11px] transition-colors ${
                        categoryFilter === cat
                          ? "border-accent text-accent bg-background"
                          : "border-border bg-background text-muted hover:text-foreground"
                      }`}
                    >
                      {cat}: {count}
                    </button>
                  ))
                )}
              </div>
            </div>
          </div>

          {/* Search, Scanner Filter, Sort, Suppressed Toggle */}
          <div className="border border-border bg-surface p-3 flex flex-wrap items-center gap-2.5">
            <div className="relative flex-1 min-w-52">
              <Search className="h-3.5 w-3.5 text-muted absolute left-2.5 top-2.5" />
              <input
                type="text"
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                placeholder="Search title, rule ID, file path..."
                className="w-full border border-border bg-background pl-8 pr-3 py-1.5 text-xs text-foreground placeholder:text-muted/60 focus:outline-none focus:border-accent"
              />
            </div>

            <select
              aria-label="Filter scanner"
              value={scannerFilter}
              onChange={(e) => setScannerFilter(e.target.value)}
              className="border border-border bg-background px-2.5 py-1.5 text-xs font-mono text-foreground"
            >
              <option value="">All Scanners</option>
              <option value="semgrep">Semgrep</option>
              <option value="trivy">Trivy</option>
              <option value="gitleaks">Gitleaks</option>
              <option value="web_passive">Web Passive</option>
              <option value="zap">OWASP ZAP</option>
            </select>

            <select
              aria-label="Sort findings"
              value={`${sortBy}:${sortDir}`}
              onChange={(e) => {
                const [by, dir] = e.target.value.split(":");
                setSortBy(by);
                setSortDir(dir);
              }}
              className="border border-border bg-background px-2.5 py-1.5 text-xs font-mono text-foreground"
            >
              <option value="severity:asc">Severity (Highest first)</option>
              <option value="severity:desc">Severity (Lowest first)</option>
              <option value="file_path:asc">File Path (A–Z)</option>
              <option value="scanner:asc">Scanner Source</option>
              <option value="confidence:asc">Confidence</option>
            </select>

            <label className="inline-flex items-center gap-1.5 border border-border bg-background px-2.5 py-1.5 text-xs font-mono text-muted cursor-pointer hover:text-foreground">
              <input
                type="checkbox"
                checked={includeSuppressed}
                onChange={(e) => setIncludeSuppressed(e.target.checked)}
                className="accent-accent"
              />
              <span>Show Suppressed</span>
            </label>
          </div>

          {/* Findings Ledger + Evidence Inspector */}
          {findings.length === 0 ? (
            <EmptyState
              title="No matching findings"
              description="Adjust filters or run a scan to inspect findings."
            />
          ) : (
            <div className="grid grid-cols-1 lg:grid-cols-3 gap-5 items-start">
              <div
                className={`border border-border overflow-x-auto bg-surface ${
                  selectedFinding ? "lg:col-span-2" : "lg:col-span-3"
                }`}
              >
                <table className="w-full text-left text-xs">
                  <thead className="border-b border-border bg-surface-subtle text-muted uppercase font-mono text-[11px] tracking-wider">
                    <tr>
                      <th className="px-3.5 py-2.5 font-medium">Severity</th>
                      <th className="px-3.5 py-2.5 font-medium">Title &amp; Rule</th>
                      <th className="px-3.5 py-2.5 font-medium">Source</th>
                      <th className="px-3.5 py-2.5 font-medium">Location</th>
                      <th className="px-3.5 py-2.5 font-medium">Confidence</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-border">
                    {findings.map((f) => (
                      <tr
                        key={f.id}
                        onClick={() => {
                          setSelectedFinding(f);
                          setExplainError(null);
                          setPatchError(null);
                          setCreatedProposal(null);
                        }}
                        className={`cursor-pointer transition-colors ${
                          selectedFinding?.id === f.id
                            ? "bg-surface-subtle border-l-2 border-accent"
                            : "hover:bg-surface-subtle/60"
                        }`}
                      >
                        <td className="px-3.5 py-3 align-top">
                          <span
                            className={`inline-block border px-1.5 py-0.5 font-mono text-[10px] uppercase ${
                              SEVERITY_TOKEN[f.severity] ?? SEVERITY_TOKEN.informational
                            }`}
                          >
                            {f.severity}
                          </span>
                        </td>
                        <td className="px-3.5 py-3 space-y-0.5">
                          <div className="font-medium text-foreground">{f.title}</div>
                          <div className="font-mono text-[11px] text-muted break-all">
                            {f.rule_id}
                          </div>
                        </td>
                        <td className="px-3.5 py-3 font-mono text-muted">{f.scanner_source}</td>
                        <td className="px-3.5 py-3 font-mono text-muted break-all">
                          {f.file_path || "."}
                          {f.line_number ? `:${f.line_number}` : ""}
                        </td>
                        <td className="px-3.5 py-3 font-mono uppercase text-[11px] text-foreground">
                          {f.confidence}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>

              {selectedFinding && (
                <aside className="border border-border bg-surface p-4 space-y-4">
                  <div className="flex items-start justify-between gap-2 border-b border-border pb-3">
                    <div>
                      <span
                        className={`inline-block border px-1.5 py-0.5 font-mono text-[10px] uppercase ${
                          SEVERITY_TOKEN[selectedFinding.severity] ?? SEVERITY_TOKEN.informational
                        }`}
                      >
                        {selectedFinding.severity}
                      </span>
                      <h2 className="mt-2 text-sm font-semibold text-foreground leading-snug">
                        {selectedFinding.title}
                      </h2>
                      <p className="font-mono text-[11px] text-muted break-all mt-0.5">
                        {selectedFinding.rule_id}
                      </p>
                    </div>
                    <button
                      type="button"
                      aria-label="Close detail"
                      onClick={() => setSelectedFinding(null)}
                      className="text-muted hover:text-foreground p-1"
                    >
                      <X className="h-4 w-4" />
                    </button>
                  </div>

                  <dl className="grid grid-cols-2 gap-y-2 gap-x-3 text-[11px] font-mono">
                    <dt className="text-muted">Scanner</dt>
                    <dd className="text-foreground">{selectedFinding.scanner_source}</dd>
                    <dt className="text-muted">Category</dt>
                    <dd className="text-foreground">{selectedFinding.category}</dd>
                    <dt className="text-muted">Confidence</dt>
                    <dd className="text-foreground uppercase">{selectedFinding.confidence}</dd>
                    <dt className="text-muted">Validation</dt>
                    <dd className="text-foreground uppercase">{selectedFinding.validation_status}</dd>
                    <dt className="text-muted">CWE / OWASP</dt>
                    <dd className="text-foreground">
                      {[selectedFinding.cwe, selectedFinding.owasp].filter(Boolean).join(" / ") ||
                        "—"}
                    </dd>
                    <dt className="text-muted">Location</dt>
                    <dd className="text-foreground break-all">
                      {selectedFinding.file_path || "."}
                      {selectedFinding.line_number ? `:${selectedFinding.line_number}` : ""}
                    </dd>
                  </dl>

                  <div className="text-xs space-y-1">
                    <div className="font-mono text-[10px] uppercase tracking-wider text-muted">
                      Description
                    </div>
                    <p className="text-foreground/90 leading-relaxed">
                      {selectedFinding.description}
                    </p>
                  </div>

                  {selectedFinding.evidence && (
                    <div className="text-xs space-y-1">
                      <div className="font-mono text-[10px] uppercase tracking-wider text-muted">
                        Deterministic Evidence
                      </div>
                      <pre className="bg-background border border-border p-2.5 font-mono text-[11px] text-foreground overflow-x-auto whitespace-pre-wrap">
                        {selectedFinding.evidence}
                      </pre>
                    </div>
                  )}

                  {selectedFinding.source_to_sink_trace && (
                    <div className="text-xs space-y-1">
                      <div className="font-mono text-[10px] uppercase tracking-wider text-muted">
                        Source-to-Sink Trace
                      </div>
                      <div className="bg-background border border-border p-2.5 font-mono text-[11px] text-foreground/90 leading-relaxed break-words">
                        {selectedFinding.source_to_sink_trace}
                      </div>
                    </div>
                  )}

                  <div className="border border-border bg-surface-subtle p-3 space-y-2 text-xs">
                    <div className="font-mono text-[10px] uppercase tracking-wider text-muted">
                      Audit State &amp; Confidence Controls
                    </div>
                    <div className="grid grid-cols-2 gap-2">
                      <select
                        aria-label="Validation state"
                        disabled={updatingAudit}
                        value={selectedFinding.validation_status}
                        onChange={(e) =>
                          void handleAuditUpdate(selectedFinding.id, {
                            validation_status: e.target.value,
                          })
                        }
                        className="border border-border bg-background px-2 py-1.5 text-[11px] font-mono text-foreground"
                      >
                        <option value="confirmed">Confirmed</option>
                        <option value="needs_validation">Needs Validation</option>
                        <option value="unverified">Unverified</option>
                        <option value="rejected">Rejected (False Positive)</option>
                        <option value="remediated">Remediated</option>
                      </select>
                      <select
                        aria-label="Finding confidence"
                        disabled={updatingAudit}
                        value={selectedFinding.confidence}
                        onChange={(e) =>
                          void handleAuditUpdate(selectedFinding.id, {
                            confidence: e.target.value,
                          })
                        }
                        className="border border-border bg-background px-2 py-1.5 text-[11px] font-mono text-foreground"
                      >
                        <option value="high">High Confidence</option>
                        <option value="medium">Medium Confidence</option>
                        <option value="low">Low Confidence</option>
                      </select>
                    </div>
                  </div>

                  <div className="text-xs space-y-1">
                    <div className="font-mono text-[10px] uppercase tracking-wider text-muted">
                      Remediation Guidance
                    </div>
                    <p className="text-foreground/85 leading-relaxed">
                      {selectedFinding.remediation_guidance}
                    </p>
                  </div>

                  {selectedFinding.references.length > 0 && (
                    <div className="text-xs space-y-1">
                      <div className="font-mono text-[10px] uppercase tracking-wider text-muted">
                        References
                      </div>
                      <ul className="space-y-0.5 font-mono text-[11px] text-accent">
                        {selectedFinding.references.map((ref) => (
                          <li key={ref} className="truncate">
                            <a href={ref} target="_blank" rel="noreferrer" className="hover:underline">
                              {ref}
                            </a>
                          </li>
                        ))}
                      </ul>
                    </div>
                  )}

                  {/* AI Advisory Explanation */}
                  <div className="border-t border-border pt-3 space-y-2.5">
                    <div className="flex items-center justify-between gap-2">
                      <div className="font-mono text-[11px] uppercase tracking-wider text-foreground flex items-center gap-1.5">
                        <Bot className="h-3.5 w-3.5 text-accent" />
                        <span>AI Advisory</span>
                      </div>
                      <button
                        type="button"
                        disabled={explainingId === selectedFinding.id}
                        onClick={() => void handleExplainFinding(selectedFinding.id)}
                        className="inline-flex items-center gap-1.5 border border-border-strong bg-background hover:border-foreground disabled:opacity-40 px-2.5 py-1 font-mono text-[11px] text-foreground"
                      >
                        {explainingId === selectedFinding.id && (
                          <Loader2 className="h-3 w-3 animate-spin" />
                        )}
                        <span>
                          {explainingId === selectedFinding.id
                            ? "Analyzing..."
                            : selectedFinding.ai_explanation
                              ? "Regenerate"
                              : "Generate AI Explanation"}
                        </span>
                      </button>
                    </div>

                    {explainError && (
                      <div className="border-l-2 border-accent border border-border bg-background px-2.5 py-2 text-[11px] text-muted font-mono">
                        {explainError}
                      </div>
                    )}

                    {selectedFinding.ai_explanation && (
                      <div className="border border-border bg-background p-3 space-y-2.5 text-xs">
                        <div className="flex items-center justify-between text-[10px] font-mono text-accent border-b border-border pb-1.5">
                          <span>AI ADVISORY (VERIFY AGAINST EVIDENCE)</span>
                          <span className="text-muted">
                            {selectedFinding.ai_explanation.model}
                          </span>
                        </div>

                        <div className="space-y-1">
                          <div className="font-mono text-[10px] uppercase text-muted">Summary</div>
                          <p className="text-foreground/90 leading-relaxed">
                            {selectedFinding.ai_explanation.simple_explanation}
                          </p>
                        </div>

                        <div className="space-y-1">
                          <div className="font-mono text-[10px] uppercase text-muted">
                            Potential Impact
                          </div>
                          <p className="text-foreground/90 leading-relaxed">
                            {selectedFinding.ai_explanation.potential_impact}
                          </p>
                        </div>

                        <div className="space-y-1">
                          <div className="font-mono text-[10px] uppercase text-muted">
                            Why Detected
                          </div>
                          <p className="text-foreground/90 leading-relaxed">
                            {selectedFinding.ai_explanation.why_detected}
                          </p>
                        </div>

                        <div className="space-y-1">
                          <div className="font-mono text-[10px] uppercase text-muted">
                            Evidence Analysis
                          </div>
                          <p className="text-foreground/90 leading-relaxed">
                            {selectedFinding.ai_explanation.evidence_explanation}
                          </p>
                        </div>

                        {selectedFinding.ai_explanation.remediation_steps?.length > 0 && (
                          <div className="space-y-1">
                            <div className="font-mono text-[10px] uppercase text-muted">
                              Remediation Steps
                            </div>
                            <ol className="list-decimal list-inside space-y-1 text-foreground/90">
                              {selectedFinding.ai_explanation.remediation_steps.map((step, i) => (
                                <li key={`${selectedFinding.id}-step-${i}`}>{step}</li>
                              ))}
                            </ol>
                          </div>
                        )}

                        <div className="space-y-1">
                          <div className="font-mono text-[10px] uppercase text-muted">
                            Limitations &amp; Uncertainty
                          </div>
                          <p className="text-muted leading-relaxed">
                            {selectedFinding.ai_explanation.limitations_and_uncertainty}
                          </p>
                        </div>

                        <div className="text-[10px] font-mono text-muted border-t border-border pt-1.5">
                          {selectedFinding.ai_explanation.disclaimer}
                        </div>
                      </div>
                    )}
                  </div>

                  {/* Patch Proposal */}
                  <div className="border-t border-border pt-3 space-y-2.5">
                    <div className="flex items-center justify-between gap-2">
                      <div className="font-mono text-[11px] uppercase tracking-wider text-foreground flex items-center gap-1.5">
                        <GitPullRequestDraft className="h-3.5 w-3.5 text-ok" />
                        <span>Remediation Patch</span>
                      </div>
                      <button
                        type="button"
                        disabled={patchingId === selectedFinding.id}
                        onClick={() => void handleProposePatch(selectedFinding.id)}
                        className="inline-flex items-center gap-1.5 bg-primary text-primary-foreground disabled:opacity-40 px-2.5 py-1 text-[11px] font-medium hover:opacity-90"
                      >
                        {patchingId === selectedFinding.id && (
                          <Loader2 className="h-3 w-3 animate-spin" />
                        )}
                        <span>
                          {patchingId === selectedFinding.id ? "Drafting..." : "Propose Patch"}
                        </span>
                      </button>
                    </div>

                    {patchError && (
                      <div className="border-l-2 border-accent border border-border bg-background px-2.5 py-2 text-[11px] font-mono text-muted">
                        {patchError}
                      </div>
                    )}

                    {createdProposal && createdProposal.finding_id === selectedFinding.id && (
                      <div className="border border-ok/40 bg-background p-3 text-[11px] space-y-1.5">
                        <div className="text-ok font-mono uppercase">
                          Draft ready for approval (no workspace files modified)
                        </div>
                        <div className="font-mono text-muted">
                          {createdProposal.file_path} · {createdProposal.confidence} confidence
                        </div>
                        <Link
                          href={`/patches?proposalId=${createdProposal.id}`}
                          className="inline-flex items-center gap-1 font-mono text-foreground hover:text-accent"
                        >
                          <span>Open in Patch Review</span>
                          <ArrowRight className="h-3 w-3" />
                        </Link>
                      </div>
                    )}
                  </div>
                </aside>
              )}
            </div>
          )}
        </div>
      )}
    </div>
  );
}

export default function FindingsPage() {
  return (
    <Suspense fallback={<LoadingState label="Loading findings explorer..." />}>
      <FindingsContent />
    </Suspense>
  );
}
