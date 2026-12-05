"use client";

import React, { Suspense, useCallback, useEffect, useState } from "react";
import { useSearchParams } from "next/navigation";
import { Archive, Download } from "lucide-react";
import { apiClient, ProjectSummary, ScanSummary } from "@/lib/api";
import { EmptyState, ErrorState, LoadingState } from "@/components/StatusStates";

function ReportsContent() {
  const searchParams = useSearchParams();
  const initialScanId = searchParams.get("scanId") || "";

  const [scans, setScans] = useState<ScanSummary[]>([]);
  const [projectsById, setProjectsById] = useState<Record<string, ProjectSummary>>({});
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [scn, projs] = await Promise.all([apiClient.listScans(), apiClient.listProjects()]);
      setScans(scn);
      const map: Record<string, ProjectSummary> = {};
      for (const p of projs) map[p.id] = p;
      setProjectsById(map);
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : "Failed to load reports");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  return (
    <div className="space-y-6 reveal-in">
      <header className="pb-5 border-b border-border space-y-1.5">
        <p className="font-mono text-[11px] uppercase tracking-[0.14em] text-muted">
          07 // Deliverables &amp; Bundles
        </p>
        <h1 className="text-2xl lg:text-3xl font-semibold tracking-tight text-foreground">
          Security Reports &amp; Export
        </h1>
        <p className="text-xs text-muted">
          Download machine-readable JSON reports, executive PDF summaries, and sanitized secured
          project ZIP archives containing applied verified fixes.
        </p>
      </header>

      {loading && <LoadingState label="Loading exportable audit reports..." />}
      {!loading && error && <ErrorState message={error} onRetry={() => void load()} />}
      {!loading && !error && scans.length === 0 && (
        <EmptyState
          title="No exportable reports yet"
          description="Complete a scan to export JSON/PDF reports and secured project ZIP archives."
        />
      )}

      {!loading && !error && scans.length > 0 && (
        <div className="border border-border overflow-x-auto bg-surface">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-border bg-surface-subtle text-muted uppercase font-mono text-[11px] tracking-wider">
              <tr>
                <th className="px-4 py-3 font-medium">Project &amp; Scan ID</th>
                <th className="px-4 py-3 font-medium">Status</th>
                <th className="px-4 py-3 font-medium">Findings</th>
                <th className="px-4 py-3 font-medium text-right">Artifacts</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-border">
              {scans.map((s) => {
                const proj = projectsById[s.project_id];
                const highlighted = initialScanId === s.id;
                return (
                  <tr
                    key={s.id}
                    className={
                      highlighted
                        ? "bg-surface-subtle border-l-2 border-accent"
                        : "hover:bg-surface-subtle transition-colors"
                    }
                  >
                    <td className="px-4 py-3">
                      <div className="font-medium text-foreground">
                        {proj?.name || s.project_id.slice(0, 8)}
                      </div>
                      <div className="font-mono text-[11px] text-muted">{s.id}</div>
                    </td>
                    <td className="px-4 py-3 font-mono uppercase text-[11px] text-foreground">
                      {s.status}
                    </td>
                    <td className="px-4 py-3 font-mono tabular-nums text-foreground">
                      {s.total_findings}
                    </td>
                    <td className="px-4 py-3 text-right space-x-2 whitespace-nowrap">
                      <a
                        href={apiClient.getJsonReportUrl(s.id)}
                        className="inline-flex items-center gap-1.5 border border-border-strong bg-background px-2.5 py-1.5 font-mono text-[11px] text-foreground hover:border-foreground"
                      >
                        <Download className="h-3 w-3" />
                        <span>JSON</span>
                      </a>
                      <a
                        href={apiClient.getPdfReportUrl(s.id)}
                        className="inline-flex items-center gap-1.5 border border-border-strong bg-background px-2.5 py-1.5 font-mono text-[11px] text-foreground hover:border-foreground"
                      >
                        <Download className="h-3 w-3" />
                        <span>PDF</span>
                      </a>
                      {proj?.source_type === "zip" && (
                        <a
                          href={apiClient.getProjectExportZipUrl(proj.id)}
                          className="inline-flex items-center gap-1.5 bg-primary text-primary-foreground px-2.5 py-1.5 font-mono text-[11px] font-medium hover:opacity-90"
                        >
                          <Archive className="h-3 w-3" />
                          <span>Secured ZIP</span>
                        </a>
                      )}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}

export default function ReportsPage() {
  return (
    <Suspense fallback={<LoadingState label="Loading reports view..." />}>
      <ReportsContent />
    </Suspense>
  );
}
