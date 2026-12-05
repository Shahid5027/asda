"use client";

import React, { useCallback, useEffect, useState } from "react";
import Link from "next/link";
import { ArrowUpRight } from "lucide-react";
import { apiClient, ProjectSummary, ScanSummary } from "@/lib/api";
import { EmptyState, ErrorState, LoadingState } from "@/components/StatusStates";

export default function HistoryPage() {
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
      setError(err instanceof Error ? err.message : "Failed to load scan history");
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
          06 // Execution Ledger
        </p>
        <h1 className="text-2xl lg:text-3xl font-semibold tracking-tight text-foreground">
          Scan History
        </h1>
        <p className="text-xs text-muted">
          Chronological audit log displaying severity breakdown and direct links to findings and reports.
        </p>
      </header>

      {loading && <LoadingState label="Loading scan history..." />}
      {!loading && error && <ErrorState message={error} onRetry={() => void load()} />}
      {!loading && !error && scans.length === 0 && (
        <EmptyState
          title="No scan history recorded"
          description="Executed scans and tool coverage summaries will appear here."
        />
      )}

      {!loading && !error && scans.length > 0 && (
        <div className="border border-border overflow-x-auto bg-surface">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-border bg-surface-subtle text-muted uppercase font-mono text-[11px] tracking-wider">
              <tr>
                <th className="px-4 py-3 font-medium">Project &amp; Scan ID</th>
                <th className="px-4 py-3 font-medium">Status</th>
                <th className="px-4 py-3 font-medium">Crit / High / Med / Low</th>
                <th className="px-4 py-3 font-medium">Timestamp</th>
                <th className="px-4 py-3 font-medium text-right">Inspect</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-border">
              {scans.map((s) => {
                const proj = projectsById[s.project_id];
                return (
                  <tr key={s.id} className="hover:bg-surface-subtle transition-colors">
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
                      <span className={s.critical_count > 0 ? "text-critical" : "text-muted"}>
                        {s.critical_count}
                      </span>
                      {" / "}
                      <span className={s.high_count > 0 ? "text-accent" : "text-muted"}>
                        {s.high_count}
                      </span>
                      {" / "}
                      <span className="text-foreground">{s.medium_count}</span>
                      {" / "}
                      <span className="text-muted">{s.low_count}</span>
                    </td>
                    <td className="px-4 py-3 font-mono text-muted whitespace-nowrap">
                      {new Date(s.created_at).toLocaleString()}
                    </td>
                    <td className="px-4 py-3 text-right space-x-4 whitespace-nowrap font-mono text-[11px]">
                      <Link
                        href={`/findings?scanId=${s.id}`}
                        className="inline-flex items-center gap-1 text-accent hover:underline"
                      >
                        <span>Findings</span>
                        <ArrowUpRight className="h-3 w-3" />
                      </Link>
                      <Link
                        href={`/reports?scanId=${s.id}`}
                        className="inline-flex items-center gap-1 text-foreground hover:underline"
                      >
                        <span>Reports</span>
                        <ArrowUpRight className="h-3 w-3" />
                      </Link>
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
