"use client";

import React, { useCallback, useEffect, useState } from "react";
import Link from "next/link";
import { ArrowUpRight, Plus } from "lucide-react";
import {
  apiClient,
  HealthStatus,
  ProjectSummary,
  ScanSummary,
  SystemStatus,
} from "@/lib/api";
import { EmptyState, ErrorState, LoadingState } from "@/components/StatusStates";

export default function OverviewPage() {
  const [health, setHealth] = useState<HealthStatus | null>(null);
  const [system, setSystem] = useState<SystemStatus | null>(null);
  const [projects, setProjects] = useState<ProjectSummary[]>([]);
  const [scans, setScans] = useState<ScanSummary[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const loadData = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [h, sys, projs, scn] = await Promise.all([
        apiClient.getHealth(),
        apiClient.getSystemStatus(),
        apiClient.listProjects(),
        apiClient.listScans(),
      ]);
      setHealth(h);
      setSystem(sys);
      setProjects(projs);
      setScans(scn);
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : "Failed to load dashboard data");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadData();
  }, [loadData]);

  const totalFindings = scans.reduce((acc, s) => acc + s.total_findings, 0);
  const criticalAndHigh = scans.reduce(
    (acc, s) => acc + s.critical_count + s.high_count,
    0
  );

  return (
    <div className="space-y-8 reveal-in">
      {/* Editorial Header */}
      <header className="flex flex-col md:flex-row md:items-end justify-between gap-4 pb-6 border-b border-border">
        <div className="space-y-2">
          <p className="font-mono text-[11px] uppercase tracking-[0.14em] text-muted">
            01 // Telemetry &amp; Audit Posture
          </p>
          <h1 className="text-3xl lg:text-4xl font-semibold tracking-tight text-foreground">
            Security Operations Overview
          </h1>
          <p className="text-xs text-muted max-w-2xl leading-relaxed">
            Deterministic static, dependency, secret, and authorized target telemetry reported from
            the FastAPI controller and local datastore.
          </p>
        </div>
        <Link
          href="/scans/new"
          className="inline-flex items-center gap-2 bg-primary text-primary-foreground px-4 py-2 text-xs font-medium hover:opacity-90 transition-opacity self-start md:self-auto"
        >
          <Plus className="h-3.5 w-3.5" />
          <span>Start New Audit</span>
        </Link>
      </header>

      {loading && <LoadingState label="Fetching live controller telemetry..." />}

      {!loading && error && (
        <ErrorState
          title="Unable to reach CyberShield backend"
          message={error}
          onRetry={() => void loadData()}
        />
      )}

      {!loading && !error && (
        <>
          {/* Border-joined 4-cell KPI ledger */}
          <section
            aria-label="Key Security Metrics"
            className="grid grid-cols-2 lg:grid-cols-4 border border-border bg-surface divide-y lg:divide-y-0 lg:divide-x divide-border"
          >
            <div className="p-5 space-y-2">
              <div className="font-mono text-[11px] uppercase tracking-wider text-muted">
                Targets Indexed
              </div>
              <div className="text-3xl font-mono font-medium tabular-nums text-foreground">
                {projects.length}
              </div>
              <div className="text-[11px] text-muted">ZIP archives &amp; verified URLs</div>
            </div>

            <div className="p-5 space-y-2">
              <div className="font-mono text-[11px] uppercase tracking-wider text-muted">
                Audit Runs
              </div>
              <div className="text-3xl font-mono font-medium tabular-nums text-foreground">
                {scans.length}
              </div>
              <div className="text-[11px] text-muted">Executed deterministic scans</div>
            </div>

            <div className="p-5 space-y-2">
              <div className="font-mono text-[11px] uppercase tracking-wider text-muted">
                Active Findings
              </div>
              <div className="text-3xl font-mono font-medium tabular-nums text-foreground">
                {totalFindings}
              </div>
              <div className="text-[11px] font-mono">
                <span className={criticalAndHigh > 0 ? "text-accent" : "text-muted"}>
                  {criticalAndHigh} critical / high
                </span>
              </div>
            </div>

            <div className="p-5 space-y-2">
              <div className="font-mono text-[11px] uppercase tracking-wider text-muted">
                Controller &amp; DB
              </div>
              <div className="text-xl font-mono font-medium uppercase text-ok pt-1">
                {health?.status ?? "unknown"} / {health?.database ?? "unknown"}
              </div>
              <div className="text-[11px] text-muted font-mono truncate">
                AI: {system?.ai_configured ? system.ai_model : "Offline (deterministic only)"}
              </div>
            </div>
          </section>

          {/* 2-Column Operational Ledger */}
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
            <section className="lg:col-span-5 border border-border bg-surface">
              <div className="px-5 py-3.5 border-b border-border flex items-center justify-between">
                <h2 className="font-mono text-[11px] uppercase tracking-[0.12em] text-foreground">
                  Runtime Guardrails
                </h2>
                <Link
                  href="/settings"
                  className="inline-flex items-center gap-1 font-mono text-[11px] text-muted hover:text-foreground"
                >
                  <span>Settings</span>
                  <ArrowUpRight className="h-3 w-3" />
                </Link>
              </div>
              {system && (
                <dl className="divide-y divide-border text-xs">
                  <div className="px-5 py-2.5 flex justify-between gap-4">
                    <dt className="text-muted">Environment</dt>
                    <dd className="font-mono text-foreground">{system.environment}</dd>
                  </div>
                  <div className="px-5 py-2.5 flex justify-between gap-4">
                    <dt className="text-muted">Docker Isolation</dt>
                    <dd className="font-mono text-foreground">
                      {system.docker_execution_enabled ? "Enabled" : "Disabled"}
                    </dd>
                  </div>
                  <div className="px-5 py-2.5 flex justify-between gap-4">
                    <dt className="text-muted">OpenRouter Advisory</dt>
                    <dd className="font-mono text-foreground truncate">
                      {system.ai_configured ? system.ai_model : "Unconfigured"}
                    </dd>
                  </div>
                  <div className="px-5 py-2.5 flex justify-between gap-4">
                    <dt className="text-muted">Archive Size Cap</dt>
                    <dd className="font-mono tabular-nums text-foreground">
                      {Math.round(system.max_upload_bytes / (1024 * 1024))} MB
                    </dd>
                  </div>
                  <div className="px-5 py-2.5 flex justify-between gap-4">
                    <dt className="text-muted">Strix Engine</dt>
                    <dd className="font-mono text-muted">
                      {system.strix_enabled ? "Enabled" : "Locked (Safety Policy)"}
                    </dd>
                  </div>
                </dl>
              )}
            </section>

            <section className="lg:col-span-7 border border-border bg-surface">
              <div className="px-5 py-3.5 border-b border-border flex items-center justify-between">
                <h2 className="font-mono text-[11px] uppercase tracking-[0.12em] text-foreground">
                  Recent Audit Runs
                </h2>
                <Link
                  href="/history"
                  className="inline-flex items-center gap-1 font-mono text-[11px] text-muted hover:text-foreground"
                >
                  <span>Full history</span>
                  <ArrowUpRight className="h-3 w-3" />
                </Link>
              </div>
              <div className="p-5">
                {scans.length === 0 ? (
                  <EmptyState
                    title="No scans recorded yet"
                    description="Upload a project ZIP archive or register an authorized website URL in New Audit to begin."
                    action={
                      <Link
                        href="/scans/new"
                        className="inline-flex items-center gap-1.5 border border-border-strong bg-surface-subtle px-3.5 py-2 text-xs font-medium text-foreground hover:border-foreground"
                      >
                        <Plus className="h-3.5 w-3.5" />
                        Open New Audit
                      </Link>
                    }
                  />
                ) : (
                  <ul className="divide-y divide-border text-xs -my-2">
                    {scans.slice(0, 6).map((scan) => (
                      <li key={scan.id} className="py-3 flex items-center justify-between gap-4">
                        <Link
                          href={`/findings?scanId=${scan.id}`}
                          className="font-mono text-foreground hover:text-accent transition-colors"
                        >
                          {scan.id.slice(0, 8)}
                        </Link>
                        <span className="font-mono text-[11px] uppercase text-muted">
                          {scan.status}
                        </span>
                        <span className="font-mono tabular-nums text-foreground">
                          {scan.total_findings} findings
                        </span>
                        <Link
                          href={`/findings?scanId=${scan.id}`}
                          className="font-mono text-[11px] text-muted hover:text-foreground inline-flex items-center gap-1"
                        >
                          <span>Inspect</span>
                          <ArrowUpRight className="h-3 w-3" />
                        </Link>
                      </li>
                    ))}
                  </ul>
                )}
              </div>
            </section>
          </div>
        </>
      )}
    </div>
  );
}
