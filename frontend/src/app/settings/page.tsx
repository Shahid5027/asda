"use client";

import React, { useCallback, useEffect, useState } from "react";
import { CheckCircle2, Lock } from "lucide-react";
import { apiClient, getApiBaseUrl, StrixStatusResponse, SystemStatus } from "@/lib/api";
import { ErrorState, LoadingState } from "@/components/StatusStates";

export default function SettingsPage() {
  const [status, setStatus] = useState<SystemStatus | null>(null);
  const [strix, setStrix] = useState<StrixStatusResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [sys, stx] = await Promise.all([
        apiClient.getSystemStatus(),
        apiClient.getStrixStatus(),
      ]);
      setStatus(sys);
      setStrix(stx);
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : "Failed to load system settings");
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
          08 // Policy &amp; Safety Gates
        </p>
        <h1 className="text-2xl lg:text-3xl font-semibold tracking-tight text-foreground">
          Platform Settings
        </h1>
        <p className="text-xs text-muted">
          Read-only controller configuration reported by FastAPI (API secrets stay strictly in backend
          environment variables).
        </p>
      </header>

      {loading && <LoadingState label="Fetching backend configuration..." />}
      {!loading && error && <ErrorState message={error} onRetry={() => void load()} />}
      {!loading && !error && status && (
        <div className="space-y-6">
          <section className="border border-border bg-surface">
            <div className="px-5 py-3 border-b border-border font-mono text-[11px] uppercase tracking-wider text-muted">
              Controller Runtime Parameters
            </div>
            <dl className="grid grid-cols-1 sm:grid-cols-2 divide-y sm:divide-y-0 sm:divide-x divide-border text-xs">
              <div className="divide-y divide-border">
                <div className="px-5 py-3 flex justify-between gap-4">
                  <dt className="text-muted">Backend Origin</dt>
                  <dd className="font-mono text-foreground">{getApiBaseUrl()}</dd>
                </div>
                <div className="px-5 py-3 flex justify-between gap-4">
                  <dt className="text-muted">Version</dt>
                  <dd className="font-mono text-foreground">{status.version}</dd>
                </div>
                <div className="px-5 py-3 flex justify-between gap-4">
                  <dt className="text-muted">OpenRouter API Key</dt>
                  <dd className="font-mono text-foreground">
                    {status.ai_configured ? "Configured (masked on server)" : "Not configured"}
                  </dd>
                </div>
              </div>
              <div className="divide-y divide-border">
                <div className="px-5 py-3 flex justify-between gap-4">
                  <dt className="text-muted">OpenRouter Model</dt>
                  <dd className="font-mono text-foreground">{status.ai_model}</dd>
                </div>
                <div className="px-5 py-3 flex justify-between gap-4">
                  <dt className="text-muted">Docker Isolation</dt>
                  <dd className="font-mono text-foreground">
                    {status.docker_execution_enabled ? "Enabled" : "Disabled"}
                  </dd>
                </div>
                <div className="px-5 py-3 flex justify-between gap-4">
                  <dt className="text-muted">Controlled Lab Mode</dt>
                  <dd className="font-mono text-foreground">
                    {status.controlled_lab_mode ? "Enabled" : "Disabled (SSRF strict)"}
                  </dd>
                </div>
              </div>
            </dl>
          </section>

          {strix && (
            <section className="border border-border bg-surface p-5 space-y-4">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div>
                  <h2 className="text-sm font-medium text-foreground">
                    Strix Autonomous Pentesting Readiness
                  </h2>
                  <p className="text-xs text-muted mt-0.5">{strix.summary}</p>
                </div>
                <span className="border border-accent/50 px-2.5 py-1 font-mono text-[10px] uppercase text-accent">
                  {strix.enabled ? "Enabled" : "Disabled by Safety Policy"}
                </span>
              </div>

              <div className="divide-y divide-border border border-border bg-background">
                {strix.gates.map((gate) => (
                  <div
                    key={gate.control}
                    className="px-3.5 py-2.5 flex items-start justify-between gap-4 text-xs"
                  >
                    <div className="flex items-start gap-2.5">
                      {gate.satisfied ? (
                        <CheckCircle2 className="h-4 w-4 text-ok shrink-0 mt-0.5" />
                      ) : (
                        <Lock className="h-4 w-4 text-accent shrink-0 mt-0.5" />
                      )}
                      <div>
                        <div className="font-mono text-foreground">{gate.control}</div>
                        <div className="text-muted text-[11px]">{gate.detail}</div>
                      </div>
                    </div>
                    <span
                      className={`font-mono text-[10px] uppercase shrink-0 ${
                        gate.satisfied ? "text-ok" : "text-accent"
                      }`}
                    >
                      {gate.satisfied ? "Pass" : "Blocked"}
                    </span>
                  </div>
                ))}
              </div>
            </section>
          )}
        </div>
      )}
    </div>
  );
}
