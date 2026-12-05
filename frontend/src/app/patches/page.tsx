"use client";

import React, { Suspense, useCallback, useEffect, useState } from "react";
import { useSearchParams } from "next/navigation";
import { CheckCircle2, Loader2, RotateCcw, XCircle } from "lucide-react";
import { apiClient, PatchProposalSummary } from "@/lib/api";
import { EmptyState, ErrorState, LoadingState } from "@/components/StatusStates";

const STATUS_STYLE: Record<string, string> = {
  pending: "border-accent/50 text-accent",
  approved: "border-border-strong text-foreground",
  applied: "border-border-strong text-foreground",
  verified: "border-ok/50 text-ok",
  rejected: "border-border text-muted",
  failed: "border-critical/50 text-critical",
  rolled_back: "border-warn/50 text-warn",
};

function PatchesContent() {
  const searchParams = useSearchParams();
  const initialProposalId = searchParams.get("proposalId") || "";
  const scanFilterId = searchParams.get("scanId") || "";

  const [proposals, setProposals] = useState<PatchProposalSummary[]>([]);
  const [selected, setSelected] = useState<PatchProposalSummary | null>(null);
  const [comment, setComment] = useState("");
  const [loading, setLoading] = useState(true);
  const [acting, setActing] = useState(false);
  const [actionError, setActionError] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const loadProposals = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const list = await apiClient.listPatches(
        scanFilterId ? { scanId: scanFilterId } : undefined
      );
      setProposals(list);
      const matched =
        (initialProposalId && list.find((p) => p.id === initialProposalId)) || list[0] || null;
      setSelected(matched);
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : "Failed to load patch proposals.");
    } finally {
      setLoading(false);
    }
  }, [initialProposalId, scanFilterId]);

  useEffect(() => {
    void loadProposals();
  }, [loadProposals]);

  const handleAction = useCallback(
    async (action: "approve" | "reject" | "rollback", proposalId: string) => {
      setActing(true);
      setActionError(null);
      try {
        const body = { reviewer: "local-operator", comment: comment.trim() };
        const updated =
          action === "approve"
            ? await apiClient.approvePatch(proposalId, body)
            : action === "reject"
              ? await apiClient.rejectPatch(proposalId, body)
              : await apiClient.rollbackPatch(proposalId, body);
        setProposals((prev) => prev.map((p) => (p.id === updated.id ? updated : p)));
        setSelected(updated);
        setComment("");
      } catch (err: unknown) {
        setActionError(err instanceof Error ? err.message : "Patch workflow action failed.");
      } finally {
        setActing(false);
      }
    },
    [comment]
  );

  return (
    <div className="space-y-6 reveal-in">
      <header className="pb-5 border-b border-border space-y-1.5">
        <p className="font-mono text-[11px] uppercase tracking-[0.14em] text-muted">
          05 // Verification Gate
        </p>
        <h1 className="text-2xl lg:text-3xl font-semibold tracking-tight text-foreground">
          Patch Review &amp; Isolated Verification
        </h1>
        <p className="text-xs text-muted">
          Review diffs, inspect side effects, and explicitly approve sandbox rescanning, reject
          proposals, or roll back verified changes.
        </p>
      </header>

      {loading && <LoadingState label="Loading patch proposals..." />}
      {!loading && error && <ErrorState message={error} onRetry={() => void loadProposals()} />}

      {!loading && !error && proposals.length === 0 && (
        <EmptyState
          title="No patch proposals yet"
          description="Select a code finding in Findings Explorer and click Propose Patch to draft a non-destructive remediation."
        />
      )}

      {!loading && !error && proposals.length > 0 && (
        <div className="grid grid-cols-1 lg:grid-cols-3 gap-5 items-start">
          <div className="border border-border bg-surface divide-y divide-border">
            {proposals.map((p) => (
              <button
                key={p.id}
                type="button"
                onClick={() => {
                  setSelected(p);
                  setActionError(null);
                }}
                className={`w-full text-left p-3.5 space-y-1.5 transition-colors ${
                  selected?.id === p.id
                    ? "bg-surface-subtle border-l-2 border-accent"
                    : "hover:bg-surface-subtle/60"
                }`}
              >
                <div className="flex items-center justify-between gap-2">
                  <span
                    className={`border px-1.5 py-0.5 font-mono text-[10px] uppercase ${
                      STATUS_STYLE[p.status] ?? STATUS_STYLE.pending
                    }`}
                  >
                    {p.status}
                  </span>
                  <span className="font-mono text-[10px] uppercase text-muted">
                    {p.confidence}
                  </span>
                </div>
                <div className="font-mono text-xs text-foreground break-all">{p.file_path}</div>
                <div className="text-[11px] text-muted line-clamp-2">{p.explanation}</div>
              </button>
            ))}
          </div>

          {selected && (
            <div className="lg:col-span-2 border border-border bg-surface p-5 space-y-5">
              <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border pb-3">
                <div>
                  <div className="font-mono text-sm text-foreground">{selected.file_path}</div>
                  <div className="text-[11px] font-mono text-muted mt-0.5">
                    Proposal {selected.id.slice(0, 8)} · Scan {selected.scan_id.slice(0, 8)}
                  </div>
                </div>
                <span
                  className={`border px-2.5 py-1 font-mono text-[11px] uppercase ${
                    STATUS_STYLE[selected.status] ?? STATUS_STYLE.pending
                  }`}
                >
                  {selected.status}
                </span>
              </div>

              {/* Human-in-the-Loop Action Bar */}
              <div className="border border-border bg-background p-3.5 space-y-3">
                <div className="flex flex-col sm:flex-row gap-2">
                  <input
                    type="text"
                    value={comment}
                    onChange={(e) => setComment(e.target.value)}
                    placeholder="Optional operator review note or rollback reason..."
                    className="flex-1 border border-border bg-surface px-3 py-1.5 text-xs text-foreground placeholder:text-muted/60 focus:outline-none focus:border-accent"
                  />
                  <div className="flex flex-wrap items-center gap-2">
                    {selected.status === "pending" && (
                      <>
                        <button
                          type="button"
                          disabled={acting}
                          onClick={() => void handleAction("approve", selected.id)}
                          className="inline-flex items-center gap-1.5 bg-primary text-primary-foreground disabled:opacity-40 px-3 py-1.5 text-xs font-medium hover:opacity-90"
                        >
                          {acting ? (
                            <Loader2 className="h-3.5 w-3.5 animate-spin" />
                          ) : (
                            <CheckCircle2 className="h-3.5 w-3.5" />
                          )}
                          <span>Approve &amp; Verify in Sandbox</span>
                        </button>
                        <button
                          type="button"
                          disabled={acting}
                          onClick={() => void handleAction("reject", selected.id)}
                          className="inline-flex items-center gap-1.5 border border-border-strong bg-surface hover:border-foreground disabled:opacity-40 px-3 py-1.5 text-xs font-mono text-foreground"
                        >
                          <XCircle className="h-3.5 w-3.5" />
                          <span>Reject</span>
                        </button>
                      </>
                    )}
                    {(selected.status === "verified" || selected.status === "applied") && (
                      <button
                        type="button"
                        disabled={acting}
                        onClick={() => void handleAction("rollback", selected.id)}
                        className="inline-flex items-center gap-1.5 border border-warn/60 bg-surface hover:border-warn disabled:opacity-40 px-3 py-1.5 text-xs font-mono text-warn"
                      >
                        {acting ? (
                          <Loader2 className="h-3.5 w-3.5 animate-spin" />
                        ) : (
                          <RotateCcw className="h-3.5 w-3.5" />
                        )}
                        <span>Roll Back to Backup</span>
                      </button>
                    )}
                  </div>
                </div>
                {actionError && (
                  <div className="border-l-2 border-critical border border-border bg-surface px-3 py-2 text-[11px] font-mono text-critical">
                    {actionError}
                  </div>
                )}
              </div>

              <div className="space-y-1 text-xs">
                <div className="font-mono text-[10px] uppercase tracking-wider text-muted">
                  Intended Fix
                </div>
                <p className="text-foreground/90 leading-relaxed">{selected.explanation}</p>
              </div>

              <div className="grid grid-cols-1 md:grid-cols-2 border border-border bg-background divide-y md:divide-y-0 md:divide-x divide-border text-xs">
                <div className="p-3 space-y-1">
                  <div className="font-mono text-[10px] uppercase tracking-wider text-muted">
                    Possible Side Effects
                  </div>
                  <p className="text-foreground/85">{selected.side_effects || "None noted."}</p>
                </div>
                <div className="p-3 space-y-1">
                  <div className="font-mono text-[10px] uppercase tracking-wider text-muted">
                    Limitations &amp; Scope
                  </div>
                  <p className="text-foreground/85">
                    {selected.limitations || "Verify tests manually."}
                  </p>
                </div>
              </div>

              <div className="space-y-1 text-xs">
                <div className="font-mono text-[10px] uppercase tracking-wider text-muted">
                  Unified Diff
                </div>
                <pre className="bg-background border border-border p-3 font-mono text-[11px] text-foreground overflow-x-auto whitespace-pre">
                  {selected.unified_diff}
                </pre>
              </div>

              <div className="grid grid-cols-1 md:grid-cols-2 gap-3 text-xs">
                <div className="space-y-1">
                  <div className="font-mono text-[10px] uppercase tracking-wider text-critical">
                    Original
                  </div>
                  <pre className="bg-background border border-border p-3 font-mono text-[11px] text-foreground/85 overflow-x-auto whitespace-pre">
                    {selected.original_code}
                  </pre>
                </div>
                <div className="space-y-1">
                  <div className="font-mono text-[10px] uppercase tracking-wider text-ok">
                    Proposed
                  </div>
                  <pre className="bg-background border border-border p-3 font-mono text-[11px] text-foreground/95 overflow-x-auto whitespace-pre">
                    {selected.proposed_code}
                  </pre>
                </div>
              </div>

              {selected.approvals.length > 0 && (
                <div className="space-y-2.5 border-t border-border pt-4">
                  <div className="font-mono text-[11px] uppercase tracking-wider text-muted">
                    Verification &amp; Rollback Trail
                  </div>
                  <div className="divide-y divide-border border border-border bg-background">
                    {selected.approvals.map((app) => (
                      <div key={app.id} className="p-3 text-[11px] space-y-1.5">
                        <div className="flex flex-wrap items-center justify-between gap-2 font-mono">
                          <span className="text-foreground uppercase">
                            {app.decision} · validation: {app.validation_status}
                          </span>
                          <span className="text-muted">
                            {app.reviewer} · {new Date(app.decided_at).toLocaleString()}
                          </span>
                        </div>
                        {(app.before_hash || app.after_hash) && (
                          <div className="font-mono text-[10px] text-muted">
                            before: {app.before_hash?.slice(0, 12) || "—"} &rarr; after:{" "}
                            {app.after_hash?.slice(0, 12) || "—"} · rollback:{" "}
                            {app.rollback_performed ? "yes" : "no"}
                          </div>
                        )}
                        {app.validation_output && (
                          <pre className="bg-surface border border-border p-2.5 font-mono text-[10px] text-foreground/85 whitespace-pre-wrap">
                            {app.validation_output}
                          </pre>
                        )}
                      </div>
                    ))}
                  </div>
                </div>
              )}
            </div>
          )}
        </div>
      )}
    </div>
  );
}

export default function PatchesPage() {
  return (
    <Suspense fallback={<LoadingState label="Loading patch review..." />}>
      <PatchesContent />
    </Suspense>
  );
}
