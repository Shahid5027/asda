"use client";

import React from "react";
import { AlertTriangle, Inbox, Loader2 } from "lucide-react";

export function LoadingState({ label = "Loading data from backend..." }: { label?: string }) {
  return (
    <div className="flex items-center gap-3 border border-border bg-surface-subtle px-4 py-5 text-xs font-mono text-muted">
      <Loader2 className="h-3.5 w-3.5 animate-spin text-accent shrink-0" />
      <span className="uppercase tracking-wider">{label}</span>
    </div>
  );
}

export function ErrorState({
  title = "Backend communication error",
  message,
  onRetry,
}: {
  title?: string;
  message: string;
  onRetry?: () => void;
}) {
  return (
    <div className="border-l-2 border-critical border border-border bg-surface px-4 py-4">
      <div className="flex items-start gap-3">
        <AlertTriangle className="h-4 w-4 text-critical mt-0.5 shrink-0" />
        <div className="flex-1 space-y-1.5">
          <p className="text-xs font-medium uppercase tracking-wider text-foreground font-mono">
            {title}
          </p>
          <p className="text-xs text-muted font-mono break-all">{message}</p>
          {onRetry && (
            <button
              type="button"
              onClick={onRetry}
              className="mt-2 inline-flex items-center border border-border-strong bg-surface-subtle px-3 py-1 text-[11px] font-mono uppercase tracking-wider text-foreground hover:border-foreground"
            >
              Retry
            </button>
          )}
        </div>
      </div>
    </div>
  );
}

export function EmptyState({
  title,
  description,
  action,
}: {
  title: string;
  description: string;
  action?: React.ReactNode;
}) {
  return (
    <div className="border border-dashed border-border bg-surface-subtle/50 px-6 py-10 text-center">
      <Inbox className="h-5 w-5 text-muted mx-auto mb-3" />
      <h3 className="text-sm font-medium text-foreground">{title}</h3>
      <p className="mt-1 text-xs text-muted max-w-md mx-auto leading-relaxed">{description}</p>
      {action && <div className="mt-4">{action}</div>}
    </div>
  );
}
