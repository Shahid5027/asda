"use client";

import React, { useEffect, useState } from "react";
import Link from "next/link";
import { usePathname } from "next/navigation";
import {
  FileCheck2,
  FolderGit2,
  GitPullRequestDraft,
  History,
  LayoutDashboard,
  Menu,
  Plus,
  Settings,
  Shield,
  ShieldAlert,
  X,
} from "lucide-react";
import { apiClient, HealthStatus } from "@/lib/api";

const NAV_ITEMS = [
  { href: "/", index: "01", label: "Overview", icon: LayoutDashboard },
  { href: "/projects", index: "02", label: "Projects", icon: FolderGit2 },
  { href: "/scans/new", index: "03", label: "New Audit", icon: Plus },
  { href: "/findings", index: "04", label: "Findings", icon: ShieldAlert },
  { href: "/patches", index: "05", label: "Patch Review", icon: GitPullRequestDraft },
  { href: "/history", index: "06", label: "Scan History", icon: History },
  { href: "/reports", index: "07", label: "Reports & Export", icon: FileCheck2 },
  { href: "/settings", index: "08", label: "Settings", icon: Settings },
];

export function AppShell({ children }: { children: React.ReactNode }) {
  const pathname = usePathname();
  const [mobileOpen, setMobileOpen] = useState(false);
  const [health, setHealth] = useState<HealthStatus | null>(null);
  const [healthError, setHealthError] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    apiClient
      .getHealth()
      .then((res) => {
        if (active) {
          setHealth(res);
          setHealthError(null);
        }
      })
      .catch((err: unknown) => {
        if (active) {
          setHealth(null);
          setHealthError(err instanceof Error ? err.message : "Backend unreachable");
        }
      });
    return () => {
      active = false;
    };
  }, [pathname]);

  const navContent = (
    <nav className="flex-1 py-4 divide-y divide-border/50 border-b border-border/50" aria-label="Primary Navigation">
      {NAV_ITEMS.map((item) => {
        const Icon = item.icon;
        const active =
          item.href === "/" ? pathname === "/" : pathname.startsWith(item.href);
        return (
          <Link
            key={item.href}
            href={item.href}
            onClick={() => setMobileOpen(false)}
            className={`relative flex items-center justify-between px-4 py-2.5 text-[13px] transition-colors ${
              active
                ? "bg-surface text-foreground font-medium"
                : "text-muted hover:text-foreground hover:bg-surface-subtle"
            }`}
          >
            {active && (
              <span
                aria-hidden="true"
                className="absolute inset-y-0 left-0 w-[2px] bg-accent"
              />
            )}
            <span className="flex items-center gap-2.5">
              <Icon className={`h-3.5 w-3.5 shrink-0 ${active ? "text-accent" : "text-muted"}`} />
              <span>{item.label}</span>
            </span>
            <span className="font-mono text-[10px] text-muted/70">{item.index}</span>
          </Link>
        );
      })}
    </nav>
  );

  return (
    <div className="min-h-screen flex bg-background text-foreground selection:bg-accent/25 selection:text-foreground">
      {/* Desktop Rail */}
      <aside className="hidden lg:flex lg:flex-col lg:w-60 border-r border-border bg-surface-subtle shrink-0">
        <div className="h-12 px-4 flex items-center justify-between border-b border-border">
          <Link href="/" className="flex items-center gap-2.5 group">
            <Shield className="h-4 w-4 text-accent shrink-0" />
            <span className="text-sm font-semibold tracking-tight text-foreground">
              CyberShield
            </span>
          </Link>
          <span className="font-mono text-[10px] uppercase tracking-widest text-muted">
            v{health?.version || "0.1"}
          </span>
        </div>

        {navContent}

        <div className="p-4 text-[11px] space-y-1.5 font-mono">
          <div className="flex items-center justify-between">
            <span className="text-muted uppercase tracking-wider">Controller</span>
            {health ? (
              <span className="inline-flex items-center gap-1.5 text-ok uppercase">
                <span className="h-1.5 w-1.5 bg-ok" />
                Online
              </span>
            ) : (
              <span className="inline-flex items-center gap-1.5 text-accent uppercase">
                <span className="h-1.5 w-1.5 bg-accent" />
                {healthError ? "Offline" : "Sync"}
              </span>
            )}
          </div>
          {health ? (
            <p className="text-muted truncate">
              DB: {health.database} · {health.environment}
            </p>
          ) : (
            <p className="text-muted truncate">{healthError || "Connecting to API..."}</p>
          )}
        </div>
      </aside>

      {/* Mobile Drawer */}
      {mobileOpen && (
        <div className="fixed inset-0 z-50 lg:hidden flex">
          <div
            className="fixed inset-0 bg-background/80 backdrop-blur-xs"
            onClick={() => setMobileOpen(false)}
          />
          <aside className="relative w-64 max-w-full bg-surface-subtle border-r border-border flex flex-col z-10">
            <div className="h-12 px-4 flex items-center justify-between border-b border-border">
              <div className="flex items-center gap-2">
                <Shield className="h-4 w-4 text-accent" />
                <span className="text-sm font-semibold">CyberShield</span>
              </div>
              <button
                type="button"
                aria-label="Close navigation"
                onClick={() => setMobileOpen(false)}
                className="p-1 text-muted hover:text-foreground"
              >
                <X className="h-4 w-4" />
              </button>
            </div>
            {navContent}
          </aside>
        </div>
      )}

      {/* Main Column */}
      <div className="flex-1 flex flex-col min-w-0">
        <header className="h-12 border-b border-border bg-background/90 backdrop-blur-xs sticky top-0 z-30 px-4 lg:px-8 flex items-center justify-between gap-4">
          <div className="flex items-center gap-3 min-w-0">
            <button
              type="button"
              aria-label="Open navigation"
              onClick={() => setMobileOpen(true)}
              className="lg:hidden p-1.5 border border-border text-muted hover:text-foreground hover:border-border-strong"
            >
              <Menu className="h-4 w-4" />
            </button>
            <div className="flex items-center gap-2 text-[11px] font-mono text-muted truncate">
              <span
                aria-hidden="true"
                className={`h-1.5 w-1.5 shrink-0 ${health ? "bg-ok" : "bg-accent"}`}
              />
              <span className="truncate uppercase tracking-wider">
                {health
                  ? `API ${health.status} // DB ${health.database}`
                  : healthError
                    ? `API unreachable: ${healthError}`
                    : "Establishing controller session..."}
              </span>
            </div>
          </div>

          <Link
            href="/scans/new"
            className="inline-flex items-center gap-1.5 bg-primary text-primary-foreground px-3 py-1.5 text-xs font-medium hover:opacity-90 transition-opacity shrink-0"
          >
            <Plus className="h-3.5 w-3.5" />
            <span>New Audit</span>
          </Link>
        </header>

        <main className="flex-1 px-4 py-6 lg:px-8 lg:py-8 max-w-7xl w-full mx-auto">
          {children}
        </main>
      </div>
    </div>
  );
}
