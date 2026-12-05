"use client";

import React, { useCallback, useEffect, useState } from "react";
import Link from "next/link";
import { Download, Plus, Trash2 } from "lucide-react";
import { apiClient, ProjectSummary } from "@/lib/api";
import { EmptyState, ErrorState, LoadingState } from "@/components/StatusStates";

export default function ProjectsPage() {
  const [projects, setProjects] = useState<ProjectSummary[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [deletingId, setDeletingId] = useState<string | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      setProjects(await apiClient.listProjects());
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : "Failed to load projects");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  const handleDelete = async (id: string) => {
    setDeletingId(id);
    try {
      await apiClient.deleteProject(id);
      setProjects((prev) => prev.filter((p) => p.id !== id));
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : "Failed to delete project");
    } finally {
      setDeletingId(null);
    }
  };

  return (
    <div className="space-y-6 reveal-in">
      <header className="flex flex-col sm:flex-row sm:items-end justify-between gap-4 pb-5 border-b border-border">
        <div className="space-y-1.5">
          <p className="font-mono text-[11px] uppercase tracking-[0.14em] text-muted">
            02 // Asset Registry
          </p>
          <h1 className="text-2xl lg:text-3xl font-semibold tracking-tight text-foreground">
            Projects &amp; Workspaces
          </h1>
          <p className="text-xs text-muted">
            Isolated ZIP extractions and registered live web targets stored in the audit controller.
          </p>
        </div>
        <Link
          href="/scans/new"
          className="inline-flex items-center gap-1.5 bg-primary text-primary-foreground px-3.5 py-2 text-xs font-medium hover:opacity-90 self-start sm:self-auto"
        >
          <Plus className="h-3.5 w-3.5" />
          <span>New Audit</span>
        </Link>
      </header>

      {loading && <LoadingState label="Loading registered projects..." />}
      {!loading && error && <ErrorState message={error} onRetry={() => void load()} />}
      {!loading && !error && projects.length === 0 && (
        <EmptyState
          title="No projects registered"
          description="Upload a .zip archive or target URL in New Audit to create an isolated project workspace."
          action={
            <Link
              href="/scans/new"
              className="inline-flex items-center border border-border-strong bg-surface px-3.5 py-2 text-xs text-foreground hover:border-foreground"
            >
              Register Target
            </Link>
          }
        />
      )}

      {!loading && !error && projects.length > 0 && (
        <div className="border border-border overflow-x-auto bg-surface">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-border bg-surface-subtle text-muted uppercase font-mono text-[11px] tracking-wider">
              <tr>
                <th className="px-4 py-3 font-medium">Project</th>
                <th className="px-4 py-3 font-medium">Kind</th>
                <th className="px-4 py-3 font-medium">Detected Stack</th>
                <th className="px-4 py-3 font-medium">Origin</th>
                <th className="px-4 py-3 font-medium">Created</th>
                <th className="px-4 py-3 font-medium text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-border">
              {projects.map((p) => {
                const tags = [
                  ...(p.detected_stack?.languages ?? []),
                  ...(p.detected_stack?.frameworks ?? []),
                  ...(p.detected_stack?.web_technologies ?? []),
                ];
                return (
                  <tr key={p.id} className="hover:bg-surface-subtle transition-colors">
                    <td className="px-4 py-3 font-medium text-foreground">{p.name}</td>
                    <td className="px-4 py-3 font-mono uppercase text-[11px] text-muted">
                      {p.source_type}
                    </td>
                    <td className="px-4 py-3">
                      {tags.length === 0 ? (
                        <span className="font-mono text-muted">Unknown</span>
                      ) : (
                        <div className="flex flex-wrap gap-1.5">
                          {tags.slice(0, 6).map((tag) => (
                            <span
                              key={tag}
                              className="border border-border bg-background px-1.5 py-0.5 font-mono text-[10px] text-muted"
                            >
                              {tag}
                            </span>
                          ))}
                        </div>
                      )}
                    </td>
                    <td className="px-4 py-3 font-mono text-muted break-all">
                      {p.archive_filename || p.target_url || "—"}
                    </td>
                    <td className="px-4 py-3 font-mono text-muted whitespace-nowrap">
                      {new Date(p.created_at).toLocaleString()}
                    </td>
                    <td className="px-4 py-3 text-right space-x-4 whitespace-nowrap">
                      {p.source_type === "zip" && (
                        <a
                          href={apiClient.getProjectExportZipUrl(p.id)}
                          className="inline-flex items-center gap-1 font-mono text-[11px] text-ok hover:underline"
                        >
                          <Download className="h-3.5 w-3.5" />
                          <span>Export ZIP</span>
                        </a>
                      )}
                      <button
                        type="button"
                        disabled={deletingId === p.id}
                        onClick={() => void handleDelete(p.id)}
                        className="inline-flex items-center gap-1 font-mono text-[11px] text-critical hover:underline disabled:opacity-50"
                      >
                        <Trash2 className="h-3.5 w-3.5" />
                        <span>{deletingId === p.id ? "Deleting" : "Delete"}</span>
                      </button>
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
