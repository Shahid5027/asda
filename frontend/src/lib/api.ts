export interface HealthStatus {
  status: string;
  service: string;
  version: string;
  environment: string;
  database: string;
  timestamp: string;
}

export interface SystemStatus {
  app_name: string;
  version: string;
  environment: string;
  ai_configured: boolean;
  ai_model: string;
  docker_execution_enabled: boolean;
  controlled_lab_mode: boolean;
  max_upload_bytes: number;
  strix_enabled: boolean;
}

export interface DetectedStack {
  languages?: string[];
  frameworks?: string[];
  package_managers?: string[];
  dependency_manifests?: string[];
  build_systems?: string[];
  config_files?: string[];
  iac_files?: string[];
  web_technologies?: string[];
  total_files_scanned?: number;
}

export interface ProjectSummary {
  id: string;
  name: string;
  source_type: string;
  target_url: string | null;
  archive_filename: string | null;
  archive_sha256: string | null;
  detected_stack: DetectedStack;
  domain_verified: boolean;
  created_at: string;
  updated_at: string;
}

export interface ProjectUploadResponse {
  project: ProjectSummary;
  extracted_files: number;
  total_extracted_bytes: number;
  sample_paths: string[];
}

export interface ProjectUrlCreateResponse {
  project: ProjectSummary;
  verification_token: string;
  instructions: Record<string, Record<string, string>>;
}

export interface DomainVerifyResponse {
  verified: boolean;
  method: string;
  reason: string;
  project: ProjectSummary;
}

export interface ScanJobSummary {
  id: string;
  scanner_name: string;
  status: string;
  progress_pct: number;
  container_id: string | null;
  exit_code: number | null;
  error_message: string | null;
  started_at: string | null;
  finished_at: string | null;
}

export interface ScanCoverageSummary {
  id: string;
  scanner_name: string;
  status: string;
  detail: string;
  meta_finding_ids: string[];
  recorded_at: string;
}

export interface ScanDetailResponse {
  scan: ScanSummary;
  project?: ProjectSummary | null;
  jobs: ScanJobSummary[];
  coverages: ScanCoverageSummary[];
}

export interface FindingSummary {
  id: string;
  scan_id: string;
  fingerprint: string;
  scanner_source: string;
  rule_id: string;
  title: string;
  description: string;
  severity: string;
  confidence: string;
  category: string;
  cwe: string | null;
  owasp: string | null;
  file_path: string;
  line_number: number | null;
  evidence: string;
  remediation_guidance: string;
  references: string[];
  validation_status: string;
  source_to_sink_trace?: string | null;
  suppression_reason?: string | null;
  ai_explanation: AiExplanationData | null;
  is_meta: boolean;
  is_suppressed: boolean;
  detected_at: string;
}

export interface AiExplanationData {
  source: string;
  disclaimer: string;
  model: string;
  generated_at: string;
  simple_explanation: string;
  potential_impact: string;
  why_detected: string;
  evidence_explanation: string;
  remediation_steps: string[];
  limitations_and_uncertainty: string;
}

export interface ScanSummary {
  id: string;
  project_id: string;
  status: string;
  scan_mode: string;
  target_url: string | null;
  total_findings: number;
  critical_count: number;
  high_count: number;
  medium_count: number;
  low_count: number;
  info_count: number;
  error_message: string | null;
  started_at: string | null;
  completed_at: string | null;
  created_at: string;
}

export interface PatchApprovalSummary {
  id: string;
  proposal_id: string;
  decision: string;
  reviewer: string;
  comment: string;
  before_hash: string | null;
  after_hash: string | null;
  validation_status: string;
  validation_output: string;
  rollback_performed: boolean;
  decided_at: string;
  applied_at: string | null;
}

export interface PatchProposalSummary {
  id: string;
  scan_id: string;
  finding_id: string;
  file_path: string;
  original_code: string;
  proposed_code: string;
  unified_diff: string;
  explanation: string;
  side_effects: string;
  confidence: string;
  limitations: string;
  status: string;
  created_at: string;
  updated_at: string;
  approvals: PatchApprovalSummary[];
}

export interface StrixSafetyGate {
  control: string;
  satisfied: boolean;
  detail: string;
}

export interface StrixStatusResponse {
  enabled: boolean;
  safe_to_enable: boolean;
  summary: string;
  gates: StrixSafetyGate[];
}

const API_BASE =
  process.env.NEXT_PUBLIC_API_BASE_URL?.replace(/\/+$/, "") || "http://127.0.0.1:8000";

export function getApiBaseUrl(): string {
  return API_BASE;
}

export class ApiError extends Error {
  status: number;
  constructor(message: string, status: number) {
    super(message);
    this.name = "ApiError";
    this.status = status;
  }
}

async function requestJson<T>(path: string, init?: RequestInit): Promise<T> {
  const response = await fetch(`${API_BASE}/api/v1${path}`, {
    ...init,
    cache: "no-store",
    headers: {
      Accept: "application/json",
      ...(init?.headers ?? {}),
    },
  });

  if (!response.ok) {
    let detail = `Request failed (${response.status})`;
    try {
      const data = await response.json();
      if (typeof data?.message === "string") {
        detail = data.message;
      }
    } catch {
      // keep HTTP status fallback
    }
    throw new ApiError(detail, response.status);
  }

  return (await response.json()) as T;
}

export const apiClient = {
  getHealth: () => requestJson<HealthStatus>("/health"),
  getSystemStatus: () => requestJson<SystemStatus>("/system/status"),
  getStrixStatus: () => requestJson<StrixStatusResponse>("/system/strix-status"),
  listProjects: () => requestJson<ProjectSummary[]>("/projects"),
  getProject: (projectId: string) => requestJson<ProjectSummary>(`/projects/${projectId}`),
  registerUrlProject: (payload: {
    url: string;
    name?: string;
    authorization_confirmed: boolean;
  }) =>
    requestJson<ProjectUrlCreateResponse>("/projects/url", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    }),
  verifyProjectDomain: (projectId: string, method: "meta" | "file" | "dns") =>
    requestJson<DomainVerifyResponse>(`/projects/${projectId}/verify-domain`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ method }),
    }),
  deleteProject: (projectId: string) =>
    requestJson<{ status: string; project_id: string }>(`/projects/${projectId}`, {
      method: "DELETE",
    }),
  uploadProjectZip: (
    file: File,
    name?: string,
    onProgress?: (pct: number) => void
  ): Promise<ProjectUploadResponse> =>
    new Promise((resolve, reject) => {
      const xhr = new XMLHttpRequest();
      xhr.open("POST", `${API_BASE}/api/v1/projects/upload`);
      xhr.upload.onprogress = (ev) => {
        if (ev.lengthComputable && onProgress) {
          onProgress(Math.round((ev.loaded / ev.total) * 100));
        }
      };
      xhr.onload = () => {
        try {
          const parsed = JSON.parse(xhr.responseText || "{}");
          if (xhr.status >= 200 && xhr.status < 300) {
            resolve(parsed as ProjectUploadResponse);
          } else {
            reject(
              new ApiError(
                typeof parsed?.message === "string"
                  ? parsed.message
                  : `Upload failed (${xhr.status})`,
                xhr.status
              )
            );
          }
        } catch {
          reject(new ApiError(`Upload failed (${xhr.status})`, xhr.status));
        }
      };
      xhr.onerror = () => reject(new ApiError("Network error during upload", 0));
      const form = new FormData();
      form.append("file", file);
      if (name && name.trim()) {
        form.append("name", name.trim());
      }
      xhr.send(form);
    }),
  listScans: () => requestJson<ScanSummary[]>("/scans"),
  createScan: (payload: {
    project_id: string;
    scanners?: string[];
    scan_mode?: string;
    authorization_confirmed?: boolean;
  }) =>
    requestJson<ScanDetailResponse>("/scans", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    }),
  getScan: (scanId: string) => requestJson<ScanDetailResponse>(`/scans/${scanId}`),
  getScanFindings: (
    scanId: string,
    opts?: {
      includeMeta?: boolean;
      includeSuppressed?: boolean;
      severity?: string;
      category?: string;
      scannerSource?: string;
      search?: string;
      sortBy?: string;
      sortDir?: string;
    }
  ) => {
    const params = new URLSearchParams();
    params.set("include_meta", opts?.includeMeta ? "true" : "false");
    params.set("include_suppressed", opts?.includeSuppressed ? "true" : "false");
    if (opts?.severity) params.set("severity", opts.severity);
    if (opts?.category) params.set("category", opts.category);
    if (opts?.scannerSource) params.set("scanner_source", opts.scannerSource);
    if (opts?.search) params.set("search", opts.search);
    if (opts?.sortBy) params.set("sort_by", opts.sortBy);
    if (opts?.sortDir) params.set("sort_dir", opts.sortDir);
    return requestJson<FindingSummary[]>(`/scans/${scanId}/findings?${params.toString()}`);
  },
  getJsonReportUrl: (scanId: string) => `${API_BASE}/api/v1/scans/${scanId}/report.json`,
  getPdfReportUrl: (scanId: string) => `${API_BASE}/api/v1/scans/${scanId}/report.pdf`,
  getProjectExportZipUrl: (projectId: string) => `${API_BASE}/api/v1/projects/${projectId}/export.zip`,
  getProjectRemediationSummaryUrl: (projectId: string) =>
    `${API_BASE}/api/v1/projects/${projectId}/remediation-summary`,
  cancelScan: (scanId: string) =>
    requestJson<{ status: string; scan_id: string }>(`/scans/${scanId}/cancel`, {
      method: "POST",
    }),
  explainFinding: (findingId: string) =>
    requestJson<FindingSummary>(`/findings/${findingId}/explain`, {
      method: "POST",
    }),
  updateFindingAuditState: (
    findingId: string,
    body: {
      validation_status?: string;
      confidence?: string;
      is_suppressed?: boolean;
      suppression_reason?: string;
    }
  ) =>
    requestJson<FindingSummary>(`/findings/${findingId}/audit-state`, {
      method: "PATCH",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    }),
  traceFinding: (findingId: string) =>
    requestJson<FindingSummary>(`/findings/${findingId}/trace`, {
      method: "POST",
    }),
  proposeFindingPatch: (findingId: string) =>
    requestJson<PatchProposalSummary>(`/findings/${findingId}/propose-patch`, {
      method: "POST",
    }),
  listPatches: (opts?: { scanId?: string; status?: string }) => {
    const params = new URLSearchParams();
    if (opts?.scanId) params.set("scan_id", opts.scanId);
    if (opts?.status) params.set("status", opts.status);
    const qs = params.toString();
    return requestJson<PatchProposalSummary[]>(`/patches${qs ? `?${qs}` : ""}`);
  },
  getPatch: (proposalId: string) => requestJson<PatchProposalSummary>(`/patches/${proposalId}`),
  approvePatch: (proposalId: string, body?: { reviewer?: string; comment?: string }) =>
    requestJson<PatchProposalSummary>(`/patches/${proposalId}/approve`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body ?? {}),
    }),
  rejectPatch: (proposalId: string, body?: { reviewer?: string; comment?: string }) =>
    requestJson<PatchProposalSummary>(`/patches/${proposalId}/reject`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body ?? {}),
    }),
  rollbackPatch: (proposalId: string, body?: { reviewer?: string; comment?: string }) =>
    requestJson<PatchProposalSummary>(`/patches/${proposalId}/rollback`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body ?? {}),
    }),
};
