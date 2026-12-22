// Typed client for the APKScope FastAPI backend.

export type Severity = "critical" | "high" | "medium" | "low" | "info";
export type ScanStatus = "queued" | "analyzing" | "decompiling" | "extracting" | "done" | "failed";
export type AuthStyle = "bearer" | "api_key" | "basic" | "none";

export interface ScanSummary {
  id: number;
  filename: string;
  sha256: string;
  size: number;
  format: "apk" | "aab";
  status: ScanStatus;
  package: string | null;
  created_at: string;
  finished_at: string | null;
  error: string | null;
  version_name: string | null;
  app_label: string | null;
  severity_counts: Partial<Record<Severity, number>>;
  risk_score: number | null;
  endpoint_count: number;
}

export interface StaticIssue { id: string; severity: Severity; title: string; detail: string; location: string | null }
export interface Component {
  type: string; name: string; exported: boolean; exported_reason: string;
  permission: string | null; read_permission: string | null; authorities: string[];
}
export interface Manifest {
  package: string; version_name: string | null; version_code: string | null; app_label: string | null;
  min_sdk: number | null; target_sdk: number | null; debuggable: boolean; allow_backup: boolean;
  cleartext_traffic_effective: boolean; cleartext_reason: string;
  network_security_config: { source: string | null; parse_error: string | null; domain_configs: unknown[] } | null;
  permissions: { name: string; protection_level: string | null }[];
  components: Component[];
  deep_links: { component: string; url: string; auto_verify: boolean }[];
  issues: StaticIssue[];
}
export interface Decompile {
  ok: boolean; java_files: number; jadx_errors: number; duration_seconds: number; jadx_version: string | null;
  message: string | null; js_bundles: { path: string; size: number; hermes: boolean }[];
}
export interface ScanProgress {
  stage: string; done: number; total: number; current: string | null; updated_at: string | null;
}
export interface ScanDetail extends ScanSummary {
  progress: ScanProgress | null;
  manifest: Manifest | null;
  decompile: Decompile | null;
  extraction_stats: Record<string, unknown> | null;
}

export interface SourceLocation { file: string; line: number; snippet: string | null }
export interface Endpoint {
  id: number; scheme: string; host: string; path: string; method: string; query_params: string[];
  auth_style: AuthStyle; auth_evidence: string | null; sources: string[]; likely_api: boolean;
  base_url_inferred: boolean; base_url_candidates: string[]; app_route: boolean; app_owned: boolean; occurrences: SourceLocation[];
  category: "api" | "asset" | "route" | "own_repo" | "docs" | "other"; confidence: Confidence;
}
export type Confidence = "high" | "medium" | "low";
export interface Secret {
  rule: string; title: string; severity: Severity; redacted: string; fingerprint: string; entropy: number;
  location: SourceLocation; confidence: Confidence;
}
export type Triage = "open" | "confirmed" | "accepted" | "false_positive" | "fixed";
export const TRIAGE_LABELS: Record<Triage, string> = {
  open: "Open", confirmed: "Confirmed", accepted: "Risk accepted", false_positive: "False positive", fixed: "Fixed",
};
export interface Comparison {
  base_id: number; head_id: number; base_version: string | null; head_version: string | null;
  endpoints_added: string[]; endpoints_removed: string[]; hosts_added: string[]; hosts_removed: string[];
  findings_new: Finding[]; findings_resolved: Finding[]; secrets_added: Secret[]; secrets_removed: Secret[];
  permissions_added: string[]; permissions_removed: string[];
}
export interface Host {
  id: number; host: string; schemes: string[]; endpoint_count: number; non_production: boolean; third_party: boolean; app_owned: boolean;
  confirmed: boolean; confirmed_at: string | null; verification: string | null;
}
export interface Finding {
  id: number; source: "static" | "active"; rule_id: string; severity: Severity; title: string; description: string;
  owasp: string | null; owasp_name: string | null; location: string | null; endpoint: string | null;
  evidence: Record<string, unknown>; recommendation: string | null; check_run_id: number | null;
  key: string; triage: Triage; triage_note: string | null;
}
export interface CheckRun {
  id: number; scan_id: number; status: "queued" | "running" | "done" | "failed"; hosts: string[]; checks: string[];
  requests_sent: number; findings: number; log: string[]; error: string | null; created_at: string; finished_at: string | null;
}
export interface CheckRunRequest {
  host_ids: number[]; checks: string[]; auth_header?: string | null; max_requests: number; delay_ms: number; burst_size: number;
}

export const CHECKS: { id: string; label: string; owasp: string }[] = [
  { id: "transport", label: "HTTP vs HTTPS, HSTS", owasp: "API8" },
  { id: "missing_auth", label: "Missing authentication", owasp: "API2" },
  { id: "bola", label: "Object-level authorization (ID swap)", owasp: "API1" },
  { id: "cors", label: "CORS misconfiguration", owasp: "API8" },
  { id: "verbose_errors", label: "Verbose errors", owasp: "API8" },
  { id: "rate_limit", label: "Rate limiting", owasp: "API4" },
];

export class ApiError extends Error {
  constructor(message: string, public status = 0, public body: unknown = null) {
    super(message);
  }
}

export interface Challenge {
  host: string; token: string; dns_names: string[]; dns_value: string; file_url: string; file_content: string; exempt?: boolean;
}

async function req<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(path, init);
  if (!res.ok) {
    let detail = `${res.status} ${res.statusText}`;
    let parsed: unknown = null;
    try {
      const body = await res.json();
      parsed = body?.detail ?? null;
      if (body?.detail) detail = typeof body.detail === "string" ? body.detail : body.detail.message ?? JSON.stringify(body.detail);
    } catch {
      /* not JSON */
    }
    throw new ApiError(detail, res.status, parsed);
  }
  return res.status === 204 ? (undefined as T) : res.json();
}

const json = (body: unknown): RequestInit => ({
  method: "POST",
  headers: { "Content-Type": "application/json" },
  body: JSON.stringify(body),
});

export const api = {
  health: () => req<{ version: string; jadx: { path: string | null; version: string | null } }>("/api/health"),
  scans: () => req<ScanSummary[]>("/api/scans"),
  scan: (id: number) => req<ScanDetail>(`/api/scans/${id}`),
  upload: (file: File, decompile: boolean) => {
    const form = new FormData();
    form.append("file", file);
    return req<ScanSummary>(`/api/scans?decompile=${decompile}`, { method: "POST", body: form });
  },
  rerun: (id: number) => req<ScanSummary>(`/api/scans/${id}/rerun`, { method: "POST" }),
  remove: (id: number) => req<void>(`/api/scans/${id}`, { method: "DELETE" }),
  endpoints: (id: number) => req<Endpoint[]>(`/api/scans/${id}/endpoints`),
  hosts: (id: number) => req<Host[]>(`/api/scans/${id}/hosts`),
  verification: (id: number, hostId: number) => req<Challenge>(`/api/scans/${id}/hosts/${hostId}/verification`),
  confirmHost: (id: number, hostId: number, confirmed: boolean) =>
    req<Host>(`/api/scans/${id}/hosts/${hostId}/confirm`, json({ confirmed, authorised: confirmed })),
  runChecks: (id: number, body: CheckRunRequest) => req<CheckRun>(`/api/scans/${id}/checks`, json(body)),
  runs: (id: number) => req<CheckRun[]>(`/api/scans/${id}/checks`),
  findings: (id: number) => req<Finding[]>(`/api/scans/${id}/findings`),
  secrets: (id: number) => req<Secret[]>(`/api/scans/${id}/secrets`),
  triage: (id: number, key: string, status: Triage, note: string | null) =>
    req<Finding>(`/api/scans/${id}/findings/${key}/triage`, { ...json({ status, note }), method: "PUT" }),
  compare: (head: number, base: number) => req<Comparison>(`/api/scans/${head}/compare/${base}`),
  reportUrl: (id: number, fmt: "json" | "pdf") => `/api/scans/${id}/report.${fmt}`,
};

export const isBusy = (s: ScanStatus) => s !== "done" && s !== "failed";
