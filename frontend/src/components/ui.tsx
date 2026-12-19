import type { ReactNode } from "react";
import type { ScanProgress, ScanStatus, Severity } from "../api";

export const SEVERITIES: Severity[] = ["critical", "high", "medium", "low", "info"];

export function SeverityBadge({ severity }: { severity: Severity }) {
  return <span className={`badge sev-${severity}`}>{severity}</span>;
}

export function StatusPill({ status }: { status: ScanStatus | string }) {
  const busy = !["done", "failed"].includes(status);
  return (
    <span className={`pill status-${status}`}>
      {busy && <span className="spinner" aria-hidden />}
      {status}
    </span>
  );
}

const STAGE_LABELS: Record<string, string> = {
  queued: "Waiting to start",
  analyzing: "Reading the manifest",
  decompiling: "Decompiling with jadx (this step has no file count)",
  extracting: "Extracting APIs and secrets",
  listing: "Listing files",
  constants: "Reading constants",
  scanning: "Scanning files for APIs and secrets",
  inventory: "Building the endpoint inventory",
};

export function ProgressBar({ status, progress }: { status: ScanStatus; progress: ScanProgress | null }) {
  const stage = progress?.stage ?? status;
  const total = progress?.total ?? 0;
  const done = progress?.done ?? 0;
  const pct = total > 0 ? Math.min(100, Math.floor((100 * done) / total)) : null;
  return (
    <div className="progress card" role="status" aria-live="polite">
      <div className="progress-label">
        <span>{STAGE_LABELS[stage] ?? stage}</span>
        {pct !== null && (
          <span className="mono small">
            {done.toLocaleString()} / {total.toLocaleString()} files ({pct}%)
          </span>
        )}
      </div>
      <div className={`progress-track${pct === null ? " indeterminate" : ""}`}>
        <div className="progress-fill" style={pct === null ? undefined : { width: `${pct}%` }} />
      </div>
      {progress?.current && <div className="muted small mono progress-current">{progress.current}</div>}
    </div>
  );
}

export function Empty({ children }: { children: ReactNode }) {
  return <div className="empty">{children}</div>;
}

export function ErrorBox({ error }: { error: unknown }) {
  if (!error) return null;
  return <div className="error">{error instanceof Error ? error.message : String(error)}</div>;
}

export function Stat({ label, value }: { label: string; value: ReactNode }) {
  return (
    <div className="stat">
      <div className="stat-value">{value}</div>
      <div className="stat-label">{label}</div>
    </div>
  );
}

export const fmtBytes = (n: number) =>
  n > 1024 * 1024 ? `${(n / 1024 / 1024).toFixed(1)} MB` : `${Math.max(1, Math.round(n / 1024))} KB`;

export const fmtDate = (s: string | null) => (s ? new Date(s.endsWith("Z") || s.includes("+") ? s : s + "Z").toLocaleString() : "");
