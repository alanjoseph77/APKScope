import { useEffect, useState, type ReactNode } from "react";
import type { Confidence, ScanProgress, ScanStatus, Severity } from "../api";

export const SEVERITIES: Severity[] = ["critical", "high", "medium", "low", "info"];

export function SeverityBadge({ severity }: { severity: Severity }) {
  return <span className={`badge sev-${severity}`}>{severity}</span>;
}

export function StatusPill({ status }: { status: ScanStatus | string }) {
  const busy = !["done", "failed"].includes(status);
  return (
    <span className={`pill status-${status}`}>
      {busy && <span className="spinner" aria-hidden />}
      {busy ? "scanning" : status}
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

const STEPS: [string, string][] = [["queued", "Queued"], ["analyzing", "Manifest"], ["decompiling", "Decompile"], ["extracting", "APIs & secrets"], ["inventory", "Inventory"]];
const stepOf = (stage: string) => (["listing", "constants", "scanning", "extracting"].includes(stage) ? "extracting" : stage);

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
      <div className="steps">
        {STEPS.map(([id, label], i) => {
          const now = STEPS.findIndex(([s]) => s === stepOf(stage));
          return <span key={id} className={i < now ? "done" : i === now ? "now" : ""}>{i < now ? "✓ " : ""}{label}</span>;
        })}
      </div>
    </div>
  );
}

export function Empty({ children, icon }: { children: ReactNode; icon?: string }) {
  return <div className="empty">{icon && <span className="icon" aria-hidden>{icon}</span>}{children}</div>;
}

const SEV_COLORS: Record<Severity, string> = {
  critical: "var(--critical)", high: "var(--high)", medium: "var(--medium)", low: "var(--low)", info: "var(--info)",
};

export function riskLevel(score: number | null): { label: string; color: string } {
  if (score === null) return { label: "Not scored", color: "var(--muted)" };
  if (score >= 70) return { label: "High risk", color: "var(--high)" };
  if (score >= 35) return { label: "Medium risk", color: "var(--medium)" };
  if (score > 0) return { label: "Low risk", color: "var(--low)" };
  return { label: "No issues", color: "var(--good)" };
}

export function RiskRing({ score, size = "" }: { score: number | null; size?: "" | "sm" | "lg" }) {
  const { label, color } = riskLevel(score);
  return (
    <div className={`ring ${size}`} style={{ ["--v" as string]: score ?? 0, ["--c" as string]: color }} title={`Risk score ${score ?? "-"} / 100: ${label}`} role="img" aria-label={`Risk score ${score ?? "unknown"} of 100`}>
      <span>{score ?? "–"}</span>
    </div>
  );
}

export function SeverityBar({ counts }: { counts: Partial<Record<Severity, number>> }) {
  const total = SEVERITIES.reduce((n, s) => n + (counts[s] ?? 0), 0);
  return (
    <div className="sevbar" aria-hidden>
      {total > 0 && SEVERITIES.map((s) => (counts[s] ? <span key={s} style={{ width: `${(100 * counts[s]!) / total}%`, background: SEV_COLORS[s] }} /> : null))}
    </div>
  );
}

export function SeverityCounts({ counts }: { counts: Partial<Record<Severity, number>> }) {
  return (
    <div className="sevcounts">
      {SEVERITIES.map((s) => (
        <span key={s}><span className="sw" style={{ background: SEV_COLORS[s] }} /><b>{counts[s] ?? 0}</b> {s}</span>
      ))}
    </div>
  );
}

export function ConfidenceMeter({ value }: { value: Confidence }) {
  const tip = { high: "High confidence: the full URL or key format is certain", medium: "Medium confidence: partly inferred", low: "Low confidence: a guess, verify before relying on it" }[value];
  return <span className={`conf ${value}`} title={tip}><i /><i /><i /> {value}</span>;
}

let toastTimer: ReturnType<typeof setTimeout> | undefined;
export function toast(message: string) {
  let el = document.getElementById("toast");
  if (!el) {
    el = document.createElement("div");
    el.id = "toast";
    el.className = "toast";
    el.setAttribute("role", "status");
    document.body.appendChild(el);
  }
  el.textContent = message;
  el.style.display = "block";
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => { el!.style.display = "none"; }, 1800);
}

export async function copy(text: string, what = "Copied") {
  try {
    await navigator.clipboard.writeText(text);
    toast(what);
  } catch {
    toast("Copy failed: select the text and copy it manually");
  }
}

export function download(filename: string, content: string, type = "text/csv") {
  const url = URL.createObjectURL(new Blob([content], { type }));
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export const csv = (rows: (string | number | boolean | null | undefined)[][]) =>
  rows.map((r) => r.map((v) => { const t = String(v ?? ""); return /[",\n]/.test(t) ? `"${t.replace(/"/g, '""')}"` : t; }).join(",")).join("\n");

type Theme = "light" | "dark";
export function useTheme(): [Theme, () => void] {
  const initial = (): Theme => (localStorage.getItem("apkscope-theme") as Theme | null) ?? (window.matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light");
  const [theme, setTheme] = useState<Theme>(initial);
  useEffect(() => {
    document.documentElement.dataset.theme = theme;
  }, [theme]);
  return [theme, () => setTheme((t) => { const n = t === "dark" ? "light" : "dark"; localStorage.setItem("apkscope-theme", n); return n; })];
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
