import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import { api, isBusy, type ScanSummary } from "../api";
import { Empty, ErrorBox, RiskRing, SeverityBar, StatusPill, fmtBytes, fmtDate, riskLevel } from "../components/ui";

export default function ScansPage() {
  const [scans, setScans] = useState<ScanSummary[] | null>(null);
  const [error, setError] = useState<unknown>(null);
  const [uploading, setUploading] = useState<string | null>(null);
  const [decompile, setDecompile] = useState(true);
  const [dragOver, setDragOver] = useState(false);
  const [q, setQ] = useState("");
  const input = useRef<HTMLInputElement>(null);
  const navigate = useNavigate();

  const load = useCallback(() => api.scans().then(setScans).catch(setError), []);
  useEffect(() => {
    load();
  }, [load]);
  useEffect(() => {
    if (!scans?.some((s) => isBusy(s.status))) return;
    const t = setInterval(load, 2000);
    return () => clearInterval(t);
  }, [scans, load]);

  const upload = async (file: File | undefined) => {
    if (!file) return;
    if (!/\.(apk|aab)$/i.test(file.name)) {
      setError(new Error("Choose an .apk or .aab file."));
      return;
    }
    setError(null);
    setUploading(file.name);
    try {
      const scan = await api.upload(file, decompile);
      navigate(`/scans/${scan.id}`);
    } catch (e) {
      setError(e);
    } finally {
      setUploading(null);
    }
  };

  const remove = async (e: React.MouseEvent, s: ScanSummary) => {
    e.preventDefault();
    if (!window.confirm(`Delete the scan of ${s.app_label ?? s.package ?? s.filename} and its decompiled output?`)) return;
    await api.remove(s.id).catch(setError);
    load();
  };

  const filtered = useMemo(
    () => (scans ?? []).filter((s) => !q || `${s.app_label} ${s.package} ${s.filename}`.toLowerCase().includes(q.toLowerCase())),
    [scans, q],
  );
  const done = (scans ?? []).filter((s) => s.status === "done");
  const apps = new Set(done.map((s) => s.package)).size;
  const openHigh = done.reduce((n, s) => n + (s.severity_counts.critical ?? 0) + (s.severity_counts.high ?? 0), 0);

  return (
    <>
      <div className="grid-hero">
        <section className="card" style={{ display: "flex", flexDirection: "column", justifyContent: "space-between", gap: 12 }}>
          <div>
            <h2 style={{ marginBottom: 4 }}>Your workspace</h2>
            <p className="muted small">Everything stays on this computer.</p>
          </div>
          <div className="stats" style={{ gridTemplateColumns: "1fr 1fr", margin: 0 }}>
            <div><div className="stat-value">{scans?.length ?? "–"}</div><div className="stat-label">scans</div></div>
            <div><div className="stat-value">{apps}</div><div className="stat-label">apps</div></div>
            <div><div className={`stat-value ${openHigh ? "bad" : ""}`}>{openHigh}</div><div className="stat-label">critical + high open</div></div>
            <div><div className="stat-value">{done.reduce((n, s) => n + s.endpoint_count, 0)}</div><div className="stat-label">API endpoints</div></div>
          </div>
        </section>

        <section className="card">
          <div
            className={`dropzone ${dragOver ? "over" : ""}`}
            onDragOver={(e) => {
              e.preventDefault();
              setDragOver(true);
            }}
            onDragLeave={() => setDragOver(false)}
            onDrop={(e) => {
              e.preventDefault();
              setDragOver(false);
              upload(e.dataTransfer.files[0]);
            }}
            onClick={() => !uploading && input.current?.click()}
            onKeyDown={(e) => (e.key === "Enter" || e.key === " ") && input.current?.click()}
            role="button"
            tabIndex={0}
            aria-label="Choose an APK or App Bundle to analyse"
          >
            <div className="icon" aria-hidden>{uploading ? "⏳" : "📦"}</div>
            <div className="big">{uploading ? `Uploading ${uploading}…` : "Drop an .apk or .aab here"}</div>
            <div>{uploading ? "Large bundles can take a minute." : "or tap to choose a file · Play Store bundles (.aab) work too"}</div>
            <input ref={input} type="file" accept=".apk,.aab" hidden onChange={(e) => upload(e.target.files?.[0])} />
          </div>
          <div className="row" style={{ marginTop: 12 }}>
            <label className="check">
              <input type="checkbox" checked={decompile} onChange={(e) => setDecompile(e.target.checked)} />
              Full scan with jadx
            </label>
            <span className="muted small">Untick for a quick manifest + JavaScript scan (seconds).</span>
          </div>
          <ErrorBox error={error} />
        </section>
      </div>

      <section className="card flush">
        <div className="card-head" style={{ padding: "14px 16px 0" }}>
          <h2>Scans</h2>
          <span className="spacer" />
          {(scans?.length ?? 0) > 3 && (
            <div className="search"><input placeholder="Search apps" value={q} onChange={(e) => setQ(e.target.value)} aria-label="Search scans" /></div>
          )}
        </div>
        {scans === null ? (
          <Empty>Loading…</Empty>
        ) : filtered.length === 0 ? (
          <Empty icon="🔍">{scans.length ? "No scans match." : "No scans yet. Drop an app above to start."}</Empty>
        ) : (
          <div style={{ marginTop: 8 }}>
            {filtered.map((s) => (
              <Link key={s.id} to={`/scans/${s.id}`} className="scan-row">
                <RiskRing score={s.status === "done" ? s.risk_score : null} size="sm" />
                <div style={{ minWidth: 0 }}>
                  <div className="name">{s.app_label ?? s.package ?? s.filename}</div>
                  <div className="sub mono">
                    {s.package ?? "reading manifest…"}{s.version_name ? ` · v${s.version_name}` : ""}
                  </div>
                </div>
                <div className="hide-sm" style={{ minWidth: 0 }}>
                  {s.status === "done" ? (
                    <>
                      <SeverityBar counts={s.severity_counts} />
                      <div className="sub" style={{ marginTop: 4 }}>
                        {riskLevel(s.risk_score).label} · {s.endpoint_count} endpoints
                      </div>
                    </>
                  ) : (
                    <span className="sub">{s.error ?? "In progress"}</span>
                  )}
                </div>
                <div className="hide-sm sub">
                  {fmtDate(s.created_at)}
                  <br />
                  {s.format.toUpperCase()} · {fmtBytes(s.size)}
                </div>
                <div className="hide-sm"><StatusPill status={s.status} /></div>
                <button className="ghost small" onClick={(e) => remove(e, s)} aria-label="Delete scan" title="Delete scan">✕</button>
              </Link>
            ))}
          </div>
        )}
      </section>
    </>
  );
}
