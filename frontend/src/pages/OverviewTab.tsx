import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { api, type Finding, type ScanDetail } from "../api";
import { Empty, RiskRing, SeverityBadge, SeverityBar, SeverityCounts, Stat, riskLevel } from "../components/ui";

export default function OverviewTab({ scan }: { scan: ScanDetail }) {
  const [top, setTop] = useState<Finding[]>([]);
  useEffect(() => {
    if (scan.status === "done") api.findings(scan.id).then((f) => setTop(f.filter((x) => !["false_positive", "fixed"].includes(x.triage)).slice(0, 5))).catch(() => setTop([]));
  }, [scan.id, scan.status]);
  const m = scan.manifest;
  const d = scan.decompile;
  const x = scan.extraction_stats as Record<string, number | string[]> | null;
  if (!m) return <Empty icon="⏳">No manifest data yet.</Empty>;
  const exported = m.components.filter((c) => c.exported);
  const dangerous = m.permissions.filter((p) => p.protection_level === "dangerous");

  const ready = scan.status === "done";
  const risk = riskLevel(scan.risk_score);

  return (
    <>
      {ready && (
        <div className="grid2">
          <section className="card">
            <div className="risk">
              <RiskRing score={scan.risk_score} size="lg" />
              <div style={{ flex: 1, minWidth: 0 }}>
                <div className="risk-label" style={{ color: risk.color, fontSize: 18 }}>{risk.label}</div>
                <p className="muted small">Risk score out of 100, from open findings. Mark false positives on the Findings tab and the score updates.</p>
                <SeverityBar counts={scan.severity_counts} />
                <div style={{ marginTop: 8 }}><SeverityCounts counts={scan.severity_counts} /></div>
              </div>
            </div>
          </section>
          <section className="card">
            <div className="card-head"><h3>Top findings</h3><span className="spacer" /><Link to="findings" className="small">See all →</Link></div>
            {top.length === 0 ? <Empty icon="✅">No open findings.</Empty> : (
              <ul className="diff">
                {top.map((f) => (
                  <li key={f.id} className="row" style={{ flexWrap: "nowrap" }}>
                    <SeverityBadge severity={f.severity} />
                    <span style={{ minWidth: 0, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>{f.title}</span>
                  </li>
                ))}
              </ul>
            )}
          </section>
        </div>
      )}
      <div className="stats">
        <Stat label="Target SDK" value={m.target_sdk ?? "?"} />
        <Stat label="Cleartext HTTP" value={<span className={m.cleartext_traffic_effective ? "bad" : "good"}>{m.cleartext_traffic_effective ? "allowed" : "blocked"}</span>} />
        <Stat label="Exported components" value={exported.length} />
        <Stat label="Dangerous permissions" value={dangerous.length} />
        {x && <Stat label="API endpoints" value={x.likely_api_endpoints as number} />}
        {x && <Stat label="Hosts" value={x.hosts as number} />}
        {x && <Stat label="Secrets" value={x.secrets as number} />}
      </div>

      <section className="card">
        <h3>App</h3>
        <dl className="kv">
          <dt>Package</dt><dd className="mono">{m.package}</dd>
          <dt>SDK</dt><dd>min {m.min_sdk ?? "?"}, target {m.target_sdk ?? "?"}</dd>
          <dt>Debuggable</dt><dd className={m.debuggable ? "bad" : ""}>{String(m.debuggable)}</dd>
          <dt>Allow backup</dt><dd>{String(m.allow_backup)}</dd>
          <dt>Cleartext</dt><dd>{m.cleartext_traffic_effective ? "allowed" : "blocked"} <span className="muted">({m.cleartext_reason})</span></dd>
          <dt>Network security config</dt>
          <dd>{m.network_security_config ? (m.network_security_config.parse_error ?? `${m.network_security_config.source} (${m.network_security_config.domain_configs.length} domain configs)`) : "none"}</dd>
          {d && (<><dt>Decompilation</dt><dd>{d.ok ? `${d.java_files} Java files in ${d.duration_seconds}s (jadx ${d.jadx_version})` : <span className="bad">{d.message}</span>}{d.ok && d.message && <span className="muted"> · {d.message}</span>}</dd></>)}
          {d && d.js_bundles.length > 0 && (<><dt>JS bundles</dt><dd>{d.js_bundles.map((b) => `${b.path}${b.hermes ? " (Hermes)" : ""}`).join(", ")}</dd></>)}
          {x && (x.java_files_total as number) > 0 && (<><dt>Code scanned</dt><dd>{(x.java_files_scanned as number).toLocaleString()} of {(x.java_files_total as number).toLocaleString()} Java files <span className="muted">· {(x.java_files_library as number).toLocaleString()} skipped as known library code (androidx, kotlin, okhttp, React Native, …), by design</span>{x.java_library_packages && Object.keys(x.java_library_packages as object).length > 0 && (<details><summary className="small">Show library packages</summary><ul className="mono small">{Object.entries(x.java_library_packages as unknown as Record<string, number>).map(([pkg, n]) => <li key={pkg}>{pkg}: {n.toLocaleString()}</li>)}</ul></details>)}</dd></>)}
          {x && (x.files_skipped_large as number) > 0 && (<><dt>Skipped files</dt><dd className="warn">{x.files_skipped_large as number} file(s) over the size limit were not scanned <span className="muted">(APKSCOPE_MAX_SOURCE_FILE_MB, APKSCOPE_MAX_BUNDLE_MB)</span>{Array.isArray(x.skipped_large) && (x.skipped_large as string[]).length > 0 && (<details><summary className="small">Show files</summary><ul className="mono small">{(x.skipped_large as string[]).map((f) => <li key={f}>{f}</li>)}</ul></details>)}</dd></>)}
          {x && (x.truncated as unknown as boolean) && (<><dt>Time limit</dt><dd className="warn">Extraction stopped at its time limit after {x.files_scanned as number} files; results are partial <span className="muted">(APKSCOPE_EXTRACTION_TIMEOUT_SECONDS)</span></dd></>)}
          {x && (x.base_urls as string[]).length > 0 && (<><dt>Base URLs</dt><dd className="mono small">{(x.base_urls as string[]).join("  ")}</dd></>)}
        </dl>
      </section>

      <section className="card">
        <h3>Manifest issues ({m.issues.length})</h3>
        {m.issues.length === 0 ? <Empty>None.</Empty> : (
          <table className="table stack">
            <tbody>
              {m.issues.map((i, n) => (
                <tr key={n}><td><SeverityBadge severity={i.severity} /></td><td><b>{i.title}</b><div className="small muted">{i.detail}</div></td><td className="mono small">{i.location}</td></tr>
              ))}
            </tbody>
          </table>
        )}
      </section>

      <section className="card">
        <h3>Exported components ({exported.length})</h3>
        <div className="table-wrap"><table className="table stack">
          <thead><tr><th>Type</th><th>Name</th><th>Why exported</th><th>Permission</th></tr></thead>
          <tbody>
            {exported.map((c) => (
              <tr key={c.type + c.name}><td data-label="Type">{c.type}</td><td className="mono small">{c.name}</td><td data-label="Why">{c.exported_reason}</td><td data-label="Permission" className="mono small">{c.permission ?? c.read_permission ?? <span className="bad">none</span>}</td></tr>
            ))}
          </tbody>
        </table></div>
      </section>

      <div className="grid2">
        <section className="card">
          <h3>Permissions ({m.permissions.length})</h3>
          <ul className="plain mono small">
            {m.permissions.map((p) => <li key={p.name} className={p.protection_level === "dangerous" ? "bad" : ""}>{p.name}</li>)}
          </ul>
        </section>
        <section className="card">
          <h3>Deep links ({m.deep_links.length})</h3>
          {m.deep_links.length === 0 ? <Empty>None.</Empty> : (
            <ul className="plain mono small">{m.deep_links.map((l) => <li key={l.url + l.component}>{l.url}{l.auto_verify && " ✓"}</li>)}</ul>
          )}
        </section>
      </div>
    </>
  );
}
