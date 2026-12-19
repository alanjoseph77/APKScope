import { Fragment, useEffect, useMemo, useState } from "react";
import { api, type Endpoint } from "../api";
import { Empty, ErrorBox } from "../components/ui";

export default function EndpointsTab({ scanId, ready }: { scanId: number; ready: boolean }) {
  const [rows, setRows] = useState<Endpoint[]>([]);
  const [error, setError] = useState<unknown>(null);
  const [q, setQ] = useState("");
  const [method, setMethod] = useState("");
  const [auth, setAuth] = useState("");
  const [host, setHost] = useState("");
  const [source, setSource] = useState("");
  const [apiOnly, setApiOnly] = useState(true);
  const [open, setOpen] = useState<number | null>(null);

  useEffect(() => {
    if (ready) api.endpoints(scanId).then(setRows).catch(setError);
  }, [scanId, ready]);

  const options = useMemo(() => ({
    methods: [...new Set(rows.map((r) => r.method))].sort(),
    hosts: [...new Set(rows.map((r) => r.host))].sort(),
    sources: [...new Set(rows.flatMap((r) => r.sources))].sort(),
  }), [rows]);

  const filtered = rows.filter((r) =>
    (!apiOnly || r.likely_api) && (!method || r.method === method) && (!auth || r.auth_style === auth) &&
    (!host || r.host === host) && (!source || r.sources.includes(source)) &&
    (!q || `${r.host}${r.path}`.toLowerCase().includes(q.toLowerCase())));

  return (
    <section className="card">
      <div className="filters">
        <input placeholder="Search host or path" value={q} onChange={(e) => setQ(e.target.value)} />
        <select value={method} onChange={(e) => setMethod(e.target.value)}><option value="">All methods</option>{options.methods.map((m) => <option key={m}>{m}</option>)}</select>
        <select value={auth} onChange={(e) => setAuth(e.target.value)}><option value="">Any auth</option>{["bearer", "api_key", "basic", "none"].map((a) => <option key={a}>{a}</option>)}</select>
        <select value={host} onChange={(e) => setHost(e.target.value)}><option value="">All hosts</option>{options.hosts.map((h) => <option key={h}>{h}</option>)}</select>
        <select value={source} onChange={(e) => setSource(e.target.value)}><option value="">All sources</option>{options.sources.map((s) => <option key={s}>{s}</option>)}</select>
        <label className="check"><input type="checkbox" checked={apiOnly} onChange={(e) => setApiOnly(e.target.checked)} /> API only</label>
        <span className="muted small">{filtered.length} of {rows.length}</span>
      </div>
      <ErrorBox error={error} />
      {filtered.length === 0 ? <Empty>{ready ? "No endpoints match." : "Waiting for analysis…"}</Empty> : (
        <table className="table">
          <thead><tr><th>Method</th><th>URL</th><th>Auth</th><th>Source</th><th>Found in</th></tr></thead>
          <tbody>
            {filtered.map((r) => {
              const o = r.occurrences[0];
              return (
                <Fragment key={r.id}>
                  <tr className="clickable" onClick={() => setOpen(open === r.id ? null : r.id)}>
                    <td><span className={`method m-${r.method}`}>{r.method}</span></td>
                    <td className="mono small">
                      <span className={r.scheme === "http" ? "bad" : ""}>{r.scheme}://</span>{r.host}{r.path}
                      {r.query_params.length > 0 && <span className="muted">?{r.query_params.join("&")}</span>}
                      {r.base_url_inferred && (
                        <span className="tag" title={r.base_url_candidates.length > 1 ? `Base URL guessed. Could also be: ${r.base_url_candidates.slice(1).join(", ")}` : "Base URL guessed"}>
                          base?
                        </span>
                      )}
                      {r.app_owned && <span className="tag warn" title="In a repository named like this app: probably the developer's own files">own repo</span>}
                      {r.app_route && <span className="tag" title="Matches an app screen or deep-link path, not an API call">app route</span>}
                    </td>
                    <td><span className={`auth a-${r.auth_style}`} title={r.auth_evidence ?? ""}>{r.auth_style}</span></td>
                    <td className="small">{r.sources.join(", ")}</td>
                    <td className="mono small">{o && `${o.file.split("/").pop()}:${o.line}`}{r.occurrences.length > 1 && ` +${r.occurrences.length - 1}`}</td>
                  </tr>
                  {open === r.id && (
                    <tr className="detail">
                      <td colSpan={5}>
                        {r.auth_evidence && <div className="small">Auth evidence: <span className="mono">{r.auth_evidence}</span></div>}
                        {r.base_url_candidates.length > 1 && (
                          <div className="small">Base URL was a guess between: <span className="mono">{r.base_url_candidates.join("  ")}</span></div>
                        )}
                        {r.occurrences.map((oc, i) => (
                          <div key={i} className="occurrence"><span className="mono small">{oc.file}:{oc.line}</span>{oc.snippet && <pre>{oc.snippet}</pre>}</div>
                        ))}
                      </td>
                    </tr>
                  )}
                </Fragment>
              );
            })}
          </tbody>
        </table>
      )}
    </section>
  );
}
