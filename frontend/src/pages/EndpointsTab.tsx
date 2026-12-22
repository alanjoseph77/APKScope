import { Fragment, useEffect, useMemo, useState } from "react";
import { api, type Endpoint } from "../api";
import { ConfidenceMeter, Empty, ErrorBox, copy, csv, download } from "../components/ui";

const CATEGORIES: [Endpoint["category"] | "all", string][] = [
  ["api", "API"],
  ["asset", "Assets"],
  ["route", "App routes"],
  ["own_repo", "Own repo files"],
  ["docs", "Docs & libraries"],
  ["other", "Other"],
  ["all", "All"],
];

const url = (r: Endpoint) => `${r.scheme}://${r.host}${r.path}${r.query_params.length ? "?" + r.query_params.map((p) => `${p}=`).join("&") : ""}`;

function curl(r: Endpoint): string {
  const method = r.method === "UNKNOWN" ? "GET" : r.method;
  const parts = [`curl -i -X ${method} '${url(r)}'`];
  if (r.auth_style === "bearer") parts.push(`-H 'Authorization: Bearer <token>'`);
  if (r.auth_style === "basic") parts.push(`-u '<user>:<password>'`);
  if (r.auth_style === "api_key") parts.push(`-H '${r.auth_evidence?.match(/[\w-]*api[\w-]*key[\w-]*/i)?.[0] ?? "X-Api-Key"}: <key>'`);
  if (["POST", "PUT", "PATCH"].includes(method)) parts.push(`-H 'Content-Type: application/json' -d '{}'`);
  return parts.join(" \\\n  ");
}

export default function EndpointsTab({ scanId, ready }: { scanId: number; ready: boolean }) {
  const [rows, setRows] = useState<Endpoint[]>([]);
  const [error, setError] = useState<unknown>(null);
  const [q, setQ] = useState("");
  const [cat, setCat] = useState<Endpoint["category"] | "all">("api");
  const [method, setMethod] = useState("");
  const [auth, setAuth] = useState("");
  const [host, setHost] = useState("");
  const [conf, setConf] = useState("");
  const [open, setOpen] = useState<number | null>(null);

  useEffect(() => {
    if (ready) api.endpoints(scanId).then(setRows).catch(setError);
  }, [scanId, ready]);

  const counts = useMemo(() => {
    const c: Record<string, number> = { all: rows.length };
    rows.forEach((r) => (c[r.category] = (c[r.category] ?? 0) + 1));
    return c;
  }, [rows]);
  const inCat = rows.filter((r) => cat === "all" || r.category === cat);
  const options = useMemo(() => ({
    methods: [...new Set(inCat.map((r) => r.method))].sort(),
    hosts: [...new Set(inCat.map((r) => r.host))].sort(),
  }), [inCat]);

  const filtered = inCat.filter((r) =>
    (!method || r.method === method) && (!auth || r.auth_style === auth) && (!host || r.host === host) &&
    (!conf || r.confidence === conf) && (!q || `${r.method} ${r.host}${r.path}`.toLowerCase().includes(q.toLowerCase())));

  const exportCsv = () =>
    download(`apkscope-endpoints-${scanId}.csv`, csv([
      ["method", "url", "category", "confidence", "auth", "auth_evidence", "sources", "base_guessed", "found_in"],
      ...filtered.map((r) => [r.method, url(r), r.category, r.confidence, r.auth_style, r.auth_evidence, r.sources.join(" "), r.base_url_inferred, r.occurrences.map((o) => `${o.file}:${o.line}`).join(" ")]),
    ]));

  return (
    <section className="card">
      <div className="filters">
        <div className="segmented" role="tablist" aria-label="Endpoint type">
          {CATEGORIES.filter(([c]) => c === "api" || c === "all" || counts[c]).map(([c, label]) => (
            <button key={c} className={cat === c ? "on" : ""} onClick={() => { setCat(c); setHost(""); setMethod(""); }} role="tab" aria-selected={cat === c}>
              {label} <span className="count">{counts[c] ?? 0}</span>
            </button>
          ))}
        </div>
      </div>
      <div className="filters">
        <div className="search"><input placeholder="Search method, host or path" value={q} onChange={(e) => setQ(e.target.value)} aria-label="Search endpoints" /></div>
        <select value={method} onChange={(e) => setMethod(e.target.value)} aria-label="Method"><option value="">All methods</option>{options.methods.map((m) => <option key={m}>{m}</option>)}</select>
        <select value={auth} onChange={(e) => setAuth(e.target.value)} aria-label="Auth"><option value="">Any auth</option>{["bearer", "api_key", "basic", "none"].map((a) => <option key={a}>{a}</option>)}</select>
        <select value={conf} onChange={(e) => setConf(e.target.value)} aria-label="Confidence"><option value="">Any confidence</option>{["high", "medium", "low"].map((c) => <option key={c}>{c}</option>)}</select>
        {options.hosts.length > 1 && <select value={host} onChange={(e) => setHost(e.target.value)} aria-label="Host"><option value="">All hosts</option>{options.hosts.map((h) => <option key={h}>{h}</option>)}</select>}
        <span className="spacer" />
        <span className="muted small">{filtered.length} shown</span>
        <button className="small" onClick={exportCsv} disabled={!filtered.length}>⇩ CSV</button>
        <button className="small" onClick={() => copy(filtered.map((r) => `${r.method} ${url(r)}`).join("\n"), `Copied ${filtered.length} endpoints`)} disabled={!filtered.length}>Copy list</button>
      </div>
      <ErrorBox error={error} />
      {filtered.length === 0 ? (
        <Empty icon={ready ? "🔍" : "⏳"}>{!ready ? "Waiting for the scan to finish…" : rows.length ? "No endpoints match these filters." : "No endpoints found in this app."}</Empty>
      ) : (
        <div className="table-wrap">
          <table className="table stack">
            <thead><tr><th>Method</th><th>URL</th><th>Auth</th><th>Confidence</th><th>Found in</th></tr></thead>
            <tbody>
              {filtered.map((r) => {
                const o = r.occurrences[0];
                return (
                  <Fragment key={r.id}>
                    <tr className="clickable" onClick={() => setOpen(open === r.id ? null : r.id)} aria-expanded={open === r.id}>
                      <td><span className={`method m-${r.method}`}>{r.method === "UNKNOWN" ? "?" : r.method}</span></td>
                      <td className="url">
                        <span className={r.scheme === "http" ? "bad" : "path"}>{r.scheme}://</span><span className="host">{r.host}</span><span>{r.path}</span>
                        {r.query_params.length > 0 && <span className="path">?{r.query_params.join("&")}</span>}
                        {r.base_url_inferred && (
                          <span className="tag warn" title={r.base_url_candidates.length > 1 ? `Base URL guessed. Could also be: ${r.base_url_candidates.slice(1).join(", ")}` : "Base URL guessed from the app's config"}>base guessed</span>
                        )}
                        {r.scheme === "http" && <span className="tag bad">cleartext</span>}
                      </td>
                      <td data-label="Auth"><span className={`auth a-${r.auth_style}`} title={r.auth_evidence ?? ""}>{r.auth_style.replace("_", " ")}</span></td>
                      <td data-label="Confidence"><ConfidenceMeter value={r.confidence} /></td>
                      <td data-label="Found in" className="mono small">{o && `${o.file.split("/").pop()}:${o.line}`}{r.occurrences.length > 1 && <span className="muted"> +{r.occurrences.length - 1}</span>}</td>
                    </tr>
                    {open === r.id && (
                      <tr className="detail">
                        <td colSpan={5}>
                          <div className="row" style={{ marginBottom: 8 }}>
                            <button className="small" onClick={() => copy(url(r), "URL copied")}>Copy URL</button>
                            <button className="small" onClick={() => copy(curl(r), "curl command copied")}>Copy as curl</button>
                            <span className="muted small">Found by: {r.sources.join(", ")}</span>
                          </div>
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
        </div>
      )}
    </section>
  );
}
