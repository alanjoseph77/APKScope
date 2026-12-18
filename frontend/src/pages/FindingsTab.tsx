import { useEffect, useState } from "react";
import { api, type Finding, type Severity } from "../api";
import { Empty, ErrorBox, SEVERITIES, SeverityBadge } from "../components/ui";

export default function FindingsTab({ scanId, ready }: { scanId: number; ready: boolean }) {
  const [rows, setRows] = useState<Finding[]>([]);
  const [error, setError] = useState<unknown>(null);
  const [severities, setSeverities] = useState<Set<Severity>>(new Set(SEVERITIES));
  const [source, setSource] = useState("");
  const [owasp, setOwasp] = useState("");

  useEffect(() => {
    if (ready) api.findings(scanId).then(setRows).catch(setError);
  }, [scanId, ready]);

  const counts = Object.fromEntries(SEVERITIES.map((s) => [s, rows.filter((r) => r.severity === s).length]));
  const owaspCodes = [...new Set(rows.map((r) => r.owasp).filter(Boolean))].sort() as string[];
  const filtered = rows.filter((r) => severities.has(r.severity) && (!source || r.source === source) && (!owasp || r.owasp === owasp));

  return (
    <section className="card">
      <div className="filters">
        {SEVERITIES.map((s) => (
          <button key={s} className={`chip ${severities.has(s) ? "on" : ""}`} onClick={() => {
            const n = new Set(severities);
            if (n.has(s)) n.delete(s); else n.add(s);
            setSeverities(n);
          }}>
            <SeverityBadge severity={s} /> {counts[s]}
          </button>
        ))}
        <select value={source} onChange={(e) => setSource(e.target.value)}><option value="">Static + active</option><option value="static">Static</option><option value="active">Active</option></select>
        <select value={owasp} onChange={(e) => setOwasp(e.target.value)}><option value="">All OWASP categories</option>{owaspCodes.map((c) => <option key={c}>{c}</option>)}</select>
      </div>
      <ErrorBox error={error} />
      {filtered.length === 0 ? <Empty>{ready ? "No findings match." : "Waiting for analysis…"}</Empty> : filtered.map((f) => (
        <details key={f.id} className="finding">
          <summary>
            <SeverityBadge severity={f.severity} /> <b>{f.title}</b>
            {f.owasp && <span className="tag" title={f.owasp_name ?? ""}>{f.owasp}</span>}
            <span className="tag">{f.source}</span>
            <div className="mono small muted">{f.location}</div>
          </summary>
          <p>{f.description}</p>
          {f.owasp && <p className="small">OWASP API Security Top 10: {f.owasp} {f.owasp_name}</p>}
          {f.recommendation && <p><b>Fix:</b> {f.recommendation}</p>}
          <div className="small muted">Rule {f.rule_id}{f.check_run_id ? ` · check run #${f.check_run_id}` : ""}</div>
          <pre className="evidence">{JSON.stringify(f.evidence, null, 2)}</pre>
        </details>
      ))}
    </section>
  );
}
