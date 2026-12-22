import { useEffect, useState } from "react";
import { api, TRIAGE_LABELS, type Finding, type Severity, type Triage } from "../api";
import { Empty, ErrorBox, SEVERITIES, SeverityBadge, toast } from "../components/ui";

const CLOSED: Triage[] = ["false_positive", "fixed"];

function FindingCard({ f, scanId, onSaved }: { f: Finding; scanId: number; onSaved: (f: Finding) => void }) {
  const [note, setNote] = useState(f.triage_note ?? "");
  const [busy, setBusy] = useState(false);
  const save = async (status: Triage) => {
    setBusy(true);
    try {
      onSaved(await api.triage(scanId, f.key, status, note.trim() || null));
      toast(`Marked ${TRIAGE_LABELS[status].toLowerCase()}`);
    } catch (e) {
      toast(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  };
  return (
    <details className={`finding ${CLOSED.includes(f.triage) ? "dim" : ""}`}>
      <summary className="finding-sum">
        <SeverityBadge severity={f.severity} />
        <div className="grow">
          <div className="title">{f.title}</div>
          <div className="mono small muted" style={{ overflowWrap: "anywhere" }}>{f.location}</div>
        </div>
        <div className="row" style={{ justifyContent: "flex-end" }}>
          {f.triage !== "open" && <span className={`tag ${f.triage === "confirmed" ? "bad" : f.triage === "fixed" ? "good" : ""}`}>{TRIAGE_LABELS[f.triage]}</span>}
          {f.owasp && <span className="tag" title={f.owasp_name ?? ""}>{f.owasp.replace(":2023", "")}</span>}
          <span className="tag">{f.source}</span>
        </div>
      </summary>
      <div className="finding-body">
        <p>{f.description}</p>
        {f.recommendation && <p><b>How to fix:</b> {f.recommendation}</p>}
        {f.owasp && <p className="small muted">OWASP API Security Top 10: {f.owasp} {f.owasp_name} · rule {f.rule_id}{f.check_run_id ? ` · check run #${f.check_run_id}` : ""}</p>}
        {Object.keys(f.evidence).length > 0 && <pre className="evidence">{JSON.stringify(f.evidence, null, 2)}</pre>}
        <div className="triage">
          <span className="small muted">Review:</span>
          <input placeholder="Note (optional), e.g. why it is a false positive" value={note} onChange={(e) => setNote(e.target.value)} aria-label="Review note" />
          {(["confirmed", "false_positive", "accepted", "fixed"] as Triage[]).map((t) => (
            <button key={t} className={`small ${f.triage === t ? "primary" : ""}`} disabled={busy} onClick={() => save(f.triage === t ? "open" : t)}>
              {TRIAGE_LABELS[t]}
            </button>
          ))}
        </div>
      </div>
    </details>
  );
}

export default function FindingsTab({ scanId, ready, onChange }: { scanId: number; ready: boolean; onChange?: () => void }) {
  const [rows, setRows] = useState<Finding[] | null>(null);
  const [error, setError] = useState<unknown>(null);
  const [severities, setSeverities] = useState<Set<Severity>>(new Set(SEVERITIES));
  const [source, setSource] = useState("");
  const [owasp, setOwasp] = useState("");
  const [state, setState] = useState<"active" | "all" | Triage>("active");
  const [q, setQ] = useState("");

  useEffect(() => {
    if (ready) api.findings(scanId).then(setRows).catch(setError);
  }, [scanId, ready]);

  const all = rows ?? [];
  const counts = Object.fromEntries(SEVERITIES.map((s) => [s, all.filter((r) => r.severity === s && !CLOSED.includes(r.triage)).length]));
  const owaspCodes = [...new Set(all.map((r) => r.owasp).filter(Boolean))].sort() as string[];
  const filtered = all.filter((r) =>
    severities.has(r.severity) && (!source || r.source === source) && (!owasp || r.owasp === owasp) &&
    (state === "all" || (state === "active" ? !CLOSED.includes(r.triage) : r.triage === state)) &&
    (!q || `${r.title} ${r.location} ${r.description}`.toLowerCase().includes(q.toLowerCase())));
  const hidden = all.filter((r) => CLOSED.includes(r.triage)).length;

  const saved = (f: Finding) => {
    setRows((rs) => (rs ?? []).map((r) => (r.key === f.key ? { ...r, triage: f.triage, triage_note: f.triage_note } : r)));
    onChange?.();
  };

  return (
    <section className="card">
      <div className="filters">
        {SEVERITIES.map((s) => (
          <button key={s} className={`chip ${severities.has(s) ? "on" : ""}`} aria-pressed={severities.has(s)} onClick={() => {
            const n = new Set(severities);
            if (n.has(s)) n.delete(s); else n.add(s);
            setSeverities(n);
          }}>
            <SeverityBadge severity={s} /> {counts[s]}
          </button>
        ))}
      </div>
      <div className="filters">
        <div className="search"><input placeholder="Search findings" value={q} onChange={(e) => setQ(e.target.value)} aria-label="Search findings" /></div>
        <select value={state} onChange={(e) => setState(e.target.value as typeof state)} aria-label="Review state">
          <option value="active">Needs attention{hidden ? ` (${hidden} hidden)` : ""}</option>
          <option value="all">All, including closed</option>
          {(Object.keys(TRIAGE_LABELS) as Triage[]).map((t) => <option key={t} value={t}>{TRIAGE_LABELS[t]}</option>)}
        </select>
        <select value={source} onChange={(e) => setSource(e.target.value)} aria-label="Source"><option value="">Static + active</option><option value="static">Static</option><option value="active">Active</option></select>
        {owaspCodes.length > 0 && <select value={owasp} onChange={(e) => setOwasp(e.target.value)} aria-label="OWASP category"><option value="">All OWASP categories</option>{owaspCodes.map((c) => <option key={c}>{c}</option>)}</select>}
      </div>
      <ErrorBox error={error} />
      {!ready ? <Empty icon="⏳">Waiting for the scan to finish…</Empty> : rows === null ? <Empty>Loading…</Empty> : filtered.length === 0 ? (
        <Empty icon="✅">{all.length ? "No findings match these filters." : "No findings. Nice."}</Empty>
      ) : filtered.map((f) => <FindingCard key={f.key} f={f} scanId={scanId} onSaved={saved} />)}
      {ready && all.length > 0 && <p className="muted small" style={{ marginTop: 10 }}>Review verdicts are remembered for this app across re-runs and new versions. False positives and fixed items leave the risk score; false positives also leave the PDF.</p>}
    </section>
  );
}
