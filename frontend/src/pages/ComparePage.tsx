import { useEffect, useMemo, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { api, type Comparison, type ScanSummary } from "../api";
import { Empty, ErrorBox, SeverityBadge } from "../components/ui";

const label = (s: ScanSummary) => `#${s.id} ${s.app_label ?? s.package ?? s.filename}${s.version_name ? ` v${s.version_name}` : ""}`;

function DiffList({ title, added, removed }: { title: string; added: string[]; removed: string[] }) {
  return (
    <section className="card">
      <div className="card-head"><h3>{title}</h3><span className="spacer" /><span className="small"><span className="plus">+{added.length}</span><span className="minus">−{removed.length}</span></span></div>
      {added.length + removed.length === 0 ? <Empty>No change.</Empty> : (
        <ul className="diff mono small">
          {added.map((x) => <li key={"+" + x}><span className="plus">+</span>{x}</li>)}
          {removed.map((x) => <li key={"-" + x}><span className="minus">−</span>{x}</li>)}
        </ul>
      )}
    </section>
  );
}

export default function ComparePage() {
  const [params, setParams] = useSearchParams();
  const [scans, setScans] = useState<ScanSummary[]>([]);
  const [diff, setDiff] = useState<Comparison | null>(null);
  const [error, setError] = useState<unknown>(null);
  const head = Number(params.get("head")) || 0;
  const base = Number(params.get("base")) || 0;

  useEffect(() => {
    api.scans().then((s) => setScans(s.filter((x) => x.status === "done"))).catch(setError);
  }, []);

  const headScan = scans.find((s) => s.id === head);
  const baseChoices = useMemo(() => {
    const others = scans.filter((s) => s.id !== head);
    return headScan ? [...others.filter((s) => s.package === headScan.package), ...others.filter((s) => s.package !== headScan.package)] : others;
  }, [scans, head, headScan]);

  useEffect(() => {
    if (head && !base && headScan) {
      const older = baseChoices.find((s) => s.package === headScan.package);
      if (older) setParams({ head: String(head), base: String(older.id) }, { replace: true });
    }
  }, [head, base, headScan, baseChoices, setParams]);

  useEffect(() => {
    setDiff(null);
    setError(null);
    if (head && base) api.compare(head, base).then(setDiff).catch(setError);
  }, [head, base]);

  const set = (k: "head" | "base", v: string) => {
    const n = new URLSearchParams(params);
    n.set(k, v);
    setParams(n);
  };

  return (
    <>
      <h1>Compare scans</h1>
      <p className="muted">See what changed between two builds: new endpoints, new or resolved findings, new secrets and permissions.</p>
      <section className="card">
        <div className="form-row" style={{ gridTemplateColumns: "1fr 1fr", margin: 0 }}>
          <label>Older (base)
            <select value={base || ""} onChange={(e) => set("base", e.target.value)}>
              <option value="">Choose a scan</option>
              {baseChoices.map((s) => <option key={s.id} value={s.id}>{label(s)}</option>)}
            </select>
          </label>
          <label>Newer
            <select value={head || ""} onChange={(e) => set("head", e.target.value)}>
              <option value="">Choose a scan</option>
              {scans.map((s) => <option key={s.id} value={s.id}>{label(s)}</option>)}
            </select>
          </label>
        </div>
        {scans.length < 2 && <p className="muted small" style={{ marginTop: 10 }}>You need two finished scans. Scan an older and a newer build of the same app.</p>}
      </section>
      <ErrorBox error={error} />
      {diff && headScan && scans.find((s) => s.id === base)?.package !== headScan.package && (
        <div className="card notice small">These are two different apps. Comparing works best on two builds of the same app.</div>
      )}
      {diff && (
        <>
          <div className="stats">
            <div className="stat"><div className="stat-value bad">+{diff.findings_new.length}</div><div className="stat-label">new findings</div></div>
            <div className="stat"><div className="stat-value good">{diff.findings_resolved.length}</div><div className="stat-label">resolved findings</div></div>
            <div className="stat"><div className="stat-value">+{diff.endpoints_added.length} / −{diff.endpoints_removed.length}</div><div className="stat-label">API endpoints</div></div>
            <div className="stat"><div className={`stat-value ${diff.secrets_added.length ? "bad" : ""}`}>+{diff.secrets_added.length}</div><div className="stat-label">new secrets</div></div>
          </div>
          <div className="grid2">
            <section className="card">
              <h3>New findings</h3>
              {diff.findings_new.length === 0 ? <Empty icon="✅">None.</Empty> : (
                <ul className="diff">{diff.findings_new.map((f) => <li key={f.key} className="row"><SeverityBadge severity={f.severity} /> {f.title}</li>)}</ul>
              )}
            </section>
            <section className="card">
              <h3>Resolved findings</h3>
              {diff.findings_resolved.length === 0 ? <Empty>None.</Empty> : (
                <ul className="diff">{diff.findings_resolved.map((f) => <li key={f.key} className="row"><SeverityBadge severity={f.severity} /> <s>{f.title}</s></li>)}</ul>
              )}
            </section>
          </div>
          <DiffList title="API endpoints" added={diff.endpoints_added} removed={diff.endpoints_removed} />
          <div className="grid2">
            <DiffList title="Hosts" added={diff.hosts_added} removed={diff.hosts_removed} />
            <DiffList title="Permissions" added={diff.permissions_added} removed={diff.permissions_removed} />
          </div>
          <DiffList title="Secrets" added={diff.secrets_added.map((s) => `${s.title}: ${s.redacted}`)} removed={diff.secrets_removed.map((s) => `${s.title}: ${s.redacted}`)} />
          <p className="small"><Link to={`/scans/${head}`}>Open the newer scan →</Link></p>
        </>
      )}
    </>
  );
}
