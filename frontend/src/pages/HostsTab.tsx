import { useCallback, useEffect, useState } from "react";
import { api, ApiError, CHECKS, type Challenge, type CheckRun, type Host } from "../api";
import { Empty, ErrorBox, StatusPill, fmtDate } from "../components/ui";

export default function HostsTab({ scanId, ready }: { scanId: number; ready: boolean }) {
  const [hosts, setHosts] = useState<Host[]>([]);
  const [runs, setRuns] = useState<CheckRun[]>([]);
  const [error, setError] = useState<unknown>(null);
  const [selected, setSelected] = useState<Set<number>>(new Set());
  const [checks, setChecks] = useState<Set<string>>(new Set(CHECKS.map((c) => c.id)));
  const [authHeader, setAuthHeader] = useState("");
  const [maxRequests, setMaxRequests] = useState(300);
  const [delayMs, setDelayMs] = useState(100);
  const [confirming, setConfirming] = useState<Host | null>(null);
  const [attest, setAttest] = useState(false);
  const [challenge, setChallenge] = useState<Challenge | null>(null);
  const [verifyError, setVerifyError] = useState<string | null>(null);
  const [verifying, setVerifying] = useState(false);
  const [starting, setStarting] = useState(false);

  const load = useCallback(() => {
    api.hosts(scanId).then(setHosts).catch(setError);
    api.runs(scanId).then(setRuns).catch(setError);
  }, [scanId]);
  useEffect(() => {
    if (ready) load();
  }, [ready, load]);
  useEffect(() => {
    if (!runs.some((r) => r.status === "queued" || r.status === "running")) return;
    const t = setInterval(load, 2000);
    return () => clearInterval(t);
  }, [runs, load]);

  const toggle = <T,>(set: Set<T>, v: T) => {
    const next = new Set(set);
    if (next.has(v)) next.delete(v);
    else next.add(v);
    return next;
  };

  const openConfirm = (h: Host) => {
    setConfirming(h);
    setAttest(false);
    setVerifyError(null);
    setChallenge(null);
    api.verification(scanId, h.id).then(setChallenge).catch(setError);
  };

  const closeConfirm = () => {
    setConfirming(null);
    setChallenge(null);
    setVerifyError(null);
  };

  const doConfirm = async () => {
    if (!confirming) return;
    setVerifying(true);
    setVerifyError(null);
    try {
      await api.confirmHost(scanId, confirming.id, true);
      closeConfirm();
      setAttest(false);
      load();
    } catch (e) {
      if (e instanceof ApiError && e.status === 403) setVerifyError(e.message);
      else setError(e);
    } finally {
      setVerifying(false);
    }
  };

  const revoke = async (h: Host) => {
    await api.confirmHost(scanId, h.id, false).catch(setError);
    setSelected((s) => { const n = new Set(s); n.delete(h.id); return n; });
    load();
  };

  const run = async () => {
    const names = hosts.filter((h) => selected.has(h.id)).map((h) => h.host).join(", ");
    if (!window.confirm(`Send live requests (GET/HEAD/OPTIONS only, at most ${maxRequests}) to ${names}?`)) return;
    setStarting(true);
    setError(null);
    try {
      await api.runChecks(scanId, {
        host_ids: [...selected], checks: [...checks], auth_header: authHeader.trim() || null,
        max_requests: maxRequests, delay_ms: delayMs, burst_size: 30,
      });
      load();
    } catch (e) {
      setError(e);
    } finally {
      setStarting(false);
    }
  };

  const confirmedSelected = hosts.filter((h) => selected.has(h.id) && h.confirmed);

  return (
    <>
      <section className="card notice">
        <b>Active checks send real requests.</b> Nothing is sent until you confirm a host and press Run. Only
        confirm hosts you own or have written permission to test. Checks only send GET, HEAD and OPTIONS, stay
        within the request budget, and never follow redirects to other hosts.
      </section>
      <ErrorBox error={error} />

      <section className="card">
        <h3>Hosts</h3>
        {hosts.length === 0 ? <Empty>{ready ? "No hosts found." : "Waiting for analysis…"}</Empty> : (
          <table className="table stack">
            <thead><tr><th /><th>Host</th><th>Endpoints</th><th>Schemes</th><th>Status</th><th /></tr></thead>
            <tbody>
              {hosts.map((h) => (
                <tr key={h.id}>
                  <td><input type="checkbox" disabled={!h.confirmed} checked={selected.has(h.id)} onChange={() => setSelected(toggle(selected, h.id))} aria-label={`Select ${h.host}`} /></td>
                  <td className="mono">{h.host} {h.app_owned && <span className="tag warn" title="Code hosting with URLs in a repository named like this app: probably the developer's own files">own repo</span>}{h.third_party && <span className="tag" title="Docs, source hosting or SDK host. Not the app's backend; left out of findings.">third-party</span>}{h.non_production && <span className="tag warn">non-prod</span>}</td>
                  <td>{h.endpoint_count}</td>
                  <td>{h.schemes.join(", ")}</td>
                  <td>{h.confirmed ? <span className="good" title={h.verification ? `Ownership proven by ${h.verification}` : undefined}>confirmed {fmtDate(h.confirmed_at)}</span> : <span className="muted">not confirmed</span>}</td>
                  <td>{h.confirmed ? <button className="link" onClick={() => revoke(h)}>Revoke</button> : <button onClick={() => openConfirm(h)}>Confirm…</button>}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </section>

      {confirming && (
        <div className="modal-backdrop" onClick={closeConfirm}>
          <div className="modal" onClick={(e) => e.stopPropagation()}>
            <h3>Confirm {confirming.host}</h3>
            <p>Confirming allows APKScope to send live requests to this host when you press Run.</p>
            {challenge && !challenge.exempt && (
              <div className="verify">
                <p className="small">First prove that you control this host. Do one of these, then press Verify:</p>
                <ol className="small">
                  <li>
                    DNS: add a TXT record on <code>{challenge.dns_names[0]}</code> with the value
                    <pre className="copy">{challenge.dns_value}</pre>
                    <span className="muted">A record on a parent domain (<code>_apkscope.your-domain</code>) covers its subdomains. DNS changes can take a few minutes.</span>
                  </li>
                  <li>
                    HTTP: serve this text at <code>{challenge.file_url}</code>
                    <pre className="copy">{challenge.file_content}</pre>
                  </li>
                </ol>
              </div>
            )}
            {challenge?.exempt && <p className="small muted">This is a private or loopback address, so no proof is needed.</p>}
            {verifyError && <div className="error small">{verifyError}</div>}
            <label className="check">
              <input type="checkbox" checked={attest} onChange={(e) => setAttest(e.target.checked)} />
              I own {confirming.host} or am explicitly authorised to security-test it.
            </label>
            <div className="actions">
              <button className="link" onClick={closeConfirm}>Cancel</button>
              <button disabled={!attest || verifying} onClick={doConfirm}>{verifying ? "Checking…" : challenge?.exempt ? "Confirm host" : "Verify and confirm"}</button>
            </div>
          </div>
        </div>
      )}

      <section className="card">
        <h3>Run active checks</h3>
        <div className="checks">
          {CHECKS.map((c) => (
            <label key={c.id} className="check">
              <input type="checkbox" checked={checks.has(c.id)} onChange={() => setChecks(toggle(checks, c.id))} />
              {c.label} <span className="tag">{c.owasp}</span>
            </label>
          ))}
        </div>
        <div className="form-row">
          <label>Auth header for a test account (optional, never stored)
            <input type="password" placeholder="Authorization: Bearer eyJ…" value={authHeader} onChange={(e) => setAuthHeader(e.target.value)} autoComplete="off" />
          </label>
          <label>Max requests<input type="number" min={1} max={5000} value={maxRequests} onChange={(e) => setMaxRequests(Number(e.target.value))} /></label>
          <label>Delay (ms)<input type="number" min={0} max={10000} value={delayMs} onChange={(e) => setDelayMs(Number(e.target.value))} /></label>
        </div>
        <button className="primary" disabled={confirmedSelected.length === 0 || checks.size === 0 || starting} onClick={run}>
          Run checks on {confirmedSelected.length} host{confirmedSelected.length === 1 ? "" : "s"}
        </button>
        {confirmedSelected.length === 0 && <span className="muted small"> Confirm and select at least one host.</span>}
      </section>

      <section className="card">
        <h3>Runs</h3>
        {runs.length === 0 ? <Empty>No runs yet.</Empty> : runs.map((r) => (
          <details key={r.id} className="run">
            <summary>
              #{r.id} <StatusPill status={r.status} /> {r.hosts.join(", ")} · {r.requests_sent} requests · {r.findings} findings
              <span className="muted small"> · {fmtDate(r.created_at)}</span>
            </summary>
            {r.error && <div className="error">{r.error}</div>}
            <pre className="log">{r.log.join("\n") || "(no log yet)"}</pre>
          </details>
        ))}
      </section>
    </>
  );
}
