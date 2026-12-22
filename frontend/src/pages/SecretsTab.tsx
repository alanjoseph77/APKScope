import { useEffect, useState } from "react";
import { api, type Secret } from "../api";
import { ConfidenceMeter, Empty, ErrorBox, SeverityBadge, csv, download } from "../components/ui";

export default function SecretsTab({ scanId, ready }: { scanId: number; ready: boolean }) {
  const [rows, setRows] = useState<Secret[] | null>(null);
  const [error, setError] = useState<unknown>(null);
  const [showLow, setShowLow] = useState(false);

  useEffect(() => {
    if (ready) api.secrets(scanId).then(setRows).catch(setError);
  }, [scanId, ready]);

  const all = rows ?? [];
  const low = all.filter((s) => s.confidence === "low").length;
  const shown = all.filter((s) => showLow || s.confidence !== "low");

  return (
    <section className="card">
      <div className="card-head">
        <h3>Hardcoded secrets</h3>
        <span className="spacer" />
        {low > 0 && (
          <label className="check small"><input type="checkbox" checked={showLow} onChange={(e) => setShowLow(e.target.checked)} /> Show {low} low-confidence</label>
        )}
        <button className="small" disabled={!shown.length} onClick={() => download(`apkscope-secrets-${scanId}.csv`, csv([
          ["type", "severity", "confidence", "redacted", "fingerprint", "file", "line"],
          ...shown.map((s) => [s.title, s.severity, s.confidence, s.redacted, s.fingerprint, s.location.file, s.location.line]),
        ]))}>⇩ CSV</button>
      </div>
      <p className="muted small">Values are redacted. Open the file and line to see the full value. Rotate anything real, and move it to your server.</p>
      <ErrorBox error={error} />
      {!ready ? <Empty icon="⏳">Waiting for the scan to finish…</Empty> : rows === null ? <Empty>Loading…</Empty> : shown.length === 0 ? (
        <Empty icon="🔒">{all.length ? "Only low-confidence matches; tick the box above to see them." : "No hardcoded secrets found."}</Empty>
      ) : (
        <div className="table-wrap">
          <table className="table stack">
            <thead><tr><th>Severity</th><th>Type</th><th>Value</th><th>Confidence</th><th>Location</th></tr></thead>
            <tbody>
              {shown.map((s) => (
                <tr key={s.fingerprint}>
                  <td><SeverityBadge severity={s.severity} /></td>
                  <td><b>{s.title}</b></td>
                  <td className="mono small" title={`sha256 ${s.fingerprint}`}>{s.redacted}</td>
                  <td data-label="Confidence"><ConfidenceMeter value={s.confidence} /> <span className="muted small">entropy {s.entropy}</span></td>
                  <td data-label="Location" className="mono small">{s.location.file}:{s.location.line}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}
