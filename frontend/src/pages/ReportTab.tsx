import { useEffect, useState } from "react";
import { api, type Finding, type ScanDetail } from "../api";
import { SEVERITIES, SeverityBadge, Stat } from "../components/ui";

export default function ReportTab({ scanId, scan }: { scanId: number; scan: ScanDetail }) {
  const [findings, setFindings] = useState<Finding[]>([]);
  useEffect(() => {
    if (scan.status === "done") api.findings(scanId).then(setFindings).catch(() => setFindings([]));
  }, [scanId, scan.status]);
  const disabled = scan.status !== "done";

  return (
    <section className="card">
      <h3>Report</h3>
      <div className="stats">
        {SEVERITIES.map((s) => (
          <Stat key={s} label={s} value={<><SeverityBadge severity={s} /> {findings.filter((f) => f.severity === s).length}</>} />
        ))}
      </div>
      <p>The report has every finding with severity, OWASP API Top 10 (2023) category, evidence and fix advice, plus the host and endpoint inventory and active check runs.</p>
      <div className="actions left">
        <a className={`button primary ${disabled ? "disabled" : ""}`} href={disabled ? undefined : api.reportUrl(scanId, "pdf")}>Download PDF</a>
        <a className={`button ${disabled ? "disabled" : ""}`} href={disabled ? undefined : api.reportUrl(scanId, "json")}>Download JSON</a>
      </div>
      <p className="muted small">Secrets appear redacted in reports; open the file and line shown to see a full value.</p>
    </section>
  );
}
