import { api, type ScanDetail } from "../api";
import { RiskRing, SeverityBar, SeverityCounts, riskLevel } from "../components/ui";

export default function ReportTab({ scanId, scan }: { scanId: number; scan: ScanDetail }) {
  const disabled = scan.status !== "done";
  return (
    <section className="card">
      <div className="risk" style={{ marginBottom: 16 }}>
        <RiskRing score={disabled ? null : scan.risk_score} />
        <div style={{ flex: 1 }}>
          <h3 style={{ marginBottom: 4 }}>Security report · {riskLevel(disabled ? null : scan.risk_score).label}</h3>
          <SeverityBar counts={scan.severity_counts} />
          <div style={{ marginTop: 6 }}><SeverityCounts counts={scan.severity_counts} /></div>
        </div>
      </div>
      <p>Every open finding with severity, OWASP API Top 10 (2023) category, evidence and how to fix it, plus the host and endpoint inventory, secrets (redacted) and active check runs. Findings you marked as false positives are left out of the PDF.</p>
      <div className="actions left">
        <a className={`button primary ${disabled ? "disabled" : ""}`} href={disabled ? undefined : api.reportUrl(scanId, "pdf")}>⇩ Download PDF</a>
        <a className={`button ${disabled ? "disabled" : ""}`} href={disabled ? undefined : api.reportUrl(scanId, "json")}>⇩ Download JSON</a>
      </div>
      <p className="muted small" style={{ marginTop: 12 }}>CSV exports of endpoints and secrets are on their tabs. The JSON report is machine-readable for CI or other tools.</p>
    </section>
  );
}
