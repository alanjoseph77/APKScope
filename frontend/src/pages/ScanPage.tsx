import { useCallback, useEffect, useState } from "react";
import { Link, NavLink, Route, Routes, useParams } from "react-router-dom";
import { api, isBusy, type ScanDetail } from "../api";
import { ErrorBox, ProgressBar, RiskRing, StatusPill, riskLevel } from "../components/ui";
import EndpointsTab from "./EndpointsTab";
import FindingsTab from "./FindingsTab";
import HostsTab from "./HostsTab";
import OverviewTab from "./OverviewTab";
import ReportTab from "./ReportTab";
import SecretsTab from "./SecretsTab";

export default function ScanPage() {
  const id = Number(useParams().id);
  const [scan, setScan] = useState<ScanDetail | null>(null);
  const [error, setError] = useState<unknown>(null);

  const load = useCallback(() => api.scan(id).then(setScan).catch(setError), [id]);
  useEffect(() => {
    load();
  }, [load]);
  useEffect(() => {
    if (!scan || !isBusy(scan.status)) return;
    const t = setInterval(load, 2000);
    return () => clearInterval(t);
  }, [scan, load]);

  if (error) return <ErrorBox error={error} />;
  if (!scan) return <p className="muted">Loading…</p>;
  const m = scan.manifest;
  const x = scan.extraction_stats as Record<string, number> | null;
  const ready = scan.status === "done";
  const findings = Object.values(scan.severity_counts).reduce((a, b) => a + (b ?? 0), 0);
  const tabs: [string, string, number | null][] = [
    ["", "Overview", null],
    ["findings", "Findings", ready ? findings : null],
    ["endpoints", "Endpoints", ready ? scan.endpoint_count : null],
    ["secrets", "Secrets", x ? (x.secrets ?? 0) : null],
    ["hosts", "Hosts & active checks", x ? (x.hosts ?? null) : null],
    ["report", "Report", null],
  ];

  return (
    <>
      <div className="scan-head">
        <div className="risk" style={{ minWidth: 0 }}>
          {ready && <RiskRing score={scan.risk_score} />}
          <div style={{ minWidth: 0 }}>
            <Link to="/" className="crumb">← All scans</Link>
            <h1>
              {m?.app_label ?? scan.package ?? scan.filename} <StatusPill status={scan.status} />
            </h1>
            <div className="muted small mono" style={{ overflowWrap: "anywhere" }}>
              {scan.package}
              {m?.version_name && ` · v${m.version_name} (${m.version_code})`} · {scan.format.toUpperCase()}
              {ready && <> · <span style={{ color: riskLevel(scan.risk_score).color }}>{riskLevel(scan.risk_score).label}</span></>}
            </div>
          </div>
        </div>
        <div className="row">
          {ready && <Link className="button" to={`/compare?head=${id}`}>Compare versions</Link>}
          <button onClick={() => api.rerun(id).then(load).catch(setError)} disabled={isBusy(scan.status)}>
            ↻ Re-run
          </button>
        </div>
      </div>
      {scan.error && <div className="error">{scan.error}</div>}
      <nav className="tabs">
        {tabs.map(([path, label, count]) => (
          <NavLink key={path} to={path} end className={({ isActive }) => (isActive ? "active" : "")}>
            {label}
            {count !== null && <span className="count">{count}</span>}
          </NavLink>
        ))}
      </nav>
      {isBusy(scan.status) && <ProgressBar status={scan.status} progress={scan.progress} />}
      <Routes>
        <Route index element={<OverviewTab scan={scan} />} />
        <Route path="endpoints" element={<EndpointsTab scanId={id} ready={ready} />} />
        <Route path="secrets" element={<SecretsTab scanId={id} ready={ready} />} />
        <Route path="hosts" element={<HostsTab scanId={id} ready={ready} />} />
        <Route path="findings" element={<FindingsTab scanId={id} ready={ready} onChange={load} />} />
        <Route path="report" element={<ReportTab scanId={id} scan={scan} />} />
      </Routes>
    </>
  );
}
