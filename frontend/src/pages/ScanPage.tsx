import { useCallback, useEffect, useState } from "react";
import { Link, NavLink, Route, Routes, useParams } from "react-router-dom";
import { api, isBusy, type ScanDetail } from "../api";
import { ErrorBox, StatusPill } from "../components/ui";
import EndpointsTab from "./EndpointsTab";
import FindingsTab from "./FindingsTab";
import HostsTab from "./HostsTab";
import OverviewTab from "./OverviewTab";
import ReportTab from "./ReportTab";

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
  const ready = scan.status === "done";
  const tabs: [string, string][] = [
    ["", "Overview"],
    ["endpoints", "Endpoints"],
    ["hosts", "Hosts & active checks"],
    ["findings", "Findings"],
    ["report", "Report"],
  ];

  return (
    <>
      <div className="scan-head">
        <div>
          <Link to="/" className="muted small">
            ← All scans
          </Link>
          <h1>
            {m?.app_label ?? scan.package ?? scan.filename} <StatusPill status={scan.status} />
          </h1>
          <div className="muted small mono">
            {scan.package} {m && `v${m.version_name} (${m.version_code})`} · {scan.sha256.slice(0, 16)}…
          </div>
        </div>
        <button onClick={() => api.rerun(id).then(load).catch(setError)} disabled={isBusy(scan.status)}>
          Re-run analysis
        </button>
      </div>
      {scan.error && <div className="error">{scan.error}</div>}
      <nav className="tabs">
        {tabs.map(([path, label]) => (
          <NavLink key={path} to={path} end className={({ isActive }) => (isActive ? "active" : "")}>
            {label}
          </NavLink>
        ))}
      </nav>
      {!ready && isBusy(scan.status) && <p className="muted">Analysis is running ({scan.status}); results appear when it finishes.</p>}
      <Routes>
        <Route index element={<OverviewTab scan={scan} />} />
        <Route path="endpoints" element={<EndpointsTab scanId={id} ready={ready} />} />
        <Route path="hosts" element={<HostsTab scanId={id} ready={ready} />} />
        <Route path="findings" element={<FindingsTab scanId={id} ready={ready} />} />
        <Route path="report" element={<ReportTab scanId={id} scan={scan} />} />
      </Routes>
    </>
  );
}
