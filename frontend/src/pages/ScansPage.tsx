import { useCallback, useEffect, useRef, useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import { api, isBusy, type ScanSummary } from "../api";
import { Empty, ErrorBox, StatusPill, fmtBytes, fmtDate } from "../components/ui";

export default function ScansPage() {
  const [scans, setScans] = useState<ScanSummary[]>([]);
  const [error, setError] = useState<unknown>(null);
  const [uploading, setUploading] = useState(false);
  const [decompile, setDecompile] = useState(true);
  const [dragOver, setDragOver] = useState(false);
  const [jadx, setJadx] = useState<string | null | undefined>(undefined);
  const input = useRef<HTMLInputElement>(null);
  const navigate = useNavigate();

  const load = useCallback(() => api.scans().then(setScans).catch(setError), []);

  useEffect(() => {
    load();
    api.health().then((h) => setJadx(h.jadx.version)).catch(() => setJadx(null));
  }, [load]);

  useEffect(() => {
    if (!scans.some((s) => isBusy(s.status))) return;
    const t = setInterval(load, 2000);
    return () => clearInterval(t);
  }, [scans, load]);

  const upload = async (file: File | undefined) => {
    if (!file) return;
    setError(null);
    setUploading(true);
    try {
      const scan = await api.upload(file, decompile);
      navigate(`/scans/${scan.id}`);
    } catch (e) {
      setError(e);
    } finally {
      setUploading(false);
    }
  };

  const remove = async (id: number) => {
    if (!window.confirm(`Delete scan #${id} and its decompiled output?`)) return;
    await api.remove(id).catch(setError);
    load();
  };

  return (
    <>
      <section className="card">
        <h2>Analyse an APK or App Bundle</h2>
        <div
          className={`dropzone ${dragOver ? "over" : ""}`}
          onDragOver={(e) => {
            e.preventDefault();
            setDragOver(true);
          }}
          onDragLeave={() => setDragOver(false)}
          onDrop={(e) => {
            e.preventDefault();
            setDragOver(false);
            upload(e.dataTransfer.files[0]);
          }}
          onClick={() => input.current?.click()}
          role="button"
          tabIndex={0}
        >
          {uploading ? "Uploading…" : "Drop an .apk or .aab here, or click to choose one"}
          <input ref={input} type="file" accept=".apk,.aab" hidden onChange={(e) => upload(e.target.files?.[0])} />
        </div>
        <label className="check">
          <input type="checkbox" checked={decompile} onChange={(e) => setDecompile(e.target.checked)} />
          Decompile with jadx {jadx === null && <span className="warn">(jadx not found on the server)</span>}
          {jadx && <span className="muted">(jadx {jadx})</span>}
        </label>
        <p className="muted small">
          Only analyse apps you own or are authorised to test. Static analysis never contacts the app's servers.
        </p>
        <ErrorBox error={error} />
      </section>

      <section className="card">
        <h2>Scans</h2>
        {scans.length === 0 ? (
          <Empty>No scans yet.</Empty>
        ) : (
          <table className="table">
            <thead>
              <tr>
                <th>#</th>
                <th>App</th>
                <th>File</th>
                <th>Size</th>
                <th>Status</th>
                <th>Started</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {scans.map((s) => (
                <tr key={s.id}>
                  <td>{s.id}</td>
                  <td>
                    <Link to={`/scans/${s.id}`}>{s.package ?? "(pending)"}</Link>
                  </td>
                  <td className="mono small">{s.filename} <span className="tag">{s.format}</span></td>
                  <td>{fmtBytes(s.size)}</td>
                  <td>
                    <StatusPill status={s.status} />
                  </td>
                  <td className="small">{fmtDate(s.created_at)}</td>
                  <td>
                    <button className="link danger" onClick={() => remove(s.id)}>
                      Delete
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </section>
    </>
  );
}
