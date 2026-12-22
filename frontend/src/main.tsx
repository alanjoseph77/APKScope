import React, { useEffect, useState } from "react";
import ReactDOM from "react-dom/client";
import { BrowserRouter, Link, NavLink, Route, Routes } from "react-router-dom";
import { api } from "./api";
import { useTheme } from "./components/ui";
import ComparePage from "./pages/ComparePage";
import ScanPage from "./pages/ScanPage";
import ScansPage from "./pages/ScansPage";
import "./styles.css";

function App() {
  const [theme, toggleTheme] = useTheme();
  const [health, setHealth] = useState<{ version: string; jadx: string | null } | null>(null);
  useEffect(() => {
    api.health().then((h) => setHealth({ version: h.version, jadx: h.jadx.version })).catch(() => setHealth(null));
  }, []);

  return (
    <BrowserRouter>
      <header className="topbar">
        <Link to="/" className="brand">
          <span className="logo" aria-hidden>A</span>
          APKScope
        </Link>
        <nav className="topnav">
          <NavLink to="/" end>Scans</NavLink>
          <NavLink to="/compare">Compare</NavLink>
        </nav>
        <span className="spacer" />
        {health && (
          <span className="status" title={health.jadx ? `jadx ${health.jadx}` : "jadx not found: run apkscope setup"}>
            <span className={`dot ${health.jadx ? "ok" : "bad"}`} /> {health.jadx ? "Ready" : "jadx missing"} · v{health.version}
          </span>
        )}
        <button className="ghost" onClick={toggleTheme} aria-label={`Switch to ${theme === "dark" ? "light" : "dark"} theme`} title="Toggle theme">
          {theme === "dark" ? "☀" : "☾"}
        </button>
      </header>
      <main className="container">
        <Routes>
          <Route path="/" element={<ScansPage />} />
          <Route path="/compare" element={<ComparePage />} />
          <Route path="/scans/:id/*" element={<ScanPage />} />
          <Route path="*" element={<p>Not found. <Link to="/">Back to scans</Link></p>} />
        </Routes>
      </main>
      <footer className="footer">
        Runs on your computer. Only analyse apps you own or are authorised to test.
      </footer>
    </BrowserRouter>
  );
}

ReactDOM.createRoot(document.getElementById("root")!).render(
  <React.StrictMode>
    <App />
  </React.StrictMode>,
);
