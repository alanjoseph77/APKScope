import React from "react";
import ReactDOM from "react-dom/client";
import { BrowserRouter, Link, Route, Routes } from "react-router-dom";
import ScansPage from "./pages/ScansPage";
import ScanPage from "./pages/ScanPage";
import "./styles.css";

function App() {
  return (
    <BrowserRouter>
      <header className="topbar">
        <Link to="/" className="brand">
          APKScope
        </Link>
        <span className="tagline">APK and API security analysis, for apps you are authorised to test</span>
      </header>
      <main className="container">
        <Routes>
          <Route path="/" element={<ScansPage />} />
          <Route path="/scans/:id/*" element={<ScanPage />} />
          <Route path="*" element={<p>Not found. <Link to="/">Back to scans</Link></p>} />
        </Routes>
      </main>
    </BrowserRouter>
  );
}

ReactDOM.createRoot(document.getElementById("root")!).render(
  <React.StrictMode>
    <App />
  </React.StrictMode>,
);
