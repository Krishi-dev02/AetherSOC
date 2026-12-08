import { useCallback, useEffect, useRef, useState } from "react";

const API = import.meta.env.VITE_API_URL ?? "http://localhost:8000";

async function call(path, method = "POST") {
  const res = await fetch(`${API}${path}`, { method });
  if (!res.ok) throw new Error(`Request failed (${res.status})`);
  return res.json();
}

const btn =
  "rounded-lg border border-white/10 bg-white/10 px-3 py-1.5 text-sm font-medium text-white " +
  "transition hover:bg-white/20 disabled:cursor-wait disabled:opacity-50";

/**
 * Demo controls for AetherSOC. Put <DemoControls onChange={loadData} /> anywhere in the dashboard.
 * `onChange` should re-fetch /api/alerts and /api/stats. It is called after every action and
 * whenever demo mode adds a new alert.
 */
export default function DemoControls({ onChange }) {
  const [status, setStatus] = useState({ running: false, created: 0 });
  const [busy, setBusy] = useState("");
  const [error, setError] = useState("");
  const [confirmClear, setConfirmClear] = useState(false);
  const lastCreated = useRef(0);

  const refresh = useCallback(async () => {
    try {
      const s = await call("/api/demo/status", "GET");
      setStatus(s);
      setError("");
      if (s.created !== lastCreated.current) {
        lastCreated.current = s.created;
        onChange?.();
      }
    } catch {
      setError("Backend not reachable. Is it running on port 8000?");
    }
  }, [onChange]);

  useEffect(() => {
    refresh();
    const id = setInterval(refresh, 3000);
    return () => clearInterval(id);
  }, [refresh]);

  const run = async (label, path) => {
    setBusy(label);
    try {
      await call(path);
      setError("");
      await refresh();
      onChange?.();
    } catch (e) {
      setError(e.message);
    } finally {
      setBusy("");
    }
  };

  const clearAll = () => {
    if (!confirmClear) {
      setConfirmClear(true);
      setTimeout(() => setConfirmClear(false), 4000);
      return;
    }
    setConfirmClear(false);
    run("clear", "/api/demo/clear?confirm=true");
  };

  return (
    <section className="rounded-2xl border border-white/10 bg-white/5 p-4 backdrop-blur" aria-label="Demo mode">
      <div className="flex flex-wrap items-center gap-3">
        <h2 className="mr-2 text-sm font-semibold uppercase tracking-wide text-white/70">
          Demo mode
          <span className={`ml-2 inline-block h-2 w-2 rounded-full ${status.running ? "animate-pulse bg-emerald-400" : "bg-white/30"}`} />
        </h2>

        {status.running ? (
          <button className={btn} disabled={!!busy} onClick={() => run("stop", "/api/demo/stop")}>
            Stop demo
          </button>
        ) : (
          <button className={btn} disabled={!!busy} onClick={() => run("start", "/api/demo/start?interval=4&auto_triage=true")}>
            Start demo
          </button>
        )}
        <button className={btn} disabled={!!busy} onClick={() => run("burst", "/api/demo/burst?count=5")}>
          Add 5 alerts
        </button>
        <button className={btn} disabled={!!busy} onClick={() => run("triage", "/api/alerts/triage-all?limit=10")}>
          {busy === "triage" ? "Triaging..." : "Triage all new"}
        </button>
        <button className={`${btn} ${confirmClear ? "!bg-red-500/60" : ""}`} disabled={!!busy} onClick={clearAll}>
          {confirmClear ? "Click again to delete all" : "Clear all"}
        </button>

        {status.running && <span className="text-xs text-white/60">{status.created} alerts added this run</span>}
      </div>
      {error && <p className="mt-2 text-sm text-red-300" role="alert">{error}</p>}
    </section>
  );
}
