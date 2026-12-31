import { useEffect, useState } from "react";
import { AlertTriangle, Moon, RefreshCw, ShieldCheck, Sun } from "lucide-react";
import { bootstrap, call, errorText, onAppEvent } from "./lib/api";
import { cx } from "./lib/format";
import { metaFor, NAV_GROUPS, type PageContext, type PageId } from "./nav";
import type { BootstrapInfo, DashboardData, SettingsData, UiMode } from "./types";
import { ToastProvider, useToast } from "./components/ui";
import CommandCenterPage from "./pages/CommandCenterPage";
import LiveNetworkPage from "./pages/LiveNetworkPage";
import ThreatDetectionPage from "./pages/ThreatDetectionPage";
import ApplicationsPage from "./pages/ApplicationsPage";
import FileIntegrityPage from "./pages/FileIntegrityPage";
import VulnerabilitiesPage from "./pages/VulnerabilitiesPage";
import PrivacyPage from "./pages/PrivacyPage";
import SecurityHealthPage from "./pages/SecurityHealthPage";
import TimelinePage from "./pages/TimelinePage";
import AssistantPage from "./pages/AssistantPage";
import ProtectionCenterPage from "./pages/ProtectionCenterPage";
import ReportsPage from "./pages/ReportsPage";
import SettingsPage from "./pages/SettingsPage";

function BrandMark({ size = 38 }: { size?: number }) {
  return (
    <div className="brand-mark" style={{ width: size, height: size, borderRadius: size * 0.29 }} aria-hidden="true">
      <svg width={size * 0.66} height={size * 0.66} viewBox="0 0 64 64" fill="none">
        <path d="M32 5 L55 13 V32 C55 46 45 55 32 60 C19 55 9 46 9 32 V13 Z" fill="#0c3042" stroke="#35e0a4" strokeWidth="3.4" strokeLinejoin="round" />
        <path d="M32 20 L42 35 L32 31 Z" fill="#62f0c4" />
        <path d="M32 44 L22 29 L32 33 Z" fill="#eaf8ff" />
        <circle cx="32" cy="32" r="3.6" fill="#071827" stroke="#eaf8ff" strokeWidth="1.6" />
      </svg>
    </div>
  );
}

function BootScreen({ error, onRetry }: { error: string | null; onRetry: () => void }) {
  return (
    <div className="boot-screen">
      <div className="boot-card">
        <BrandMark size={62} />
        <h1>GuardPilot</h1>
        <p>Your computer. Your network. Your security. Explained.</p>
        {error ? (
          <>
            <div className="boot-error"><strong>GuardPilot could not start its local service.</strong><br />{error}</div>
            <button className="btn btn-primary" onClick={onRetry}><RefreshCw size={14} /> Try again</button>
          </>
        ) : (
          <div className="row muted" style={{ marginTop: 8 }}><span className="spin" style={{ display: "inline-flex" }}><RefreshCw size={15} /></span> Opening the local security database…</div>
        )}
      </div>
    </div>
  );
}

function Shell() {
  const toast = useToast();
  const [info, setInfo] = useState<BootstrapInfo | null>(null);
  const [bootError, setBootError] = useState<string | null>(null);
  const [settings, setSettings] = useState<SettingsData | null>(null);
  const [page, setPage] = useState<PageId>("command");
  const [context, setContext] = useState<PageContext>({});
  const [dashboard, setDashboard] = useState<DashboardData | null>(null);
  const [live, setLive] = useState(false);
  const [recoveryDismissed, setRecoveryDismissed] = useState(false);

  const boot = async () => {
    setBootError(null);
    try {
      const b = await bootstrap();
      const s = await call<SettingsData>("get_settings");
      setInfo(b);
      setSettings(s);
      setLive(true);
    } catch (e) {
      setBootError(errorText(e));
    }
  };

  useEffect(() => { void boot(); }, []);

  // Apply theme immediately, including before the settings request finishes.
  useEffect(() => {
    const dark = (settings?.theme ?? "dark") === "dark";
    document.documentElement.classList.toggle("dark", dark);
    document.documentElement.style.colorScheme = dark ? "dark" : "light";
  }, [settings?.theme]);

  useEffect(() => {
    if (!info || !settings) return;
    setLive(true);
    let alive = true;
    let timer: ReturnType<typeof setTimeout> | undefined;
    const refresh = async () => {
      try {
        const d = await call<DashboardData>("get_dashboard");
        if (alive) { setDashboard(d); setLive(true); }
      } catch {
        if (alive) setLive(false);
      } finally {
        if (alive) timer = setTimeout(refresh, 7000);
      }
    };
    void refresh();
    const unlisteners: Array<() => void> = [];
    const wire = async () => {
      for (const name of ["gp://alert", "gp://event", "gp://connection", "gp://action", "gp://posture", "gp://vuln", "gp://file", "gp://intel", "gp://ready"]) {
        const un = await onAppEvent(name, () => { setLive(true); });
        if (alive) unlisteners.push(un); else un();
      }
    };
    void wire();
    return () => {
      alive = false;
      if (timer) clearTimeout(timer);
      unlisteners.forEach((u) => u());
    };
  }, [info?.token, info?.rulesetHash, settings !== null]);

  // Refresh shell status when a meaningful event arrives.
  useEffect(() => {
    if (!info || !settings) return;
    let timer: ReturnType<typeof setTimeout> | undefined;
    let alive = true;
    const unlisteners: Array<() => void> = [];
    const schedule = () => {
      if (timer) clearTimeout(timer);
      timer = setTimeout(async () => {
        try {
          const d = await call<DashboardData>("get_dashboard");
          if (alive) { setDashboard(d); setLive(true); }
        } catch { /* the periodic refresh will retry */ }
      }, 600);
    };
    const wire = async () => {
      for (const name of ["gp://alert", "gp://action", "gp://posture", "gp://vuln", "gp://intel", "gp://ready"]) {
        const un = await onAppEvent(name, schedule);
        if (alive) unlisteners.push(un); else un();
      }
    };
    void wire();
    return () => { alive = false; if (timer) clearTimeout(timer); unlisteners.forEach((u) => u()); };
  }, [info?.token, settings !== null]);

  const saveSettings = async (patch: Partial<SettingsData>) => {
    if (!settings) return;
    const previous = settings;
    const merged = { ...settings, ...patch } as SettingsData;
    setSettings(merged);
    try {
      const saved = await call<SettingsData>("update_settings", { settings: merged });
      setSettings(saved);
      toast.push("Settings saved locally.", "success");
    } catch (e) {
      setSettings(previous);
      toast.push(errorText(e), "error");
    }
  };

  const navigate = (next: PageId, ctx?: PageContext) => {
    setPage(next);
    setContext(ctx ? { ...ctx, nonce: Date.now() } : {});
    const scroller = document.getElementById("gp-content");
    if (scroller) scroller.scrollTop = 0;
  };

  const mode = (settings?.uiMode ?? "simple") as UiMode;
  const theme = settings?.theme ?? "dark";

  const renderPage = () => {
    if (!info || !settings) return null;
    const props = { mode, bootstrap: info, onNavigate: navigate, context };
    switch (page) {
      case "command": return <CommandCenterPage {...props} />;
      case "network": return <LiveNetworkPage {...props} />;
      case "threats": return <ThreatDetectionPage {...props} />;
      case "applications": return <ApplicationsPage {...props} />;
      case "files": return <FileIntegrityPage {...props} />;
      case "vulnerabilities": return <VulnerabilitiesPage {...props} />;
      case "privacy": return <PrivacyPage {...props} />;
      case "health": return <SecurityHealthPage {...props} />;
      case "timeline": return <TimelinePage {...props} />;
      case "assistant": return <AssistantPage {...props} />;
      case "protection": return <ProtectionCenterPage {...props} />;
      case "reports": return <ReportsPage {...props} />;
      case "settings": return <SettingsPage {...props} settings={settings} onSaveSettings={saveSettings} />;
      default: return null;
    }
  };

  if (!info || !settings) return <BootScreen error={bootError} onRetry={() => void boot()} />;

  const meta = metaFor(page);
  const alertCount = dashboard?.activeAlerts ?? 0;
  const sensorsHealthy = dashboard?.sensorsHealthy ?? 0;
  const sensorsTotal = dashboard?.sensorsTotal ?? 5;
  const monitoring = dashboard?.monitoringActive ?? false;

  return (
    <div className="app-shell">
      <aside className="sidebar" aria-label="Main navigation">
        <div className="sidebar-top">
          <div className="brand">
            <BrandMark />
            <div className="brand-text">
              <div className="brand-name">GuardPilot</div>
              <div className="brand-tag">Local security, explained</div>
            </div>
          </div>
        </div>
        <nav className="sidebar-scroll">
          {NAV_GROUPS.map((group) => (
            <div className="nav-group" key={group.title}>
              <div className="nav-group-title">{group.title}</div>
              {group.items.map((item) => {
                const Icon = item.icon;
                const active = page === item.id;
                return (
                  <button key={item.id} className={cx("nav-item", active && "active")} onClick={() => navigate(item.id)} title={item.label} aria-label={item.label} aria-current={active ? "page" : undefined}>
                    <Icon className="nav-icon" size={17} strokeWidth={1.9} />
                    <span className="nav-label">{item.label}</span>
                    {item.id === "threats" && alertCount > 0 && <span className="nav-badge" title={`${alertCount} active alert${alertCount === 1 ? "" : "s"}`}>{alertCount > 99 ? "99+" : alertCount}</span>}
                    {item.id === "network" && monitoring && <span className="nav-badge live" title="Network monitoring is active">live</span>}
                  </button>
                );
              })}
            </div>
          ))}
        </nav>
        <div className="sidebar-foot">
          <div className="row" style={{ gap: 7 }}>
            <span className="local-pill" title="GuardPilot stores data on this device and does not use cloud services."><ShieldCheck size={12} /><span>Local only</span></span>
            <span className="foot-text tiny" style={{ marginLeft: "auto", opacity: .7 }}>v{info.version}</span>
          </div>
          <div className="foot-text" style={{ marginTop: 9, display: "flex", alignItems: "center", gap: 6 }}>
            <span className="sensor-dot" style={{ marginTop: 0, background: monitoring ? "#35e0a4" : "#f6b44a", boxShadow: monitoring ? "0 0 0 3px rgba(53,224,164,.12)" : "0 0 0 3px rgba(246,180,74,.12)" }} />
            {sensorsHealthy}/{sensorsTotal} monitors active
          </div>
        </div>
      </aside>

      <div className="main">
        <header className="topbar">
          <div className="topbar-title">
            <h1>{meta.label}</h1>
            <p>{meta.short}</p>
          </div>
          <div className="topbar-actions">
            <div className="seg" role="group" aria-label="Interface detail mode">
              {(["simple", "advanced", "expert"] as UiMode[]).map((m) => (
                <button key={m} className={cx("seg-btn", mode === m && "active")} onClick={() => { if (m !== mode) void saveSettings({ uiMode: m }); }}
                  title={m === "simple" ? "Plain language. Only the details you need to act." : m === "advanced" ? "Adds IP addresses, paths, ports and evidence." : "Adds rule IDs, raw event data, hashes and scoring weights."}>
                  {m === "simple" ? "Simple" : m === "advanced" ? "Advanced" : "Expert"}
                </button>
              ))}
            </div>
            <button className="icon-btn" onClick={() => void saveSettings({ theme: theme === "dark" ? "light" : "dark" })} title={theme === "dark" ? "Switch to light theme" : "Switch to dark theme"} aria-label="Toggle theme">
              {theme === "dark" ? <Sun size={16} /> : <Moon size={16} />}
            </button>
            <span className={cx("badge", live ? "badge-green" : "badge-amber")} title={live ? "The local GuardPilot service is responding." : "The local service did not respond to the latest check."}>
              <span className="dot" style={live ? { animation: "pulseSoft 2.4s ease-in-out infinite" } : undefined} /> {live ? "Live" : "Reconnecting"}
            </span>
          </div>
        </header>

        <main className="content" id="gp-content">
          <div className="page">
            {info.recoveryNotice && !recoveryDismissed && (
              <div className="banner banner-warn" role="alert">
                <AlertTriangle size={16} />
                <div className="grow"><strong>Database recovery notice.</strong> {info.recoveryNotice}</div>
                <button className="btn btn-sm" onClick={() => setRecoveryDismissed(true)}>Dismiss</button>
              </div>
            )}
            {renderPage()}
          </div>
        </main>
      </div>
    </div>
  );
}

export default function App() {
  return (
    <ToastProvider>
      <Shell />
    </ToastProvider>
  );
}
