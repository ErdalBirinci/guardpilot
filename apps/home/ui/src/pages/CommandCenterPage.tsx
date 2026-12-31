import { useEffect, useState, type ReactNode } from "react";
import {
  Activity, AlertTriangle, AppWindow, ArrowRight, Bot, Bug, CheckCircle2, FileSearch, Gauge, History, Lightbulb, Network, Radar, ShieldAlert, ShieldCheck, Sparkles,
} from "lucide-react";
import { call, onAppEvent } from "../lib/api";
import { classificationLabel, cx, formatTime, relativeTime, titleCase } from "../lib/format";
import { usePoll } from "../hooks/useApi";
import type { PageProps } from "../nav";
import type { AlertRow, ChangeReport, DashboardData, DashboardActivityBucket } from "../types";
import { AlertDrawer } from "../components/AlertDetail";
import { ActionModal, type ActionRequest } from "../components/ActionModal";
import { Badge, ClassificationBadge, EmptyState, ErrorBanner, LoadingBlock, PageHeader, ScoreRing, SeverityBadge, StatCard } from "../components/ui";

function ActivityChart({ buckets, simple }: { buckets: DashboardActivityBucket[]; simple: boolean }) {
  const width = 640;
  const height = 160;
  const padL = 6;
  const padB = 22;
  const padT = 8;
  const max = Math.max(4, ...buckets.map((b) => b.normal + b.suspicious + b.malicious));
  const slot = (width - padL * 2) / Math.max(1, buckets.length);
  const barW = Math.min(24, slot * 0.56);
  const plotH = height - padB - padT;
  return (
    <div>
      <svg viewBox={`0 0 ${width} ${height}`} className="chart-wrap" role="img" aria-label="Security events per five-minute interval in the last hour, grouped by classification">
        {[0.25, 0.5, 0.75, 1].map((f) => (
          <line key={f} x1={padL} x2={width - padL} y1={padT + plotH * (1 - f)} y2={padT + plotH * (1 - f)} stroke="currentColor" strokeOpacity="0.08" strokeDasharray="3 4" />
        ))}
        <line x1={padL} x2={width - padL} y1={padT + plotH} y2={padT + plotH} stroke="currentColor" strokeOpacity="0.16" />
        {buckets.map((b, i) => {
          const x = padL + i * slot + (slot - barW) / 2;
          const nH = (b.normal / max) * plotH;
          const sH = (b.suspicious / max) * plotH;
          const mH = (b.malicious / max) * plotH;
          let y = padT + plotH;
          return (
            <g key={b.start}>
              <title>{`${b.label}: ${b.normal} normal, ${b.suspicious} suspicious, ${b.malicious} malicious`}</title>
              {nH > 0 && <rect x={x} y={y - nH} width={barW} height={Math.max(2, nH)} rx="3" fill="var(--accent)" opacity="0.78" />}
              {y -= nH}
              {sH > 0 && <rect x={x} y={y - sH} width={barW} height={Math.max(2, sH)} rx="2" fill="var(--amber)" />}
              {y -= sH}
              {mH > 0 && <rect x={x} y={y - mH} width={barW} height={Math.max(2, mH)} rx="2" fill="var(--red)" />}
              {i % (buckets.length > 8 ? 2 : 1) === 0 && (
                <text x={padL + i * slot + slot / 2} y={height - 6} textAnchor="middle" fontSize="10" fill="currentColor" opacity="0.52">{b.label}</text>
              )}
            </g>
          );
        })}
      </svg>
      <div className="chart-legend" style={{ marginTop: 8 }}>
        <span><i style={{ background: "var(--accent)" }} /> Normal({simple ? "routine" : "normal"})</span>
        <span><i style={{ background: "var(--amber)" }} /> Suspicious</span>
        <span><i style={{ background: "var(--red)" }} /> Malicious</span>
        <span className="faint" style={{ marginLeft: "auto" }}>Bars show recorded security events only. Quiet bars do not prove that nothing happened.</span>
      </div>
    </div>
  );
}

function changeItems(c: ChangeReport): Array<{ icon: ReactNode; label: string; count: number; detail: string; page: "applications" | "files" | "vulnerabilities" | "timeline" | "network" }> {
  const first = (arr: Array<string | null | undefined>) => arr.filter(Boolean)[0] ?? "";
  return [
    { icon: <AppWindow size={14} />, label: "Newly seen applications", count: c.newApps.length, detail: first(c.newApps.map((a) => a.name)), page: "applications" },
    { icon: <Radar size={14} />, label: "New startup entries", count: c.newStartupEntries.length, detail: first(c.newStartupEntries.map((s) => s.name)), page: "applications" },
    { icon: <Network size={14} />, label: "New destinations", count: c.newDestinations.length, detail: first(c.newDestinations.map((d) => `${d.remoteIp ?? d.remoteDomain ?? "unknown"} (${d.processName})`)), page: "network" },
    { icon: <FileSearch size={14} />, label: "Modified protected files", count: c.modifiedFiles.length, detail: first(c.modifiedFiles.map((f) => `${f.path.split(/[\\/]/).pop()} · ${f.eventType}`)), page: "files" },
    { icon: <Bug size={14} />, label: "New vulnerability findings", count: c.newVulnerabilities.length, detail: first(c.newVulnerabilities.map((v) => `${v.cveId} · ${v.appName}`)), page: "vulnerabilities" },
    { icon: <Gauge size={14} />, label: "Configuration changes", count: c.configurationChanges.length, detail: first(c.configurationChanges.map((p) => `${p.checkKey}: ${p.value}`)), page: "timeline" },
  ];
}

export default function CommandCenterPage({ mode, onNavigate }: PageProps) {
  const dashboard = usePoll(() => call<DashboardData>("get_dashboard"), [], 6000);
  const changes = usePoll(() => call<ChangeReport>("get_changes", { hours: 24 }), [], 30000);
  const [selected, setSelected] = useState<AlertRow | null>(null);
  const [action, setAction] = useState<ActionRequest | null>(null);

  useEffect(() => {
    const unlisteners: Array<() => void> = [];
    let alive = true;
    const refresh = () => { dashboard.refresh(); changes.refresh(); };
    void (async () => {
      for (const name of ["gp://alert", "gp://action", "gp://posture", "gp://vuln", "gp://intel", "gp://file", "gp://ready"]) {
        const un = await onAppEvent(name, refresh);
        if (alive) unlisteners.push(un); else un();
      }
    })();
    return () => { alive = false; unlisteners.forEach((un) => un()); };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const openAlert = async (id: string) => {
    try {
      const fresh = await call<AlertRow | null>("get_alert", { id });
      if (fresh) setSelected(fresh);
    } catch { /* the list can change between render and click */ }
  };

  const reloadSelected = async () => {
    dashboard.refresh();
    changes.refresh();
    if (selected) {
      try {
        const fresh = await call<AlertRow | null>("get_alert", { id: selected.id });
        setSelected(fresh);
      } catch { /* ignore */ }
    }
  };

  if (dashboard.loading && !dashboard.data) {
    return <><PageHeader title="Command Center" subtitle="Opening your local security picture…" /><LoadingBlock /></>;
  }
  const d = dashboard.data;
  if (!d) return <ErrorBanner message={dashboard.error ?? "The dashboard could not be loaded."} onRetry={dashboard.refresh} />;

  const simple = mode === "simple";
  const alerts = d.activeAlerts;
  const sensorNote = `${d.sensorsHealthy} of ${d.sensorsTotal} monitors active`;
  const headline = !d.monitoringActive
    ? "Monitoring has not confirmed an active sensor yet."
    : alerts > 0
      ? `${alerts} open finding${alerts === 1 ? "" : "s"} ${d.criticalAlerts > 0 ? "includes something serious" : "to review"}.`
      : d.overallScore >= 85
        ? "Your computer looks calm right now."
        : "No open alerts. Some security basics can still improve.";
  const heroText = !d.monitoringActive
    ? "GuardPilot cannot vouch for your security while no monitor is active. Read the monitor strip below, and open Settings to see what each platform sensor needs."
    : alerts > 0
      ? "GuardPilot found activity that deserves a look. Open any finding to read what happened, why it was flagged and what you can do. Nothing on your computer changes without your approval."
      : d.overallScore >= 85
        ? "No open findings, and the active monitors are reporting normally. That is a good sign, not a guarantee. GuardPilot keeps watching while you work."
        : "No open alerts right now. Some checks are limited or a setting can still improve. The recommendations below explain what would help and why.";

  const ci = changes.data ? changeItems(changes.data) : [];

  return (
    <>
      <div className="hero">
        <div>
          <div className="hero-kicker"><Sparkles size={13} /> Security Command Center</div>
          <h2>{headline}</h2>
          <p>{heroText}</p>
          <div className="hero-actions">
            {alerts > 0 ? (
              <button className="btn btn-primary" onClick={() => onNavigate("threats")}><ShieldAlert size={15} /> Review {alerts} open finding{alerts === 1 ? "" : "s"}</button>
            ) : (
              <button className="btn btn-primary" onClick={() => onNavigate("health")}><Gauge size={15} /> See security health</button>
            )}
            <button className="btn" onClick={() => onNavigate("timeline")}><History size={15} /> See what changed</button>
            <button className="btn" onClick={() => onNavigate("assistant", { question: "Is my computer safe right now?" })}><Bot size={15} /> Ask the assistant</button>
          </div>
        </div>
        <div className="hero-side">
          <ScoreRing score={d.overallScore} size={104} stroke={8} label={d.overallLabel} />
          <div className="hero-mini">
            <div className={cx("hero-mini-item", !d.monitoringActive && "bad")}>
              {d.monitoringActive ? <CheckCircle2 size={13} /> : <AlertTriangle size={13} />} {sensorNote}
            </div>
            <div className={cx("hero-mini-item", alerts > 0 && "bad")}>{alerts > 0 ? <AlertTriangle size={13} /> : <CheckCircle2 size={13} />} {alerts} open alert{alerts === 1 ? "" : "s"}</div>
            <div className={cx("hero-mini-item", d.vulnOpen > 0 && "bad")}>{d.vulnOpen > 0 ? <AlertTriangle size={13} /> : <CheckCircle2 size={13} />} {d.vulnOpen} open vulnerabilit{d.vulnOpen === 1 ? "y" : "ies"}</div>
            <div className="hero-mini-item"><ShieldCheck size={13} /> Offline-capable · local data</div>
          </div>
        </div>
      </div>

      <ErrorBanner message={dashboard.error} onRetry={dashboard.refresh} />

      {!d.monitoringActive && (
        <div className="banner banner-warn" role="alert">
          <AlertTriangle size={16} />
          <div className="grow"><strong>No monitor is active yet.</strong> GuardPilot will not show a green protection status for inactive sensors. Startup can take a little time, or a sensor may need permissions. <button className="btn btn-sm" style={{ marginLeft: 8 }} onClick={() => onNavigate("settings")}>Check platform capabilities</button></div>
        </div>
      )}

      <div className="kpi-grid five">
        <StatCard icon={<ShieldAlert size={17} />} label="Open alerts" value={d.activeAlerts} sub={d.criticalAlerts > 0 ? `${d.criticalAlerts} critical · ${d.suspiciousAlerts} high` : "Nothing confirmed malicious"} tone={d.activeAlerts > 0 ? "red" : "green"} />
        <StatCard icon={<Network size={17} />} label="Active connections" value={d.activeConnections} sub={`${d.flaggedConnections} flagged`} tone={d.flaggedConnections > 0 ? "amber" : "blue"} />
        <StatCard icon={<AppWindow size={17} />} label="Running applications" value={d.runningApps} sub={`${d.installedApps} installed · ${d.newApps24h} newly seen`} tone="default" />
        <StatCard icon={<Bug size={17} />} label="Open vulnerabilities" value={d.vulnOpen} sub={d.vulnOpen > 0 ? "Matched to installed versions" : "No feed coverage or no matches"} tone={d.vulnOpen > 0 ? "amber" : "default"} />
        <StatCard icon={<Activity size={17} />} label="Events recorded (24h)" value={d.events24h} sub={`${d.monitoredFiles} files in baseline`} tone="default" />
      </div>

      <section aria-label="Monitor status">
        <div className="sensor-strip">
          {d.sensors.map((s) => (
            <div className="sensor" key={s.id} title={`${s.name}: ${s.detail}`}>
              <span className={cx("sensor-dot", s.state === "active" ? "on" : "off")} />
              <div style={{ minWidth: 0 }}>
                <div className="sensor-name">{s.name}</div>
                <div className="sensor-detail">{s.state === "active" ? s.detail : `${titleCase(s.state)} · ${s.detail || "not reporting"}`}</div>
              </div>
            </div>
          ))}
        </div>
      </section>

      <div className="grid-main">
        <div className="stack">
          <div className="card card-pad">
            <div className="card-head">
              <div>
                <h3 className="card-title">Activity in the last hour</h3>
                <p className="card-sub">Recorded security events per five-minute interval. {simple ? "Green means routine activity." : "Normal events are routine observations; only flagged events are alerts."}</p>
              </div>
              <button className="btn btn-sm btn-ghost" onClick={() => onNavigate("timeline")}>Open timeline <ArrowRight size={13} /></button>
            </div>
            <ActivityChart buckets={d.activity} simple={simple} />
          </div>

          <div className="card card-pad">
            <div className="card-head">
              <div>
                <h3 className="card-title">What changed in the last 24 hours?</h3>
                <p className="card-sub">Compared with earlier observations stored on this computer.</p>
              </div>
              <button className="btn btn-sm btn-ghost" onClick={() => onNavigate("timeline")}>Filter timeline <ArrowRight size={13} /></button>
            </div>
            {changes.error && <ErrorBanner message={changes.error} onRetry={changes.refresh} />}
            {!changes.data ? (
              <div className="small muted">Comparing with earlier observations…</div>
            ) : changes.data.totalChanges === 0 ? (
              <EmptyState icon={<CheckCircle2 size={20} />} title="No changes recorded in the last 24 hours" text="Newly seen applications, startup entries, network destinations, protected file changes and new configuration results will appear here. The first observation of something is a baseline, not a threat." />
            ) : (
              <div className="grid-2" style={{ gap: 10 }}>
                {ci.map((item) => (
                  <button key={item.label} className="panel" style={{ textAlign: "left", display: "flex", gap: 11, alignItems: "center" }} onClick={() => onNavigate(item.page)} title={`Open ${item.label}`}>
                    <span className="kpi-icon" style={{ width: 30, height: 30 }}>{item.icon}</span>
                    <span className="grow" style={{ minWidth: 0 }}>
                      <span className="row" style={{ gap: 6, justifyContent: "space-between" }}>
                        <span className="small strong">{item.label}</span>
                        <Badge tone={item.count > 0 ? (item.label.includes("Modified") ? "amber" : "blue") : "grey"}>{item.count}</Badge>
                      </span>
                      <span className="tiny muted" style={{ display: "block", marginTop: 3, whiteSpace: "nowrap", overflow: "hidden", textOverflow: "ellipsis" }}>{item.detail || (item.count > 0 ? "Open to inspect" : "None")}</span>
                    </span>
                  </button>
                ))}
              </div>
            )}
          </div>

          <div className="card card-pad">
            <div className="card-head">
              <div>
                <h3 className="card-title">Recent security events</h3>
                <p className="card-sub">The latest {d.recentEvents.length} events from the local event log.</p>
              </div>
              <button className="btn btn-sm btn-ghost" onClick={() => onNavigate("timeline")}>View all <ArrowRight size={13} /></button>
            </div>
            {d.recentEvents.length === 0 ? (
              <EmptyState title="No events recorded yet" text="GuardPilot stores events as its monitors observe real activity. If a monitor is inactive, no events are invented to fill this space." />
            ) : (
              <div>
                {d.recentEvents.map((e) => (
                  <div className="event-mini" key={e.id}>
                    <span className={cx("event-dot", e.classification === "SUSPICIOUS" ? "suspicious" : e.classification === "MALICIOUS" ? "malicious" : "")} />
                    <div className="grow">
                      <div className="event-mini-title">{e.title}</div>
                      <div className="event-mini-sub">{simple ? e.summary.split(". ")[0] + "." : e.summary}</div>
                      {!simple && (
                        <div className="row" style={{ gap: 5, marginTop: 5 }}>
                          <Badge tone="grey">{titleCase(e.module)}</Badge>
                          {e.ruleId && <Badge tone="grey">{e.ruleId}</Badge>}
                          <ClassificationBadge value={e.classification} dot={false} />
                        </div>
                      )}
                    </div>
                    <span className="event-mini-time" title={new Date(e.ts).toLocaleString()}>{formatTime(e.ts)}</span>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>

        <div className="stack">
          <div className="card card-pad">
            <div className="card-head">
              <div>
                <h3 className="card-title">Needs your attention</h3>
                <p className="card-sub">Open findings ranked by risk score.</p>
              </div>
              {alerts > 0 && <button className="btn btn-sm btn-ghost" onClick={() => onNavigate("threats")}>All <ArrowRight size={13} /></button>}
            </div>
            {d.topAlerts.length === 0 ? (
              <EmptyState icon={<ShieldCheck size={20} />} title="No open findings" text="When a monitor records something that matches a detection rule, it appears here with a plain-language explanation. A lack of alerts is not proof that nothing happened." />
            ) : (
              <div className="stack-sm">
                {d.topAlerts.map((a) => (
                  <button key={a.id} className="panel" style={{ textAlign: "left" }} onClick={() => void openAlert(a.id)}>
                    <div className="row" style={{ gap: 6 }}>
                      <ClassificationBadge value={a.classification} />
                      <SeverityBadge severity={a.severity} />
                      <span className="tiny faint" style={{ marginLeft: "auto" }}>Risk {a.riskScore} · {relativeTime(a.lastSeen)}</span>
                    </div>
                    <div className="strong" style={{ marginTop: 7, fontSize: 13, lineHeight: 1.4 }}>{a.title}</div>
                    <div className="small muted" style={{ marginTop: 4, lineHeight: 1.5 }}>{a.explanation.whatHappened}</div>
                    {!simple && <div className="tiny faint" style={{ marginTop: 6 }}>{a.category} · rule {a.ruleId} · confidence {a.confidence}% · seen {a.occurrences}×</div>}
                  </button>
                ))}
              </div>
            )}
          </div>

          <div className="card card-pad">
            <div className="card-head">
              <div>
                <h3 className="card-title">What you can do next</h3>
                <p className="card-sub">Practical steps based on your latest local results.</p>
              </div>
              <Lightbulb size={16} className="muted" />
            </div>
            {d.recommendations.length === 0 ? (
              <div className="small muted">No recommendation is needed from the current findings. Keep GuardPilot running so it can keep watching.</div>
            ) : (
              <div className="rec-list">
                {d.recommendations.map((r, i) => (
                  <div className="rec-item" key={i}><span className="rec-num">{i + 1}</span><span>{r}</span></div>
                ))}
              </div>
            )}
            <div className="row" style={{ marginTop: 12 }}>
              <button className="btn btn-sm" onClick={() => onNavigate("health")}><Gauge size={13} /> Explain my score</button>
              <button className="btn btn-sm" onClick={() => onNavigate("protection")}><ShieldCheck size={13} /> Protection Center</button>
            </div>
          </div>

          <div className="card card-pad">
            <div className="card-head">
              <div>
                <h3 className="card-title">Platform coverage</h3>
                <p className="card-sub">What this computer lets GuardPilot do.</p>
              </div>
              <button className="btn btn-sm btn-ghost" onClick={() => onNavigate("settings")}>Details</button>
            </div>
            {(() => {
              const counts = { active: 0, partial: 0, permission_required: 0, unavailable: 0, other: 0 };
              for (const c of d.capabilities) {
                if (c.state in counts) counts[c.state as keyof typeof counts] += 1; else counts.other += 1;
              }
              const rows: Array<[string, number, string]> = [
                ["Active", counts.active, "badge-green"],
                ["Partially supported", counts.partial, "badge-amber"],
                ["Permission required", counts.permission_required, "badge-amber"],
                ["Unavailable here", counts.unavailable + counts.other, "badge-grey"],
              ];
              return <div className="stack-sm">{rows.map(([label, n, cls]) => <div className="between" key={label}><span className={`badge ${cls}`}>{label}</span><span className="mono small strong">{n}</span></div>)}</div>;
            })()}
          </div>
        </div>
      </div>

      <AlertDrawer alert={selected} mode={mode} onClose={() => setSelected(null)} onChanged={() => void reloadSelected()}
        onAskAssistant={(a) => onNavigate("assistant", { focusAlertId: a.id, question: "Explain this alert." })}
        onAction={(actionType, params, a) => setAction({ actionType, params, alertTitle: a.title })} />
      <ActionModal request={action} onClose={() => setAction(null)} onDone={() => { setAction(null); setSelected(null); dashboard.refresh(); changes.refresh(); }} />
    </>
  );
}
