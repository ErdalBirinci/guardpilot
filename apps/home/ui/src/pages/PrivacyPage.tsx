import { useEffect, useMemo, useState } from "react";
import { Camera, Eye, Info, Mic, Network, RefreshCw, ShieldOff } from "lucide-react";
import { call, onAppEvent } from "../lib/api";
import { capabilityClass, capabilityStateLabel, cx, formatDateTime, relativeTime, titleCase } from "../lib/format";
import { usePoll } from "../hooks/useApi";
import type { PageProps } from "../nav";
import type { DashboardData, PrivacyData } from "../types";
import { Badge, EmptyState, ErrorBanner, LoadingBlock, PageHeader, StatCard } from "../components/ui";

function resourceIcon(r: string) {
  const s = r.toLowerCase();
  if (s.includes("camera") || s.includes("webcam")) return <Camera size={15} />;
  if (s.includes("micro") || s.includes("audio")) return <Mic size={15} />;
  return <Eye size={15} />;
}

function resourceLabel(r: string): string {
  const s = r.toLowerCase();
  if (s.includes("camera") || s.includes("webcam")) return "Camera";
  if (s.includes("micro") || s.includes("audio")) return "Microphone";
  if (s.includes("location")) return "Location";
  return titleCase(r);
}

export default function PrivacyPage({ mode, onNavigate }: PageProps) {
  const [filter, setFilter] = useState("all");
  const privacy = usePoll(() => call<PrivacyData>("get_privacy"), [], 10000);
  const dashboard = usePoll(() => call<DashboardData>("get_dashboard"), [], 12000);
  const refresh = () => { privacy.refresh(); dashboard.refresh(); };

  useEffect(() => {
    const unlisteners: Array<() => void> = [];
    let alive = true;
    void (async () => {
      for (const name of ["gp://event", "gp://privacy", "gp://connection", "gp://ready"]) {
        const un = await onAppEvent(name, refresh);
        if (alive) unlisteners.push(un); else un();
      }
    })();
    return () => { alive = false; unlisteners.forEach((un) => un()); };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const data = privacy.data;
  const events = useMemo(() => {
    const all = data?.events ?? [];
    if (filter === "all") return all;
    return all.filter((e) => resourceLabel(e.resource).toLowerCase() === filter);
  }, [data, filter]);
  const counts = useMemo(() => {
    const c: Record<string, number> = { all: data?.events.length ?? 0, camera: 0, microphone: 0 };
    for (const e of data?.events ?? []) {
      const l = resourceLabel(e.resource).toLowerCase();
      if (l in c) c[l] += 1;
    }
    return c;
  }, [data]);

  const advanced = mode !== "simple";
  const cap = data?.capability;

  if (privacy.loading && !privacy.data) return <LoadingBlock label="Reading privacy access records…" />;

  return (
    <>
      <PageHeader title="Who used your camera and microphone?" subtitle="GuardPilot shows privacy access records only where the operating system exposes reliable information. It never turns on your camera or microphone, and it never claims an access happened when the operating system does not record one." actions={<button className="btn btn-sm" onClick={refresh}><RefreshCw size={13} className={privacy.loading ? "spin" : ""} /> Refresh</button>} />

      <ErrorBanner message={privacy.error} onRetry={refresh} />

      {data && !data.sensorActive && (
        <div className="banner banner-warn" role="alert"><ShieldOff size={16} /><div className="grow"><strong>Camera and microphone access is not monitored live on this computer.</strong> {data.sensorDetail} This page will not invent access events. {cap?.limitation}</div></div>
      )}

      <div className="kpi-grid" style={{ gridTemplateColumns: "repeat(3, minmax(0, 1fr))" }}>
        <StatCard icon={<Camera size={17} />} label="Access records (24h)" value={data?.events24h ?? 0} sub="Camera and microphone last-use entries" tone={data?.sensorActive ? "blue" : "default"} />
        <StatCard icon={<Eye size={17} />} label="Records kept" value={data?.events.length ?? 0} sub="Shown below, newest first" tone="default" />
        <StatCard icon={<Network size={17} />} label="Live connections now" value={dashboard.data?.activeConnections ?? 0} sub={`${dashboard.data?.flaggedConnections ?? 0} flagged for review`} tone={(dashboard.data?.flaggedConnections ?? 0) > 0 ? "amber" : "blue"} />
      </div>

      <div className="grid-main">
        <div className="card card-pad">
          <div className="card-head">
            <div><h3 className="card-title">Camera and microphone access records</h3><p className="card-sub">These are last-use timestamps recorded by Windows, not a live indicator of what is recording at this moment.</p></div>
            <div className="chips">
              {[["all", "All"], ["camera", "Camera"], ["microphone", "Microphone"]].map(([id, label]) => (
                <button key={id} className={cx("chip", filter === id && "active")} onClick={() => setFilter(id)}>{label} <span className="count">{counts[id] ?? 0}</span></button>
              ))}
            </div>
          </div>
          {!data ? <LoadingBlock /> : events.length === 0 ? (
            <EmptyState icon={<Camera size={20} />} title={!data.sensorActive ? "No privacy sensor data is available" : (data.events.length === 0 ? "No camera or microphone use recorded yet" : "No records match this filter")}
              text={!data.sensorActive ? `${data.sensorDetail} GuardPilot shows this as unavailable rather than guessing.` : "Windows records an entry here after an app uses the camera or microphone. If you have not used either recently, this list stays empty."} />
          ) : (
            <div className="table-wrap" style={{ boxShadow: "none" }}>
              <table className="data">
                <thead><tr><th>Application</th><th>Resource</th><th>Last used</th>{advanced && <th>Recorded by GuardPilot</th>}{mode === "expert" && <th>Source</th>}</tr></thead>
                <tbody>
                  {events.map((e) => (
                    <tr key={e.id}>
                      <td><div className="cell-main">{e.appName}</div>{advanced && <div className="cell-sub">Windows CapabilityAccessManager entry</div>}</td>
                      <td><Badge tone={resourceLabel(e.resource) === "Camera" ? "blue" : "violet"}>{resourceIcon(e.resource)} {resourceLabel(e.resource)}</Badge></td>
                      <td className="nowrap small">{formatDateTime(e.lastUsed)}<div className="cell-sub">{relativeTime(e.lastUsed)}</div></td>
                      {advanced && <td className="small muted">{relativeTime(e.ts)}</td>}
                      {mode === "expert" && <td className="small muted break">{e.source}</td>}
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
          <div className="hint" style={{ marginTop: 10 }}>An entry means Windows reports that an application last used this device at that time. GuardPilot cannot tell whether the use was requested by you, how long it lasted, or what was captured.</div>
        </div>

        <div className="stack">
          <div className="card card-pad">
            <div className="card-head">
              <div><h3 className="card-title">Platform capability</h3><p className="card-sub">What this operating system lets GuardPilot see.</p></div>
              {cap && <Badge tone={cap.state === "active" ? "green" : cap.state === "partial" || cap.state === "permission_required" ? "amber" : "grey"}>{capabilityStateLabel(cap.state)}</Badge>}
            </div>
            {cap ? (
              <div className="stack-sm small">
                <div><span className="label">What it does: </span><span className="muted">{cap.detail}</span></div>
                <div><span className="label">Limitation: </span><span className="muted">{cap.limitation}</span></div>
              </div>
            ) : !advanced ? (
              <div className="small muted">Privacy access records are limited on this platform.</div>
            ) : null}
            {!advanced && cap && <div className="hint" style={{ marginTop: 8 }}>Switch to Advanced to read the full platform detail and limitation.</div>}
          </div>

          <div className="card card-pad">
            <div className="card-head"><div><h3 className="card-title">Permissions and background traffic</h3><p className="card-sub">Where to look next.</p></div><Info size={16} className="muted" /></div>
            <div className="stack-sm small muted">
              <div><strong style={{ color: "var(--text)" }}>App permissions.</strong> Windows manages camera and microphone permissions under Settings → Privacy &amp; security → Camera / Microphone. This build reads last-use records but does not list or change those per-app toggles.</div>
              <div><strong style={{ color: "var(--text)" }}>Background connections.</strong> "{dashboard.data?.flaggedConnections ?? 0} connection{(dashboard.data?.flaggedConnections ?? 0) === 1 ? "" : "s"} flagged" among {dashboard.data?.activeConnections ?? 0} active connections right now. Review them with the applications that own them.</div>
              <div><strong style={{ color: "var(--text)" }}>Location.</strong> Location access is not monitored by this build and is shown as unavailable rather than guessed.</div>
            </div>
            <div className="row" style={{ marginTop: 12 }}>
              <button className="btn btn-sm" onClick={() => onNavigate("network")}><Network size={13} /> Open Live Network</button>
              <button className="btn btn-sm" onClick={() => onNavigate("settings")}>All capabilities</button>
            </div>
          </div>
        </div>
      </div>
    </>
  );
}
