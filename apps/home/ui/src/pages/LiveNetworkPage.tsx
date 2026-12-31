import { useEffect, useMemo, useState } from "react";
import { Activity, ArrowDownLeft, ArrowUpRight, Network, RefreshCw, Search, ShieldAlert, ShieldOff } from "lucide-react";
import { call, onAppEvent } from "../lib/api";
import { classificationLabel, cx, destinationLabel, directionLabel, formatBytes, shortHash, signatureLabel, titleCase } from "../lib/format";
import { usePoll } from "../hooks/useApi";
import type { PageProps } from "../nav";
import type { ConnectionRow, DashboardData, GraphNode, NetworkGraph } from "../types";
import { ActionModal, type ActionRequest } from "../components/ActionModal";
import { Badge, ClassificationBadge, Drawer, EmptyState, ErrorBanner, LoadingBlock, Spinner } from "../components/ui";

const FILTERS: Array<{ id: string; label: string }> = [
  { id: "all", label: "All" },
  { id: "flagged", label: "Flagged" },
  { id: "suspicious", label: "Suspicious" },
  { id: "malicious", label: "Confirmed malicious" },
  { id: "normal", label: "Normal" },
  { id: "unknown", label: "Unknown" },
  { id: "incoming", label: "Incoming" },
  { id: "outgoing", label: "Outgoing" },
];

const GRAPH_FILTERS = [
  { id: "all", label: "All connections" },
  { id: "flagged", label: "Flagged only" },
  { id: "outgoing", label: "Outgoing" },
  { id: "incoming", label: "Incoming" },
];

function clock(ts: number): string {
  return new Date(ts).toLocaleTimeString(undefined, { hour: "2-digit", minute: "2-digit" });
}

function truncate(s: string, n: number): string {
  return s.length > n ? `${s.slice(0, n - 1)}…` : s;
}

function nodeColor(c: string): string {
  if (c === "MALICIOUS") return "var(--red)";
  if (c === "SUSPICIOUS") return "var(--amber)";
  if (c === "NORMAL") return "var(--accent)";
  return "var(--faint)";
}

function NetworkMapGraph({ graph, selected, onSelect }: { graph: NetworkGraph; selected: GraphNode | null; onSelect: (n: GraphNode | null) => void }) {
  const layout = useMemo(() => {
    const appNodes = graph.nodes.filter((n) => n.kind === "app").slice(0, 12);
    const destNodes = graph.nodes.filter((n) => n.kind === "destination").slice(0, 14);
    const appIds = new Set(appNodes.map((n) => n.id));
    const destIds = new Set(destNodes.map((n) => n.id));
    const links = graph.links.filter((l) => appIds.has(l.source) && destIds.has(l.target));
    const rows = Math.max(appNodes.length, destNodes.length, 1);
    const height = Math.max(420, rows * 46 + 36);
    const width = 920;
    const leftX = 168;
    const rightX = 752;
    const pos = new Map<string, { x: number; y: number }>();
    appNodes.forEach((n, i) => {
      const step = (height - 36) / Math.max(1, appNodes.length);
      pos.set(n.id, { x: leftX, y: 18 + step * (i + 0.5) });
    });
    destNodes.forEach((n, i) => {
      const step = (height - 36) / Math.max(1, destNodes.length);
      pos.set(n.id, { x: rightX, y: 18 + step * (i + 0.5) });
    });
    const hidden = graph.nodes.length - appNodes.length - destNodes.length;
    return { appNodes, destNodes, links, height, width, leftX, rightX, pos, hidden };
  }, [graph]);

  if (graph.nodes.length === 0) {
    return (
      <EmptyState icon={<Network size={20} />} title="No established connections to map" text="The map draws relationships between running applications and the remote destinations they are connected to when GuardPilot observes them. Listening sockets and connections without a visible remote address are left out." />
    );
  }

  return (
    <div>
      <div className="map-wrap" style={{ height: 460, overflow: "auto" }}>
        <svg viewBox={`0 0 ${layout.width} ${layout.height}`} style={{ width: "100%", minWidth: 760, height: 440 }} preserveAspectRatio="xMidYMid meet" role="img" aria-label="Network relationship map between applications and remote destinations">
          <text x={layout.leftX} y={14} textAnchor="middle" fontSize="10" fill="currentColor" opacity="0.55" fontWeight="700" letterSpacing="1.2">APPLICATIONS</text>
          <text x={layout.rightX} y={14} textAnchor="middle" fontSize="10" fill="currentColor" opacity="0.55" fontWeight="700" letterSpacing="1.2">REMOTE DESTINATIONS</text>
          {layout.links.map((l, i) => {
            const a = layout.pos.get(l.source);
            const b = layout.pos.get(l.target);
            if (!a || !b) return null;
            const mid = (a.x + b.x) / 2;
            const color = nodeColor(l.classification);
            const active = selected && (selected.id === l.source || selected.id === l.target);
            return (
              <path key={i} d={`M ${a.x + 14} ${a.y} C ${mid} ${a.y}, ${mid} ${b.y}, ${b.x - 16} ${b.y}`} fill="none" stroke={color} strokeWidth={active ? 2.4 : l.classification === "NORMAL" ? 1.2 : 1.9} strokeOpacity={selected ? (active ? 0.95 : 0.16) : l.classification === "NORMAL" ? 0.34 : 0.8} strokeDasharray={l.classification === "NORMAL" ? undefined : "5 4"}>
                <title>{`${l.label} · ${classificationLabel(l.classification)}`}</title>
              </path>
            );
          })}
          {layout.appNodes.map((n) => {
            const p = layout.pos.get(n.id)!;
            const sel = selected?.id === n.id;
            return (
              <g key={n.id} className="map-node" transform={`translate(${p.x}, ${p.y})`} onClick={() => onSelect(sel ? null : n)} role="button" tabIndex={0} onKeyDown={(e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); onSelect(sel ? null : n); } }}>
                <title>{`${n.label} (application). ${n.detail}. ${classificationLabel(n.classification)}.`}</title>
                <circle r={sel ? 17 : 15} fill="var(--surface)" stroke={nodeColor(n.classification)} strokeWidth={2.4} />
                <rect x={-6} y={-6} width={12} height={12} rx={3} fill={nodeColor(n.classification)} opacity={0.9} />
                <text x={-24} y={4} textAnchor="end" fontSize="11.5" fill="currentColor" fontWeight={sel ? 700 : 550}>{truncate(n.label, 20)}</text>
              </g>
            );
          })}
          {layout.destNodes.map((n) => {
            const p = layout.pos.get(n.id)!;
            const sel = selected?.id === n.id;
            return (
              <g key={n.id} className="map-node" transform={`translate(${p.x}, ${p.y})`} onClick={() => onSelect(sel ? null : n)} role="button" tabIndex={0} onKeyDown={(e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); onSelect(sel ? null : n); } }}>
                <title>{`${n.label} (remote destination). ${n.detail}. ${classificationLabel(n.classification)}.`}</title>
                <circle r={sel ? 14 : 12} fill="var(--surface)" stroke={nodeColor(n.classification)} strokeWidth={2.2} />
                <circle r={4.5} fill={nodeColor(n.classification)} />
                <text x={22} y={4} textAnchor="start" fontSize="11.5" fill="currentColor" fontWeight={sel ? 700 : 550}>{truncate(n.label, 24)}</text>
              </g>
            );
          })}
        </svg>
      </div>
      <div className="between" style={{ marginTop: 10 }}>
        <div className="map-legend">
          <span><i className="NORMAL" /> Normal</span>
          <span><i className="SUSPICIOUS" /> Suspicious</span>
          <span><i className="MALICIOUS" /> Confirmed malicious</span>
          <span><i style={{ background: "var(--faint)" }} /> Unknown</span>
          <span className="faint">Dashed lines point to flagged destinations.</span>
        </div>
        <span className="tiny faint">{graph.links.length} relationship{graph.links.length === 1 ? "" : "s"}{layout.hidden > 0 ? ` · ${layout.hidden} lower-priority node(s) hidden` : ""}</span>
      </div>
      {selected && (
        <div className="panel" style={{ marginTop: 10 }}>
          <div className="between">
            <div>
              <div className="row"><Badge tone="grey">{selected.kind === "app" ? "Application" : "Remote destination"}</Badge><ClassificationBadge value={selected.classification} /><span className="tiny faint">Risk {selected.riskScore}/100</span></div>
              <div className="strong" style={{ marginTop: 6 }}>{selected.label}</div>
              <div className="small muted" style={{ marginTop: 3, overflowWrap: "anywhere" }}>{selected.detail}</div>
            </div>
            <button className="btn btn-sm btn-ghost" onClick={() => onSelect(null)}>Clear</button>
          </div>
        </div>
      )}
    </div>
  );
}

export default function LiveNetworkPage({ mode, onNavigate }: PageProps) {
  const [filter, setFilter] = useState("all");
  const [search, setSearch] = useState("");
  const [selected, setSelected] = useState<ConnectionRow | null>(null);
  const [graphFilter, setGraphFilter] = useState("all");
  const [graphNode, setGraphNode] = useState<GraphNode | null>(null);
  const [action, setAction] = useState<ActionRequest | null>(null);

  const conns = usePoll(() => call<ConnectionRow[]>("list_connections", { filter: "all", search: "" }), [], 4000);
  const graph = usePoll(() => call<NetworkGraph>("get_network_graph", { filter: graphFilter }), [graphFilter], 6000);
  const dashboard = usePoll(() => call<DashboardData>("get_dashboard"), [], 10000);

  useEffect(() => {
    const unlisteners: Array<() => void> = [];
    let alive = true;
    void (async () => {
      for (const name of ["gp://connection", "gp://action", "gp://alert"]) {
        const un = await onAppEvent(name, () => { conns.refresh(); graph.refresh(); });
        if (alive) unlisteners.push(un); else un();
      }
    })();
    return () => { alive = false; unlisteners.forEach((un) => un()); };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  useEffect(() => { setGraphNode(null); }, [graphFilter]);

  const all = conns.data ?? [];
  const counts = useMemo(() => {
    const c: Record<string, number> = { all: all.length, flagged: 0, normal: 0, suspicious: 0, malicious: 0, unknown: 0, incoming: 0, outgoing: 0 };
    for (const x of all) {
      c[x.classification.toLowerCase()] = (c[x.classification.toLowerCase()] ?? 0) + 1;
      if (x.classification === "SUSPICIOUS" || x.classification === "MALICIOUS") c.flagged += 1;
      if (x.direction === "inbound") c.incoming += 1;
      if (x.direction === "outbound") c.outgoing += 1;
    }
    return c;
  }, [all]);

  const rows = useMemo(() => {
    const q = search.trim().toLowerCase();
    return all.filter((c) => {
      if (filter === "flagged" && !["SUSPICIOUS", "MALICIOUS"].includes(c.classification)) return false;
      if (filter === "normal" && c.classification !== "NORMAL") return false;
      if (filter === "suspicious" && c.classification !== "SUSPICIOUS") return false;
      if (filter === "malicious" && c.classification !== "MALICIOUS") return false;
      if (filter === "unknown" && c.classification !== "UNKNOWN") return false;
      if (filter === "incoming" && c.direction !== "inbound") return false;
      if (filter === "outgoing" && c.direction !== "outbound") return false;
      if (!q) return true;
      return [c.processName, c.executablePath ?? "", c.remoteIp ?? "", c.remoteDomain ?? "", String(c.remotePort ?? "")].some((v) => v.toLowerCase().includes(q));
    });
  }, [all, filter, search]);

  const sensor = dashboard.data?.sensors.find((s) => s.id === "network");
  const sensorActive = sensor?.state === "active";
  const sensorDetail = sensor?.detail ?? "";
  const simple = mode === "simple";
  const expert = mode === "expert";

  const openRow = (c: ConnectionRow) => setSelected(c);

  const selectedFresh = selected ? all.find((c) => c.id === selected.id) ?? selected : null;

  return (
    <>
      <div className="between">
        <div>
          <h2 style={{ margin: 0, fontSize: 19, letterSpacing: "-0.02em" }}>Who is talking to your computer right now</h2>
          <p className="small muted" style={{ margin: "4px 0 0", maxWidth: 820 }}>
            {simple
              ? "These are the live connections GuardPilot can see, named by the app that owns them. Content of encrypted connections is never read."
              : "Active TCP and UDP endpoints from the operating system, mapped to owning processes. Byte counters, DNS queries and payload inspection are not available from this sensor; do not treat a missing byte count as zero traffic."}
          </p>
        </div>
        <button className="btn btn-sm" onClick={() => { conns.refresh(); graph.refresh(); dashboard.refresh(); }} disabled={conns.loading}><RefreshCw size={13} className={conns.loading ? "spin" : ""} /> Refresh</button>
      </div>

      {dashboard.data && !sensorActive && (
        <div className="banner banner-warn" role="alert">
          <ShieldOff size={16} />
          <div><strong>The network sensor is not active.</strong> {sensorDetail || "GuardPilot cannot see live connections in this state."} The list below shows the last records stored, not a live view.</div>
        </div>
      )}
      {(dashboard.data?.capabilities.find((c) => c.id === "network")?.limitation) && !simple && (
        <div className="banner banner-info"><Activity size={16} /><div><strong>What this sensor can and cannot see.</strong> {dashboard.data.capabilities.find((c) => c.id === "network")?.limitation}</div></div>
      )}

      <div className="card card-pad">
        <div className="card-head">
          <div>
            <h3 className="card-title">Network relationship map</h3>
            <p className="card-sub">Applications on the left, remote destinations on the right. Click a node to highlight its relationships.</p>
          </div>
          <div className="seg" role="group" aria-label="Map filter">
            {GRAPH_FILTERS.map((f) => <button key={f.id} className={cx("seg-btn", graphFilter === f.id && "active")} onClick={() => setGraphFilter(f.id)}>{f.label}</button>)}
          </div>
        </div>
        {graph.error && <ErrorBanner message={graph.error} onRetry={graph.refresh} />}
        {!graph.data && graph.loading ? <div className="row muted"><Spinner /> Building the map from active connections…</div> : graph.data ? (
          <NetworkMapGraph graph={graph.data} selected={graphNode} onSelect={setGraphNode} />
        ) : null}
      </div>

      <div className="card">
        <div className="card-pad" style={{ paddingBottom: 12 }}>
          <div className="filters">
            {FILTERS.map((f) => (
              <button key={f.id} className={cx("chip", filter === f.id && "active")} onClick={() => setFilter(f.id)}>
                {f.label} <span className="count">{counts[f.id] ?? 0}</span>
              </button>
            ))}
            <div className="input-icon" style={{ marginLeft: "auto", maxWidth: 320 }}>
              <Search size={14} />
              <input className="input" placeholder="App, IP, domain or port" value={search} onChange={(e) => setSearch(e.target.value)} aria-label="Search connections" />
            </div>
          </div>
        </div>
        <div className="table-wrap" style={{ borderLeft: 0, borderRight: 0, borderRadius: 0, boxShadow: "none" }}>
          <table className="data">
            <thead>
              <tr>
                <th>Application</th>
                {!simple && <th>Owner</th>}
                <th>Remote destination</th>
                <th>Direction</th>
                {!simple && <th>Protocol / ports</th>}
                {mode !== "simple" && <th>Last seen</th>}
                <th>Assessment</th>
                {!simple && <th>Traffic</th>}
              </tr>
            </thead>
            <tbody>
              {rows.map((c) => (
                <tr key={c.id} className={cx("clickable", c.classification === "SUSPICIOUS" && "flagged", c.classification === "MALICIOUS" && "malicious")} onClick={() => openRow(c)}>
                  <td>
                    <div className="cell-main">{c.processName}</div>
                    {!simple && <div className="cell-sub">PID {c.pid}</div>}
                  </td>
                  {!simple && <td><div className="cell-sub">{signatureLabel(c.signatureStatus)}</div></td>}
                  <td>
                    <div className="cell-main">{c.remoteDomain || c.remoteIp || "No remote address"}</div>
                    {!simple && <div className="cell-sub">{c.remoteDomain && c.remoteIp ? c.remoteIp : `Port ${c.remotePort ?? "—"}`}</div>}
                  </td>
                  <td><Badge tone={c.direction === "outbound" ? "blue" : c.direction === "inbound" ? "violet" : "grey"}>{c.direction === "outbound" ? <ArrowUpRight size={11} /> : c.direction === "inbound" ? <ArrowDownLeft size={11} /> : null}{directionLabel(c.direction)}</Badge></td>
                  {!simple && <td><span className="mono small">{c.protocol.toUpperCase()} {c.remotePort ?? "—"} → {c.localPort ?? "—"}</span><div className="cell-sub">local → remote</div></td>}
                  {mode !== "simple" && <td className="nowrap small muted">{clock(c.lastSeen)}</td>}
                  <td>
                    <div className="row" style={{ gap: 6 }}>
                      <ClassificationBadge value={c.classification} />
                      {!simple && <span className="tiny faint">risk {c.riskScore}</span>}
                    </div>
                    {simple && c.classification !== "NORMAL" && <div className="cell-sub" style={{ maxWidth: 260 }}>{truncate(c.explanation, 110)}</div>}
                  </td>
                  {!simple && <td className="nowrap small muted">{c.bytesSent === null && c.bytesRecv === null ? "Not available" : `${formatBytes(c.bytesSent)} ↑ ${formatBytes(c.bytesRecv)} ↓`}</td>}
                </tr>
              ))}
            </tbody>
          </table>
          {conns.loading && !conns.data && <div className="row muted" style={{ padding: 18 }}><Spinner /> Reading the endpoint table…</div>}
          {!conns.loading && conns.error && <div style={{ padding: 14 }}><ErrorBanner message={conns.error} onRetry={conns.refresh} /></div>}
          {conns.data && rows.length === 0 && (
            <EmptyState icon={<Network size={20} />} title={all.length === 0 ? "No active connections recorded yet" : "No connections match these filters"}
              text={all.length === 0 ? (sensorActive ? "GuardPilot polls the endpoint table every few seconds. Idle systems can be quiet; listening sockets are shown with their owning app when present." : "The network sensor is not active, so live connections cannot be shown.") : "Change the filter tab or clear the search field to see other connections."} />
          )}
        </div>
      </div>

      <Drawer open={!!selectedFresh} onClose={() => setSelected(null)} wide
        headerExtra={selectedFresh ? <div className="row" style={{ marginBottom: 7 }}><ClassificationBadge value={selectedFresh.classification} /><Badge tone={selectedFresh.direction === "outbound" ? "blue" : selectedFresh.direction === "inbound" ? "violet" : "grey"}>{directionLabel(selectedFresh.direction)} {selectedFresh.protocol.toUpperCase()}</Badge></div> : undefined}
        title={selectedFresh ? `${selectedFresh.processName} → ${destinationLabel(selectedFresh.remoteIp, selectedFresh.remoteDomain, selectedFresh.remotePort)}` : ""}
        subtitle={selectedFresh ? `Connection first seen ${new Date(selectedFresh.firstSeen).toLocaleString()} · last seen ${clock(selectedFresh.lastSeen)}` : undefined}>
        {selectedFresh && (
          <div className="stack">
            <div className="explain-block primary">
              <h4>What is this connection?</h4>
              <p>{selectedFresh.explanation}</p>
            </div>
            {selectedFresh.classification !== "NORMAL" && (
              <div className="row">
                <Badge tone="amber">Risk {selectedFresh.riskScore}/100</Badge>
                <Badge tone="blue">Confidence {selectedFresh.confidence}%</Badge>
                <span className="tiny faint">{classificationLabel(selectedFresh.classification)} is an assessment from the evidence, not proof of harm.</span>
              </div>
            )}
            <div className="tech-list">
              <div className="tech-row"><div className="tech-key">Application</div><div className="tech-val">{selectedFresh.processName} (PID {selectedFresh.pid})</div></div>
              <div className="tech-row"><div className="tech-key">Executable</div><div className="tech-val">{selectedFresh.executablePath ?? "Not available"}</div></div>
              <div className="tech-row"><div className="tech-key">Signature</div><div className="tech-val">{signatureLabel(selectedFresh.signatureStatus)}</div></div>
              {mode !== "simple" && <div className="tech-row"><div className="tech-key">Remote address</div><div className="tech-val">{selectedFresh.remoteIp ?? "Not available"}{selectedFresh.remoteDomain ? ` (hostname ${selectedFresh.remoteDomain})` : ""}</div></div>}
              {mode !== "simple" && <div className="tech-row"><div className="tech-key">Remote / local port</div><div className="tech-val">{selectedFresh.remotePort ?? "—"} / {selectedFresh.localPort ?? "—"}</div></div>}
              {mode !== "simple" && <div className="tech-row"><div className="tech-key">Socket state</div><div className="tech-val">{titleCase(selectedFresh.state)} · {selectedFresh.isActive ? "active now" : "no longer active"}</div></div>}
              {mode !== "simple" && <div className="tech-row"><div className="tech-key">Traffic counters</div><div className="tech-val">{selectedFresh.bytesSent === null && selectedFresh.bytesRecv === null ? "Not available from this sensor" : `Sent ${formatBytes(selectedFresh.bytesSent)} · Received ${formatBytes(selectedFresh.bytesRecv)}`}</div></div>}
              {expert && <div className="tech-row"><div className="tech-key">Executable SHA-256</div><div className="tech-val">{selectedFresh.executableHash ?? "Not computed"}</div></div>}
              {expert && selectedFresh.executableHash && <div className="tech-row"><div className="tech-key">Hash (short)</div><div className="tech-val">{shortHash(selectedFresh.executableHash, 24)}</div></div>}
              {expert && <div className="tech-row"><div className="tech-key">Connection record</div><div className="tech-val">{selectedFresh.id}</div></div>}
            </div>
            {mode !== "simple" && (
              <div className="hint">Destination hostnames are shown only when the operating system or a stored local observation provides them. GuardPilot does not guess a domain from an IP address. Country geolocation is not included in this build.</div>
            )}
            {selectedFresh.alertId && (
              <button className="btn btn-sm" onClick={() => onNavigate("threats", { alertId: selectedFresh.alertId ?? undefined })}><ShieldAlert size={13} /> Open related alert</button>
            )}
            <hr className="divider" />
            <div>
              <div className="label" style={{ marginBottom: 7 }}>Response options</div>
              <div className="row">
                {selectedFresh.remoteIp && selectedFresh.remoteIp !== "0.0.0.0" && selectedFresh.remoteIp !== "::" && (
                  <button className="btn btn-sm btn-soft-danger" onClick={() => setAction({ actionType: "block_destination", params: { ip: selectedFresh.remoteIp }, alertTitle: `Connection to ${selectedFresh.remoteIp}` })}><ShieldOff size={13} /> Block this destination</button>
                )}
                {selectedFresh.executablePath && (
                  <button className="btn btn-sm btn-soft-amber" onClick={() => setAction({ actionType: "block_app", params: { executable_path: selectedFresh.executablePath }, alertTitle: `Network access for ${selectedFresh.processName}` })}><ShieldOff size={13} /> Block app network access</button>
                )}
              </div>
              <div className="hint" style={{ marginTop: 7 }}>Each option opens a preview first. Nothing changes until you approve. Blocking a destination affects all apps on this computer that connect to it; blocking an app affects all of that app's network traffic.</div>
            </div>
          </div>
        )}
      </Drawer>

      <ActionModal request={action} onClose={() => setAction(null)} onDone={() => { setAction(null); setSelected(null); conns.refresh(); graph.refresh(); dashboard.refresh(); }} />
    </>
  );
}
