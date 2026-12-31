import { useEffect, useMemo, useState } from "react";
import { AppWindow, Ban, Clock, GitCommitHorizontal, History, Play, Power, RefreshCw, RotateCcw, Search, ShieldOff } from "lucide-react";
import { call, onAppEvent } from "../lib/api";
import { classificationLabel, cx, formatDateTime, relativeTime, shortHash, signatureClass, signatureLabel, titleCase } from "../lib/format";
import { usePoll } from "../hooks/useApi";
import type { PageProps } from "../nav";
import type { AppRow, ConnectionRow, ProcessRecord, ResponseActionRow, StartupEntryRow } from "../types";
import { ActionModal, RollbackModal, type ActionRequest } from "../components/ActionModal";
import { Badge, ClassificationBadge, Drawer, EmptyState, ErrorBanner, LoadingBlock, Spinner, useToast } from "../components/ui";

const APP_FILTERS = [
  { id: "all", label: "All" },
  { id: "running", label: "Running" },
  { id: "blocked", label: "Blocked" },
  { id: "flagged", label: "Flagged" },
  { id: "new", label: "Newly seen (24h)" },
];

function isNew(a: AppRow): boolean {
  return Date.now() - a.firstSeen < 86_400_000;
}

export default function ApplicationsPage({ mode, context }: PageProps) {
  const toast = useToast();
  const [tab, setTab] = useState<"apps" | "startup" | "processes">("apps");
  const [filter, setFilter] = useState("all");
  const [search, setSearch] = useState("");
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [appConns, setAppConns] = useState<ConnectionRow[]>([]);
  const [appActions, setAppActions] = useState<ResponseActionRow[]>([]);
  const [appLoading, setAppLoading] = useState(false);
  const [action, setAction] = useState<ActionRequest | null>(null);
  const [rollback, setRollback] = useState<ResponseActionRow | null>(null);
  const [includeEnded, setIncludeEnded] = useState(false);

  const apps = usePoll(() => call<AppRow[]>("list_apps", { filter: "all", search: "" }), [], 8000);
  const startup = usePoll(() => call<StartupEntryRow[]>("list_startup"), [], 15000);
  const processes = usePoll(() => call<ProcessRecord[]>("list_processes", { running_only: !includeEnded, limit: 250 }), [includeEnded], 5000);

  const refreshAll = () => { apps.refresh(); startup.refresh(); processes.refresh(); };

  useEffect(() => {
    const unlisteners: Array<() => void> = [];
    let alive = true;
    void (async () => {
      for (const name of ["gp://action", "gp://alert", "gp://ready"]) {
        const un = await onAppEvent(name, refreshAll);
        if (alive) unlisteners.push(un); else un();
      }
    })();
    return () => { alive = false; unlisteners.forEach((un) => un()); };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  useEffect(() => {
    if (context.alertId) { setTab("apps"); setFilter("all"); }
  }, [context.alertId, context.nonce]);

  const selected = useMemo(() => {
    const found = (apps.data ?? []).find((a) => a.id === selectedId) ?? null;
    return found;
  }, [apps.data, selectedId]);

  // Load application profile details while the drawer is open.
  useEffect(() => {
    if (!selectedId) { setAppConns([]); setAppActions([]); return; }
    let alive = true;
    setAppLoading(true);
    void (async () => {
      try {
        const [conns, actions] = await Promise.all([
          call<ConnectionRow[]>("list_connections", { filter: "all", search: "" }),
          call<ResponseActionRow[]>("list_actions", { limit: 200 }),
        ]);
        if (!alive) return;
        const app = (apps.data ?? []).find((a) => a.id === selectedId);
        const key = app?.executablePath?.toLowerCase();
        setAppConns(conns.filter((c) => (key && c.executablePath?.toLowerCase() === key) || (app && c.processName.toLowerCase() === app.name.toLowerCase())));
        setAppActions(actions);
      } catch { /* details are supplemental */ } finally { if (alive) setAppLoading(false); }
    })();
    return () => { alive = false; };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [selectedId, selected?.blocked, selected?.activeConnections]);

  const allApps = apps.data ?? [];
  const simple = mode === "simple";
  const advanced = mode !== "simple";

  const appCounts = useMemo(() => {
    const c: Record<string, number> = { all: allApps.length, running: 0, blocked: 0, flagged: 0, new: 0 };
    for (const a of allApps) {
      if (a.isRunning) c.running += 1;
      if (a.blocked) c.blocked += 1;
      if (a.lastClassification === "SUSPICIOUS" || a.lastClassification === "MALICIOUS") c.flagged += 1;
      if (isNew(a)) c.new += 1;
    }
    return c;
  }, [allApps]);

  const appRows = useMemo(() => {
    const q = search.trim().toLowerCase();
    return allApps.filter((a) => {
      if (filter === "running" && !a.isRunning) return false;
      if (filter === "blocked" && !a.blocked) return false;
      if (filter === "flagged" && !["SUSPICIOUS", "MALICIOUS"].includes(a.lastClassification)) return false;
      if (filter === "new" && !isNew(a)) return false;
      if (!q) return true;
      return [a.name, a.executablePath ?? "", a.publisher ?? "", a.version ?? "", a.sha256 ?? ""].some((v) => v.toLowerCase().includes(q));
    });
  }, [allApps, filter, search]);

  const relatedStartup = useMemo(() => {
    if (!selected) return [];
    const exe = selected.executablePath?.toLowerCase();
    return (startup.data ?? []).filter((s) => (exe && s.command.toLowerCase().includes(exe)) || (selected.name.length >= 4 && s.name.toLowerCase().includes(selected.name.toLowerCase())));
  }, [selected, startup.data]);

  const reopen = async (id: string) => {
    apps.refresh(); startup.refresh(); processes.refresh();
    try {
      const fresh = await call<AppRow | null>("get_app", { id });
      if (fresh) {
        const actions = await call<ResponseActionRow[]>("list_actions", { limit: 200 });
        setAppActions(actions);
        const conns = await call<ConnectionRow[]>("list_connections", { filter: "all", search: "" });
        const key = fresh.executablePath?.toLowerCase();
        setAppConns(conns.filter((c) => (key && c.executablePath?.toLowerCase() === key) || c.processName.toLowerCase() === fresh.name.toLowerCase()));
      }
    } catch { /* ignore */ }
  };

  const restoreAccess = () => {
    if (!selected) return;
    const key = selected.executablePath?.toLowerCase() ?? "";
    const found = appActions.find((a) => a.canRollback && a.actionType === "block_app" && String(a.params.executable_path ?? a.target).toLowerCase() === key);
    if (found) setRollback(found);
    else toast.push("No reversible block record was found for this application. Open Protection Center to review action history.", "info");
  };

  if (apps.loading && !apps.data) return <LoadingBlock label="Reading installed and running applications…" />;

  return (
    <>
      <div className="between">
        <div>
          <h2 style={{ margin: 0, fontSize: 19, letterSpacing: "-0.02em" }}>The software on this computer</h2>
          <p className="small muted" style={{ margin: "4px 0 0", maxWidth: 840 }}>
            Installed programs, running processes and startup entries come from the operating system. A valid digital signature shows who published a file; it does not prove the software is safe or harmless.
          </p>
        </div>
        <button className="btn btn-sm" onClick={refreshAll}><RefreshCw size={13} className={apps.loading ? "spin" : ""} /> Refresh</button>
      </div>

      <ErrorBanner message={apps.error ?? startup.error ?? processes.error} onRetry={refreshAll} />

      <div className="card card-pad" style={{ paddingBottom: 0 }}>
        <div className="tabs" role="tablist">
          <button role="tab" aria-selected={tab === "apps"} className={cx("tab", tab === "apps" && "active")} onClick={() => setTab("apps")}><AppWindow size={14} /> Applications <Badge tone="grey">{allApps.length}</Badge></button>
          <button role="tab" aria-selected={tab === "startup"} className={cx("tab", tab === "startup" && "active")} onClick={() => setTab("startup")}><Power size={14} /> Startup entries <Badge tone="grey">{startup.data?.length ?? 0}</Badge></button>
          <button role="tab" aria-selected={tab === "processes"} className={cx("tab", tab === "processes" && "active")} onClick={() => setTab("processes")}><GitCommitHorizontal size={14} /> Running processes <Badge tone="grey">{processes.data?.length ?? 0}</Badge></button>
        </div>
      </div>

      {tab === "apps" && (
        <>
          <div className="filters">
            {APP_FILTERS.map((f) => (
              <button key={f.id} className={cx("chip", filter === f.id && "active")} onClick={() => setFilter(f.id)}>{f.label} <span className="count">{appCounts[f.id] ?? 0}</span></button>
            ))}
            <div className="input-icon" style={{ marginLeft: "auto", maxWidth: 320 }}>
              <Search size={14} />
              <input className="input" placeholder="Name, publisher, path or hash" value={search} onChange={(e) => setSearch(e.target.value)} aria-label="Search applications" />
            </div>
          </div>
          <div className="table-wrap">
            <table className="data">
              <thead>
                <tr>
                  <th>Application</th>
                  <th>Signature</th>
                  <th>Version</th>
                  <th>State</th>
                  <th>Network / risk</th>
                  {advanced && <th>Last seen</th>}
                </tr>
              </thead>
              <tbody>
                {appRows.map((a) => (
                  <tr key={a.id} className={cx("clickable", a.lastClassification === "SUSPICIOUS" && "flagged", a.lastClassification === "MALICIOUS" && "malicious", selectedId === a.id && "selected")} onClick={() => setSelectedId(a.id)}>
                    <td style={{ minWidth: 240 }}>
                      <div className="cell-main">{a.name}</div>
                      <div className="cell-sub truncate-cell">{a.publisher || "Publisher not available"}{advanced && a.executablePath ? ` · ${a.executablePath}` : ""}</div>
                    </td>
                    <td><Badge tone={a.signatureStatus === "valid" ? "green" : a.signatureStatus === "unsigned" ? "amber" : a.signatureStatus === "invalid" || a.signatureStatus === "untrusted" ? "red" : "grey"}>{signatureLabel(a.signatureStatus)}</Badge></td>
                    <td className="nowrap small mono">{a.version || "—"}</td>
                    <td>
                      <div className="row" style={{ gap: 5 }}>
                        {a.isRunning && <Badge tone="green"><Play size={10} /> Running</Badge>}
                        {a.blocked && <Badge tone="red"><Ban size={10} /> Network blocked</Badge>}
                        {isNew(a) && <Badge tone="blue">Newly seen</Badge>}
                        {!a.isRunning && !a.blocked && !isNew(a) && <Badge tone="grey">{a.source === "installed" ? "Installed" : titleCase(a.source)}</Badge>}
                      </div>
                    </td>
                    <td>
                      <div className="small">{a.activeConnections} active connection{a.activeConnections === 1 ? "" : "s"}</div>
                      {a.lastRisk > 0 ? <div className="row" style={{ gap: 5, marginTop: 4 }}><ClassificationBadge value={a.lastClassification} dot={false} /><span className="tiny faint">risk {a.lastRisk}</span></div> : <div className="cell-sub">No risk assessment yet</div>}
                    </td>
                    {advanced && <td className="nowrap small muted" title={formatDateTime(a.lastSeen)}>{relativeTime(a.lastSeen)}</td>}
                  </tr>
                ))}
              </tbody>
            </table>
            {apps.data && appRows.length === 0 && (
              <EmptyState icon={<AppWindow size={20} />} title={allApps.length === 0 ? "No applications inventoried yet" : "No applications match these filters"} text={allApps.length === 0 ? "GuardPilot builds this inventory from running processes and installed software as the endpoint sensor reports them." : "Try another filter or clear the search field."} />
            )}
          </div>
        </>
      )}

      {tab === "startup" && (
        <div className="table-wrap">
          <table className="data">
            <thead>
              <tr><th>Startup entry</th><th>Location</th><th>Signature</th><th>State</th><th>Last seen</th><th></th></tr>
            </thead>
            <tbody>
              {(startup.data ?? []).map((s) => (
                <tr key={s.id}>
                  <td style={{ minWidth: 240 }}><div className="cell-main">{s.name}</div><div className="cell-sub" style={{ maxWidth: 420, overflowWrap: "anywhere" }}>{advanced ? s.command : s.command.split(/[\\/]/).pop()}</div></td>
                  <td><Badge tone="grey">{s.locationType === "registry" ? "Registry Run key" : "Startup folder"}</Badge><div className="cell-sub truncate-cell" title={s.location}>{s.location}</div></td>
                  <td><Badge tone={s.signatureStatus === "valid" ? "green" : s.signatureStatus === "unsigned" ? "amber" : s.signatureStatus === "invalid" || s.signatureStatus === "untrusted" ? "red" : "grey"}>{signatureLabel(s.signatureStatus)}</Badge></td>
                  <td>{!s.present ? <Badge tone="grey">No longer present</Badge> : s.enabled ? <Badge tone="green">Enabled</Badge> : <Badge tone="amber">Disabled by GuardPilot</Badge>}</td>
                  <td className="nowrap small muted">{relativeTime(s.lastSeen)}</td>
                  <td className="nowrap">
                    {s.present && s.enabled && <button className="btn btn-sm btn-soft-amber" onClick={() => setAction({ actionType: "disable_startup", params: { startup_id: s.id }, alertTitle: `Startup entry: ${s.name}` })}><ShieldOff size={13} /> Review disable</button>}
                    {s.present && !s.enabled && <span className="tiny muted">Restore from Protection Center</span>}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
          {startup.data && startup.data.length === 0 && <EmptyState icon={<Power size={20} />} title="No startup entries found" text="GuardPilot reads the current-user and machine Windows Run keys and the user startup folders. An empty list means nothing was found there, or the startup sensor could not read them." />}
        </div>
      )}

      {tab === "processes" && (
        <>
          <div className="between">
            <div className="hint">Snapshot polling: a process that starts and ends between polls can be missed. Running processes refresh every few seconds.</div>
            <label className="row small muted" style={{ cursor: "pointer" }}><input type="checkbox" checked={includeEnded} onChange={(e) => setIncludeEnded(e.target.checked)} /> Include recently ended processes</label>
          </div>
          <div className="table-wrap">
            <table className="data">
              <thead>
                <tr><th>Process</th><th>Parent</th>{advanced && <th>Executable</th>}{advanced && <th>Command line</th>}<th>Signature</th><th>Started</th><th>State</th></tr>
              </thead>
              <tbody>
                {(processes.data ?? []).map((p) => (
                  <tr key={p.id}>
                    <td><div className="cell-main">{p.name}</div><div className="cell-sub">PID {p.pid}</div></td>
                    <td className="small">{p.parentName ? `${p.parentName} (${p.parentPid ?? "?"})` : p.parentPid ? `PID ${p.parentPid}` : "—"}</td>
                    {advanced && <td><div className="cell-sub truncate-cell" title={p.executablePath ?? ""}>{p.executablePath ?? "Not available"}</div></td>}
                    {advanced && <td><div className="cell-sub truncate-cell" title={p.commandLine ?? ""}>{p.commandLine ?? "Not available"}</div></td>}
                    <td><Badge tone={p.signatureStatus === "valid" ? "green" : p.signatureStatus === "unsigned" ? "amber" : p.signatureStatus === "invalid" || p.signatureStatus === "untrusted" ? "red" : "grey"}>{signatureLabel(p.signatureStatus)}</Badge></td>
                    <td className="nowrap small muted" title={formatDateTime(p.startedAt)}>{relativeTime(p.startedAt)}</td>
                    <td>{p.isRunning ? <Badge tone="green">Running</Badge> : <Badge tone="grey">Ended</Badge>}</td>
                  </tr>
                ))}
              </tbody>
            </table>
            {processes.data && processes.data.length === 0 && <EmptyState title="No processes recorded" text="The endpoint sensor has not reported any process yet. Check the Command Center monitor strip to see whether the endpoint sensor is active." />}
          </div>
        </>
      )}

      <Drawer open={!!selected} onClose={() => setSelectedId(null)} wide
        headerExtra={selected ? <div className="row" style={{ marginBottom: 7 }}>{selected.isRunning && <Badge tone="green"><Play size={10} /> Running</Badge>}{selected.blocked && <Badge tone="red"><Ban size={10} /> Network blocked</Badge>}{isNew(selected) && <Badge tone="blue">Newly seen</Badge>}<Badge tone="grey">{selected.source === "installed" ? "Installed software" : titleCase(selected.source)}</Badge></div> : undefined}
        title={selected?.name ?? ""} subtitle={selected?.publisher ? `Publisher: ${selected.publisher}` : "Publisher not available"}>
        {!selected ? null : (
          <div className="stack">
            <div className="explain-block primary">
              <h4>Security profile</h4>
              <p>
                {selected.blocked
                  ? "GuardPilot has an active Windows Firewall rule that blocks this application's network traffic."
                  : selected.lastClassification === "MALICIOUS"
                    ? "An observed activity from this application matched a verified local threat-intelligence indicator."
                    : selected.lastClassification === "SUSPICIOUS"
                      ? "Some observed activity from this application matched a heuristic rule and deserves a closer look."
                      : "No suspicious activity has been recorded for this application so far. That does not guarantee it is safe."}{" "}
                {selected.signatureStatus === "valid" ? "Its files carry a valid digital signature, which identifies the publisher but does not prove the software is harmless." : "Its signature could not be verified as valid; many legitimate programs are also unsigned."}
              </p>
            </div>
            <div className="tech-list">
              <div className="tech-row"><div className="tech-key">Executable path</div><div className="tech-val">{selected.executablePath ?? "Not available"}</div></div>
              <div className="tech-row"><div className="tech-key">Signature</div><div className="tech-val">{signatureLabel(selected.signatureStatus)}</div></div>
              <div className="tech-row"><div className="tech-key">Version</div><div className="tech-val">{selected.version ?? "Not available"}</div></div>
              <div className="tech-row"><div className="tech-key">SHA-256</div><div className="tech-val">{advanced ? (selected.sha256 ?? "Not computed") : shortHash(selected.sha256, 20)}</div></div>
              <div className="tech-row"><div className="tech-key">First seen</div><div className="tech-val">{formatDateTime(selected.firstSeen)} ({relativeTime(selected.firstSeen)})</div></div>
              <div className="tech-row"><div className="tech-key">Last seen</div><div className="tech-val">{formatDateTime(selected.lastSeen)} ({relativeTime(selected.lastSeen)})</div></div>
              <div className="tech-row"><div className="tech-key">Network now</div><div className="tech-val">{selected.activeConnections} active connection{selected.activeConnections === 1 ? "" : "s"}</div></div>
            </div>

            <div className="row">
              {selected.executablePath && !selected.blocked && (
                <button className="btn btn-sm btn-soft-danger" onClick={() => setAction({ actionType: "block_app", params: { executable_path: selected.executablePath }, alertTitle: `Network access for ${selected.name}` })}><ShieldOff size={13} /> Block network access</button>
              )}
              {selected.blocked && <button className="btn btn-sm btn-primary" onClick={restoreAccess}><RotateCcw size={13} /> Restore network access</button>}
              {!selected.executablePath && <span className="hint">No executable path is recorded, so a firewall rule cannot be created for this entry.</span>}
            </div>

            <div>
              <div className="between" style={{ marginBottom: 8 }}>
                <div className="card-title">Observed network connections</div>
                {appLoading && <Spinner size={14} />}
              </div>
              {appConns.length === 0 ? <div className="panel small muted">No active connections from this application are recorded right now.</div> : (
                <div className="stack-sm">
                  {appConns.slice(0, 8).map((c) => (
                    <div className="panel" key={c.id}>
                      <div className="between"><span className="strong small">{c.remoteDomain || c.remoteIp || "No remote address"}:{c.remotePort ?? "—"}</span><ClassificationBadge value={c.classification} dot={false} /></div>
                      <div className="tiny muted" style={{ marginTop: 4 }}>{c.protocol.toUpperCase()} · {c.direction === "outbound" ? "Outgoing" : c.direction === "inbound" ? "Incoming" : titleCase(c.direction)} · risk {c.riskScore}</div>
                    </div>
                  ))}
                  {appConns.length > 8 && <div className="hint">Showing 8 of {appConns.length} connections. Open Live Network for the full list.</div>}
                </div>
              )}
            </div>

            {relatedStartup.length > 0 && (
              <div>
                <div className="card-title" style={{ marginBottom: 8 }}>Related startup entries</div>
                <div className="stack-sm">
                  {relatedStartup.map((s) => (
                    <div className="panel between" key={s.id}>
                      <div style={{ minWidth: 0 }}>
                        <div className="strong small">{s.name}</div>
                        <div className="tiny muted break">{s.command}</div>
                        <div className="row" style={{ marginTop: 5, gap: 5 }}>{!s.present ? <Badge tone="grey">Missing</Badge> : s.enabled ? <Badge tone="green">Enabled</Badge> : <Badge tone="amber">Disabled</Badge>}<Badge tone="grey">{s.locationType === "registry" ? "Registry Run key" : "Startup folder"}</Badge></div>
                      </div>
                      {s.present && s.enabled && <button className="btn btn-sm btn-soft-amber" onClick={() => setAction({ actionType: "disable_startup", params: { startup_id: s.id }, alertTitle: `Startup entry: ${s.name}` })}><ShieldOff size={13} /> Review disable</button>}
                    </div>
                  ))}
                </div>
              </div>
            )}

            {selected.isRunning && (
              <div className="hint"><History size={12} style={{ verticalAlign: "-2px" }} /> Running now. {mode === "simple" ? "Network blocking affects this program until you undo it." : `Blocking affects every network connection made by this program, not only one destination. Risk score: ${selected.lastRisk}/100 (${classificationLabel(selected.lastClassification)}).`}</div>
            )}
          </div>
        )}
      </Drawer>

      <ActionModal request={action} onClose={() => setAction(null)} onDone={() => { setAction(null); if (selectedId) void reopen(selectedId); }} />
      <RollbackModal action={rollback} onClose={() => setRollback(null)} onDone={() => { setRollback(null); if (selectedId) void reopen(selectedId); }} />
    </>
  );
}
