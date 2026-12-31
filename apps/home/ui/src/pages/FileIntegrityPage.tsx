import { useEffect, useMemo, useState } from "react";
import { AlertTriangle, FilePlus2, FileSearch, FolderLock, FolderPlus, RefreshCw, RotateCcw, Search, ShieldAlert, ShieldOff, Trash2 } from "lucide-react";
import { call, errorText, onAppEvent } from "../lib/api";
import { cx, formatDateTime, formatTime, relativeTime, shortHash, titleCase } from "../lib/format";
import { usePoll } from "../hooks/useApi";
import type { PageProps } from "../nav";
import type { DashboardData, FileEventRow, ProtectedPathRow } from "../types";
import { Badge, EmptyState, ErrorBanner, LoadingBlock, PageHeader, SeverityBadge, Spinner, useToast } from "../components/ui";

function eventTone(t: string): "green" | "amber" | "red" | "blue" | "violet" | "grey" {
  switch (t) {
    case "created": return "blue";
    case "modified": return "amber";
    case "deleted": return "red";
    case "renamed": return "violet";
    default: return "grey";
  }
}

function eventLabel(t: string): string {
  switch (t) {
    case "created": return "New file";
    case "modified": return "Modified";
    case "deleted": return "Deleted";
    case "renamed": return "Replaced or renamed";
    default: return titleCase(t);
  }
}

function baseName(p: string): string {
  const parts = p.split(/[\\/]/);
  return parts[parts.length - 1] || p;
}

export default function FileIntegrityPage({ mode, onNavigate }: PageProps) {
  const toast = useToast();
  const [newPath, setNewPath] = useState("");
  const [newLabel, setNewLabel] = useState("");
  const [busyId, setBusyId] = useState<string | null>(null);
  const [adding, setAdding] = useState(false);
  const [pendingRescan, setPendingRescan] = useState<string | null>(null);
  const [pendingRemove, setPendingRemove] = useState<string | null>(null);
  const [search, setSearch] = useState("");
  const [formError, setFormError] = useState<string | null>(null);

  const paths = usePoll(() => call<ProtectedPathRow[]>("list_protected_paths"), [], 12000);
  const events = usePoll(() => call<FileEventRow[]>("list_file_events", { limit: 250 }), [], 7000);
  const dashboard = usePoll(() => call<DashboardData>("get_dashboard"), [], 12000);

  const refreshAll = () => { paths.refresh(); events.refresh(); dashboard.refresh(); };

  useEffect(() => {
    const unlisteners: Array<() => void> = [];
    let alive = true;
    void (async () => {
      for (const name of ["gp://file", "gp://action", "gp://ready"]) {
        const un = await onAppEvent(name, refreshAll);
        if (alive) unlisteners.push(un); else un();
      }
    })();
    return () => { alive = false; unlisteners.forEach((un) => un()); };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const addFolder = async () => {
    setFormError(null);
    if (!newPath.trim()) { setFormError("Enter the full path of an existing folder."); return; }
    setAdding(true);
    try {
      await call<ProtectedPathRow[]>("add_protected_path", { path: newPath.trim(), label: newLabel.trim() || null });
      toast.push("Folder added. Its files were hashed as a silent starting baseline.", "success");
      setNewPath(""); setNewLabel("");
      refreshAll();
    } catch (e) {
      setFormError(errorText(e));
    } finally { setAdding(false); }
  };

  const rescan = async (id: string) => {
    setBusyId(id);
    try {
      await call<ProtectedPathRow[]>("rescan_baseline", { id });
      toast.push("Baseline updated. Current files were hashed silently.", "success");
      setPendingRescan(null);
      refreshAll();
    } catch (e) {
      toast.push(errorText(e), "error");
    } finally { setBusyId(null); }
  };

  const remove = async (id: string) => {
    setBusyId(id);
    try {
      await call<ProtectedPathRow[]>("remove_protected_path", { id });
      toast.push("Folder removed from monitoring. Its baseline snapshots were deleted.", "success");
      setPendingRemove(null);
      refreshAll();
    } catch (e) {
      toast.push(errorText(e), "error");
    } finally { setBusyId(null); }
  };

  const sensor = dashboard.data?.sensors.find((s) => s.id === "file");
  const sensorActive = sensor?.state === "active";
  const capability = dashboard.data?.capabilities.find((c) => c.id === "file");
  const advanced = mode !== "simple";
  const expert = mode === "expert";

  const rows = useMemo(() => {
    const q = search.trim().toLowerCase();
    return (events.data ?? []).filter((e) => !q || e.path.toLowerCase().includes(q) || e.explanation.toLowerCase().includes(q) || e.eventType.includes(q));
  }, [events.data, search]);

  if (paths.loading && !paths.data) return <LoadingBlock label="Loading protected folders…" />;

  return (
    <>
      <PageHeader title="Watch the folders that matter most" subtitle="GuardPilot records the SHA-256 fingerprint of files in folders you choose, then tells you when one is added, changed, deleted or replaced. It does not scan your whole disk." />

      {dashboard.data && !sensorActive && (
        <div className="banner banner-warn" role="alert"><ShieldOff size={16} /><div><strong>The file watcher is not active.</strong> {sensor?.detail || "Changes made while the watcher is off are found at the next baseline comparison."} Existing baselines are kept safely in the local database.</div></div>
      )}
      {capability?.limitation && (
        <div className="banner banner-info"><FileSearch size={16} /><div><strong>How monitoring works.</strong> {capability.detail} {capability.limitation}</div></div>
      )}

      <ErrorBanner message={paths.error ?? events.error} onRetry={refreshAll} />

      <div className="card">
        <div className="card-pad" style={{ paddingBottom: 8 }}>
          <div className="card-head">
            <div><h3 className="card-title">Protected folders</h3><p className="card-sub">A new folder is hashed once without alerts, so its existing files become the starting point. Later differences are reported here.</p></div>
            <button className="btn btn-sm" onClick={refreshAll}><RefreshCw size={13} className={paths.loading ? "spin" : ""} /> Refresh</button>
          </div>
          <div className="filters" style={{ alignItems: "flex-end", paddingBottom: 8 }}>
            <div className="field grow" style={{ minWidth: 260 }}>
              <label className="label" htmlFor="fi-path">Folder path</label>
              <input id="fi-path" className="input mono" placeholder={navigator.platform.toLowerCase().includes("win") ? "C:\\Users\\you\\Downloads" : "/home/you/Downloads"} value={newPath} onChange={(e) => setNewPath(e.target.value)} onKeyDown={(e) => { if (e.key === "Enter") void addFolder(); }} />
            </div>
            <div className="field" style={{ width: 190 }}>
              <label className="label" htmlFor="fi-label">Label (optional)</label>
              <input id="fi-label" className="input" placeholder="Downloads" value={newLabel} onChange={(e) => setNewLabel(e.target.value)} />
            </div>
            <button className="btn btn-primary" onClick={() => void addFolder()} disabled={adding}>{adding ? <Spinner size={14} /> : <FolderPlus size={15} />} {adding ? "Hashing folder…" : "Protect folder"}</button>
          </div>
          {formError && <div style={{ marginBottom: 10 }}><ErrorBanner message={formError} /></div>}
          <div className="hint" style={{ marginBottom: 8 }}>Use a full path to an existing folder. Very large folders can take a while to hash the first time. System folders and drives are rejected on purpose.</div>
          <div className="table-wrap" style={{ boxShadow: "none", marginLeft: -20, marginRight: -20, borderRadius: 0, borderLeft: 0, borderRight: 0 }}>
            <table className="data">
              <thead><tr><th>Folder</th><th>Files in baseline</th><th>Last baseline scan</th><th>State</th><th></th></tr></thead>
              <tbody>
                {(paths.data ?? []).map((p) => (
                  <tr key={p.id} className={cx(pendingRescan === p.id && "selected")}>
                    <td style={{ minWidth: 260 }}>
                      <div className="cell-main">{p.label || baseName(p.path)} {p.builtin && <Badge tone="grey">Default</Badge>}</div>
                      <div className="cell-sub break">{p.path}</div>
                    </td>
                    <td className="mono strong">{p.fileCount}</td>
                    <td className="small muted nowrap">{p.lastScanAt ? `${relativeTime(p.lastScanAt)}` : "Pending first scan"}</td>
                    <td>{p.enabled ? <Badge tone="green">Protected</Badge> : <Badge tone="grey">Paused</Badge>}</td>
                    <td>
                      {pendingRescan === p.id ? (
                        <div className="stack-sm" style={{ minWidth: 270 }}>
                          <div className="tiny" style={{ color: "var(--amber)" }}><AlertTriangle size={12} style={{ verticalAlign: "-2px" }} /> Replace the baseline with what is on disk now? Changes since the last baseline will be absorbed without alerts.</div>
                          <div className="row"><button className="btn btn-sm btn-primary" disabled={busyId === p.id} onClick={() => void rescan(p.id)}>{busyId === p.id ? <Spinner size={12} /> : <RotateCcw size={12} />} Update baseline</button><button className="btn btn-sm btn-ghost" onClick={() => setPendingRescan(null)}>Cancel</button></div>
                        </div>
                      ) : pendingRemove === p.id ? (
                        <div className="stack-sm" style={{ minWidth: 250 }}>
                          <div className="tiny" style={{ color: "var(--red)" }}><AlertTriangle size={12} style={{ verticalAlign: "-2px" }} /> Remove this folder and delete its {p.fileCount} baseline snapshot(s)? Past file-change events are kept.</div>
                          <div className="row"><button className="btn btn-sm btn-soft-danger" disabled={busyId === p.id} onClick={() => void remove(p.id)}>{busyId === p.id ? <Spinner size={12} /> : <Trash2 size={12} />} Remove folder</button><button className="btn btn-sm btn-ghost" onClick={() => setPendingRemove(null)}>Cancel</button></div>
                        </div>
                      ) : (
                        <div className="row" style={{ justifyContent: "flex-end" }}>
                          <button className="btn btn-sm" onClick={() => { setPendingRescan(p.id); setPendingRemove(null); }} title="Hash current files as the new baseline"><RotateCcw size={12} /> New baseline</button>
                          <button className="btn btn-sm btn-ghost" onClick={() => { setPendingRemove(p.id); setPendingRescan(null); }} title="Stop monitoring this folder"><Trash2 size={13} /></button>
                        </div>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
            {paths.data && paths.data.length === 0 && (
              <EmptyState icon={<FolderLock size={20} />} title="No protected folders" text="Add a folder above, such as Downloads or a work folder. The first scan hashes its files to create a baseline; only later differences produce changes." />
            )}
          </div>
        </div>
      </div>

      <div className="card">
        <div className="card-pad" style={{ paddingBottom: 10 }}>
          <div className="card-head">
            <div><h3 className="card-title">File-change history</h3><p className="card-sub">Every change compares the new fingerprint with the stored baseline. Renames and quick replacements can appear as one change or two, depending on how the file system reports them.</p></div>
            <div className="input-icon" style={{ maxWidth: 280 }}>
              <Search size={14} />
              <input className="input" placeholder="Filter by file path or type" value={search} onChange={(e) => setSearch(e.target.value)} aria-label="Search file changes" />
            </div>
          </div>
        </div>
        <div className="table-wrap" style={{ borderLeft: 0, borderRight: 0, borderRadius: 0, boxShadow: "none" }}>
          <table className="data">
            <thead><tr><th>When</th><th>File</th><th>Change</th><th>Severity</th>{advanced && <th>Fingerprint</th>}<th></th></tr></thead>
            <tbody>
              {rows.map((e) => (
                <tr key={e.id} className={cx(e.severity === "high" || e.severity === "critical" ? "flagged" : "")}>
                  <td className="nowrap small muted" title={formatDateTime(e.ts)}>{formatTime(e.ts, true)}</td>
                  <td style={{ minWidth: 240 }}>
                    <div className="cell-main">{baseName(e.path)}</div>
                    <div className="cell-sub break">{advanced ? e.path : e.path.replace(/^.*[\\/]/, "…/")}</div>
                    <div className="small" style={{ marginTop: 5, color: "var(--text-2)", lineHeight: 1.5 }}>{e.explanation}</div>
                  </td>
                  <td><Badge tone={eventTone(e.eventType)}>{eventLabel(e.eventType)}</Badge></td>
                  <td><SeverityBadge severity={e.severity} /></td>
                  {advanced && (
                    <td className="mono tiny" style={{ minWidth: 150 }}>
                      {e.oldHash ? <div title={e.oldHash}>before {expert ? e.oldHash : shortHash(e.oldHash, 12)}</div> : <div className="faint">before —</div>}
                      {e.newHash ? <div title={e.newHash}>after {expert ? e.newHash : shortHash(e.newHash, 12)}</div> : <div className="faint">after —</div>}
                    </td>
                  )}
                  <td className="nowrap">{e.alertId && <button className="btn btn-sm" onClick={() => onNavigate("threats", { alertId: e.alertId ?? undefined })}><ShieldAlert size={12} /> Alert</button>}</td>
                </tr>
              ))}
            </tbody>
          </table>
          {!events.data && events.loading && <div className="row muted" style={{ padding: 18 }}><Spinner /> Reading file-change records…</div>}
          {events.data && rows.length === 0 && (
            <EmptyState icon={<FilePlus2 size={20} />} title={search ? "No changes match this filter" : "No file changes recorded yet"} text={search ? "Try a different file name or change type." : sensorActive ? "Protected folders are compared with their baseline as files change. Changing a file in a protected folder is the quickest way to see this list fill." : "The file watcher is not active, so new changes are not being recorded live. Check the message above."} />
          )}
        </div>
      </div>
    </>
  );
}
