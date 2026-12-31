import { useEffect, useMemo, useState } from "react";
import { Ban, FileLock2, History, Power, RefreshCw, RotateCcw, ShieldCheck, ShieldOff, Terminal, Wrench } from "lucide-react";
import { call, onAppEvent } from "../lib/api";
import { cx, formatDateTime, relativeTime, titleCase } from "../lib/format";
import { usePoll } from "../hooks/useApi";
import type { PageProps } from "../nav";
import type { ActionPreview, AuditRow, ResponseActionRow, StartupEntryRow } from "../types";
import { ActionModal, RollbackModal, type ActionRequest } from "../components/ActionModal";
import { Badge, EmptyState, ErrorBanner, LoadingBlock, PageHeader, Spinner } from "../components/ui";

type ManualKind = "block_destination" | "block_app" | "quarantine_file" | "disable_startup";

const MANUAL_KINDS: Array<{ id: ManualKind; label: string; icon: typeof Ban; hint: string; placeholder: string }> = [
  { id: "block_destination", label: "Block an IP address", icon: Ban, hint: "Adds a Windows Firewall rule that blocks outbound traffic to one IP address. Only valid IP addresses can be blocked; hostnames are not accepted.", placeholder: "203.0.113.10" },
  { id: "block_app", label: "Block an application", icon: ShieldOff, hint: "Adds Windows Firewall rules that block all network traffic for one program. Enter the full path to its executable.", placeholder: "C:\\Program Files\\App\\app.exe" },
  { id: "quarantine_file", label: "Quarantine a file", icon: FileLock2, hint: "Moves one file into GuardPilot's local quarantine folder and records its fingerprint. The file is kept, not deleted, and can be restored.", placeholder: "C:\\Users\\you\\Downloads\\file.exe" },
  { id: "disable_startup", label: "Disable a startup entry", icon: Power, hint: "Stops one entry in your startup folders or Run keys from starting at sign-in. The entry is saved and can be restored.", placeholder: "" },
];

function statusTone(status: string): "green" | "blue" | "red" | "amber" | "grey" {
  switch (status) {
    case "completed": return "green";
    case "rolled_back": return "blue";
    case "failed": return "red";
    case "pending": return "amber";
    default: return "grey";
  }
}

function statusText(status: string): string {
  switch (status) {
    case "completed": return "Applied";
    case "rolled_back": return "Rolled back";
    case "failed": return "Failed";
    case "pending": return "Pending";
    default: return titleCase(status);
  }
}

function actionTypeLabel(t: string): string {
  switch (t) {
    case "block_destination": return "Block IP address";
    case "block_app": return "Block app network access";
    case "quarantine_file": return "Quarantine file";
    case "disable_startup": return "Disable startup entry";
    default: return titleCase(t);
  }
}

function auditTone(outcome: string): "green" | "amber" | "red" | "grey" {
  if (outcome === "success") return "green";
  if (outcome === "failed") return "red";
  if (outcome === "warning") return "amber";
  return "grey";
}

export default function ProtectionCenterPage({ mode }: PageProps) {
  const [action, setAction] = useState<ActionRequest | null>(null);
  const [rollback, setRollback] = useState<ResponseActionRow | null>(null);
  const [kind, setKind] = useState<ManualKind>("block_destination");
  const [value, setValue] = useState("");
  const [startupId, setStartupId] = useState("");
  const [previewing, setPreviewing] = useState(false);
  const [previewError, setPreviewError] = useState<string | null>(null);
  const [previewNote, setPreviewNote] = useState<ActionPreview | null>(null);

  const actions = usePoll(() => call<ResponseActionRow[]>("list_actions", { limit: 200 }), [], 8000);
  const audit = usePoll(() => call<AuditRow[]>("list_audit", { limit: 120 }), [], 10000);
  const startup = usePoll(() => call<StartupEntryRow[]>("list_startup"), [], 20000);

  const refreshAll = () => { actions.refresh(); audit.refresh(); };

  useEffect(() => {
    const unlisteners: Array<() => void> = [];
    let alive = true;
    void (async () => {
      for (const name of ["gp://action", "gp://alert"]) {
        const un = await onAppEvent(name, refreshAll);
        if (alive) unlisteners.push(un); else un();
      }
    })();
    return () => { alive = false; unlisteners.forEach((un) => un()); };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const kindInfo = MANUAL_KINDS.find((k) => k.id === kind)!;
  const candidates = useMemo(() => (startup.data ?? []).filter((s) => s.present && s.enabled), [startup.data]);

  useEffect(() => {
    setValue(""); setStartupId(""); setPreviewError(null); setPreviewNote(null);
  }, [kind]);

  const requestPreview = async () => {
    setPreviewError(null);
    setPreviewNote(null);
    let params: Record<string, unknown>;
    if (kind === "disable_startup") {
      if (!startupId) { setPreviewError("Choose a startup entry to review."); return; }
      params = { startup_id: startupId };
    } else {
      const v = value.trim();
      if (!v) { setPreviewError(kind === "block_destination" ? "Enter an IP address." : kind === "block_app" ? "Enter the full path to an application." : "Enter the full path to a file."); return; }
      params = kind === "block_destination" ? { ip: v } : kind === "block_app" ? { executable_path: v } : { file_path: v };
    }
    setPreviewing(true);
    try {
      const p = await call<ActionPreview>("preview_action", { action_type: kind, params });
      if (!p.canExecute) { setPreviewNote(p); return; }
      setAction({ actionType: kind, params, alertTitle: "Manual request from Protection Center" });
    } catch (e) {
      setPreviewError(e instanceof Error ? e.message : "The action could not be previewed.");
    } finally { setPreviewing(false); }
  };

  const list = actions.data ?? [];
  const advanced = mode !== "simple";

  if (actions.loading && !actions.data) return <LoadingBlock label="Loading action history and audit log…" />;

  return (
    <>
      <PageHeader title="You decide. GuardPilot explains and asks first." subtitle="Every security response is a separate, recorded action. Before anything runs you see what will happen, why, what is affected, the consequences and how to undo it. GuardPilot never deletes your files and never disables Windows security protections." actions={<button className="btn btn-sm" onClick={refreshAll}><RefreshCw size={13} className={actions.loading ? "spin" : ""} /> Refresh</button>} />

      <div className="banner banner-info">
        <ShieldCheck size={16} />
        <div><strong>How an action runs.</strong> You type a confirmation phrase in GuardPilot. For firewall and registry changes, Windows then shows its own administrator prompt (UAC). If you decline that prompt, nothing changes and the attempt is recorded as failed. Every result and rollback is saved in the local audit log.</div>
      </div>

      <ErrorBanner message={actions.error ?? audit.error} onRetry={refreshAll} />

      <div className="card">
        <div className="card-pad" style={{ paddingBottom: 8 }}>
          <div className="card-head">
            <div><h3 className="card-title">Action history</h3><p className="card-sub">Newest first. Rollback is offered only when GuardPilot saved what it needs to reverse the action safely.</p></div>
            <Badge tone="grey">{list.length} recorded</Badge>
          </div>
        </div>
        <div className="table-wrap" style={{ borderLeft: 0, borderRight: 0, borderRadius: 0, boxShadow: "none" }}>
          <table className="data">
            <thead><tr><th>Action</th><th>Target</th><th>Status</th><th>When</th><th>Result</th><th></th></tr></thead>
            <tbody>
              {list.map((a) => (
                <tr key={a.id}>
                  <td style={{ minWidth: 200 }}>
                    <div className="cell-main">{a.title}</div>
                    <div className="cell-sub">{actionTypeLabel(a.actionType)} · requires {a.actionType === "block_destination" || a.actionType === "block_app" ? "network rule" : "file/startup change"}</div>
                  </td>
                  <td><div className="cell-sub break" style={{ maxWidth: 300, color: "var(--text-2)" }}>{a.target}</div></td>
                  <td><Badge tone={statusTone(a.status)}>{statusText(a.status)}</Badge></td>
                  <td className="nowrap small muted" title={formatDateTime(a.completedAt ?? a.createdAt)}>{relativeTime(a.completedAt ?? a.createdAt)}</td>
                  <td><div className="cell-sub" style={{ maxWidth: 360, color: "var(--text-2)" }}>{a.resultMessage}</div>{advanced && a.rollback && <div className="hint" style={{ marginTop: 3 }}>Rollback data saved ({String(a.rollback.kind ?? "recorded")})</div>}</td>
                  <td className="nowrap">
                    {a.canRollback ? (
                      <button className="btn btn-sm btn-primary" onClick={() => setRollback(a)}><RotateCcw size={13} /> Undo…</button>
                    ) : a.status === "rolled_back" ? (
                      <span className="tiny muted">Reversed</span>
                    ) : a.status === "failed" ? (
                      <span className="tiny muted">No change made</span>
                    ) : a.reversible ? (
                      <span className="tiny muted">Rollback data missing</span>
                    ) : (
                      <span className="tiny muted">Not reversible</span>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
          {list.length === 0 && <EmptyState icon={<Wrench size={20} />} title="No actions yet" text="When you approve an action from an alert, an application or the form below, it appears here with its result and rollback option." />}
        </div>
      </div>

      <div className="grid-2">
        <div className="card card-pad">
          <div className="card-head">
            <div><h3 className="card-title">Request an action yourself</h3><p className="card-sub">Use this when you already know what you want to block or quarantine. A full preview is still shown before anything runs.</p></div>
            <Terminal size={16} className="muted" />
          </div>
          <div className="chips" style={{ marginBottom: 12 }}>
            {MANUAL_KINDS.map((k) => {
              const Icon = k.icon;
              return <button key={k.id} className={cx("chip", kind === k.id && "active")} onClick={() => setKind(k.id)}><Icon size={12} /> {k.label}</button>;
            })}
          </div>
          <div className="hint" style={{ marginBottom: 10 }}>{kindInfo.hint}</div>
          {kind === "disable_startup" ? (
            <div className="field">
              <label className="label" htmlFor="pc-startup">Startup entry</label>
              <select id="pc-startup" className="select" value={startupId} onChange={(e) => setStartupId(e.target.value)}>
                <option value="">{startup.loading ? "Loading startup entries…" : candidates.length === 0 ? "No enabled startup entries found" : "Choose an entry…"}</option>
                {candidates.map((s) => <option key={s.id} value={s.id}>{s.name} — {s.command.length > 70 ? s.command.slice(0, 69) + "…" : s.command}</option>)}
              </select>
              <div className="hint">Only entries that are present and enabled can be reviewed. Locations outside your own Run keys and startup folders are refused.</div>
            </div>
          ) : (
            <div className="field">
              <label className="label" htmlFor="pc-value">{kind === "block_destination" ? "IP address" : kind === "block_app" ? "Executable path" : "File path"}</label>
              <input id="pc-value" className="input mono" placeholder={kindInfo.placeholder} value={value} onChange={(e) => setValue(e.target.value)} onKeyDown={(e) => { if (e.key === "Enter") void requestPreview(); }} />
            </div>
          )}
          {previewError && <div style={{ marginTop: 10 }}><ErrorBanner message={previewError} /></div>}
          {previewNote && (
            <div className="banner banner-warn" style={{ marginTop: 10 }}><ShieldOff size={15} /><div><strong>Not available for this target.</strong> {previewNote.unsupportedReason}</div></div>
          )}
          <div className="row" style={{ marginTop: 12 }}>
            <button className="btn btn-primary" onClick={() => void requestPreview()} disabled={previewing}>{previewing ? <Spinner size={14} /> : <ShieldCheck size={15} />} {previewing ? "Checking the target…" : "Preview action"}</button>
            <span className="hint">Nothing runs until you approve the preview.</span>
          </div>
        </div>

        <div className="card card-pad">
          <div className="card-head">
            <div><h3 className="card-title">Audit history</h3><p className="card-sub">A local record of security-relevant choices: actions, rollbacks, feedback, settings and data maintenance.</p></div>
            <History size={16} className="muted" />
          </div>
          {!audit.data ? <div className="row muted small"><Spinner size={14} /> Loading audit records…</div> : audit.data.length === 0 ? (
            <EmptyState icon={<History size={20} />} title="No audit records yet" text="Audit entries are added when you approve actions, change settings, give feedback or clear history." />
          ) : (
            <div style={{ maxHeight: 430, overflowY: "auto", display: "flex", flexDirection: "column", gap: 8, paddingRight: 2 }}>
              {audit.data.map((r) => (
                <div className="panel" key={r.id}>
                  <div className="between" style={{ gap: 8 }}>
                    <span className="strong small">{titleCase(r.action)}</span>
                    <div className="row" style={{ gap: 6 }}><Badge tone={auditTone(r.outcome)}>{titleCase(r.outcome)}</Badge><span className="tiny faint" title={formatDateTime(r.ts)}>{relativeTime(r.ts)}</span></div>
                  </div>
                  <div className="tiny muted break" style={{ marginTop: 4 }}><strong>{r.actor}</strong> · {r.target}</div>
                  <div className="small" style={{ marginTop: 5, color: "var(--text-2)", lineHeight: 1.5 }}>{r.details}</div>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>

      <ActionModal request={action} onClose={() => setAction(null)} onDone={() => { setAction(null); setValue(""); setStartupId(""); refreshAll(); startup.refresh(); }} />
      <RollbackModal action={rollback} onClose={() => setRollback(null)} onDone={() => { setRollback(null); refreshAll(); startup.refresh(); actions.refresh(); }} />
    </>
  );
}
