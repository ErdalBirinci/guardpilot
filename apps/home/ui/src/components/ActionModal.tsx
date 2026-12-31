import { useEffect, useState } from "react";
import { AlertTriangle, CheckCircle2, Lock, RotateCcw, ShieldCheck, XCircle } from "lucide-react";
import { call, errorText } from "../lib/api";
import { formatDateTime, titleCase } from "../lib/format";
import type { ActionPreview, ActionResult, ResponseActionRow } from "../types";
import { Badge, ErrorBanner, Modal, Spinner, useToast } from "./ui";

export interface ActionRequest {
  actionType: string;
  params: Record<string, unknown>;
  alertTitle?: string;
}

const APPROVE_LABEL: Record<string, string> = {
  block_destination: "Approve and block destination",
  block_app: "Approve and block app",
  quarantine_file: "Approve and quarantine",
  disable_startup: "Approve and disable startup",
};

export function ActionModal({ request, onClose, onDone }: { request: ActionRequest | null; onClose: () => void; onDone: () => void }) {
  const toast = useToast();
  const [preview, setPreview] = useState<ActionPreview | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [confirmation, setConfirmation] = useState("");
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<ActionResult | null>(null);

  useEffect(() => {
    if (!request) return;
    let alive = true;
    setPreview(null);
    setResult(null);
    setError(null);
    setConfirmation("");
    setLoading(true);
    call<ActionPreview>("preview_action", { action_type: request.actionType, params: request.params })
      .then((p) => { if (alive) setPreview(p); })
      .catch((e) => { if (alive) setError(errorText(e)); })
      .finally(() => { if (alive) setLoading(false); });
    return () => { alive = false; };
  }, [request]);

  const open = !!request;
  const approve = async () => {
    if (!request || !preview) return;
    setBusy(true);
    setError(null);
    try {
      const res = await call<ActionResult>("execute_action", { action_type: request.actionType, params: preview.params, confirmation });
      setResult(res);
      if (res.success) {
        toast.push(res.message, "success");
        onDone();
      } else {
        toast.push(res.message, "error");
        onDone();
      }
    } catch (e) {
      setError(errorText(e));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Modal
      open={open}
      onClose={() => { if (!busy) onClose(); }}
      wide
      title={preview?.title ?? "Review response action"}
      subtitle={request?.alertTitle ? `Suggested for: ${request.alertTitle}` : "Nothing changes until you approve."}
      footer={
        result ? (
          <button className="btn btn-primary" onClick={onClose}>Close</button>
        ) : preview && preview.canExecute ? (
          <>
            <button className="btn btn-ghost" onClick={onClose} disabled={busy}>Cancel</button>
            <button className="btn btn-danger btn-lg" onClick={() => void approve()} disabled={busy || confirmation.trim() !== preview.confirmationPhrase}>
              {busy ? <Spinner size={15} /> : <ShieldCheck size={16} />} {busy ? "Applying action…" : APPROVE_LABEL[request?.actionType ?? ""] ?? "Approve action"}
            </button>
          </>
        ) : (
          <button className="btn" onClick={onClose}>Close</button>
        )
      }
    >
      {loading && <div className="row muted" style={{ padding: "18px 0" }}><Spinner /> Preparing the action preview…</div>}
      {error && <ErrorBanner message={error} />}

      {result && (
        <div className={result.success ? "banner banner-success" : "banner banner-error"} role="status">
          {result.success ? <CheckCircle2 size={18} /> : <XCircle size={18} />}
          <div>
            <strong>{result.success ? "Action completed." : "Action failed. No change was confirmed."}</strong>
            <p style={{ marginTop: 4 }}>{result.message}</p>
            {result.action && <p className="tiny" style={{ marginTop: 4 }}>Status: {titleCase(result.action.status)} · Recorded in Action history and the audit log.</p>}
          </div>
        </div>
      )}

      {preview && !result && (
        <>
          {!preview.canExecute ? (
            <div className="banner banner-warn"><AlertTriangle size={16} /><div><strong>This action is not available here.</strong><p style={{ marginTop: 4 }}>{preview.unsupportedReason ?? "This system cannot perform the action safely."}</p></div></div>
          ) : (
            <>
              <div className="row">
                <Badge tone={preview.requiresElevation ? "amber" : "blue"}>{preview.requiresElevation ? "Administrator approval required" : "No administrator approval needed"}</Badge>
                <Badge tone={preview.reversible ? "green" : "red"}>{preview.reversible ? "Can be reversed" : "Cannot be reversed"}</Badge>
              </div>

              <div className="explain-block primary"><h4>1. What will happen</h4><p>{preview.whatWillHappen}</p></div>
              <div className="explain-block"><h4>2. Why it is recommended</h4><p>{preview.whyRecommended}</p></div>
              <div className="explain-block"><h4>3. What is affected</h4><p>{preview.affected}</p></div>
              <div className="explain-block">
                <h4>4. Possible consequences</h4>
                <ul>{preview.consequences.map((c, i) => <li key={i}>{c}</li>)}</ul>
              </div>
              <div className="explain-block">
                <h4>5. Can it be undone?</h4>
                <p>{preview.rollbackNote}</p>
              </div>

              {preview.requiresElevation && (
                <div className="banner banner-warn">
                  <Lock size={16} />
                  <div>Windows will show an administrator approval prompt (UAC). If you decline or cancel it, GuardPilot makes <strong>no change</strong> and records the attempt as failed.</div>
                </div>
              )}

              <div className="field">
                <label className="label" htmlFor="action-confirm">{preview.confirmationHint}</label>
                <input id="action-confirm" className="input mono" autoComplete="off" spellCheck={false} placeholder={preview.confirmationPhrase} value={confirmation} onChange={(e) => setConfirmation(e.target.value)} disabled={busy} />
                <div className="hint">This step makes sure that an accidental click cannot change your system. Typing the phrase is not administrator approval; Windows asks for that separately when needed.</div>
              </div>
              {error && <ErrorBanner message={error} />}
            </>
          )}
        </>
      )}
    </Modal>
  );
}

export function RollbackModal({ action, onClose, onDone }: { action: ResponseActionRow | null; onClose: () => void; onDone: () => void }) {
  const toast = useToast();
  const [confirmation, setConfirmation] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<ActionResult | null>(null);

  useEffect(() => {
    setConfirmation("");
    setError(null);
    setResult(null);
    setBusy(false);
  }, [action?.id]);

  const run = async () => {
    if (!action) return;
    setBusy(true);
    setError(null);
    try {
      const res = await call<ActionResult>("rollback_action", { action_id: action.id, confirmation });
      setResult(res);
      if (res.success) {
        toast.push(res.message, "success");
        onDone();
      }
    } catch (e) {
      setError(errorText(e));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Modal
      open={!!action}
      onClose={() => { if (!busy) onClose(); }}
      title="Undo this action?"
      subtitle={action ? `${action.title} · applied ${formatDateTime(action.completedAt ?? action.createdAt)}` : undefined}
      footer={result?.success ? <button className="btn btn-primary" onClick={onClose}>Close</button> : (
        <>
          <button className="btn btn-ghost" onClick={onClose} disabled={busy}>Cancel</button>
          <button className="btn btn-primary" onClick={() => void run()} disabled={busy || confirmation.trim() !== "ROLLBACK"}>
            {busy ? <Spinner size={15} /> : <RotateCcw size={15} />} {busy ? "Rolling back…" : "Approve rollback"}
          </button>
        </>
      )}
    >
      {action && !result && (
        <>
          {error && <ErrorBanner message={error} />}
          <div className="explain-block primary">
            <h4>What rollback will do</h4>
            <p>{action.actionType === "block_destination" ? "Remove the Windows Firewall rule that GuardPilot created for this IP address. Traffic to the address is allowed again unless another rule blocks it." :
              action.actionType === "block_app" ? "Remove the two Windows Firewall rules that GuardPilot created for this application. Its inbound and outbound network access is allowed again unless another rule blocks it." :
              action.actionType === "quarantine_file" ? "Move the quarantined file back to its original path after checking its SHA-256 fingerprint. Rollback stops safely if a file already exists at that path or the saved copy changed." :
              action.actionType === "disable_startup" ? "Restore the startup entry from the saved command or rename the disabled startup file back. The entry can start again at your next sign-in." :
              "Reverse the saved action using the recorded rollback data."}</p>
          </div>
          <div className="banner banner-warn"><AlertTriangle size={16} /><div>Rollback can reverse the effect of the action, but it cannot remove any harm that happened before the action. Re-enabling access restores the previous risk.</div></div>
          {action.actionType === "block_destination" || action.actionType === "block_app" || (action.actionType === "disable_startup" && action.rollback?.kind === "startup_registry") ? (
            <div className="banner banner-warn"><Lock size={16} /><div>Windows may ask for administrator approval again. If you decline, nothing changes.</div></div>
          ) : null}
          <div className="field">
            <label className="label" htmlFor="rollback-confirm">Type ROLLBACK to confirm</label>
            <input id="rollback-confirm" className="input mono" autoComplete="off" spellCheck={false} placeholder="ROLLBACK" value={confirmation} onChange={(e) => setConfirmation(e.target.value)} disabled={busy} />
          </div>
          {error && <ErrorBanner message={error} />}
        </>
      )}
      {result && (
        <div className={result.success ? "banner banner-success" : "banner banner-error"} role="status">
          {result.success ? <CheckCircle2 size={18} /> : <XCircle size={18} />}
          <div><strong>{result.success ? "Rollback completed." : "Rollback failed."}</strong><p style={{ marginTop: 4 }}>{result.message}</p></div>
        </div>
      )}
    </Modal>
  );
}
