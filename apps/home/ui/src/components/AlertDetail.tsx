import { useEffect, useState } from "react";
import { Bot, Check, CircleHelp, ExternalLink, Eye, MessageCircleQuestion, PlayCircle, ShieldAlert, ThumbsDown, ThumbsUp } from "lucide-react";
import { call } from "../lib/api";
import { cx, formatDateTime, formatTime, relativeTime, shortHash, statusLabel, titleCase } from "../lib/format";
import type { AlertRow, FeedbackResult, UiMode } from "../types";
import { Badge, ClassificationBadge, Drawer, ErrorBanner, SeverityBadge, useToast } from "./ui";

const FEEDBACK: Array<{ value: string; label: string; icon: typeof Check; hint: string }> = [
  { value: "expected", label: "Expected activity", icon: ThumbsUp, hint: "I know this activity and expected it." },
  { value: "false_positive", label: "False positive", icon: ThumbsDown, hint: "This alert is wrong for my computer." },
  { value: "needs_investigation", label: "Needs investigation", icon: Eye, hint: "Keep this open and mark it as investigating." },
  { value: "unknown", label: "I don't know this", icon: CircleHelp, hint: "I do not recognize this activity." },
];

interface DetailProps {
  alert: AlertRow;
  mode: UiMode;
  onChanged?: () => void;
  onAskAssistant?: (alert: AlertRow) => void;
  onAction?: (actionType: string, params: Record<string, unknown>, alert: AlertRow) => void;
}

export function AlertDetail({ alert, mode, onChanged, onAskAssistant, onAction }: DetailProps) {
  const toast = useToast();
  const [busy, setBusy] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [note, setNote] = useState<string | null>(null);
  const e = alert.explanation;
  const expert = mode === "expert";
  const advanced = mode !== "simple";

  useEffect(() => {
    setError(null);
    setNote(null);
    setBusy(null);
  }, [alert.id, alert.status, alert.feedback]);

  const sendFeedback = async (feedback: string) => {
    setBusy(`feedback:${feedback}`);
    setError(null);
    try {
      const result = await call<FeedbackResult>("submit_feedback", { id: alert.id, feedback });
      setNote(result.message);
      toast.push(result.message, "success");
      onChanged?.();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Feedback could not be saved.");
    } finally {
      setBusy(null);
    }
  };

  const setStatus = async (status: string) => {
    setBusy(`status:${status}`);
    setError(null);
    try {
      await call("set_alert_status", { id: alert.id, status });
      toast.push(`Alert marked as ${statusLabel(status).toLowerCase()}.`, "success");
      onChanged?.();
    } catch (err) {
      setError(err instanceof Error ? err.message : "The alert status could not be changed.");
    } finally {
      setBusy(null);
    }
  };

  const actionParams: Record<string, unknown> | null = (() => {
    if (!alert.recommendedAction || !alert.recommendedTarget) return null;
    switch (alert.recommendedAction) {
      case "block_destination": return { ip: alert.recommendedTarget };
      case "block_app": return { executable_path: alert.recommendedTarget };
      case "quarantine_file": return { file_path: alert.recommendedTarget };
      case "disable_startup": return { startup_id: alert.recommendedTarget };
      default: return null;
    }
  })();

  return (
    <div className="stack">
      {error && <ErrorBanner message={error} />}
      {note && <div className="banner banner-success" role="status"><Check size={15} /><div>{note}</div></div>}

      <div className="row">
        <ClassificationBadge value={alert.classification} />
        <SeverityBadge severity={alert.severity} />
        <Badge tone={alert.status === "open" ? "amber" : alert.status === "investigating" ? "blue" : "grey"}>{statusLabel(alert.status)}</Badge>
        {alert.feedback && <Badge tone="violet">Feedback: {titleCase(alert.feedback)}</Badge>}
      </div>

      <div className="grid-3" style={{ gap: 8 }}>
        <div className="panel">
          <div className="tiny muted">Risk score</div>
          <div className="row" style={{ gap: 6, marginTop: 2 }}><span className="strong" style={{ fontSize: 19 }}>{alert.riskScore}<span className="tiny muted">/100</span></span><Badge tone={alert.riskScore >= 80 ? "red" : alert.riskScore >= 60 ? "amber" : alert.riskScore >= 40 ? "amber" : "green"}>{alert.riskLevel}</Badge></div>
        </div>
        <div className="panel">
          <div className="tiny muted">Detection confidence</div>
          <div className="strong" style={{ fontSize: 19, marginTop: 2 }}>{alert.confidence}<span className="tiny muted">%</span></div>
        </div>
        <div className="panel">
          <div className="tiny muted">Observed</div>
          <div className="strong" style={{ fontSize: 15, marginTop: 4 }}>{alert.occurrences}× <span className="tiny muted" style={{ fontWeight: 400 }}>last {relativeTime(alert.lastSeen)}</span></div>
        </div>
      </div>

      <div className="explain-block primary">
        <h4>What happened?</h4>
        <p>{e.whatHappened}</p>
      </div>
      <div className="explain-block">
        <h4>Why was it flagged?</h4>
        <p>{e.whyFlagged}</p>
      </div>
      <div className="explain-block">
        <h4>What does this mean for me?</h4>
        <p>{e.whatItMeans}</p>
      </div>
      <div className="explain-block">
        <h4>How serious is it?</h4>
        <p>{e.howSerious}</p>
        <div className="hint" style={{ marginTop: 6 }}>Severity and confidence are separate. Confidence is how strongly the evidence supports the finding, not how dangerous it is.</div>
      </div>
      <div className="explain-block">
        <h4>What should I do?</h4>
        <ol>
          {e.whatToDo.map((item, i) => <li key={i}>{item}</li>)}
        </ol>
      </div>

      {actionParams && onAction && (
        <div className="banner banner-info">
          <ShieldAlert size={16} />
          <div className="grow">
            <strong>GuardPilot can help with this finding.</strong> You will see exactly what will happen, what it affects and how to undo it before you approve anything.
          </div>
          <button className="btn btn-primary btn-sm" onClick={() => onAction(alert.recommendedAction!, actionParams, alert)}>
            <PlayCircle size={14} /> Review action
          </button>
        </div>
      )}

      {advanced && (
        <div>
          <div className="card-head" style={{ marginBottom: 8 }}>
            <div><h4 className="card-title">Technical details</h4><p className="card-sub">Observed evidence attached by rule {alert.ruleId}.</p></div>
          </div>
          <div className="tech-list">
            {e.technicalDetails.map((d, i) => <div className="tech-row" key={i}><div className="tech-key">{d.label}</div><div className="tech-val">{d.value}</div></div>)}
            {expert && (
              <>
                <div className="tech-row"><div className="tech-key">Alert ID</div><div className="tech-val">{alert.id}</div></div>
                <div className="tech-row"><div className="tech-key">Event ID</div><div className="tech-val">{alert.eventId}</div></div>
                <div className="tech-row"><div className="tech-key">Dedup suppression</div><div className="tech-val">Repeated matches within 6 hours update this alert instead of creating a new one.</div></div>
                <div className="tech-row"><div className="tech-key">First seen</div><div className="tech-val">{formatDateTime(alert.createdAt)}</div></div>
                <div className="tech-row"><div className="tech-key">Last seen</div><div className="tech-val">{formatDateTime(alert.lastSeen)}</div></div>
              </>
            )}
          </div>
        </div>
      )}

      {expert && alert.event && (
        <details>
          <summary className="label" style={{ cursor: "pointer" }}>Raw event metadata</summary>
          <pre className="code panel" style={{ marginTop: 8, whiteSpace: "pre-wrap", maxHeight: 280, overflow: "auto" }}>{JSON.stringify(alert.event, null, 2)}</pre>
        </details>
      )}

      <hr className="divider" />

      <div>
        <div className="label" style={{ marginBottom: 7 }}>Was this alert right?</div>
        <div className="row">
          {FEEDBACK.map((f) => {
            const Icon = f.icon;
            const active = alert.feedback === f.value;
            return (
              <button key={f.value} className={cx("btn btn-sm", active && "btn-primary")} title={f.hint} disabled={busy !== null} onClick={() => void sendFeedback(f.value)}>
                {busy === `feedback:${f.value}` ? <span className="tiny">Saving…</span> : <Icon size={13} />} {f.label}
              </button>
            );
          })}
        </div>
        <div className="hint" style={{ marginTop: 7 }}>Feedback is stored locally. It never closes a high-confidence malicious alert that matches threat intelligence.</div>
      </div>

      <div className="row">
        {alert.status === "open" && <button className="btn btn-sm" disabled={busy !== null} onClick={() => void setStatus("investigating")}><Eye size={13} /> Mark investigating</button>}
        {alert.status !== "resolved" ? (
          <button className="btn btn-sm" disabled={busy !== null} onClick={() => void setStatus("resolved")}><Check size={13} /> Resolve alert</button>
        ) : (
          <button className="btn btn-sm" disabled={busy !== null} onClick={() => void setStatus("open")}>Reopen alert</button>
        )}
        {onAskAssistant && (
          <button className="btn btn-sm" onClick={() => onAskAssistant(alert)}><MessageCircleQuestion size={13} /> Ask the assistant</button>
        )}
      </div>
    </div>
  );
}

export function AlertDrawer({ alert, mode, onClose, onChanged, onAskAssistant, onAction }: {
  alert: AlertRow | null; mode: UiMode; onClose: () => void; onChanged?: () => void; onAskAssistant?: (alert: AlertRow) => void;
  onAction?: (actionType: string, params: Record<string, unknown>, alert: AlertRow) => void;
}) {
  return (
    <Drawer open={!!alert} onClose={onClose} wide title={alert?.title ?? ""}
      headerExtra={alert ? <div className="row" style={{ marginBottom: 7 }}><ClassificationBadge value={alert.classification} /><SeverityBadge severity={alert.severity} /></div> : undefined}
      subtitle={alert ? <span>{alert.category} · first seen {formatDateTime(alert.createdAt)}{alert.event ? ` · event ${shortHash(alert.eventId, 8)}` : ""}</span> : undefined}>
      {alert && <AlertDetail alert={alert} mode={mode} onChanged={onChanged} onAskAssistant={onAskAssistant} onAction={onAction} />}
    </Drawer>
  );
}

export function alertPrimaryLine(alert: AlertRow): string {
  return alert.explanation.whatHappened;
}

export function eventTime(ts: number): string {
  return formatTime(ts);
}

export function alertActionLabel(action: string | null): string {
  switch (action) {
    case "block_destination": return "Block destination";
    case "block_app": return "Block app network access";
    case "quarantine_file": return "Quarantine file";
    case "disable_startup": return "Disable startup entry";
    default: return "Review";
  }
}

export function AlertLinkIcon() {
  return <ExternalLink size={12} aria-hidden="true" />;
}

export function AssistantIcon() {
  return <Bot size={14} aria-hidden="true" />;
}
