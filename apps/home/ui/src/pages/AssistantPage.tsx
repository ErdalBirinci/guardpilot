import { useEffect, useRef, useState } from "react";
import { AlertTriangle, Bot, CheckCircle2, Info, RefreshCw, Send, ShieldAlert, Sparkles, User, X } from "lucide-react";
import { call, errorText } from "../lib/api";
import { cx, formatTime } from "../lib/format";
import type { PageProps } from "../nav";
import type { AlertRow, AssistantAnswer, AssistantMessageRow } from "../types";
import { Badge, ClassificationBadge, ErrorBanner, Spinner } from "../components/ui";

interface ChatMessage {
  key: string;
  role: "user" | "assistant";
  content: string;
  evidence: string[];
  facts?: string[];
  suggestions?: string[];
  uncertainty?: string;
  provider?: string;
  model?: string | null;
  usedFallback?: boolean;
  warning?: string | null;
  intent?: string;
  createdAt: number;
}

const BASE_PROMPTS = [
  "Is my computer safe right now?",
  "What happened during the last 24 hours?",
  "Which application is generating unusual traffic?",
  "Which vulnerabilities should I prioritize?",
  "Has anything changed since yesterday?",
  "What should I do next?",
];

const FOCUS_PROMPTS = [
  "Explain this alert.",
  "Is this dangerous?",
  "What should I do about it?",
  "What evidence supports this finding?",
];

function fromHistory(rows: AssistantMessageRow[]): ChatMessage[] {
  return rows.map((r) => ({
    key: r.id,
    role: r.role === "user" ? "user" : "assistant",
    content: r.content,
    evidence: r.evidence ?? [],
    createdAt: r.createdAt,
    provider: r.role === "assistant" ? "Local explanation engine" : undefined,
  }));
}

export default function AssistantPage({ mode, onNavigate, context }: PageProps) {
  const [messages, setMessages] = useState<ChatMessage[]>([]);
  const [input, setInput] = useState("");
  const [busy, setBusy] = useState(false);
  const [loadingHistory, setLoadingHistory] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [focusAlert, setFocusAlert] = useState<AlertRow | null>(null);
  const scrollRef = useRef<HTMLDivElement>(null);
  const textRef = useRef<HTMLTextAreaElement>(null);
  const handledNonce = useRef<number | null>(null);
  const keyRef = useRef(0);

  useEffect(() => {
    let alive = true;
    call<AssistantMessageRow[]>("assistant_history")
      .then((rows) => { if (alive) setMessages(fromHistory(rows)); })
      .catch((e) => { if (alive) setError(errorText(e)); })
      .finally(() => { if (alive) setLoadingHistory(false); });
    return () => { alive = false; };
  }, []);

  useEffect(() => {
    if (scrollRef.current) scrollRef.current.scrollTop = scrollRef.current.scrollHeight;
  }, [messages, busy]);

  const ask = async (raw: string, alertId?: string | null) => {
    const question = raw.trim();
    if (!question || busy) return;
    setError(null);
    setInput("");
    keyRef.current += 1;
    const userKey = `local-user-${keyRef.current}`;
    setMessages((prev) => [...prev, { key: userKey, role: "user", content: question, evidence: [], createdAt: Date.now() }]);
    setBusy(true);
    try {
      const answer = await call<AssistantAnswer>("assistant_ask", { question, focus_alert_id: alertId ?? null });
      keyRef.current += 1;
      setMessages((prev) => [...prev, {
        key: `local-assistant-${keyRef.current}`,
        role: "assistant",
        content: answer.answer,
        evidence: answer.evidence,
        facts: answer.facts,
        suggestions: answer.suggestions,
        uncertainty: answer.uncertainty,
        provider: answer.provider,
        model: answer.model ?? null,
        usedFallback: answer.usedFallback ?? false,
        warning: answer.warning ?? null,
        intent: answer.intent,
        createdAt: Date.now(),
      }]);
    } catch (e) {
      setError(errorText(e));
    } finally {
      setBusy(false);
      window.setTimeout(() => textRef.current?.focus(), 30);
    }
  };

  // Pick up a question or alert passed from another page.
  useEffect(() => {
    if (!context.question && !context.focusAlertId) return;
    if (handledNonce.current === context.nonce) return;
    handledNonce.current = context.nonce ?? null;
    let alive = true;
    void (async () => {
      let alertId: string | null = null;
      if (context.focusAlertId) {
        try {
          const a = await call<AlertRow | null>("get_alert", { id: context.focusAlertId });
          if (alive && a) { setFocusAlert(a); alertId = a.id; }
        } catch { /* the alert may no longer exist */ }
      }
      if (alive && context.question) void ask(context.question, alertId);
    })();
    return () => { alive = false; };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [context.nonce]);

  const submit = () => { void ask(input, focusAlert?.id ?? null); };

  const prompts = focusAlert ? FOCUS_PROMPTS : BASE_PROMPTS;
  const simple = mode === "simple";

  return (
    <>
      <div className="between">
        <div>
          <h2 style={{ margin: 0, fontSize: 19, letterSpacing: "-0.02em" }}>Ask about your actual security findings</h2>
          <p className="small muted" style={{ margin: "4px 0 0", maxWidth: 840 }}>
            The assistant explains what GuardPilot recorded on this computer, using a deterministic local engine. You can also select an optional local model in Settings; it runs on this computer only. The assistant never uses an external AI service, it cannot change your system, and it will say when the local data is not enough to answer.
          </p>
        </div>
        <Badge tone="green"><Sparkles size={12} /> Works offline</Badge>
      </div>

      <div className="assistant-shell">
        <div className="card chat">
          {focusAlert && (
            <div className="banner banner-info" style={{ margin: "12px 14px 0", borderRadius: 10 }}>
              <ShieldAlert size={15} />
              <div className="grow">
                <strong>Focused on an alert:</strong> {focusAlert.title}
                <div className="row" style={{ gap: 5, marginTop: 5 }}><ClassificationBadge value={focusAlert.classification} /><Badge tone="grey">Risk {focusAlert.riskScore}/100</Badge></div>
              </div>
              <button className="icon-btn" style={{ width: 26, height: 26 }} title="Remove alert focus" aria-label="Remove alert focus" onClick={() => setFocusAlert(null)}><X size={13} /></button>
            </div>
          )}
          <div className="chat-scroll" ref={scrollRef}>
            {loadingHistory && <div className="row muted small"><Spinner size={14} /> Loading your local conversation history…</div>}
            {!loadingHistory && messages.length === 0 && (
              <div className="empty" style={{ margin: "auto 0" }}>
                <div className="empty-icon"><Bot size={22} /></div>
                <div className="empty-title">Ask a question about what GuardPilot found</div>
                <div className="empty-text">Every answer is built from your local alerts, events, changes and scores. If nothing was detected, the assistant says so — it never invents a threat or tells you that you are protected when a monitor is inactive.</div>
              </div>
            )}
            {messages.map((m) => (
              <div className={cx("msg", m.role)} key={m.key}>
                <div className="msg-avatar">{m.role === "user" ? <User size={14} /> : <Bot size={15} />}</div>
                <div className="msg-bubble">
                  {m.content.split(/\n{2,}/).map((p, i) => <p key={i}>{p}</p>)}
                  {m.role === "assistant" && m.facts && m.facts.length > 0 && (
                    <>
                      <div className="tiny strong" style={{ marginTop: 8, color: "var(--muted)", textTransform: "uppercase", letterSpacing: ".07em", fontSize: 10 }}>Facts from your local data</div>
                      <ul className="msg-facts">{m.facts.map((f, i) => <li key={i}>{f}</li>)}</ul>
                    </>
                  )}
                  {m.role === "assistant" && m.evidence && m.evidence.length > 0 && !simple && (
                    <div className="msg-meta">{m.evidence.map((ev, i) => <Badge tone="blue" key={i}>{ev}</Badge>)}</div>
                  )}
                  {m.role === "assistant" && m.uncertainty && (
                    <div className="msg-note"><Info size={12} style={{ verticalAlign: "-2px", marginRight: 4 }} />{m.uncertainty}</div>
                  )}
                  {m.role === "assistant" && m.warning && (
                    <div className="msg-note" role="note">
                      {m.usedFallback ? <AlertTriangle size={12} style={{ verticalAlign: "-2px", marginRight: 4 }} /> : <Info size={12} style={{ verticalAlign: "-2px", marginRight: 4 }} />}
                      {m.warning}
                    </div>
                  )}
                  {m.role === "assistant" && m.suggestions && m.suggestions.length > 0 && !busy && (
                    <div className="row" style={{ marginTop: 9, gap: 6 }}>
                      {m.suggestions.slice(0, 3).map((s, i) => (
                        <button key={i} className="chip" onClick={() => void ask(s, focusAlert?.id ?? null)}>{s}</button>
                      ))}
                    </div>
                  )}
                  <div className="row" style={{ marginTop: 8, gap: 6 }}>
                    <span className="tiny faint">{formatTime(m.createdAt, true)}</span>
                    {m.role === "assistant" && m.provider && <span className="tiny faint">· {m.provider}{m.model ? ` · ${m.model}` : ""}{m.usedFallback ? " · fallback" : ""}</span>}
                  </div>
                </div>
              </div>
            ))}
            {busy && (
              <div className="msg assistant">
                <div className="msg-avatar"><Bot size={15} /></div>
                <div className="msg-bubble"><div className="row muted small"><Spinner size={14} /> Reading your local security records…</div></div>
              </div>
            )}
          </div>
          {error && <div style={{ padding: "0 14px 10px" }}><ErrorBanner message={error} /></div>}
          <div className="chat-input">
            <textarea
              ref={textRef}
              className="textarea grow"
              placeholder={focusAlert ? `Ask about "${focusAlert.title}"…` : "Ask about your computer's security, for example: Is my computer safe right now?"}
              value={input}
              rows={1}
              maxLength={2000}
              onChange={(e) => setInput(e.target.value)}
              onKeyDown={(e) => { if (e.key === "Enter" && !e.shiftKey) { e.preventDefault(); submit(); } }}
              aria-label="Ask the security assistant"
              disabled={busy}
            />
            <button className="btn btn-primary" onClick={submit} disabled={busy || !input.trim()}><Send size={14} /> Ask</button>
          </div>
        </div>

        <div className="stack">
          <div className="card card-pad">
            <h3 className="card-title" style={{ marginBottom: 4 }}>{focusAlert ? "Questions about this alert" : "Try asking"}</h3>
            <p className="card-sub" style={{ marginBottom: 10 }}>Tap a question to ask it now. Follow-ups use your latest local data.</p>
            <div className="stack-sm">
              {prompts.map((p) => (
                <button key={p} className="prompt-chip" disabled={busy} onClick={() => void ask(p, focusAlert?.id ?? null)}><Sparkles size={13} style={{ flex: "none", marginTop: 2, color: "var(--accent)" }} /><span>{p}</span></button>
              ))}
            </div>
            {focusAlert && (
              <button className="btn btn-sm" style={{ marginTop: 10 }} onClick={() => { const id = focusAlert.id; setFocusAlert(null); onNavigate("threats", { alertId: id }); }}><ShieldAlert size={13} /> Open full alert details</button>
            )}
          </div>

          <div className="card card-pad">
            <div className="card-head"><div><h3 className="card-title">How answers are made</h3><p className="card-sub">No cloud, no guesswork.</p></div><Bot size={16} className="muted" /></div>
            <div className="stack-sm small muted">
              <div className="row" style={{ gap: 7, alignItems: "flex-start" }}><CheckCircle2 size={14} style={{ flex: "none", marginTop: 2, color: "var(--green)" }} /><span>Reads your local alerts, events, health scores, changes and vulnerabilities.</span></div>
              <div className="row" style={{ gap: 7, alignItems: "flex-start" }}><CheckCircle2 size={14} style={{ flex: "none", marginTop: 2, color: "var(--green)" }} /><span>Uses a deterministic explanation engine by default. The same data and question give the same answer. If you enable a local model in Settings, it can reword the answer from the same evidence, and the deterministic answer is used when the model is missing or fails.</span></div>
              <div className="row" style={{ gap: 7, alignItems: "flex-start" }}><CheckCircle2 size={14} style={{ flex: "none", marginTop: 2, color: "var(--green)" }} /><span>Separates observed facts from uncertainty and never contacts an external AI service.</span></div>
              <div className="row" style={{ gap: 7, alignItems: "flex-start" }}><Info size={14} style={{ flex: "none", marginTop: 2, color: "var(--blue)" }} /><span>The assistant cannot block, quarantine or change anything. Use Protection Center and approve each action yourself.</span></div>
            </div>
            <div className="row" style={{ marginTop: 12 }}>
              <button className="btn btn-sm" onClick={() => onNavigate("protection")}>Open Protection Center</button>
            </div>
          </div>

          {focusAlert && <button className="btn btn-ghost btn-sm" onClick={() => setFocusAlert(null)}><RefreshCw size={13} /> Clear alert focus</button>}
        </div>
      </div>
    </>
  );
}
