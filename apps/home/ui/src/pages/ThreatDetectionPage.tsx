import { useEffect, useMemo, useRef, useState } from "react";
import { Bot, GitBranch, RefreshCw, Search, ShieldAlert, ShieldCheck } from "lucide-react";
import { call, onAppEvent } from "../lib/api";
import { cx, formatDateTime, formatTime, relativeTime, shortHash, statusLabel, titleCase } from "../lib/format";
import { usePoll } from "../hooks/useApi";
import type { PageProps } from "../nav";
import type { AlertRow, AttackStory } from "../types";
import { AlertDetail } from "../components/AlertDetail";
import { ActionModal, type ActionRequest } from "../components/ActionModal";
import { Badge, ClassificationBadge, Drawer, EmptyState, ErrorBanner, LoadingBlock, SeverityBadge } from "../components/ui";

const STATUS_FILTERS: Array<{ id: string; label: string }> = [
  { id: "open", label: "Open" },
  { id: "investigating", label: "Investigating" },
  { id: "resolved", label: "Resolved" },
  { id: "all", label: "All" },
];

export default function ThreatDetectionPage({ mode, onNavigate, context }: PageProps) {
  const [tab, setTab] = useState<"alerts" | "stories">("alerts");
  const [statusFilter, setStatusFilter] = useState("open");
  const [search, setSearch] = useState("");
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [selected, setSelected] = useState<AlertRow | null>(null);
  const [action, setAction] = useState<ActionRequest | null>(null);
  const handledNonce = useRef<number | null>(null);

  const alerts = usePoll(() => call<AlertRow[]>("list_alerts", { status: "all" }), [], 6000);
  const stories = usePoll(() => call<AttackStory[]>("get_attack_stories"), [], 12000);

  const refreshAll = () => { alerts.refresh(); stories.refresh(); };

  useEffect(() => {
    const unlisteners: Array<() => void> = [];
    let alive = true;
    void (async () => {
      for (const name of ["gp://alert", "gp://action", "gp://vuln", "gp://file", "gp://ready"]) {
        const un = await onAppEvent(name, refreshAll);
        if (alive) unlisteners.push(un); else un();
      }
    })();
    return () => { alive = false; unlisteners.forEach((un) => un()); };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  // Open a specific alert when another page links here.
  useEffect(() => {
    if (!context.alertId || handledNonce.current === context.nonce) return;
    handledNonce.current = context.nonce ?? null;
    setTab("alerts");
    setStatusFilter("all");
    setSelectedId(context.alertId);
    void (async () => {
      try {
        const a = await call<AlertRow | null>("get_alert", { id: context.alertId });
        if (a) setSelected(a);
      } catch { /* ignore */ }
    })();
  }, [context.alertId, context.nonce]);

  const reloadSelected = async () => {
    alerts.refresh();
    stories.refresh();
    if (selectedId) {
      try {
        const fresh = await call<AlertRow | null>("get_alert", { id: selectedId });
        setSelected(fresh);
      } catch { /* ignore */ }
    }
  };

  const openAlert = (a: AlertRow) => {
    setSelectedId(a.id);
    setSelected(a);
    void (async () => {
      try {
        const fresh = await call<AlertRow | null>("get_alert", { id: a.id });
        if (fresh) setSelected(fresh);
      } catch { /* ignore */ }
    })();
  };

  const closeDrawer = () => { setSelectedId(null); setSelected(null); };

  const all = alerts.data ?? [];
  const counts = useMemo(() => {
    const c: Record<string, number> = { open: 0, investigating: 0, resolved: 0, all: all.length };
    for (const a of all) c[a.status] = (c[a.status] ?? 0) + 1;
    return c;
  }, [all]);

  const rows = useMemo(() => {
    const q = search.trim().toLowerCase();
    const rank: Record<string, number> = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
    return all
      .filter((a) => (statusFilter === "all" ? true : a.status === statusFilter))
      .filter((a) => !q || [a.title, a.category, a.processName ?? "", a.remoteIp ?? "", a.filePath ?? "", a.ruleId].some((v) => v.toLowerCase().includes(q)))
      .sort((a, b) => (rank[a.severity] ?? 9) - (rank[b.severity] ?? 9) || b.riskScore - a.riskScore || b.lastSeen - a.lastSeen);
  }, [all, statusFilter, search]);

  const simple = mode === "simple";
  const expert = mode === "expert";

  if (alerts.loading && !alerts.data) return <LoadingBlock label="Loading local findings…" />;

  return (
    <>
      <div className="between">
        <div>
          <h2 style={{ margin: 0, fontSize: 19, letterSpacing: "-0.02em" }}>Findings, explained in plain language</h2>
          <p className="small muted" style={{ margin: "4px 0 0", maxWidth: 820 }}>
            A finding is a piece of observed activity that matched a detection rule. "Suspicious" means it deserves a look; "confirmed malicious" is used only when activity matches a verified local threat-intelligence indicator. Nothing here is changed without your approval.
          </p>
        </div>
        <button className="btn btn-sm" onClick={refreshAll}><RefreshCw size={13} className={alerts.loading ? "spin" : ""} /> Refresh</button>
      </div>

      <ErrorBanner message={alerts.error} onRetry={refreshAll} />

      <div className="card card-pad" style={{ paddingBottom: 0 }}>
        <div className="tabs" role="tablist">
          <button role="tab" aria-selected={tab === "alerts"} className={cx("tab", tab === "alerts" && "active")} onClick={() => setTab("alerts")}><ShieldAlert size={14} /> Findings <Badge tone={counts.open + counts.investigating > 0 ? "red" : "grey"}>{counts.open + counts.investigating}</Badge></button>
          <button role="tab" aria-selected={tab === "stories"} className={cx("tab", tab === "stories" && "active")} onClick={() => setTab("stories")}><GitBranch size={14} /> Attack stories <Badge tone="grey">{stories.data?.length ?? 0}</Badge></button>
        </div>
      </div>

      {tab === "alerts" && (
        <>
          <div className="filters">
            {STATUS_FILTERS.map((f) => (
              <button key={f.id} className={cx("chip", statusFilter === f.id && "active")} onClick={() => setStatusFilter(f.id)}>
                {f.label} <span className="count">{counts[f.id] ?? 0}</span>
              </button>
            ))}
            <div className="input-icon" style={{ marginLeft: "auto", maxWidth: 340 }}>
              <Search size={14} />
              <input className="input" placeholder="Title, category, process, rule or address" value={search} onChange={(e) => setSearch(e.target.value)} aria-label="Search findings" />
            </div>
          </div>

          <div className="table-wrap">
            <table className="data">
              <thead>
                <tr>
                  <th>Finding</th>
                  <th>Assessment</th>
                  <th>Risk / confidence</th>
                  {!simple && <th>Affected</th>}
                  <th>Status</th>
                  <th>Last seen</th>
                </tr>
              </thead>
              <tbody>
                {rows.map((a) => (
                  <tr key={a.id} className={cx("clickable", selectedId === a.id && "selected", a.classification === "SUSPICIOUS" && "flagged", a.classification === "MALICIOUS" && "malicious")} onClick={() => openAlert(a)}>
                    <td style={{ minWidth: 280 }}>
                      <div className="cell-main">{a.title}</div>
                      <div className="cell-sub" style={{ maxWidth: 560, overflowWrap: "anywhere" }}>{simple ? a.explanation.whatHappened : `${a.category} · rule ${a.ruleId}${expert ? ` · alert ${shortHash(a.id, 10)}` : ""}`}</div>
                    </td>
                    <td>
                      <div className="stack-sm" style={{ gap: 5, alignItems: "flex-start" }}>
                        <ClassificationBadge value={a.classification} />
                        <SeverityBadge severity={a.severity} />
                      </div>
                    </td>
                    <td className="nowrap"><span className="strong mono">{a.riskScore}</span><span className="tiny faint"> /100 · {a.riskLevel}</span><div className="cell-sub">confidence {a.confidence}%</div></td>
                    {!simple && <td><div className="cell-sub" style={{ maxWidth: 230, overflowWrap: "anywhere" }}>{a.filePath ?? a.remoteIp ?? a.executablePath ?? a.processName ?? "See details"}</div></td>}
                    <td><Badge tone={a.status === "open" ? "amber" : a.status === "investigating" ? "blue" : "grey"}>{statusLabel(a.status)}</Badge>{a.occurrences > 1 && <div className="cell-sub">seen {a.occurrences}×</div>}</td>
                    <td className="nowrap small muted" title={formatDateTime(a.lastSeen)}>{relativeTime(a.lastSeen)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
            {alerts.data && rows.length === 0 && (
              <EmptyState icon={<ShieldCheck size={20} />} title={all.length === 0 ? "No findings have been recorded" : statusFilter === "open" ? "No open findings" : "No findings match these filters"}
                text={all.length === 0 ? "GuardPilot creates a finding only when real observed activity matches a detection rule. A quiet list can mean the activity is normal, or that a sensor is inactive — check the Command Center monitor strip." : "Choose another status tab or clear the search. Resolved findings stay in history."} />
            )}
          </div>
        </>
      )}

      {tab === "stories" && (
        <div className="stack">
          <div className="banner banner-info">
            <GitBranch size={16} />
            <div><strong>What is an attack story?</strong> GuardPilot groups related events from the same process or file into one chronological explanation. Steps are observed facts in time order. The story never claims who caused the activity or why.</div>
          </div>
          {stories.error && <ErrorBanner message={stories.error} onRetry={stories.refresh} />}
          {!stories.data ? <LoadingBlock label="Looking for related activity…" /> : stories.data.length === 0 ? (
            <div className="card"><EmptyState icon={<GitBranch size={20} />} title="No related chains to explain yet" text="When two or more security-relevant events connect through the same process or file within a short time, they appear here as a step-by-step story." /></div>
          ) : stories.data.map((s) => (
            <div className="card card-pad" key={s.id}>
              <div className="card-head">
                <div>
                  <div className="row"><SeverityBadge severity={s.severity} /><Badge tone="grey">{s.steps.length} step{s.steps.length === 1 ? "" : "s"}</Badge>{s.processName && <Badge tone="blue">{s.processName}</Badge>}</div>
                  <h3 className="card-title" style={{ marginTop: 8 }}>{s.title}</h3>
                  <p className="card-sub" style={{ maxWidth: 780 }}>{s.summary}</p>
                </div>
                <button className="btn btn-sm" onClick={() => onNavigate("assistant", { question: `Explain this activity chain: ${s.title}` })}><Bot size={13} /> Ask the assistant</button>
              </div>
              <div className="story">
                {s.steps.map((step, i) => (
                  <div className={cx("story-step", step.severity)} key={i}>
                    <div className="story-time">{formatTime(step.ts, true)} · {titleCase(step.module)}</div>
                    <div className="story-title">{step.title}</div>
                    <div className="story-text">{simple ? step.detail.split(". ")[0] + "." : step.detail}</div>
                  </div>
                ))}
              </div>
              <div className="hint" style={{ marginTop: 12, paddingTop: 10, borderTop: "1px solid var(--line)" }}>{s.caveat}</div>
            </div>
          ))}
        </div>
      )}

      <Drawer open={!!selected} onClose={closeDrawer} wide title={selected?.title ?? ""}
        headerExtra={selected ? <div className="row" style={{ marginBottom: 7 }}><ClassificationBadge value={selected.classification} /><SeverityBadge severity={selected.severity} /></div> : undefined}
        subtitle={selected ? `${selected.category} · first seen ${formatDateTime(selected.createdAt)}${selected.event ? ` · event ${shortHash(selected.eventId, 8)}` : ""}` : undefined}>
        {selected && (
          <AlertDetail alert={selected} mode={mode} onChanged={() => void reloadSelected()}
            onAskAssistant={(a) => onNavigate("assistant", { focusAlertId: a.id, question: "Explain this alert." })}
            onAction={(actionType, params, a) => setAction({ actionType, params, alertTitle: a.title })} />
        )}
      </Drawer>

      <ActionModal request={action} onClose={() => setAction(null)} onDone={() => { setAction(null); closeDrawer(); refreshAll(); }} />
    </>
  );
}
