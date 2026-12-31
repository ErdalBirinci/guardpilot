import { useEffect, useMemo, useState } from "react";
import { AlertCircle, ChevronLeft, ChevronRight, Clock, FilterX, Search, ShieldAlert } from "lucide-react";
import { call, errorText } from "../lib/api";
import { cx, formatDateTime, formatTime, relativeTime, shortHash, titleCase } from "../lib/format";
import { usePoll } from "../hooks/useApi";
import type { PageProps } from "../nav";
import type { SecurityEvent, TimelineData } from "../types";
import { Badge, ClassificationBadge, Drawer, EmptyState, ErrorBanner, LoadingBlock, PageHeader, SeverityBadge, Spinner } from "../components/ui";

const RANGES = [
  { id: "1h", label: "Last hour", ms: 3_600_000 },
  { id: "24h", label: "Last 24 hours", ms: 86_400_000 },
  { id: "7d", label: "Last 7 days", ms: 7 * 86_400_000 },
  { id: "30d", label: "Last 30 days", ms: 30 * 86_400_000 },
  { id: "custom", label: "Custom range", ms: 0 },
];

const MODULES = ["all", "network", "endpoint", "file", "threat", "vulnerability", "privacy", "posture", "settings"];
const SEVERITIES = ["all", "critical", "high", "medium", "low", "info"];
const PAGE_SIZE = 100;

function dateInputValue(ts: number): string {
  const d = new Date(ts);
  const pad = (n: number) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`;
}

function dayLabel(ts: number): string {
  const d = new Date(ts);
  const today = new Date();
  const yest = new Date();
  yest.setDate(today.getDate() - 1);
  if (d.toDateString() === today.toDateString()) return "Today";
  if (d.toDateString() === yest.toDateString()) return "Yesterday";
  return d.toLocaleDateString(undefined, { weekday: "short", year: "numeric", month: "short", day: "numeric" });
}

export default function TimelinePage({ mode, onNavigate }: PageProps) {
  const [range, setRange] = useState("24h");
  const [fromDate, setFromDate] = useState(dateInputValue(Date.now() - 6 * 86_400_000));
  const [toDate, setToDate] = useState(dateInputValue(Date.now()));
  const [module, setModule] = useState("all");
  const [severity, setSeverity] = useState("all");
  const [classification, setClassification] = useState("all");
  const [search, setSearch] = useState("");
  const [appliedSearch, setAppliedSearch] = useState("");
  const [offset, setOffset] = useState(0);
  const [selected, setSelected] = useState<SecurityEvent | null>(null);

  useEffect(() => {
    setOffset(0);
  }, [range, fromDate, toDate, module, severity, classification, appliedSearch]);

  useEffect(() => {
    const t = setTimeout(() => setAppliedSearch(search.trim()), 350);
    return () => clearTimeout(t);
  }, [search]);

  const bounds = useMemo(() => {
    if (range === "custom") {
      const from = new Date(`${fromDate}T00:00:00`).getTime();
      const to = new Date(`${toDate}T23:59:59.999`).getTime();
      return { from, to };
    }
    const ms = RANGES.find((r) => r.id === range)?.ms ?? 86_400_000;
    const to = Date.now();
    return { from: to - ms, to };
  }, [range, fromDate, toDate]);

  const timeline = usePoll(
    () => call<TimelineData>("list_events", {
      module: module === "all" ? null : module,
      severity: severity === "all" ? null : severity,
      classification: classification === "all" ? null : classification,
      search: appliedSearch || null,
      from: bounds.from,
      to: bounds.to,
      limit: PAGE_SIZE,
      offset,
    }),
    [module, severity, classification, appliedSearch, bounds.from, bounds.to, offset],
    10000,
  );

  const data = timeline.data;
  const events = data?.events ?? [];
  const total = data?.total ?? 0;
  const advanced = mode !== "simple";
  const expert = mode === "expert";
  const customInvalid = range === "custom" && (!fromDate || !toDate || Number.isNaN(bounds.from) || Number.isNaN(bounds.to) || bounds.from > bounds.to);

  const grouped = useMemo(() => {
    const groups: Array<{ label: string; items: SecurityEvent[] }> = [];
    for (const e of events) {
      const label = dayLabel(e.ts);
      const last = groups[groups.length - 1];
      if (last && last.label === label) last.items.push(e);
      else groups.push({ label, items: [e] });
    }
    return groups;
  }, [events]);

  const filtersActive = module !== "all" || severity !== "all" || classification !== "all" || !!appliedSearch;
  const clearFilters = () => { setModule("all"); setSeverity("all"); setClassification("all"); setSearch(""); setAppliedSearch(""); };

  return (
    <>
      <PageHeader title="Everything that happened, in order" subtitle="A chronological record of security-relevant observations stored on this computer. Filter it by time, area, severity or classification. A timeline shows what GuardPilot observed, not everything that happened on the system." />

      <div className="card card-pad">
        <div className="filters" style={{ marginBottom: 12 }}>
          {RANGES.map((r) => (
            <button key={r.id} className={cx("chip", range === r.id && "active")} onClick={() => setRange(r.id)}><Clock size={12} /> {r.label}</button>
          ))}
          {range === "custom" && (
            <>
              <input type="date" className="input" style={{ width: 150 }} value={fromDate} max={toDate || undefined} onChange={(e) => setFromDate(e.target.value)} aria-label="From date" />
              <span className="muted small">to</span>
              <input type="date" className="input" style={{ width: 150 }} value={toDate} min={fromDate || undefined} onChange={(e) => setToDate(e.target.value)} aria-label="To date" />
            </>
          )}
        </div>
        <div className="filters">
          <select className="select" style={{ width: 160 }} value={module} onChange={(e) => setModule(e.target.value)} aria-label="Module">
            {MODULES.map((m) => <option key={m} value={m}>{m === "all" ? "All areas" : titleCase(m)}</option>)}
          </select>
          <select className="select" style={{ width: 150 }} value={severity} onChange={(e) => setSeverity(e.target.value)} aria-label="Severity">
            {SEVERITIES.map((s) => <option key={s} value={s}>{s === "all" ? "All severities" : titleCase(s)}</option>)}
          </select>
          {advanced && (
            <select className="select" style={{ width: 175 }} value={classification} onChange={(e) => setClassification(e.target.value)} aria-label="Classification">
              <option value="all">All classifications</option>
              <option value="NORMAL">Normal</option>
              <option value="SUSPICIOUS">Suspicious</option>
              <option value="MALICIOUS">Malicious</option>
              <option value="UNKNOWN">Unknown</option>
            </select>
          )}
          <div className="input-icon" style={{ maxWidth: 300 }}>
            <Search size={14} />
            <input className="input" placeholder="Search title, summary, IP, file, rule" value={search} onChange={(e) => setSearch(e.target.value)} aria-label="Search events" />
          </div>
          {filtersActive && <button className="btn btn-sm btn-ghost" onClick={clearFilters}><FilterX size={13} /> Clear filters</button>}
          <span className="tiny faint" style={{ marginLeft: "auto" }}>{timeline.loading ? <Spinner size={12} /> : null} Showing {events.length} of {total} event{total === 1 ? "" : "s"}</span>
        </div>
      </div>

      {customInvalid && <div className="banner banner-warn"><AlertCircle size={16} /><div>The custom range is not valid. The start date must be on or before the end date.</div></div>}
      <ErrorBanner message={timeline.error} onRetry={timeline.refresh} />

      <div className="card card-pad">
        {timeline.loading && !data ? <LoadingBlock label="Reading the local event log…" /> : !customInvalid && events.length === 0 ? (
          <EmptyState icon={<Clock size={20} />} title={filtersActive ? "No events match these filters" : "No events in this time range"}
            text={filtersActive ? "Widen the time range, change the filters, or clear the search." : "GuardPilot records events as its real sensors observe activity. Try a wider range such as 7 days. If monitors are inactive, no events are invented."}
            action={filtersActive ? <button className="btn btn-sm" onClick={clearFilters}>Clear filters</button> : undefined} />
        ) : customInvalid ? null : (
          <div>
            {grouped.map((g) => (
              <div key={g.label}>
                <div className="timeline-group-date">{g.label}</div>
                {g.items.map((e) => (
                  <div key={e.id} className="timeline-row" role="button" tabIndex={0} onClick={() => setSelected(e)} onKeyDown={(ev) => { if (ev.key === "Enter" || ev.key === " ") { ev.preventDefault(); setSelected(e); } }}>
                    <div className="timeline-time" title={formatDateTime(e.ts)}>{formatTime(e.ts)}</div>
                    <div className="timeline-axis"><i className={e.classification} /></div>
                    <div style={{ minWidth: 0 }}>
                      <div className="timeline-title">{e.title}</div>
                      <div className="timeline-summary">{advanced ? e.summary : e.summary.split(". ")[0] + "."}</div>
                      <div className="row" style={{ gap: 5, marginTop: 6 }}>
                        <Badge tone="grey">{titleCase(e.module)}</Badge>
                        {mode !== "simple" && e.ruleId && <Badge tone="grey">{e.ruleId}</Badge>}
                        {advanced && e.processName && <Badge tone="blue">{e.processName}</Badge>}
                        {e.alertId && <Badge tone={e.classification === "MALICIOUS" ? "red" : "amber"}><ShieldAlert size={10} /> Linked alert</Badge>}
                      </div>
                    </div>
                    <div className="stack-sm" style={{ gap: 5, alignItems: "flex-end" }}>
                      <ClassificationBadge value={e.classification} dot={false} />
                      {advanced && <SeverityBadge severity={e.severity} />}
                    </div>
                  </div>
                ))}
              </div>
            ))}
            <div className="pager">
              <span>Page {Math.floor(offset / PAGE_SIZE) + 1} of {Math.max(1, Math.ceil(total / PAGE_SIZE))}</span>
              <div className="row">
                <button className="btn btn-sm" disabled={offset === 0} onClick={() => setOffset(Math.max(0, offset - PAGE_SIZE))}><ChevronLeft size={13} /> Newer</button>
                <button className="btn btn-sm" disabled={offset + PAGE_SIZE >= total} onClick={() => setOffset(offset + PAGE_SIZE)}>Older <ChevronRight size={13} /></button>
              </div>
            </div>
          </div>
        )}
      </div>

      <Drawer open={!!selected} onClose={() => setSelected(null)} wide
        headerExtra={selected ? <div className="row" style={{ marginBottom: 7 }}><ClassificationBadge value={selected.classification} /><SeverityBadge severity={selected.severity} /><Badge tone="grey">{titleCase(selected.module)}</Badge></div> : undefined}
        title={selected?.title ?? ""} subtitle={selected ? `${formatDateTime(selected.ts)} (${relativeTime(selected.ts)}) · event ${shortHash(selected.id, 10)}` : undefined}>
        {selected && (
          <div className="stack">
            <div className="explain-block primary"><h4>What happened</h4><p>{selected.summary}</p></div>
            <div className="row">
              <Badge tone={selected.riskScore >= 60 ? "red" : selected.riskScore >= 40 ? "amber" : "grey"}>Risk {selected.riskScore}/100</Badge>
              <Badge tone="blue">Confidence {selected.confidence}%</Badge>
              {selected.eventType && <Badge tone="grey">{titleCase(selected.eventType)}</Badge>}
              {selected.ruleId && <Badge tone="grey">Rule {selected.ruleId}</Badge>}
            </div>
            {advanced && selected.evidence.length > 0 && (
              <div>
                <div className="label" style={{ marginBottom: 7 }}>Evidence recorded with this event</div>
                <div className="tech-list">
                  {selected.evidence.map((ev, i) => <div className="tech-row" key={i}><div className="tech-key">{ev.label}</div><div className="tech-val">{ev.value}</div></div>)}
                </div>
              </div>
            )}
            {advanced && (
              <div className="tech-list">
                {selected.processName && <div className="tech-row"><div className="tech-key">Process</div><div className="tech-val">{selected.processName}{selected.pid !== null ? ` (PID ${selected.pid})` : ""}</div></div>}
                {selected.executablePath && <div className="tech-row"><div className="tech-key">Executable</div><div className="tech-val">{selected.executablePath}</div></div>}
                {selected.remoteIp && <div className="tech-row"><div className="tech-key">Remote</div><div className="tech-val">{selected.remoteIp}{selected.remotePort ? `:${selected.remotePort}` : ""}{selected.protocol ? ` via ${selected.protocol.toUpperCase()}` : ""}{selected.direction ? ` (${selected.direction})` : ""}</div></div>}
                {selected.remoteDomain && <div className="tech-row"><div className="tech-key">Hostname</div><div className="tech-val">{selected.remoteDomain}</div></div>}
                {selected.filePath && <div className="tech-row"><div className="tech-key">File</div><div className="tech-val">{selected.filePath}</div></div>}
                {selected.fileHash && <div className="tech-row"><div className="tech-key">File SHA-256</div><div className="tech-val">{selected.fileHash}</div></div>}
                {expert && <div className="tech-row"><div className="tech-key">Event ID</div><div className="tech-val">{selected.id}</div></div>}
              </div>
            )}
            {!advanced && <div className="hint">Switch to Advanced to see the technical details and evidence recorded with this event.</div>}
            {expert && (
              <details>
                <summary className="label" style={{ cursor: "pointer" }}>Raw event record</summary>
                <pre className="code panel" style={{ marginTop: 8, whiteSpace: "pre-wrap", maxHeight: 300, overflow: "auto" }}>{JSON.stringify(selected, null, 2)}</pre>
              </details>
            )}
            {selected.alertId && (
              <div><button className="btn btn-primary btn-sm" onClick={() => { const id = selected.alertId; setSelected(null); onNavigate("threats", { alertId: id ?? undefined }); }}><ShieldAlert size={13} /> Open the explained alert</button></div>
            )}
          </div>
        )}
      </Drawer>
    </>
  );
}
