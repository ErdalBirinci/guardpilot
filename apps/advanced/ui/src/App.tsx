import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  Activity, AlertTriangle, ArrowRight, Bot, Braces, ChevronDown, ChevronRight, Clock, Crosshair, Database, Download,
  FileCode2, FileSearch, FolderOpen, Globe, Info, ListTree, Moon, Plus, Radar, RefreshCw, Save, Search,
  Settings as SettingsIcon, ShieldAlert, Sun, Trash2, X, FlaskConical,
} from 'lucide-react';
import { boot, call, errText, formatTime, timeShort, timeAgo, shortHash, dayLabel } from './lib/api';

type Page = 'workbench' | 'hunt' | 'processes' | 'network' | 'evidence' | 'timeline' | 'rules' | 'cases' | 'ai' | 'settings';
const NAV: { id: Page; label: string; icon: any }[] = [
  { id: 'workbench', label: 'Workbench', icon: Radar },
  { id: 'hunt', label: 'Threat Hunt', icon: Crosshair },
  { id: 'processes', label: 'Process Tree', icon: ListTree },
  { id: 'network', label: 'Network', icon: Globe },
  { id: 'evidence', label: 'Evidence', icon: FileSearch },
  { id: 'timeline', label: 'Timeline', icon: Clock },
  { id: 'rules', label: 'Rule Studio', icon: FileCode2 },
  { id: 'cases', label: 'Cases', icon: FolderOpen },
  { id: 'ai', label: 'AI Analyst', icon: Bot },
  { id: 'settings', label: 'Settings', icon: SettingsIcon },
];

type Ctx = {
  goto: (p: Page) => void;
  openEvent: (id: string) => void;
  aiIds: string[];
  setAiIds: (ids: string[]) => void;
  analyzeWithAi: (ids: string[]) => void;
  huntSeed: any | null;
  setHuntSeed: (s: any | null) => void;
  pushToast: (msg: string) => void;
  meta: any | null;
};

function chipTone(s?: string): string {
  if (!s) return 'neutral';
  if (['critical', 'high', 'MALICIOUS', 'failed', 'error'].includes(s)) return 'bad';
  if (['medium', 'SUSPICIOUS', 'investigating', 'open'].includes(s)) return 'warn';
  if (['low', 'NORMAL', 'closed', 'success'].includes(s)) return 'good';
  if (['UNKNOWN', 'contained', 'inferred'].includes(s)) return 'info';
  return 'neutral';
}
function Chip({ tone = 'neutral', children, title }: { tone?: string; children: React.ReactNode; title?: string }) {
  const map: Record<string, string> = { neutral: 'var(--ap-muted)', good: 'var(--ap-accent)', warn: 'var(--ap-warn)', bad: 'var(--ap-danger)', info: 'var(--ap-info)' };
  const c = map[tone] ?? map.neutral;
  return <span className="ap-chip" title={title} style={{ color: c, borderColor: `color-mix(in srgb, ${c} 40%, transparent)`, background: `color-mix(in srgb, ${c} 10%, transparent)` }}>{children}</span>;
}
function Card({ title, subtitle, actions, children, className = '', pad = 'p-3' }: { title?: React.ReactNode; subtitle?: React.ReactNode; actions?: React.ReactNode; children: React.ReactNode; className?: string; pad?: string }) {
  return (
    <section className={`ap-card ${pad} ${className}`}>
      {(title || actions) && <div className="flex flex-wrap items-start justify-between gap-2 mb-2.5"><div className="min-w-0"><h2 className="font-semibold text-[13.5px] leading-tight">{title}</h2>{subtitle && <p className="text-[11px] ap-muted mt-0.5">{subtitle}</p>}</div>{actions && <div className="flex flex-wrap items-center gap-1.5 min-w-0">{actions}</div>}</div>}
      {children}
    </section>
  );
}
function Empty({ text }: { text: string }) { return <div className="text-xs ap-muted py-7 text-center">{text}</div>; }
function Field({ label, children }: { label: string; children: React.ReactNode }) { return <div><div className="section-label mb-1">{label}</div>{children}</div>; }
function KeyVal({ k, v, mono = false }: { k: string; v: any; mono?: boolean }) {
  if (v === null || v === undefined || v === '') return null;
  return <div className="flex gap-2 text-xs py-0.5"><span className="ap-muted w-36 shrink-0">{k}</span><span className={`break-all ${mono ? 'mono' : ''}`}>{typeof v === 'object' ? JSON.stringify(v) : String(v)}</span></div>;
}
function EventBadge({ ev }: { ev: any }) { return <><Chip tone={chipTone(ev.severity)}>{ev.severity}</Chip> <Chip tone={chipTone(ev.classification)}>{ev.classification}</Chip></>; }
function Loading() { return <div className="text-xs ap-muted p-6 text-center">Loading…</div>; }

// ================================================================== Workbench

function Workbench({ ctx }: { ctx: Ctx }) {
  const [data, setData] = useState<any>(null);
  const [error, setError] = useState('');
  const [q, setQ] = useState('');
  const load = useCallback(async () => {
    try { setData(await call('overview')); setError(''); } catch (e) { setError(errText(e)); }
  }, []);
  useEffect(() => { load(); const t = setInterval(load, 8000); return () => clearInterval(t); }, [load]);
  if (!data && !error) return <Loading />;
  const c = data?.counts ?? {};
  const sev = data?.by_severity ?? {};
  const maxSev = Math.max(1, ...Object.values(sev).map((n: any) => Number(n)));
  const sensors = data?.monitor?.data?.sensors ?? {};
  const kpis: [string, any, string, Page][] = [
    ['Stored events', c.events, `${c.events_24h ?? 0} in last 24h`, 'hunt'],
    ['Suspicious', c.suspicious, 'Need analyst review', 'hunt'],
    ['Malicious', c.malicious, 'Matched verified intelligence', 'hunt'],
    ['High risk (≥60)', c.high_risk, 'Transparent 0–100 score', 'timeline'],
    ['Processes observed', c.processes, 'Latest live snapshot', 'processes'],
    ['Connections observed', c.connections, 'Latest live snapshot', 'network'],
    ['Open cases', c.open_cases, 'Investigations in progress', 'cases'],
    ['Rules loaded', c.rules, `${c.yara_rules ?? 0} YARA rule(s)`, 'rules'],
  ];
  return (
    <div className="space-y-3">
      {error && <div className="ap-card-2 p-2 text-xs" style={{ color: 'var(--ap-danger)' }}><AlertTriangle size={13} className="inline mr-1" />{error}</div>}
      <Card pad="p-2.5">
        <div className="flex items-center gap-2">
          <Search size={15} className="ap-muted shrink-0" />
          <input className="ap-input !border-0 !bg-transparent !text-[13px]" placeholder="Hunt: process, destination IP/domain, SHA-256 prefix, title…" value={q} onChange={e => setQ(e.target.value)} onKeyDown={e => { if (e.key === 'Enter' && q.trim()) { ctx.setHuntSeed({ q: q.trim() }); ctx.goto('hunt'); } }} />
          <button className="ap-btn ap-btn-primary shrink-0" disabled={!q.trim()} onClick={() => { ctx.setHuntSeed({ q: q.trim() }); ctx.goto('hunt'); }}><Crosshair size={13} /> Hunt</button>
        </div>
      </Card>
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-2.5">
        {kpis.map(([label, value, sub, page]) => (
          <button key={label} onClick={() => ctx.goto(page)} className="ap-card p-3 text-left hover:border-[var(--ap-accent-2)] transition-colors">
            <div className="section-label">{label}</div>
            <div className="kpi mt-1">{value ?? 0}</div>
            <div className="text-[11px] ap-muted mt-0.5">{sub}</div>
          </button>
        ))}
      </div>
      <div className="grid grid-cols-1 xl:grid-cols-3 gap-3">
        <Card title="Live sensor state" subtitle={data?.monitor?.updated_at ? `Last collection ${timeAgo(data.monitor.updated_at)} · every 5 s` : 'Waiting for the first collection cycle'} className="xl:col-span-1">
          <div className="space-y-2">
            {['endpoint', 'network'].map(id => {
              const s = sensors[id];
              return (
                <div key={id} className="ap-card-2 p-2.5">
                  <div className="flex items-center justify-between"><span className="font-semibold text-xs capitalize">{id} sensor</span>{s ? (s.active ? <Chip tone="good"><Activity size={10} /> active</Chip> : <Chip tone="bad">inactive</Chip>) : <Chip>no report</Chip>}</div>
                  <div className="text-[11px] ap-muted mt-1">{s?.detail ?? 'No collection result yet.'}</div>
                </div>
              );
            })}
            <div className="text-[11px] ap-muted leading-relaxed">Advanced reports only what the shared platform libraries actually collected. If a platform call fails, the sensor is shown as inactive with the reason. Retention keeps the newest {data?.event_limit ?? 5000} events.</div>
          </div>
        </Card>
        <Card title="Severity mix" subtitle="All stored events">
          <div className="space-y-2.5">
            {['critical', 'high', 'medium', 'low', 'info'].map(s => (
              <div key={s}>
                <div className="flex justify-between text-[11px] mb-0.5"><span className="capitalize font-semibold">{s}</span><span className="ap-muted">{sev[s] ?? 0}</span></div>
                <div className="h-1.5 rounded-full" style={{ background: 'var(--ap-surface-3)' }}><div className="h-1.5 rounded-full" style={{ width: `${(Number(sev[s] ?? 0) / maxSev) * 100}%`, background: ({ critical: 'var(--ap-danger)', high: 'var(--ap-danger)', medium: 'var(--ap-warn)', low: 'var(--ap-info)', info: 'var(--ap-muted)' } as any)[s] }} /></div>
              </div>
            ))}
          </div>
          {(data?.top_rules ?? []).length > 0 && <div className="mt-3 pt-2.5" style={{ borderTop: '1px solid var(--ap-border)' }}><div className="section-label mb-1.5">Top detection rules</div>{data.top_rules.map((r: any) => <div key={r.rule_id} className="flex justify-between text-[11px] py-0.5"><span className="mono">{r.rule_id}</span><span className="ap-muted">{r.count}</span></div>)}</div>}
        </Card>
        <Card title="Open cases" subtitle="Investigation workspace" actions={<button className="ap-btn" onClick={() => ctx.goto('cases')}>All cases <ChevronRight size={12} /></button>}>
          {(data?.cases ?? []).length === 0 ? <Empty text="No cases yet. Link events from Hunt or create one in Cases." /> : (
            <div className="space-y-1.5">{data.cases.map((c: any) => (
              <button key={c.id} onClick={() => ctx.goto('cases')} className="ap-card-2 p-2.5 w-full text-left flex items-center justify-between gap-2">
                <div className="min-w-0"><div className="text-xs font-semibold truncate">{c.title}</div><div className="text-[10px] ap-muted mt-0.5 mono">{c.id} · updated {timeAgo(c.updated_at)}</div></div>
                <div className="flex gap-1 shrink-0"><Chip tone={chipTone(c.severity)}>{c.severity}</Chip><Chip tone={chipTone(c.status)}>{c.status}</Chip></div>
              </button>
            ))}</div>
          )}
        </Card>
      </div>
      <Card title="Recent events" subtitle={`${data?.recent?.length ?? 0} newest stored observations and findings`} actions={<button className="ap-btn" onClick={() => ctx.goto('hunt')}>Open hunt <ArrowRight size={12} /></button>}>
        <EventMiniTable events={data?.recent ?? []} onOpen={ctx.openEvent} />
      </Card>
    </div>
  );
}

function EventMiniTable({ events, onOpen }: { events: any[]; onOpen: (id: string) => void }) {
  if (!events?.length) return <Empty text="No events stored yet. The first monitoring cycle runs at startup." />;
  return (
    <div className="overflow-auto ap-scroll -mx-3">
      <table className="ap-table">
        <thead><tr><th>Time</th><th>Event</th><th>Process / destination</th><th>Risk</th><th>Classification</th><th>Rule</th><th>Provenance</th></tr></thead>
        <tbody>{events.map(e => (
          <tr key={e.event_id} onClick={() => onOpen(e.event_id)} style={{ cursor: 'pointer' }}>
            <td className="ap-muted whitespace-nowrap">{formatTime(e.timestamp)}</td>
            <td><div className="font-medium">{e.title ?? e.event_type}</div><div className="text-[10px] ap-muted">{e.event_category} · {e.event_type}</div></td>
            <td className="mono">{e.process_name ?? '—'}{e.destination_ip ? <div className="ap-muted">{e.destination_ip}{e.destination_port ? `:${e.destination_port}` : ''}</div> : null}</td>
            <td className="mono">{e.risk_score}/{e.confidence}</td>
            <td><Chip tone={chipTone(e.classification)}>{e.classification}</Chip></td>
            <td className="mono ap-muted">{e.detection_rule_id ?? '—'}</td>
            <td><Chip tone={chipTone(e.provenance)}>{e.provenance}</Chip></td>
          </tr>
        ))}</tbody>
      </table>
    </div>
  );
}

// ================================================================== Threat Hunt

const EMPTY_FILTER = { q: '', process: '', destination: '', hash: '', severity: '', classification: '', category: '', rule_id: '', case_id: '', limit: 200 };

// Drop empty fields and UI-only keys before sending a filter to the backend.
function cleanFilter(f: any): any {
  const out: any = {};
  for (const [k, v] of Object.entries(f)) {
    if (k.startsWith('__')) continue;
    if (k === 'limit') out.limit = Number(v) || 200;
    else if (typeof v === 'string' && v.trim()) out[k] = v.trim();
    else if (typeof v === 'number') out[k] = v;
  }
  return out;
}

function Hunt({ ctx }: { ctx: Ctx }) {
  const [filter, setFilter] = useState<any>({ ...EMPTY_FILTER, ...(ctx.huntSeed ?? {}) });
  const [events, setEvents] = useState<any[]>([]);
  const [detail, setDetail] = useState<any>(null);
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(false);
  const [checked, setChecked] = useState<string[]>([]);
  const [queries, setQueries] = useState<any[]>([]);
  const [cases, setCases] = useState<any[]>([]);
  const [linkCase, setLinkCase] = useState('');
  const [newCaseTitle, setNewCaseTitle] = useState('');
  const seedRef = useRef<any>(null);

  const loadQueries = useCallback(async () => { try { setQueries((await call('list_saved_queries')).queries ?? []); setCases((await call('list_cases')).cases ?? []); } catch { /* non-fatal */ } }, []);
  const openDetail = useCallback(async (id: string) => { try { setDetail(await call('event_detail', { eventId: id })); setError(''); } catch (e) { setError(errText(e)); } }, []);
  const run = useCallback(async (f: any) => {
    setLoading(true);
    try {
      const r = await call('hunt_events', { filter: cleanFilter(f) }); setEvents(r.events ?? []); setError('');
    } catch (e) { setError(errText(e)); } finally { setLoading(false); }
  }, []);
  useEffect(() => { loadQueries(); }, [loadQueries]);
  useEffect(() => { if (seedRef.current !== ctx.huntSeed) { seedRef.current = ctx.huntSeed; if (ctx.huntSeed) setFilter({ ...EMPTY_FILTER, ...ctx.huntSeed }); } }, [ctx.huntSeed]);
  useEffect(() => { run(filter); }, [filter, run]);
  // Deep link from other pages: App sets huntSeed { __openEvent: id }.
  const openEventId = ctx.huntSeed?.__openEvent;
  useEffect(() => { if (openEventId) openDetail(openEventId); }, [openEventId, openDetail]);
  const selectedId = detail?.event?.event_id;

  async function saveQuery() {
    const name = window.prompt('Save this hunt as (name):');
    if (!name) return;
    try { await call('save_query', { name, filter: cleanFilter(filter) }); ctx.pushToast(`Query "${name}" saved.`); await loadQueries(); } catch (e) { setError(errText(e)); }
  }
  async function removeQuery(id: string) { try { await call('delete_saved_query', { id }); await loadQueries(); } catch (e) { setError(errText(e)); } }
  async function linkToCase(caseId: string) {
    if (!selectedId || !caseId) return;
    try { await call('link_case_event', { caseId, eventId: selectedId }); ctx.pushToast('Event linked to case.'); await loadQueries(); await openDetail(selectedId); } catch (e) { setError(errText(e)); }
  }
  async function createCaseFromEvent() {
    if (!selectedId || !newCaseTitle.trim()) return;
    try {
      const created = await call('create_case', { title: newCaseTitle.trim(), summary: `Created from event ${selectedId}: ${detail?.event?.title ?? ''}`, severity: detail?.event?.severity ?? 'medium' });
      await call('link_case_event', { caseId: created.id, eventId: selectedId });
      setNewCaseTitle(''); ctx.pushToast(`Case ${created.id} created and linked.`); await loadQueries(); await openDetail(selectedId);
    } catch (e) { setError(errText(e)); }
  }
  const setF = (k: string, v: any) => setFilter((f: any) => ({ ...f, [k]: v }));

  return (
    <div className="grid grid-cols-1 xl:grid-cols-5 gap-3">
      <div className="xl:col-span-3 space-y-3 min-w-0">
        <Card title="Hunt events" subtitle={`${events.length} event(s) returned${loading ? ' · loading…' : ''}. Search stored observations and findings.`}
          actions={<><button className="ap-btn" onClick={saveQuery}><Save size={12} /> Save query</button><button className="ap-btn" onClick={() => { setFilter({ ...EMPTY_FILTER }); ctx.setHuntSeed(null); }}>Reset</button><button className="ap-btn" disabled={checked.length === 0} onClick={() => ctx.analyzeWithAi(checked)}><Bot size={12} /> Analyze {checked.length || ''}</button></>}>
          <div className="grid grid-cols-1 md:grid-cols-4 gap-2 mb-2">
            <div className="md:col-span-2 relative"><Search size={13} className="absolute left-2.5 top-1/2 -translate-y-1/2 ap-muted" /><input className="ap-input !pl-7" placeholder="Text in event, title, evidence…" value={filter.q} onChange={e => setF('q', e.target.value)} /></div>
            <input className="ap-input" placeholder="Process name / path" value={filter.process} onChange={e => setF('process', e.target.value)} />
            <input className="ap-input" placeholder="Destination IP or domain" value={filter.destination} onChange={e => setF('destination', e.target.value)} />
            <input className="ap-input mono" placeholder="SHA-256 (full or prefix)" value={filter.hash} onChange={e => setF('hash', e.target.value)} />
            <select className="ap-input" value={filter.severity} onChange={e => setF('severity', e.target.value)}><option value="">Any severity</option>{['critical', 'high', 'medium', 'low', 'info'].map(s => <option key={s} value={s}>{s}</option>)}</select>
            <select className="ap-input" value={filter.classification} onChange={e => setF('classification', e.target.value)}><option value="">Any classification</option>{['MALICIOUS', 'SUSPICIOUS', 'UNKNOWN', 'NORMAL'].map(s => <option key={s} value={s}>{s}</option>)}</select>
            <select className="ap-input" value={filter.category} onChange={e => setF('category', e.target.value)}><option value="">Any category</option>{['endpoint', 'network', 'file_integrity', 'threat'].map(s => <option key={s} value={s}>{s}</option>)}</select>
          </div>
          {(queries.length > 0 || cases.length > 0) && (
            <div className="flex flex-wrap gap-1.5 mb-2 items-center">
              {queries.map((q: any) => <span key={q.id} className="ap-chip normal-case" style={{ textTransform: 'none' }}><button onClick={() => { setFilter({ ...EMPTY_FILTER, ...q.filter }); ctx.setHuntSeed(null); }} className="hover:underline">{q.name}</button><button onClick={() => removeQuery(q.id)} title="Delete saved query"><X size={10} /></button></span>)}
              {cases.length > 0 && <select className="ap-input !w-auto !py-1 text-[11px]" value={filter.case_id ?? ''} onChange={e => setF('case_id', e.target.value)}><option value="">Filter: any case</option>{cases.map((c: any) => <option key={c.id} value={c.id}>{c.title}</option>)}</select>}
            </div>
          )}
          {error && <div className="text-xs mb-2" style={{ color: 'var(--ap-danger)' }}>{error}</div>}
          <div className="overflow-auto ap-scroll max-h-[62vh] -mx-3">
            <table className="ap-table">
              <thead><tr><th style={{ width: 26 }}></th><th>Time</th><th>Event</th><th>Process / destination</th><th>Sev</th><th>Class</th><th>Risk</th><th>Rule</th></tr></thead>
              <tbody>{events.map(e => (
                <tr key={e.event_id} className={selectedId === e.event_id ? 'selected' : ''}>
                  <td><input type="checkbox" checked={checked.includes(e.event_id)} onChange={ev => setChecked(ev.target.checked ? [...checked, e.event_id] : checked.filter(x => x !== e.event_id))} /></td>
                  <td className="ap-muted whitespace-nowrap"><button className="hover:underline" onClick={() => openDetail(e.event_id)}>{formatTime(e.timestamp)}</button></td>
                  <td><button className="text-left" onClick={() => openDetail(e.event_id)}><div className="font-medium">{e.title ?? e.event_type}</div><div className="text-[10px] ap-muted">{e.event_category} · {e.event_type} · {e.provenance}</div></button></td>
                  <td className="mono">{e.process_name ?? '—'}{e.destination_ip ? <div className="ap-muted">{e.destination_ip}{e.destination_port ? `:${e.destination_port}` : ''}</div> : null}</td>
                  <td><Chip tone={chipTone(e.severity)}>{e.severity}</Chip></td>
                  <td><Chip tone={chipTone(e.classification)}>{e.classification}</Chip></td>
                  <td className="mono">{e.risk_score}/{e.confidence}</td>
                  <td className="mono ap-muted">{e.detection_rule_id ?? '—'}</td>
                </tr>
              ))}</tbody>
            </table>
            {events.length === 0 && !loading && <Empty text="No events match this hunt. Broaden the filters or wait for the next monitoring cycle." />}
          </div>
        </Card>
      </div>
      <div className="xl:col-span-2 min-w-0">
        {!detail ? <Card title="Event detail"><Empty text="Select an event to inspect canonical fields, evidence, related activity and case links." /></Card> : (
          <div className="space-y-3">
            <Card title={detail.event.title ?? detail.event.event_type} subtitle={<span className="mono">{detail.event.event_id} · schema {detail.event.schema_version}</span>} actions={<button className="ap-btn" onClick={() => ctx.analyzeWithAi([detail.event.event_id])}><Bot size={12} /> Ask AI</button>}>
              <div className="flex flex-wrap gap-1.5 mb-2"><EventBadge ev={detail.event} /><Chip tone={chipTone(detail.event.provenance)} title="observed = read from the system; inferred = derived by a rule or assumption">{detail.event.provenance}</Chip><Chip>risk {detail.event.risk_score} · confidence {detail.event.confidence}</Chip></div>
              <div className="space-y-0.5">
                <KeyVal k="Timestamp" v={formatTime(detail.event.timestamp)} />
                <KeyVal k="Category / type" v={`${detail.event.event_category} / ${detail.event.event_type}`} />
                <KeyVal k="Sensor" v={detail.event.sensor_id} mono />
                <KeyVal k="Detection rule" v={detail.event.detection_rule_id} mono />
                <KeyVal k="Process" v={detail.event.process_name ? `${detail.event.process_name} (PID ${detail.event.process_id ?? '?'})` : null} mono />
                <KeyVal k="Executable" v={detail.event.executable_path} mono />
                <KeyVal k="SHA-256" v={detail.event.executable_hash} mono />
                <KeyVal k="Parent PID" v={detail.event.parent_process_id} />
                <KeyVal k="Destination" v={detail.event.destination_ip ? `${detail.event.destination_ip}${detail.event.destination_port ? ':' + detail.event.destination_port : ''}` : detail.event.destination_domain} mono />
                <KeyVal k="Protocol" v={detail.event.protocol} />
                <KeyVal k="Remediation" v={detail.event.remediation_status} />
                <KeyVal k="Related event ids" v={(detail.event.related_event_ids ?? []).join(', ')} mono />
                <KeyVal k="Summary" v={detail.event.summary} />
              </div>
              <details className="mt-2"><summary className="section-label cursor-pointer">Extracted rule fields</summary><div className="mt-1.5 grid grid-cols-1 gap-0.5">{(Object.entries(detail.fields ?? {}) as [string, any][]).map(([k, v]) => <div key={k} className="flex gap-2 text-[11px]"><span className="ap-muted w-32 shrink-0">{k}</span><span className="mono break-all">{String(v)}</span></div>)}</div></details>
              <details className="mt-2"><summary className="section-label cursor-pointer">Canonical JSON</summary><pre className="ap-json ap-card-2 p-2 mt-1.5 max-h-56 overflow-auto ap-scroll">{JSON.stringify(detail.event, null, 2)}</pre></details>
            </Card>
            <Card title="Evidence references" subtitle={`${detail.evidence?.length ?? 0} stored evidence item(s)`}>
              {(detail.evidence ?? []).length === 0 ? <Empty text="No evidence references stored for this event." /> : <div className="space-y-1">{(detail.evidence as any[]).map(ev => <div key={ev.id} className="ap-card-2 p-2 text-[11px]"><div className="ap-muted">{ev.label}</div><div className="break-words">{ev.value}</div></div>)}</div>}
            </Card>
            <Card title="Case links">
              {(detail.cases ?? []).length > 0 && <div className="flex flex-wrap gap-1.5 mb-2">{(detail.cases as any[]).map(c => <Chip key={c.id} tone="info">{c.id} · {c.title}</Chip>)}</div>}
              <div className="flex gap-1.5 mb-2"><select className="ap-input" value={linkCase} onChange={e => setLinkCase(e.target.value)}><option value="">Link to existing case…</option>{cases.map((c: any) => <option key={c.id} value={c.id}>{c.title}</option>)}</select><button className="ap-btn shrink-0" disabled={!linkCase} onClick={() => linkToCase(linkCase)}>Link</button></div>
              <div className="flex gap-1.5"><input className="ap-input" placeholder="New case title…" value={newCaseTitle} maxLength={140} onChange={e => setNewCaseTitle(e.target.value)} /><button className="ap-btn shrink-0" disabled={!newCaseTitle.trim()} onClick={createCaseFromEvent}><Plus size={12} /> Create</button></div>
            </Card>
            <Card title="Related events" subtitle={`${detail.related?.length ?? 0} event(s) share process, destination or hash`}>
              {(detail.related ?? []).length === 0 ? <Empty text="No related stored events found." /> : <div className="space-y-1.5">{(detail.related as any[]).slice(0, 15).map((e: any) => (
                <button key={e.event_id} onClick={() => openDetail(e.event_id)} className="ap-card-2 p-2 w-full text-left text-[11px] hover:border-[var(--ap-accent-2)]">
                  <div className="flex justify-between gap-2"><span className="font-semibold">{e.title ?? e.event_type}</span><EventBadge ev={e} /></div>
                  <div className="ap-muted mt-0.5">{formatTime(e.timestamp)} · {e.process_name ?? '—'}{e.destination_ip ? ` → ${e.destination_ip}` : ''} · rule {e.detection_rule_id ?? '—'}</div>
                </button>
              ))}</div>}
            </Card>
          </div>
        )}
      </div>
    </div>
  );
}

// ================================================================== Processes

function Processes({ ctx }: { ctx: Ctx }) {
  const [snap, setSnap] = useState<any>(null);
  const [error, setError] = useState('');
  const [q, setQ] = useState('');
  const [selected, setSelected] = useState<any>(null);
  const [collapsed, setCollapsed] = useState<Set<number>>(new Set());
  const load = useCallback(async () => { try { setSnap(await call('process_tree')); setError(''); } catch (e) { setError(errText(e)); } }, []);
  useEffect(() => { load(); const t = setInterval(load, 7000); return () => clearInterval(t); }, [load]);
  const procs: any[] = snap?.data ?? [];
  const byPid = useMemo(() => { const m = new Map<number, any>(); for (const p of procs) m.set(p.pid, p); return m; }, [procs]);
  const children = useMemo(() => { const m = new Map<number, any[]>(); for (const p of procs) { if (p.parent_pid == null) continue; const arr = m.get(p.parent_pid) ?? []; arr.push(p); m.set(p.parent_pid, arr); } for (const arr of m.values()) arr.sort((a, b) => a.name.localeCompare(b.name)); return m; }, [procs]);
  const roots = useMemo(() => procs.filter(p => p.parent_pid == null || !byPid.has(p.parent_pid) || p.parent_pid === p.pid).sort((a, b) => a.name.localeCompare(b.name)), [procs, byPid]);

  type Row = { p: any; depth: number };
  const rows: Row[] = useMemo(() => {
    if (q.trim()) { const s = q.trim().toLowerCase(); return procs.filter(p => [p.name, p.executable_path, p.command_line, p.parent_name, p.publisher, p.sha256].some(v => String(v ?? '').toLowerCase().includes(s))).map(p => ({ p, depth: 0 })); }
    const out: Row[] = []; const seen = new Set<number>();
    const walk = (p: any, depth: number) => { if (seen.has(p.pid) || out.length > 3000) return; seen.add(p.pid); out.push({ p, depth }); if (collapsed.has(p.pid)) return; for (const c of children.get(p.pid) ?? []) walk(c, depth + 1); };
    for (const r of roots) walk(r, 0);
    for (const p of procs) if (!seen.has(p.pid)) walk(p, 0);
    return out;
  }, [q, roots, children, procs, collapsed]);

  const suspicious = procs.filter(p => p.signature_status !== 'valid' && p.signature_status !== 'not_applicable').length;
  return (
    <div className="grid grid-cols-1 xl:grid-cols-4 gap-3">
      <div className="xl:col-span-3 min-w-0 space-y-3">
        {error && <div className="ap-card-2 p-2 text-xs" style={{ color: 'var(--ap-danger)' }}>{error}</div>}
        <Card title="Live process tree" subtitle={`${procs.length} process(es) · snapshot ${snap?.updated_at ? timeAgo(snap.updated_at) : 'pending'} · click a row for details`}
          actions={<><div className="relative"><Search size={12} className="absolute left-2 top-1/2 -translate-y-1/2 ap-muted" /><input className="ap-input !pl-6 !w-52" placeholder="Filter name, path, cmd, hash…" value={q} onChange={e => setQ(e.target.value)} /></div><button className="ap-btn" onClick={load}><RefreshCw size={12} /></button></>}>
          <div className="flex flex-wrap gap-2 mb-2 text-[11px]">
            <Chip tone="good">{procs.length - suspicious} trusted signature</Chip>
            <Chip tone={suspicious > 0 ? 'warn' : 'neutral'}>{suspicious} unsigned / unverified / unknown</Chip>
            {q && <Chip tone="info">filtered view</Chip>}
          </div>
          <div className="overflow-auto ap-scroll max-h-[68vh] -mx-3">
            <table className="ap-table">
              <thead><tr><th>Process</th><th>PID / PPID</th><th>Signature</th><th>SHA-256</th><th>User / publisher</th><th>Command line / path</th></tr></thead>
              <tbody>{rows.map(({ p, depth }) => (
                <tr key={p.pid} className={selected?.pid === p.pid ? 'selected' : ''} onClick={() => setSelected(p)} style={{ cursor: 'pointer' }}>
                  <td><div className="flex items-center gap-1" style={{ paddingLeft: depth * 14 }}>{!q && children.has(p.pid) && <button onClick={e => { e.stopPropagation(); const n = new Set(collapsed); if (n.has(p.pid)) n.delete(p.pid); else n.add(p.pid); setCollapsed(n); }} className="ap-muted">{collapsed.has(p.pid) ? <ChevronRight size={12} /> : <ChevronDown size={12} />}</button>}<span className={depth === 0 ? 'font-semibold' : ''}>{p.name}</span></div></td>
                  <td className="mono ap-muted">{p.pid} / {p.parent_pid ?? '—'}</td>
                  <td><Chip tone={p.signature_status === 'valid' ? 'good' : p.signature_status === 'invalid' || p.signature_status === 'untrusted' ? 'bad' : 'warn'}>{p.signature_status}</Chip></td>
                  <td className="mono ap-muted">{shortHash(p.sha256)}</td>
                  <td className="text-[11px]">{p.publisher ?? '—'}</td>
                  <td className="mono max-w-md truncate" title={p.command_line ?? p.executable_path ?? ''}>{p.command_line || p.executable_path || '—'}</td>
                </tr>
              ))}</tbody>
            </table>
            {rows.length === 0 && <Empty text={snap ? 'No processes match this filter.' : 'Waiting for the first process snapshot…'} />}
          </div>
        </Card>
      </div>
      <div className="min-w-0">
        {!selected ? <Card title="Process details"><Empty text="Select a process to inspect its parent, command line, publisher and executable hash." /></Card> : (
          <Card title={selected.name} subtitle={`PID ${selected.pid} · parent ${selected.parent_name ?? 'unknown'} (${selected.parent_pid ?? '—'})`}>
            <div className="mb-2"><Chip tone={selected.signature_status === 'valid' ? 'good' : selected.signature_status === 'invalid' || selected.signature_status === 'untrusted' ? 'bad' : 'warn'}>signature: {selected.signature_status}</Chip></div>
            <div className="space-y-0.5">
              <KeyVal k="Executable" v={selected.executable_path} mono />
              <KeyVal k="SHA-256" v={selected.sha256} mono />
              <KeyVal k="Publisher" v={selected.publisher} />
              <KeyVal k="Started" v={selected.started_at ? formatTime(selected.started_at) : undefined} />
              <KeyVal k="Parent" v={selected.parent_name ? `${selected.parent_name} (PID ${selected.parent_pid ?? '?'})` : undefined} mono />
            </div>
            <div className="section-label mt-3 mb-1">Command line</div>
            <pre className="ap-json ap-card-2 p-2 break-all whitespace-pre-wrap">{selected.command_line || 'Not available from the operating system for this process.'}</pre>
            <div className="flex flex-wrap gap-1.5 mt-3">
              <button className="ap-btn" onClick={() => { ctx.setHuntSeed({ process: selected.name }); ctx.goto('hunt'); }}><Crosshair size={12} /> Hunt process</button>
              {selected.sha256 && <button className="ap-btn" onClick={() => { ctx.setHuntSeed({ hash: selected.sha256 }); ctx.goto('hunt'); }}><Braces size={12} /> Hunt hash</button>}
              {selected.parent_name && <button className="ap-btn" onClick={() => setQ(selected.parent_name)}>Filter by parent</button>}
            </div>
            {children.get(selected.pid)?.length ? <div className="mt-3"><div className="section-label mb-1.5">Children ({children.get(selected.pid)!.length})</div><div className="space-y-1">{children.get(selected.pid)!.slice(0, 20).map(c => <button key={c.pid} onClick={() => setSelected(c)} className="ap-card-2 p-2 w-full text-left text-[11px] flex justify-between gap-2"><span>{c.name} <span className="ap-muted mono">PID {c.pid}</span></span><span className="ap-muted">{c.signature_status}</span></button>)}</div></div> : <div className="text-[11px] ap-muted mt-3">No child processes in the current snapshot.</div>}
          </Card>
        )}
      </div>
    </div>
  );
}

// ================================================================== Network

function Network({ ctx }: { ctx: Ctx }) {
  const [snap, setSnap] = useState<any>(null);
  const [error, setError] = useState('');
  const [q, setQ] = useState('');
  const [proto, setProto] = useState('');
  const [dir, setDir] = useState('');
  const [selected, setSelected] = useState<any>(null);
  const load = useCallback(async () => { try { setSnap(await call('network_snapshot')); setError(''); } catch (e) { setError(errText(e)); } }, []);
  useEffect(() => { load(); const t = setInterval(load, 7000); return () => clearInterval(t); }, [load]);
  const conns: any[] = snap?.connections ?? [];
  const filtered = conns.filter(c => {
    if (proto && c.protocol !== proto) return false;
    if (dir && c.direction !== dir) return false;
    if (q.trim()) { const s = q.trim().toLowerCase(); if (![c.process_name, c.executable_path, c.remote_ip, c.local_ip, c.state, c.sha256, String(c.remote_port ?? '')].some(v => String(v ?? '').toLowerCase().includes(s))) return false; }
    return true;
  });
  const protos = Array.from(new Set(conns.map(c => c.protocol))).sort();
  return (
    <div className="space-y-3">
      {error && <div className="ap-card-2 p-2 text-xs" style={{ color: 'var(--ap-danger)' }}>{error}</div>}
      <div className="grid grid-cols-1 xl:grid-cols-3 gap-3">
        <Card title="Network connections" subtitle={`${filtered.length} of ${conns.length} observed socket(s) · metadata only, no payload inspection · snapshot ${snap?.updated_at ? timeAgo(snap.updated_at) : 'pending'}`} className="xl:col-span-2"
          actions={<><input className="ap-input !w-48" placeholder="Filter process, IP, state…" value={q} onChange={e => setQ(e.target.value)} /><select className="ap-input !w-auto" value={proto} onChange={e => setProto(e.target.value)}><option value="">All protocols</option>{protos.map(p => <option key={p} value={p}>{p}</option>)}</select><select className="ap-input !w-auto" value={dir} onChange={e => setDir(e.target.value)}><option value="">All directions</option>{['outbound', 'inbound', 'listening', 'unknown'].map(d => <option key={d} value={d}>{d}</option>)}</select><button className="ap-btn" onClick={load}><RefreshCw size={12} /></button></>}>
          <div className="overflow-auto ap-scroll max-h-[62vh] -mx-3">
            <table className="ap-table">
              <thead><tr><th>Process</th><th>Proto</th><th>Local</th><th>Remote</th><th>Direction</th><th>State</th><th>Signature</th></tr></thead>
              <tbody>{filtered.slice(0, 600).map((c, i) => (
                <tr key={i} className={selected === c ? 'selected' : ''} onClick={() => setSelected(c)} style={{ cursor: 'pointer' }}>
                  <td><div className="font-medium">{c.process_name}</div><div className="text-[10px] ap-muted mono">PID {c.pid}</div></td>
                  <td className="mono">{c.protocol}</td>
                  <td className="mono ap-muted">{c.local_ip}:{c.local_port}</td>
                  <td className="mono">{c.remote_ip ? `${c.remote_ip}:${c.remote_port ?? '?'}` : '—'}</td>
                  <td><Chip tone={c.direction === 'listening' ? 'info' : c.direction === 'outbound' ? 'neutral' : 'warn'}>{c.direction}</Chip></td>
                  <td className="text-[11px] ap-muted">{c.state}</td>
                  <td><Chip tone={c.signature_status === 'valid' ? 'good' : 'warn'}>{c.signature_status}</Chip></td>
                </tr>
              ))}</tbody>
            </table>
            {filtered.length === 0 && <Empty text={snap ? 'No connections match this filter.' : 'Waiting for the first network snapshot…'} />}
          </div>
          {filtered.length > 600 && <div className="text-[11px] ap-muted mt-1.5">Showing the first 600 rows of {filtered.length}. Narrow the filter to see more.</div>}
        </Card>
        <div className="space-y-3 min-w-0">
          {selected && (
            <Card title="Connection detail" subtitle={`PID ${selected.pid} · ${selected.process_name}`}>
              <div className="space-y-0.5">
                <KeyVal k="Executable" v={selected.executable_path} mono />
                <KeyVal k="SHA-256" v={selected.sha256} mono />
                <KeyVal k="Remote" v={selected.remote_ip ? `${selected.remote_ip}:${selected.remote_port ?? '?'}` : undefined} mono />
                <KeyVal k="Local" v={`${selected.local_ip}:${selected.local_port}`} mono />
                <KeyVal k="Protocol / state" v={`${selected.protocol} / ${selected.state}`} />
                <KeyVal k="Direction" v={selected.direction} />
              </div>
              <div className="flex flex-wrap gap-1.5 mt-2.5">
                {selected.remote_ip && <button className="ap-btn" onClick={() => { ctx.setHuntSeed({ destination: selected.remote_ip }); ctx.goto('hunt'); }}><Crosshair size={12} /> Hunt this destination</button>}
                <button className="ap-btn" onClick={() => { ctx.setHuntSeed({ process: selected.process_name }); ctx.goto('hunt'); }}>Hunt process</button>
              </div>
            </Card>
          )}
          <Card title="Top destinations" subtitle="Grouped from the current snapshot">
            {(snap?.top_destinations ?? []).length === 0 ? <Empty text="No remote destinations observed." /> : <div className="space-y-1.5">{(snap.top_destinations as any[]).map(d => (
              <button key={d.destination} onClick={() => { ctx.setHuntSeed({ destination: d.ip ?? d.destination }); ctx.goto('hunt'); }} className="ap-card-2 p-2 w-full text-left text-[11px] hover:border-[var(--ap-accent-2)]">
                <div className="flex justify-between gap-2"><span className="mono">{d.destination}</span><span className="ap-muted">{d.count}</span></div>
                <div className="ap-muted mt-0.5 truncate">{(d.processes ?? []).join(', ')}</div>
              </button>
            ))}</div>}
            {(snap?.protocols ?? []).length > 0 && <div className="mt-2.5 pt-2 flex flex-wrap gap-1.5" style={{ borderTop: '1px solid var(--ap-border)' }}>{(snap.protocols as any[]).map(p => <Chip key={p.protocol} tone="info">{p.protocol}: {p.count}</Chip>)}</div>}
            <div className="text-[11px] ap-muted mt-2.5">GuardPilot observes connection metadata (addresses, ports, protocol, owning process). It does not see encrypted payloads or DNS questions unless the operating system reports them.</div>
          </Card>
        </div>
      </div>
    </div>
  );
}

// ================================================================== Evidence

function Evidence({ ctx }: { ctx: Ctx }) {
  const [q, setQ] = useState('');
  const [rows, setRows] = useState<any[]>([]);
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(false);
  const load = useCallback(async () => {
    setLoading(true);
    try { const r = await call('list_evidence', { q }); setRows(r.evidence ?? []); setError(''); } catch (e) { setError(errText(e)); } finally { setLoading(false); }
  }, [q]);
  useEffect(() => { const t = setTimeout(load, 150); return () => clearTimeout(t); }, [load]);
  return (
    <div className="space-y-3">
      {error && <div className="ap-card-2 p-2 text-xs" style={{ color: 'var(--ap-danger)' }}>{error}</div>}
      <Card title="Evidence explorer" subtitle={`${rows.length} evidence item(s) collected with events. Each item keeps its event link and collection time.`}
        actions={<><div className="relative"><Search size={12} className="absolute left-2 top-1/2 -translate-y-1/2 ap-muted" /><input className="ap-input !pl-6 !w-64" placeholder="Search evidence value, kind, event title…" value={q} onChange={e => setQ(e.target.value)} /></div><button className="ap-btn" onClick={load}><RefreshCw size={12} /></button></>}>
        <div className="overflow-auto ap-scroll max-h-[70vh] -mx-3">
          <table className="ap-table min-w-[880px]">
            <thead><tr><th>Collected</th><th>Event</th><th>Class</th><th>Kind</th><th>Label</th><th>Value</th><th /></tr></thead>
            <tbody>{rows.map(r => (
              <tr key={r.id}>
                <td className="ap-muted whitespace-nowrap">{formatTime(r.collected_at)}</td>
                <td><div className="font-medium">{r.event_title || '—'}</div><div className="text-[10px] ap-muted mono">{r.event_id}</div></td>
                <td><Chip tone={chipTone(r.classification)}>{r.classification || '—'}</Chip></td>
                <td className="text-[11px] ap-muted">{r.kind}</td>
                <td className="text-[11px] ap-muted">{r.label}</td>
                <td className="mono max-w-xl"><div className="break-all line-clamp-3" title={r.value}>{r.value}</div></td>
                <td><button className="ap-btn whitespace-nowrap" disabled={!r.event_exists} title={r.event_exists ? undefined : 'The event was removed by retention'} onClick={() => ctx.openEvent(r.event_id)}>Open event</button></td>
              </tr>
            ))}</tbody>
          </table>
          {rows.length === 0 && !loading && <Empty text="No evidence found. Evidence is created automatically from finding evidence references." />}
        </div>
      </Card>
    </div>
  );
}

// ================================================================== Timeline

function Timeline({ ctx }: { ctx: Ctx }) {
  const [events, setEvents] = useState<any[]>([]);
  const [loaded, setLoaded] = useState(false);
  const [error, setError] = useState('');
  const [q, setQ] = useState('');
  const [cls, setCls] = useState('');
  const [sev, setSev] = useState('');
  const load = useCallback(async () => {
    try { const r = await call('hunt_events', { filter: { limit: 400 } }); setEvents(r.events ?? []); setError(''); } catch (e) { setError(errText(e)); } finally { setLoaded(true); }
  }, []);
  useEffect(() => { load(); const t = setInterval(load, 10000); return () => clearInterval(t); }, [load]);
  const filtered = events.filter(e => {
    if (cls && e.classification !== cls) return false;
    if (sev && e.severity !== sev) return false;
    if (q.trim()) { const s = q.trim().toLowerCase(); if (![e.title, e.process_name, e.destination_ip, e.destination_domain, e.detection_rule_id, e.event_type, e.executable_path].some(v => String(v ?? '').toLowerCase().includes(s))) return false; }
    return true;
  });
  const groups: { day: string; items: any[] }[] = [];
  for (const e of filtered) { const day = dayLabel(e.timestamp); if (!groups.length || groups[groups.length - 1].day !== day) groups.push({ day, items: [] }); groups[groups.length - 1].items.push(e); }
  return (
    <div className="space-y-3">
      {error && <div className="ap-card-2 p-2 text-xs" style={{ color: 'var(--ap-danger)' }}>{error}</div>}
      <Card title="Forensic timeline" subtitle={loaded ? `${filtered.length} of the newest ${events.length} stored event(s), newest first. Click an entry to open it in Hunt.` : 'Loading stored events…'}
        actions={<><div className="relative"><Search size={12} className="absolute left-2 top-1/2 -translate-y-1/2 ap-muted" /><input className="ap-input !pl-6 !w-56" placeholder="Search timeline…" value={q} onChange={e => setQ(e.target.value)} /></div><select className="ap-input !w-auto" value={cls} onChange={e => setCls(e.target.value)}><option value="">Any classification</option>{['MALICIOUS', 'SUSPICIOUS', 'UNKNOWN', 'NORMAL'].map(s => <option key={s} value={s}>{s}</option>)}</select><select className="ap-input !w-auto" value={sev} onChange={e => setSev(e.target.value)}><option value="">Any severity</option>{['critical', 'high', 'medium', 'low', 'info'].map(s => <option key={s} value={s}>{s}</option>)}</select><button className="ap-btn" onClick={load}><RefreshCw size={12} /></button></>}>
        {groups.length === 0 && (loaded ? <Empty text="No timeline events match this filter." /> : <Loading />)}
        <div className="max-h-[72vh] overflow-auto ap-scroll pr-1">
          {groups.map(g => (
            <div key={g.day} className="mb-4">
              <div className="sticky top-0 z-[2] py-1 mb-1.5 section-label" style={{ background: 'var(--ap-surface)' }}>{g.day} <span className="font-normal normal-case tracking-normal">· {g.items.length} event(s)</span></div>
              <div className="space-y-1">
                {g.items.map(e => {
                  const color = ({ critical: 'var(--ap-danger)', high: 'var(--ap-danger)', medium: 'var(--ap-warn)', low: 'var(--ap-info)', info: 'var(--ap-border)' } as any)[e.severity] ?? 'var(--ap-border)';
                  return (
                    <button key={e.event_id} onClick={() => ctx.openEvent(e.event_id)} className="ap-card-2 w-full text-left p-2 flex gap-2.5 hover:border-[var(--ap-accent-2)]" style={{ borderLeft: `3px solid ${color}` }}>
                      <span className="mono ap-muted w-[92px] shrink-0 whitespace-nowrap pt-0.5">{timeShort(e.timestamp)}</span>
                      <span className="min-w-0 flex-1"><span className="font-semibold text-xs">{e.title ?? e.event_type}</span><span className="text-[11px] ap-muted"> · {e.event_category} · risk {e.risk_score}/{e.confidence}{e.process_name ? ` · ${e.process_name}` : ''}{e.destination_ip ? ` → ${e.destination_ip}${e.destination_port ? ':' + e.destination_port : ''}` : ''}</span></span>
                      <span className="shrink-0 flex gap-1"><Chip tone={chipTone(e.classification)}>{e.classification}</Chip></span>
                    </button>
                  );
                })}
              </div>
            </div>
          ))}
        </div>
      </Card>
    </div>
  );
}

// ================================================================== Rule Studio

const NEW_RULE = { id: '', name: '', description: '', kind: 'network', field: 'destination_ip', operator: 'equals', value: '', severity: 'medium', classification: 'SUSPICIOUS', risk_score: 50, confidence: 60, enabled: true, version: 1, author: 'Local analyst', created_at: 0, updated_at: 0 };

function Rules({ ctx }: { ctx: Ctx }) {
  const [data, setData] = useState<any>(null);
  const [rule, setRule] = useState<any>({ ...NEW_RULE });
  const [editingExisting, setEditingExisting] = useState(false);
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');
  const [testEventId, setTestEventId] = useState('');
  const [testResult, setTestResult] = useState<any>(null);
  const [sigma, setSigma] = useState('title: Suspicious PowerShell download\nid: local-example-1\ndescription: Example simple Sigma rule\nlevel: high\ndetection:\n  selection:\n    CommandLine|contains: \'Invoke-WebRequest\'\n  condition: selection\n');
  const [sigmaResult, setSigmaResult] = useState<any>(null);
  const [yara, setYara] = useState('rule ExampleLiteral : demo {\n  strings:\n    $a = "GUARDPILOT_TEST_STRING"\n  condition:\n    any of them\n}\n');
  const [yaraResult, setYaraResult] = useState<any>(null);
  const [scanPath, setScanPath] = useState('');
  const [scanResult, setScanResult] = useState<any>(null);
  const [busy, setBusy] = useState(false);
  const pickedTestEvent = useRef(false);
  const load = useCallback(async () => {
    try {
      const d = await call('list_rules'); setData(d); setError('');
      if (!pickedTestEvent.current) {
        pickedTestEvent.current = true;
        const latest = await call('hunt_events', { filter: { limit: 1 } });
        const id = latest.events?.[0]?.event_id; if (id) setTestEventId(id);
      }
    } catch (e) { setError(errText(e)); }
  }, []);
  useEffect(() => { load(); }, [load]);
  const setR = (k: string, v: any) => setRule((r: any) => ({ ...r, [k]: v }));
  function selectRule(r: any) { setRule({ ...r }); setEditingExisting(true); setTestResult(null); setError(''); setNotice(''); }
  function newRule() { setRule({ ...NEW_RULE }); setEditingExisting(false); setTestResult(null); setError(''); setNotice(''); }
  async function save() {
    setBusy(true); setNotice('');
    try {
      if (!rule.id.trim()) { setError('Rule id is required (letters, digits, dash, underscore).'); return; }
      const saved = await call('save_rule', { rule });
      setNotice(`Rule "${saved.name}" saved as version ${saved.version}.`);
      setRule({ ...saved }); setEditingExisting(true); await load();
    } catch (e) { setError(errText(e)); } finally { setBusy(false); }
  }
  async function toggle(r: any) { try { await call('toggle_rule', { id: r.id, enabled: !r.enabled }); await load(); } catch (e) { setError(errText(e)); } }
  async function remove(r: any) { if (!window.confirm(`Delete rule "${r.name}"?`)) return; try { await call('delete_rule', { id: r.id }); if (rule.id === r.id) newRule(); await load(); } catch (e) { setError(errText(e)); } }
  async function test() {
    setTestResult(null);
    try { setTestResult(await call('test_rule', { rule, eventId: testEventId.trim() })); } catch (e) { setError(errText(e)); }
  }
  async function doImportSigma() {
    setBusy(true); setSigmaResult(null);
    try { const r = await call('import_sigma', { yaml: sigma }); setSigmaResult(r); setNotice(`Imported "${r.rule.name}" as a disabled custom rule. Review and enable it when ready.`); await load(); } catch (e) { setError(errText(e)); } finally { setBusy(false); }
  }
  async function doImportYara() {
    setBusy(true); setYaraResult(null);
    try { const r = await call('import_yara', { text: yara }); setYaraResult(r); setNotice(`Imported ${r.imported.length} YARA subset rule(s).`); await load(); } catch (e) { setError(errText(e)); } finally { setBusy(false); }
  }
  async function doScan() {
    setScanResult(null);
    try { setScanResult(await call('scan_yara', { path: scanPath })); } catch (e) { setError(errText(e)); }
  }
  const rules: any[] = data?.rules ?? [];
  const yaraRules: any[] = data?.yara_rules ?? [];
  return (
    <div className="space-y-3">
      {error && <div className="ap-card-2 p-2 text-xs" style={{ color: 'var(--ap-danger)' }}>{error}</div>}
      {notice && <div className="ap-card-2 p-2 text-xs" style={{ color: 'var(--ap-accent)' }}>{notice}</div>}
      <div className="grid grid-cols-1 xl:grid-cols-3 gap-3">
        <Card title="Rules" subtitle={`${rules.length} custom/Sigma rule(s) · ${yaraRules.length} YARA rule(s)`} actions={<button className="ap-btn ap-btn-primary" onClick={newRule}><Plus size={12} /> New rule</button>}>
          <div className="space-y-1.5 max-h-[62vh] overflow-auto ap-scroll pr-1">
            {rules.length === 0 && <Empty text="No custom rules yet. Create one or import a simple Sigma rule." />}
            {rules.map(r => (
              <div key={r.id} className={`ap-card-2 p-2.5 ${editingExisting && rule.id === r.id ? 'border-[var(--ap-accent-2)]' : ''}`}>
                <div className="flex items-start justify-between gap-2"><button className="text-left min-w-0" onClick={() => selectRule(r.rule)}><div className="font-semibold text-xs truncate">{r.rule.name}</div><div className="text-[10px] ap-muted mono mt-0.5">{r.id} · v{r.rule.version}</div></button><Chip tone={r.source === 'sigma' ? 'info' : 'neutral'}>{r.source}</Chip></div>
                <div className="text-[11px] ap-muted mt-1.5 mono break-all">{r.rule.field} {r.rule.operator} {r.rule.value}</div>
                <div className="flex items-center gap-1.5 mt-2 flex-wrap">
                  <button className="ap-btn !py-0.5 !px-1.5 text-[10px]" onClick={() => toggle(r.rule)}>{r.rule.enabled ? 'Disable' : 'Enable'}</button>
                  <Chip tone={r.rule.enabled ? 'good' : 'neutral'}>{r.rule.enabled ? 'enabled' : 'disabled'}</Chip>
                  <Chip tone={chipTone(r.rule.classification)}>{r.rule.classification}</Chip>
                  <Chip tone={chipTone(r.rule.severity)}>{r.rule.severity}</Chip>
                  <button className="ap-btn ap-btn-danger !py-0.5 !px-1.5 text-[10px] ml-auto" onClick={() => remove(r.rule)}><Trash2 size={10} /></button>
                </div>
              </div>
            ))}
          </div>
        </Card>
        <Card title={editingExisting ? `Edit rule: ${rule.name}` : 'New custom rule'} subtitle="Rules can classify matched events as SUSPICIOUS, UNKNOWN or NORMAL. MALICIOUS labels require verified threat intelligence." className="xl:col-span-2">
          <div className="grid grid-cols-1 md:grid-cols-3 gap-2.5">
            <Field label="Rule id"><input className="ap-input mono" value={rule.id} disabled={editingExisting} placeholder="my-rule-id" onChange={e => setR('id', e.target.value.replace(/[^a-zA-Z0-9_-]/g, '-'))} /></Field>
            <Field label="Name"><input className="ap-input md:col-span-2" maxLength={120} value={rule.name} onChange={e => setR('name', e.target.value)} /></Field>
            <Field label="Kind"><select className="ap-input" value={rule.kind} onChange={e => setR('kind', e.target.value)}>{['network', 'process', 'file', 'endpoint'].map(k => <option key={k} value={k}>{k}</option>)}</select></Field>
            <Field label="Field"><select className="ap-input" value={rule.field} onChange={e => setR('field', e.target.value)}>{(data?.supported_fields ?? ['process_name']).map((f: string) => <option key={f} value={f}>{f}</option>)}</select></Field>
            <Field label="Operator"><select className="ap-input" value={rule.operator} onChange={e => setR('operator', e.target.value)}>{(data?.supported_operators ?? ['equals']).map((op: string) => <option key={op} value={op}>{op}</option>)}</select></Field>
            <Field label="Value"><input className="ap-input mono md:col-span-2" value={rule.value} placeholder={rule.operator === 'in_list' ? '4444, 5555' : rule.operator === 'exists' ? '(ignored)' : 'match value'} onChange={e => setR('value', e.target.value)} /></Field>
            <Field label="Severity"><select className="ap-input" value={rule.severity} onChange={e => setR('severity', e.target.value)}>{['critical', 'high', 'medium', 'low', 'info'].map(s => <option key={s} value={s}>{s}</option>)}</select></Field>
            <Field label="Classification"><select className="ap-input" value={rule.classification} onChange={e => setR('classification', e.target.value)}>{['SUSPICIOUS', 'UNKNOWN', 'NORMAL'].map(s => <option key={s} value={s}>{s}</option>)}</select></Field>
            <Field label="Risk score (0–100)"><input className="ap-input" type="number" min={0} max={100} value={rule.risk_score} onChange={e => setR('risk_score', Number(e.target.value))} /></Field>
            <Field label="Confidence (0–100)"><input className="ap-input" type="number" min={0} max={100} value={rule.confidence} onChange={e => setR('confidence', Number(e.target.value))} /></Field>
            <Field label="Behaviour"><label className="flex items-center gap-2 text-xs h-[31px]"><input type="checkbox" checked={rule.enabled} onChange={e => setR('enabled', e.target.checked)} /> Enabled after save</label></Field>
            <Field label="Description"><textarea className="ap-input md:col-span-3 min-h-14" maxLength={2000} value={rule.description} onChange={e => setR('description', e.target.value)} /></Field>
          </div>
          <div className="flex flex-wrap items-end gap-2 mt-3">
            <button className="ap-btn ap-btn-primary" disabled={busy} onClick={save}><Save size={12} /> Save rule</button>
            <div className="flex-1 min-w-44"><div className="section-label mb-1">Test against event id</div><input className="ap-input mono" value={testEventId} onChange={e => setTestEventId(e.target.value)} placeholder="Run Hunt first to get an event id" /></div>
            <button className="ap-btn" onClick={test}><FlaskConical size={12} /> Validate &amp; test</button>
          </div>
          {testResult && (
            <div className="ap-card-2 p-2.5 mt-2.5 text-xs">
              {testResult.error ? <div style={{ color: 'var(--ap-danger)' }}><AlertTriangle size={12} className="inline mr-1" />{testResult.error}</div> : (
                <div className="flex flex-wrap items-center gap-2"><Chip tone={testResult.matched ? 'good' : 'neutral'}>{testResult.matched ? 'MATCH' : 'NO MATCH'}</Chip>{testResult.event && <span>against <span className="font-semibold">{testResult.event.title}</span> <span className="mono ap-muted">{testResult.event.event_id}</span></span>}</div>
              )}
              {testResult.fields && Object.keys(testResult.fields).length > 0 && <div className="mt-1.5 grid grid-cols-1 md:grid-cols-2 gap-x-3">{(Object.entries(testResult.fields) as [string, any][]).map(([k, v]) => <div key={k} className="flex gap-1.5 text-[11px]"><span className="ap-muted w-28 shrink-0">{k}</span><span className="mono break-all">{String(v)}</span></div>)}</div>}
            </div>
          )}
          <div className="text-[11px] ap-muted mt-2.5">Rule matches create a new event with provenance <b>inferred</b> that links to the original observed event. Rule testing validates syntax, runs against one stored event and changes nothing.</div>
        </Card>
      </div>
      <div className="grid grid-cols-1 xl:grid-cols-2 gap-3">
        <Card title="Sigma import (documented subset)" subtitle="Simple single-selection rules only. Complex conditions and unmapped fields are rejected, not guessed. Imported rules are disabled until reviewed.">
          <textarea className="ap-input mono min-h-32" value={sigma} onChange={e => setSigma(e.target.value)} spellCheck={false} />
          <div className="flex items-center gap-2 mt-2"><button className="ap-btn ap-btn-primary" disabled={busy} onClick={doImportSigma}><FileCode2 size={12} /> Import Sigma rule</button><span className="text-[11px] ap-muted">Mapped fields: CommandLine, Image, ParentImage, DestinationIp, DestinationDomain, QueryName, DestinationPort, Protocol, TargetFilename, Hashes.</span></div>
          {sigmaResult && <div className="ap-card-2 p-2.5 mt-2 text-[11px]"><div className="font-semibold">{sigmaResult.rule.name} <span className="ap-muted mono">{sigmaResult.rule.id}</span></div><div className="mt-1 ap-muted">{sigmaResult.rule.kind} · {sigmaResult.rule.field} {sigmaResult.rule.operator} {sigmaResult.rule.value}</div>{(sigmaResult.warnings ?? []).map((w: string, i: number) => <div key={i} className="mt-1" style={{ color: 'var(--ap-warn)' }}>{w}</div>)}</div>}
        </Card>
        <Card title="YARA subset import and literal scan" subtitle={data?.yara_note ?? 'Literal text strings only.'}>
          <textarea className="ap-input mono min-h-28" value={yara} onChange={e => setYara(e.target.value)} spellCheck={false} />
          <div className="flex items-center gap-2 mt-2"><button className="ap-btn ap-btn-primary" disabled={busy} onClick={doImportYara}><FileCode2 size={12} /> Import YARA rules</button></div>
          {yaraResult && <div className="ap-card-2 p-2.5 mt-2 text-[11px]">Imported: {(yaraResult.imported ?? []).map((r: any) => <Chip key={r.id} tone="info">{r.name}</Chip>)}<div className="ap-muted mt-1.5">{yaraResult.note}</div></div>}
          <div className="mt-3 pt-2.5" style={{ borderTop: '1px solid var(--ap-border)' }}>
            <div className="section-label mb-1">List / scan a local file (no upload)</div>
            <div className="flex gap-1.5"><input className="ap-input mono" placeholder="Absolute file path to scan" value={scanPath} onChange={e => setScanPath(e.target.value)} /><button className="ap-btn shrink-0" disabled={!scanPath.trim()} onClick={doScan}><FileSearch size={12} /> Scan</button></div>
            {scanResult && <div className="ap-card-2 p-2.5 mt-2 text-[11px]"><div>Scanned {scanResult.bytes} bytes with {scanResult.scanned_rules} enabled rule(s): {(scanResult.matches ?? []).length === 0 ? <Chip tone="good">no literal matches</Chip> : (scanResult.matches as any[]).map((m: any) => <Chip key={m.id} tone="bad">{m.name}</Chip>)}</div><div className="ap-muted mt-1">{scanResult.note}</div></div>}
          </div>
          {yaraRules.length > 0 && <div className="mt-3"><div className="section-label mb-1">Imported YARA rules</div><div className="space-y-1.5">{yaraRules.map(y => (
            <div key={y.id} className="ap-card-2 p-2 flex items-center justify-between gap-2 text-[11px]"><div><span className="font-semibold">{y.name}</span> <span className="ap-muted">· {y.rule?.strings?.length ?? 0} string(s) · {y.rule?.condition}</span></div>
              <div className="flex items-center gap-1.5"><button className="ap-btn !py-0.5 !px-1.5 text-[10px]" onClick={async () => { try { await call('toggle_yara', { id: y.id, enabled: !y.enabled }); await load(); } catch (e) { setError(errText(e)); } }}>{y.enabled ? 'Disable' : 'Enable'}</button><Chip tone={y.enabled ? 'good' : 'neutral'}>{y.enabled ? 'enabled' : 'disabled'}</Chip><button className="ap-btn ap-btn-danger !py-0.5 !px-1.5 text-[10px]" onClick={async () => { if (window.confirm(`Delete YARA rule "${y.name}"?`)) { try { await call('delete_yara', { id: y.id }); await load(); } catch (e) { setError(errText(e)); } } }}><Trash2 size={10} /></button></div>
            </div>
          ))}</div></div>}
        </Card>
      </div>
    </div>
  );
}

// ================================================================== Cases

function Cases({ ctx }: { ctx: Ctx }) {
  const [cases, setCases] = useState<any[]>([]);
  const [detail, setDetail] = useState<any>(null);
  const [selectedId, setSelectedId] = useState('');
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');
  const [form, setForm] = useState({ title: '', summary: '', severity: 'medium' });
  const [note, setNote] = useState('');
  const [status, setStatus] = useState('open');
  const [busy, setBusy] = useState(false);
  const [confirmDelete, setConfirmDelete] = useState(false);
  const load = useCallback(async () => { try { const r = await call('list_cases'); setCases(r.cases ?? []); setError(''); } catch (e) { setError(errText(e)); } }, []);
  const open = useCallback(async (id: string) => {
    setSelectedId(id); setConfirmDelete(false);
    try { const d = await call('case_detail', { id }); setDetail(d); setStatus(d.case.status); setError(''); } catch (e) { setError(errText(e)); }
  }, []);
  useEffect(() => { load(); }, [load]);
  async function create(e: React.FormEvent) {
    e.preventDefault(); setBusy(true);
    try { const c = await call('create_case', { title: form.title, summary: form.summary, severity: form.severity }); setForm({ title: '', summary: '', severity: 'medium' }); await load(); await open(c.id); } catch (e) { setError(errText(e)); } finally { setBusy(false); }
  }
  async function addNote() {
    if (!selectedId || !note.trim()) return;
    try { await call('add_case_note', { caseId: selectedId, body: note }); setNote(''); await load(); await open(selectedId); } catch (e) { setError(errText(e)); }
  }
  async function changeStatus(s: string) {
    if (!selectedId) return;
    try { await call('update_case_status', { id: selectedId, status: s }); await load(); await open(selectedId); } catch (e) { setError(errText(e)); }
  }
  async function unlink(eventId: string) {
    if (!selectedId) return;
    try { await call('unlink_case_event', { caseId: selectedId, eventId }); await load(); await open(selectedId); } catch (e) { setError(errText(e)); }
  }
  async function deleteCase() {
    if (!selectedId) return;
    try {
      await call('delete_case', { id: selectedId });
      setDetail(null); setSelectedId(''); setConfirmDelete(false); setNotice('Case deleted with its notes and event links. Stored events were kept.');
      await load();
    } catch (e) { setError(errText(e)); }
  }
  async function exportReport() {
    if (!selectedId) return;
    setNotice('');
    try { const r = await call('export_case_report', { caseId: selectedId }); setNotice(`Report written locally: ${r.path} (${r.bytes} bytes, ${r.events} events, ${r.notes} notes).`); } catch (e) { setError(errText(e)); }
  }
  return (
    <div className="space-y-3">
      {error && <div className="ap-card-2 p-2 text-xs" style={{ color: 'var(--ap-danger)' }}>{error}</div>}
      {notice && <div className="ap-card-2 p-2 text-xs break-all" style={{ color: 'var(--ap-accent)' }}>{notice}</div>}
      <div className="grid grid-cols-1 xl:grid-cols-4 gap-3">
        <div className="space-y-3 min-w-0">
          <Card title="New case" subtitle="Investigation workspace">
            <form onSubmit={create} className="space-y-2">
              <input className="ap-input" required maxLength={140} placeholder="Case title" value={form.title} onChange={e => setForm({ ...form, title: e.target.value })} />
              <textarea className="ap-input min-h-16" placeholder="What is being investigated?" value={form.summary} onChange={e => setForm({ ...form, summary: e.target.value })} />
              <div className="flex gap-2"><select className="ap-input" value={form.severity} onChange={e => setForm({ ...form, severity: e.target.value })}>{['critical', 'high', 'medium', 'low', 'info'].map(s => <option key={s} value={s}>{s}</option>)}</select><button className="ap-btn ap-btn-primary shrink-0" disabled={busy}><Plus size={12} /> Open case</button></div>
            </form>
          </Card>
          <Card title="Cases" subtitle={`${cases.length} investigation(s)`} actions={<button className="ap-btn" onClick={load}><RefreshCw size={12} /></button>}>
            {cases.length === 0 ? <Empty text="No cases yet. Link events from Hunt or create one above." /> : <div className="space-y-1.5">{cases.map(c => (
              <button key={c.id} onClick={() => open(c.id)} className={`ap-card-2 p-2.5 w-full text-left ${selectedId === c.id ? 'border-[var(--ap-accent-2)]' : ''}`}>
                <div className="flex justify-between gap-2 items-start"><span className="font-semibold text-xs">{c.title}</span><Chip tone={chipTone(c.status)}>{c.status}</Chip></div>
                <div className="text-[10px] ap-muted mt-1 mono">{c.id} · {c.event_count} event(s) · {c.note_count} note(s) · updated {timeAgo(c.updated_at)}</div>
                <div className="mt-1.5"><Chip tone={chipTone(c.severity)}>{c.severity}</Chip></div>
              </button>
            ))}</div>}
          </Card>
        </div>
        <div className="xl:col-span-3 min-w-0 space-y-3">
          {!detail ? <Card title="Case workspace"><Empty text="Select a case to review summary, status, analyst notes, linked events and report export." /></Card> : (
            <>
              <Card title={detail.case.title} subtitle={<span className="mono">{detail.case.id} · created {formatTime(detail.case.created_at)} · updated {formatTime(detail.case.updated_at)}</span>}
                actions={<><select className="ap-input !w-auto" value={status} onChange={e => { setStatus(e.target.value); changeStatus(e.target.value); }}>{['open', 'investigating', 'contained', 'closed'].map(s => <option key={s} value={s}>{s}</option>)}</select><button className="ap-btn" onClick={exportReport}><Download size={12} /> Export report</button><button className="ap-btn ap-btn-danger" onClick={() => setConfirmDelete(true)}><Trash2 size={12} /> Delete case</button></>}>
                <div className="flex flex-wrap gap-1.5 mb-2"><Chip tone={chipTone(detail.case.severity)}>{detail.case.severity}</Chip><Chip tone={chipTone(detail.case.status)}>{detail.case.status}</Chip><Chip>{detail.events.length} linked event(s)</Chip><Chip>{detail.notes.length} note(s)</Chip></div>
                <p className="text-xs leading-relaxed whitespace-pre-wrap">{detail.case.summary || 'No summary written.'}</p>
                <div className="text-[11px] ap-muted mt-2">Case data is stored only on this computer. Export writes a local HTML report file and does not open a network connection.</div>
                {confirmDelete && (
                  <div className="ap-card-2 p-2.5 mt-2.5 text-xs flex flex-wrap items-center gap-2">
                    <span className="min-w-0 flex-1">Delete case <b>{detail.case.title}</b> with its notes and event links? Stored events stay.</span>
                    <button className="ap-btn ap-btn-danger" onClick={deleteCase}><Trash2 size={12} /> Confirm delete</button>
                    <button className="ap-btn" onClick={() => setConfirmDelete(false)}>Cancel</button>
                  </div>
                )}
              </Card>
              <Card title="Analyst notes" subtitle="Chronological investigation log">
                {detail.notes.length === 0 ? <Empty text="No notes yet." /> : <div className="space-y-1.5 mb-2.5">{(detail.notes as any[]).map(n => <div key={n.id} className="ap-card-2 p-2.5"><div className="text-[10px] ap-muted mb-1">{formatTime(n.created_at)}</div><div className="text-xs whitespace-pre-wrap break-words">{n.body}</div></div>)}</div>}
                <textarea className="ap-input min-h-16" maxLength={4000} placeholder="Add an analyst note: what was verified, what is uncertain, next steps…" value={note} onChange={e => setNote(e.target.value)} />
                <button className="ap-btn ap-btn-primary mt-2" disabled={!note.trim()} onClick={addNote}><Plus size={12} /> Add note</button>
              </Card>
              <Card title="Linked events" subtitle="Evidence attached to this case">
                {detail.events.length === 0 ? <Empty text="No events linked. Open an event in Hunt and use “Link to case”." /> : (
                  <div className="overflow-auto ap-scroll -mx-3"><table className="ap-table">
                    <thead><tr><th>Time</th><th>Event</th><th>Process / destination</th><th>Sev</th><th>Class</th><th>Risk</th><th>Provenance</th><th /></tr></thead>
                    <tbody>{(detail.events as any[]).map(e => (
                      <tr key={e.event_id}>
                        <td className="ap-muted whitespace-nowrap">{formatTime(e.timestamp)}</td>
                        <td><button className="text-left hover:underline" onClick={() => ctx.openEvent(e.event_id)}><div className="font-medium">{e.title ?? e.event_type}</div><div className="text-[10px] ap-muted mono">{e.event_id} · rule {e.detection_rule_id ?? '—'}</div></button></td>
                        <td className="mono">{e.process_name ?? '—'}{e.destination_ip ? <div className="ap-muted">{e.destination_ip}{e.destination_port ? ':' + e.destination_port : ''}</div> : null}</td>
                        <td><Chip tone={chipTone(e.severity)}>{e.severity}</Chip></td>
                        <td><Chip tone={chipTone(e.classification)}>{e.classification}</Chip></td>
                        <td className="mono">{e.risk_score}/{e.confidence}</td>
                        <td><Chip tone={chipTone(e.provenance)}>{e.provenance}</Chip></td>
                        <td><button className="ap-btn ap-btn-danger !py-0.5 !px-1.5" title="Unlink event" onClick={() => unlink(e.event_id)}><X size={11} /></button></td>
                      </tr>
                    ))}</tbody>
                  </table></div>
                )}
              </Card>
            </>
          )}
        </div>
      </div>
    </div>
  );
}

// ================================================================== AI Analyst

function AiAnalyst({ ctx }: { ctx: Ctx }) {
  const [status, setStatus] = useState<any>(null);
  const [question, setQuestion] = useState('Summarize the most important recent activity and what I should verify next.');
  const [answer, setAnswer] = useState<any>(null);
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);
  const [cfg, setCfg] = useState<any>(null);
  const [notice, setNotice] = useState('');
  const [extraIds, setExtraIds] = useState('');
  const loadStatus = useCallback(async () => { try { const r = await call('ai_status'); setStatus(r); setCfg(r.config); } catch (e) { setError(errText(e)); } }, []);
  useEffect(() => { loadStatus(); }, [loadStatus]);
  const ids = [...new Set([...ctx.aiIds, ...extraIds.split(/[\s,]+/).map(s => s.trim()).filter(Boolean)])];
  async function analyze() {
    if (!question.trim()) return;
    setBusy(true); setAnswer(null); setError(''); setNotice('');
    try { setAnswer(await call('ai_analyze', { input: { question: question.trim(), event_ids: ids } })); } catch (e) { setError(errText(e)); } finally { setBusy(false); }
  }
  async function saveConfig() {
    if (!cfg) return;
    setBusy(true); setNotice('');
    try {
      const payload = { mode: cfg.mode, runtime: cfg.runtime, model: cfg.model ?? '', runtime_path: cfg.runtime_path || null, max_context_chars: Number(cfg.max_context_chars) || 12000, timeout_seconds: Number(cfg.timeout_seconds) || 60 };
      const r = await call('set_ai_config', { config: payload }); setCfg(r.config); setNotice('AI settings saved locally.'); await loadStatus();
    } catch (e) { setError(errText(e)); } finally { setBusy(false); }
  }
  return (
    <div className="space-y-3">
      {error && <div className="ap-card-2 p-2 text-xs" style={{ color: 'var(--ap-danger)' }}>{error}</div>}
      {notice && <div className="ap-card-2 p-2 text-xs" style={{ color: 'var(--ap-accent)' }}>{notice}</div>}
      <div className="grid grid-cols-1 xl:grid-cols-3 gap-3">
        <Card title="Local AI security analyst" subtitle="Deterministic analysis always runs first from stored evidence. A local model, if configured, can only rewrite the explanation. It never changes classifications, risk values or takes actions." className="xl:col-span-2">
          <textarea className="ap-input min-h-20" maxLength={500} value={question} onChange={e => setQuestion(e.target.value)} placeholder="Ask about recent network activity, a process, a hash, or what to verify next…" />
          <div className="mt-2">
            <div className="section-label mb-1">Event scope: {ids.length === 0 ? 'most recent 60 events' : `${ids.length} selected event(s)`}</div>
            <div className="flex flex-wrap gap-1.5 mb-1.5">{ctx.aiIds.map(id => <Chip key={id} tone="info">{id} <button onClick={() => ctx.setAiIds(ctx.aiIds.filter(x => x !== id))}><X size={9} /></button></Chip>)}</div>
            <input className="ap-input mono" placeholder="Optional: paste event ids (comma or line separated)" value={extraIds} onChange={e => setExtraIds(e.target.value)} />
            <div className="text-[11px] ap-muted mt-1">Select events in Threat Hunt with the checkboxes to focus the analysis. Without a selection, the newest stored events are summarized.</div>
          </div>
          <div className="flex flex-wrap gap-2 mt-3 items-center">
            <button className="ap-btn ap-btn-primary" disabled={busy || !question.trim()} onClick={analyze}><Bot size={13} /> {busy ? 'Analyzing…' : 'Analyze evidence'}</button>
            {status && <Chip tone={status.status.local_runtime_found && status.config.mode === 'local-llm' ? 'good' : 'neutral'}>mode: {status.config.mode}{status.config.mode === 'local-llm' ? ` · ${status.config.runtime}` : ''}</Chip>}
            {ctx.aiIds.length > 0 && <button className="ap-btn" onClick={() => ctx.setAiIds([])}>Clear event selection</button>}
          </div>
          {answer && (
            <div className="mt-3 space-y-2.5">
              <div className="ap-card-2 p-3">
                <div className="flex flex-wrap items-center gap-1.5 mb-2"><Chip tone={answer.provider === 'deterministic' ? 'good' : 'info'}>{answer.provider}</Chip>{answer.model && <Chip>{answer.model}</Chip>}<Chip>{answer.events_considered} / {answer.events_available} events in scope</Chip>{answer.used_fallback && <Chip tone="warn">deterministic fallback</Chip>}</div>
                {answer.warning && <div className="text-[11px] mb-2 p-2 ap-card" style={{ color: 'var(--ap-warn)' }}><AlertTriangle size={11} className="inline mr-1" />{answer.warning}</div>}
                <p className="text-[13px] leading-relaxed whitespace-pre-wrap">{answer.answer}</p>
                <div className="text-[11px] ap-muted mt-2.5 pt-2" style={{ borderTop: '1px solid var(--ap-border)' }}><b>Uncertainty:</b> {answer.uncertainty}</div>
              </div>
              <div className="grid grid-cols-1 md:grid-cols-2 gap-2.5">
                <div className="ap-card-2 p-3"><div className="section-label mb-1.5">Facts from stored evidence</div><ul className="text-xs space-y-1 list-disc pl-4">{(answer.facts ?? []).map((f: string, i: number) => <li key={i}>{f}</li>)}</ul></div>
                <div className="ap-card-2 p-3"><div className="section-label mb-1.5">Suggested next steps</div><ul className="text-xs space-y-1 list-disc pl-4">{(answer.suggestions ?? []).map((s: string, i: number) => <li key={i}>{s}</li>)}</ul></div>
              </div>
              <div className="ap-card-2 p-3"><div className="section-label mb-1.5">Evidence cited ({answer.evidence?.length ?? 0})</div>{(answer.evidence ?? []).length === 0 ? <div className="text-xs ap-muted">No scored or specific evidence items in scope.</div> : <div className="space-y-1">{(answer.evidence as string[]).map((e, i) => <div key={i} className="mono text-[11px] break-words whitespace-pre-wrap">{e}</div>)}</div>}</div>
            </div>
          )}
        </Card>
        <Card title="Local AI settings" subtitle="No external AI API. GuardPilot cannot send your data anywhere.">
          {!status || !cfg ? <Loading /> : (
            <>
              <div className="space-y-2.5">
                <Field label="Mode"><select className="ap-input" value={cfg.mode} onChange={e => setCfg({ ...cfg, mode: e.target.value })}><option value="deterministic">deterministic — no language model</option><option value="local-llm">local-llm — use a model installed on this computer</option></select></Field>
                <Field label="Local runtime"><select className="ap-input" value={cfg.runtime} onChange={e => setCfg({ ...cfg, runtime: e.target.value })} disabled={cfg.mode !== 'local-llm'}><option value="ollama">Ollama CLI (local)</option><option value="llama.cpp">llama.cpp compatible local executable</option></select></Field>
                <Field label="Model name or path"><input className="ap-input mono" value={cfg.model ?? ''} onChange={e => setCfg({ ...cfg, model: e.target.value })} placeholder={cfg.runtime === 'ollama' ? 'e.g. llama3.2:3b' : '/path/to/model.gguf'} /></Field>
                {cfg.runtime === 'llama.cpp' && <Field label="Runtime executable path"><input className="ap-input mono" value={cfg.runtime_path ?? ''} onChange={e => setCfg({ ...cfg, runtime_path: e.target.value })} placeholder="Absolute path to local llama.cpp binary" /></Field>}
                <div className="grid grid-cols-2 gap-2">
                  <Field label="Max evidence characters"><input className="ap-input" type="number" min={1000} max={200000} value={cfg.max_context_chars ?? 12000} onChange={e => setCfg({ ...cfg, max_context_chars: Number(e.target.value) })} /></Field>
                  <Field label="Timeout (seconds)"><input className="ap-input" type="number" min={5} max={600} value={cfg.timeout_seconds ?? 60} onChange={e => setCfg({ ...cfg, timeout_seconds: Number(e.target.value) })} /></Field>
                </div>
              </div>
              <button className="ap-btn ap-btn-primary mt-3" disabled={busy} onClick={saveConfig}><Save size={12} /> Save AI settings</button>
              <div className="mt-3 ap-card-2 p-2.5 text-[11px]"><div className="flex items-center gap-1.5 font-semibold"><Info size={12} /> Runtime status</div><div className="mt-1">{status.status.note}</div><div className="ap-muted mt-1">Deterministic engine: always available. Mode currently saved on server: <b>{status.config.mode}</b>.</div></div>
              <div className="mt-3"><div className="section-label mb-1.5">Model guidance</div><ul className="text-[11px] ap-muted space-y-1 list-disc pl-4">{(status.guidance ?? []).map((g: string, i: number) => <li key={i}>{g}</li>)}</ul></div>
              <div className="mt-3 text-[11px] ap-muted leading-relaxed">Prompt-injection protection: event text (process names, paths, domains, evidence) is treated as untrusted data inside a guarded prompt block. Instruction-like lines are neutralized. Event text can never change the classification, risk score or case state.</div>
            </>
          )}
        </Card>
      </div>
    </div>
  );
}

// ================================================================== Settings

function SettingsPage({ ctx }: { ctx: Ctx }) {
  const [info, setInfo] = useState<any>(null);
  const [error, setError] = useState('');
  useEffect(() => { call('settings_info').then(setInfo).catch(e => setError(errText(e))); }, []);
  if (!info && !error) return <Loading />;
  const caps: any[] = info?.platform_capabilities ?? [];
  return (
    <div className="space-y-3">
      {error && <div className="ap-card-2 p-2 text-xs" style={{ color: 'var(--ap-danger)' }}>{error}</div>}
      {info && (
        <>
          <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
            <Card title="Storage" subtitle="All data stays on this computer">
              <div className="space-y-0.5">
                <KeyVal k="Data directory" v={info.data_dir} mono /><KeyVal k="Database file" v={info.database} mono />
                <KeyVal k="Events stored" v={info.events_stored} /><KeyVal k="Event retention limit" v={`${info.event_limit} newest events`} />
                <KeyVal k="Cases" v={info.cases} /><KeyVal k="Custom rules" v={info.rules} />
              </div>
            </Card>
            <Card title="Product" subtitle="Standalone professional product">
              <div className="space-y-0.5">
                <KeyVal k="Product" v={info.product} /><KeyVal k="Version" v={info.version} /><KeyVal k="Platform" v={info.platform} />
                <KeyVal k="Monitoring interval" v={`${info.monitor_interval_seconds} seconds`} /><KeyVal k="Telemetry" v="off by default" />
                <KeyVal k="AI mode" v={info.ai?.mode} /><KeyVal k="Local AI runtime" v={info.ai?.note} />
              </div>
              <div className="text-[11px] ap-muted mt-2">Advanced is standalone and needs no account, no cloud service and no license server. Its security engine libraries are shared with GuardPilot Home and Fleet.</div>
            </Card>
            <Card title="Shared core usage" subtitle="What Advanced calls from the shared Rust workspace">
              <ul className="text-xs space-y-1.5 list-disc pl-4">
                <li><b>guardpilot-platform</b> — real process, network and executable inspection for this OS.</li>
                <li><b>guardpilot-core</b> — process/network detection rules and evidence explanations.</li>
                <li><b>guardpilot-event-engine</b> — canonical event schema v1.0.0 and validation.</li>
                <li><b>guardpilot-intelligence-engine</b> — custom rule validation/evaluation, Sigma subset import, YARA subset parsing and literal scanning.</li>
                <li><b>guardpilot-local-ai</b> — local provider abstraction, guarded prompts, deterministic fallback.</li>
              </ul>
            </Card>
          </div>
          <Card title="Platform capabilities" subtitle="Reported by the shared platform library for this computer. Inactive capabilities are never presented as available.">
            {caps.length === 0 ? <Empty text="No capability report available." /> : (
              <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-2">
                {caps.map((c: any, i: number) => (
                  <div key={i} className="ap-card-2 p-2.5 text-[11px]">
                    <div className="flex justify-between gap-2"><span className="font-semibold">{c.name ?? c.id}</span><Chip tone={c.state === 'active' ? 'good' : c.state === 'unavailable' ? 'bad' : 'warn'}>{c.state}</Chip></div>
                    {c.detail && <div className="ap-muted mt-1">{c.detail}</div>}
                    {c.limitation && <div className="ap-muted mt-1"><b>Limit:</b> {c.limitation}</div>}
                  </div>
                ))}
              </div>
            )}
          </Card>
          <Card title="Known limits of this version" subtitle="Honest scope of GuardPilot Advanced 0.1.0">
            <ul className="text-xs space-y-1.5 list-disc pl-4">
              <li>Monitoring uses real OS process lists, connection tables and executable signature/hash inspection every 5 seconds. It is polling, not an event-driven ETW / Endpoint Security / eBPF driver.</li>
              <li>No DNS event source is wired in Advanced yet; destinations are IP addresses unless a domain is present in event data.</li>
              <li>Threat intelligence feeds and vulnerability matching are available in Home/core feeds but are not imported into the Advanced workbench in 0.1.0. Rules never label custom matches MALICIOUS.</li>
              <li>Sigma support covers simple single-selection rules. YARA support covers literal strings with “any/all of them”. Complex rules are rejected with an explanation.</li>
              <li>Case reports are local HTML files. PDF export is not implemented in Advanced 0.1.0.</li>
              <li>Local AI requires a model and runtime that you install yourself. Deterministic analysis works without one.</li>
            </ul>
          </Card>
        </>
      )}
    </div>
  );
}

// ================================================================== Shell

export default function App() {
  const [ready, setReady] = useState(false);
  const [fatal, setFatal] = useState('');
  const [info, setInfo] = useState<any>(null);
  const [page, setPage] = useState<Page>('workbench');
  const [theme, setTheme] = useState<'dark' | 'light'>(() => { try { return localStorage.getItem('guardpilot_advanced_theme') === 'light' ? 'light' : 'dark'; } catch { return 'dark'; } });
  const [aiIds, setAiIds] = useState<string[]>([]);
  const [huntSeed, setHuntSeed] = useState<any | null>(null);
  const [toast, setToast] = useState('');
  const [meta, setMeta] = useState<any | null>(null);
  const toastTimer = useRef<any>(null);

  useEffect(() => { document.documentElement.dataset.theme = theme; try { localStorage.setItem('guardpilot_advanced_theme', theme); } catch { /* ignore */ } }, [theme]);
  useEffect(() => {
    (async () => {
      try { const b = await boot(); setInfo(b); setReady(true); const ov = await call('overview'); setMeta(ov.monitor); }
      catch (e) { setFatal(errText(e)); }
    })();
  }, []);
  useEffect(() => {
    if (!ready) return;
    const t = setInterval(async () => { try { const ov = await call('overview'); setMeta(ov.monitor); } catch { /* keep last known state */ } }, 10000);
    return () => clearInterval(t);
  }, [ready]);

  const pushToast = useCallback((msg: string) => { setToast(msg); if (toastTimer.current) clearTimeout(toastTimer.current); toastTimer.current = setTimeout(() => setToast(''), 4500); }, []);
  const ctx: Ctx = useMemo(() => ({
    goto: (p) => setPage(p),
    openEvent: (id) => { setHuntSeed({ __openEvent: id }); setPage('hunt'); },
    aiIds, setAiIds,
    analyzeWithAi: (ids) => { setAiIds(ids); setPage('ai'); },
    huntSeed, setHuntSeed, pushToast, meta,
  }), [aiIds, huntSeed, pushToast, meta]);

  if (fatal) return <div className="min-h-full flex items-center justify-center p-8"><div className="ap-card p-5 max-w-lg"><div className="flex items-center gap-2 font-semibold" style={{ color: 'var(--ap-danger)' }}><AlertTriangle size={18} /> GuardPilot Advanced could not start</div><p className="text-xs mt-2 break-words">{fatal}</p></div></div>;
  if (!ready) return <div className="min-h-full flex items-center justify-center ap-muted text-xs">Starting GuardPilot Advanced local engine…</div>;

  const sensors = meta?.data?.sensors ?? {};
  const endpoint = sensors.endpoint; const network = sensors.network;
  const nav = (
    <nav className="space-y-0.5">{NAV.map(n => (
      <button key={n.id} className={`nav-item ${page === n.id ? 'active' : ''}`} onClick={() => setPage(n.id)} title={n.label}>
        <n.icon size={15} /><span>{n.label}</span>
        {n.id === 'hunt' && aiIds.length > 0 && <span className="ml-auto ap-chip" style={{ color: 'var(--ap-accent-2)' }}>{aiIds.length}</span>}
      </button>
    ))}</nav>
  );

  return (
    <div className="h-full flex overflow-hidden">
      <aside className="hidden lg:flex w-[196px] shrink-0 flex-col p-3 overflow-y-auto ap-scroll" style={{ background: 'var(--ap-surface)', borderRight: '1px solid var(--ap-border)' }}>
        <div className="flex items-center gap-2 px-1 mb-1">
          <div className="w-8 h-8 rounded-md flex items-center justify-center" style={{ background: 'var(--ap-accent-soft)', border: '1px solid color-mix(in srgb, var(--ap-accent) 40%, transparent)' }}><ShieldAlert size={17} style={{ color: 'var(--ap-accent)' }} /></div>
          <div><div className="font-bold tracking-wide text-[12px]">GUARDPILOT</div><div className="text-[10px] font-bold tracking-[0.18em]" style={{ color: 'var(--ap-accent-2)' }}>ADVANCED</div></div>
        </div>
        <div className="ap-card-2 p-2 my-2.5 text-[10px] leading-relaxed">
          <div className="flex items-center justify-between"><span className="font-semibold">LOCAL ENGINE</span><span className="ap-muted">v{info?.version}</span></div>
          <div className="flex items-center gap-1 mt-1.5"><span className="w-1.5 h-1.5 rounded-full" style={{ background: endpoint?.active ? 'var(--ap-accent)' : 'var(--ap-danger)' }} /> Endpoint {endpoint ? (endpoint.active ? 'active' : 'inactive') : 'starting'}</div>
          <div className="flex items-center gap-1 mt-1"><span className="w-1.5 h-1.5 rounded-full" style={{ background: network?.active ? 'var(--ap-accent)' : 'var(--ap-danger)' }} /> Network {network ? (network.active ? 'active' : 'inactive') : 'starting'}</div>
        </div>
        {nav}
        <div className="mt-auto pt-3 space-y-0.5">
          <button className="nav-item" onClick={() => setTheme(theme === 'dark' ? 'light' : 'dark')}>{theme === 'dark' ? <Sun size={15} /> : <Moon size={15} />}<span>{theme === 'dark' ? 'Light theme' : 'Dark theme'}</span></button>
          <div className="px-2 pt-2 text-[9.5px] ap-muted leading-relaxed">Standalone · offline by design<br />No account · no telemetry<br />One Core. Three Products.</div>
        </div>
      </aside>
      <div className="flex-1 min-w-0 flex flex-col">
        <header className="shrink-0 flex items-center gap-3 px-3.5 py-2 border-b" style={{ borderColor: 'var(--ap-border)', background: 'var(--ap-surface)' }}>
          <div className="lg:hidden"><ShieldAlert size={17} style={{ color: 'var(--ap-accent)' }} /></div>
          <div className="lg:hidden"><select aria-label="Page" className="ap-input !w-auto !py-1" value={page} onChange={e => setPage(e.target.value as Page)}>{NAV.map(n => <option key={n.id} value={n.id}>{n.label}</option>)}</select></div>
          <div className="hidden lg:flex items-center gap-2 text-xs"><span className="font-semibold">{NAV.find(n => n.id === page)?.label}</span><span className="ap-muted">/</span><span className="ap-muted">GuardPilot Advanced</span></div>
          <div className="ml-auto flex items-center gap-2 text-[10.5px]">
            <span className="hidden sm:inline-flex items-center gap-1 ap-muted" title={info?.data_dir}><Database size={11} /> local store</span>
            {endpoint && <Chip tone={endpoint.active ? 'good' : 'bad'}>endpoint {endpoint.active ? 'active' : 'inactive'}</Chip>}
            {network && <Chip tone={network.active ? 'good' : 'bad'}>network {network.active ? 'active' : 'inactive'}</Chip>}
            <span className="hidden md:inline ap-muted">telemetry off</span>
            <button className="ap-btn lg:hidden !p-1.5" aria-label="Toggle theme" onClick={() => setTheme(theme === 'dark' ? 'light' : 'dark')}>{theme === 'dark' ? <Sun size={13} /> : <Moon size={13} />}</button>
          </div>
        </header>
        <main className="flex-1 overflow-y-auto ap-scroll p-3.5">
          {page === 'workbench' && <Workbench ctx={ctx} />}
          {page === 'hunt' && <Hunt ctx={ctx} />}
          {page === 'processes' && <Processes ctx={ctx} />}
          {page === 'network' && <Network ctx={ctx} />}
          {page === 'evidence' && <Evidence ctx={ctx} />}
          {page === 'timeline' && <Timeline ctx={ctx} />}
          {page === 'rules' && <Rules ctx={ctx} />}
          {page === 'cases' && <Cases ctx={ctx} />}
          {page === 'ai' && <AiAnalyst ctx={ctx} />}
          {page === 'settings' && <SettingsPage ctx={ctx} />}
        </main>
      </div>
      {toast && <div className="fixed bottom-4 right-4 ap-card px-3.5 py-2 text-xs shadow-xl z-50" style={{ borderColor: 'color-mix(in srgb, var(--ap-accent) 45%, transparent)', color: 'var(--ap-accent)' }}>{toast}</div>}
    </div>
  );
}
