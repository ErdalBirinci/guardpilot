import { useCallback, useEffect, useMemo, useState } from 'react';
import {
  Activity, AlertTriangle, CheckCircle2, ChevronRight, Clock, Copy, FileCog, HardDrive, KeyRound, LayoutDashboard,
  ListFilter, Lock, LogOut, Monitor, Moon, Plus, RefreshCw, ScrollText, Search, ShieldAlert, ShieldCheck, Siren,
  Sun, Users, Wifi, XCircle, Zap,
} from 'lucide-react';
import { api, ApiFailure, formatTime, timeAgo } from './lib/api';

type User = { id: string; email: string; role: string; org_id: string; org_name?: string | null; is_platform_admin: boolean; mfa_enabled?: boolean };
type Page = 'overview' | 'devices' | 'incidents' | 'events' | 'policies' | 'response' | 'enrollment' | 'audit' | 'access' | 'account';

const NAV: { id: Page; label: string; icon: any; hint: string }[] = [
  { id: 'overview', label: 'Overview', icon: LayoutDashboard, hint: 'Security posture' },
  { id: 'devices', label: 'Endpoints', icon: Monitor, hint: 'Inventory and health' },
  { id: 'incidents', label: 'Incidents', icon: Siren, hint: 'Cross-device correlation' },
  { id: 'events', label: 'Events', icon: ListFilter, hint: 'Central event log' },
  { id: 'policies', label: 'Policies', icon: FileCog, hint: 'Monitoring and response' },
  { id: 'response', label: 'Response', icon: Zap, hint: 'Approved remote actions' },
  { id: 'enrollment', label: 'Enrollment', icon: KeyRound, hint: 'Join tokens' },
  { id: 'audit', label: 'Audit', icon: ScrollText, hint: 'Hash-chained history' },
  { id: 'access', label: 'Access', icon: Users, hint: 'Organizations and users' },
  { id: 'account', label: 'Account', icon: Lock, hint: 'Two-factor authentication' },
];

const roleRank = (u: User) => (u.is_platform_admin ? 4 : ({ owner: 3, admin: 2, analyst: 1, viewer: 0 } as Record<string, number>)[u.role] ?? 0);
const canAdmin = (u: User) => roleRank(u) >= 2;
const canAnalyst = (u: User) => roleRank(u) >= 1;
const isPlatform = (u: User) => u.is_platform_admin;

function Chip({ tone = 'neutral', children }: { tone?: string; children: React.ReactNode }) {
  const colors: Record<string, string> = {
    neutral: 'var(--gp-muted)', good: 'var(--gp-accent)', warn: 'var(--gp-warn)', bad: 'var(--gp-danger)', info: 'var(--gp-info)',
  };
  const c = colors[tone] ?? colors.neutral;
  return <span className="gp-chip" style={{ color: c, borderColor: `color-mix(in srgb, ${c} 40%, transparent)`, background: `color-mix(in srgb, ${c} 12%, transparent)` }}>{children}</span>;
}
function severityTone(s?: string): string {
  if (s === 'critical' || s === 'high' || s === 'MALICIOUS') return 'bad';
  if (s === 'medium' || s === 'SUSPICIOUS') return 'warn';
  if (s === 'low' || s === 'NORMAL') return 'info';
  return 'neutral';
}
function statusTone(s?: string): string {
  if (!s) return 'neutral';
  if (['executed', 'resolved', 'contained', 'success'].includes(s)) return 'good';
  if (['failed', 'rejected', 'false_positive'].includes(s)) return 'bad';
  if (['approved', 'investigating', 'pending_approval'].includes(s)) return 'warn';
  if (s === 'requested') return 'info';
  return 'neutral';
}
function ErrorBanner({ message }: { message: string }) {
  if (!message) return null;
  return <div className="gp-card-2 px-3 py-2 text-sm flex items-start gap-2" style={{ color: 'var(--gp-danger)', borderColor: 'color-mix(in srgb, var(--gp-danger) 45%, transparent)' }}><AlertTriangle size={16} className="mt-0.5 shrink-0" /><span>{message}</span></div>;
}
function Card({ title, subtitle, actions, children, className = '' }: { title?: string; subtitle?: string; actions?: React.ReactNode; children: React.ReactNode; className?: string }) {
  return (
    <section className={`gp-card p-4 min-w-0 ${className}`}>
      {(title || actions) && (
        <div className="flex items-start justify-between gap-3 mb-3">
          <div><h2 className="font-semibold text-[15px]">{title}</h2>{subtitle && <p className="text-xs gp-muted mt-0.5">{subtitle}</p>}</div>
          {actions && <div className="flex items-center gap-2">{actions}</div>}
        </div>
      )}
      {children}
    </section>
  );
}
function Empty({ text }: { text: string }) {
  return <div className="text-sm gp-muted py-8 text-center">{text}</div>;
}
function errText(e: unknown): string {
  if (e instanceof ApiFailure) return e.message;
  if (e instanceof Error) return e.message;
  return 'Unexpected error.';
}

// ------------------------------------------------------------------ login

function Login({ onLogin }: { onLogin: (user: User) => void }) {
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [mfaRequired, setMfaRequired] = useState(false);
  const [code, setCode] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  async function submit(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true); setError('');
    try {
      const body: Record<string, string> = { email, password };
      if (code.trim()) body.code = code.trim();
      const res = await api('/auth/login', { method: 'POST', body });
      onLogin(res.user);
    } catch (e) {
      if (e instanceof ApiFailure && e.data?.mfa_required) {
        setMfaRequired(true);
        setError(code.trim() ? errText(e) : '');
      } else {
        setError(errText(e));
      }
    } finally { setBusy(false); }
  }
  return (
    <div className="min-h-full flex items-center justify-center p-6">
      <div className="w-full max-w-md">
        <div className="flex items-center gap-3 mb-6">
          <div className="w-11 h-11 rounded-xl flex items-center justify-center" style={{ background: 'var(--gp-accent-soft)', border: '1px solid color-mix(in srgb, var(--gp-accent) 45%, transparent)' }}>
            <ShieldCheck size={24} style={{ color: 'var(--gp-accent)' }} />
          </div>
          <div>
            <div className="text-lg font-bold tracking-wide">GUARDPILOT <span style={{ color: 'var(--gp-accent)' }}>FLEET</span></div>
            <div className="text-xs gp-muted">Self-hosted endpoint security management</div>
          </div>
        </div>
        <form onSubmit={submit} className="gp-card p-5 space-y-4">
          <div>
            <label className="text-xs font-semibold gp-muted block mb-1" htmlFor="login-email">Email</label>
            <input id="login-email" className="gp-input" type="email" autoComplete="username" value={email} onChange={e => setEmail(e.target.value)} required />
          </div>
          <div>
            <label className="text-xs font-semibold gp-muted block mb-1" htmlFor="login-password">Password</label>
            <input id="login-password" className="gp-input" type="password" autoComplete="current-password" value={password} onChange={e => setPassword(e.target.value)} required />
          </div>
          {mfaRequired && (
            <div>
              <label className="text-xs font-semibold gp-muted block mb-1" htmlFor="login-code">Verification code</label>
              <input id="login-code" className="gp-input" type="text" inputMode="numeric" autoComplete="one-time-code" maxLength={6} placeholder="6-digit code" value={code} onChange={e => setCode(e.target.value)} required autoFocus />
              <p className="text-xs gp-muted mt-1">Two-factor authentication is enabled for this account. Enter the 6-digit code from your authenticator app.</p>
            </div>
          )}
          {error && <ErrorBanner message={error} />}
          <button className="gp-btn gp-btn-primary w-full justify-center" disabled={busy}>{busy ? 'Signing in…' : mfaRequired ? 'Verify and sign in' : 'Sign in'}</button>
          <p className="text-xs gp-muted">Accounts are created by your Fleet administrator on your own server. GuardPilot does not host your data.</p>
        </form>
      </div>
    </div>
  );
}

// ------------------------------------------------------------------ overview

function Overview({ user, goto }: { user: User; goto: (p: Page) => void }) {
  const [data, setData] = useState<any>(null);
  const [incidents, setIncidents] = useState<any[]>([]);
  const [actions, setActions] = useState<any[]>([]);
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(true);
  const load = useCallback(async () => {
    setError('');
    try {
      const [o, i, a] = await Promise.all([api('/overview'), api('/incidents'), api('/actions')]);
      setData(o); setIncidents(i.incidents ?? []); setActions(a.actions ?? []);
    } catch (e) { setError(errText(e)); } finally { setLoading(false); }
  }, []);
  useEffect(() => { load(); const t = setInterval(load, 15000); return () => clearInterval(t); }, [load]);

  if (loading && !data) return <div className="gp-muted text-sm">Loading overview…</div>;
  const ep = data?.endpoints ?? {};
  const sev = data?.events_by_severity_7d ?? {};
  const maxSev = Math.max(1, ...Object.values(sev).map((v: any) => Number(v)));
  const trend = data?.event_trend_7d ?? [];
  const maxTrend = Math.max(1, ...trend.map((t: any) => Number(t.events)));
  return (
    <div className="space-y-4">
      <ErrorBanner message={error} />
      <div className="grid grid-cols-2 xl:grid-cols-4 gap-3">
        <Stat label="Endpoints" value={ep.total ?? 0} sub={`${ep.online ?? 0} online · ${ep.offline ?? 0} offline`} icon={Monitor} onClick={() => goto('devices')} />
        <Stat label="Protected & compliant" value={ep.protected ?? 0} sub={`${ep.requiring_attention ?? 0} need attention`} icon={ShieldCheck} tone="good" />
        <Stat label="Open incidents" value={data?.open_incidents ?? 0} sub={`${data?.critical_incidents ?? 0} critical`} icon={Siren} tone={(data?.open_incidents ?? 0) > 0 ? 'warn' : 'neutral'} onClick={() => goto('incidents')} />
        <Stat label="Pending actions" value={data?.pending_actions ?? 0} sub="Awaiting approval or agent report" icon={Zap} tone={(data?.pending_actions ?? 0) > 0 ? 'warn' : 'neutral'} onClick={() => goto('response')} />
      </div>
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        <Card title="Event trend" subtitle="Observed events per day, last 7 days" className="lg:col-span-2">
          <div className="flex items-end gap-3 h-40 pt-3">
            {trend.map((t: any) => (
              <div key={t.day} className="flex-1 flex flex-col items-center gap-2 min-w-0">
                <div className="text-xs font-semibold">{t.events}</div>
                <div className="w-full rounded-t-md" style={{ height: `${Math.max(3, (Number(t.events) / maxTrend) * 100)}px`, background: 'linear-gradient(180deg, var(--gp-accent), color-mix(in srgb, var(--gp-accent) 35%, transparent))' }} title={`${t.day}: ${t.events} events`} />
                <div className="text-[10px] gp-muted truncate">{t.day.slice(5)}</div>
              </div>
            ))}
            {trend.length === 0 && <Empty text="No events recorded yet." />}
          </div>
        </Card>
        <Card title="Severity mix" subtitle="Events in the last 7 days">
          <div className="space-y-3">
            {['critical', 'high', 'medium', 'low', 'info'].map(s => (
              <div key={s}>
                <div className="flex justify-between text-xs mb-1"><span className="capitalize font-semibold">{s}</span><span className="gp-muted">{sev[s] ?? 0}</span></div>
                <div className="h-2 rounded-full" style={{ background: 'var(--gp-surface-2)' }}>
                  <div className="h-2 rounded-full" style={{ width: `${(Number(sev[s] ?? 0) / maxSev) * 100}%`, background: severityColor(s) }} />
                </div>
              </div>
            ))}
          </div>
          <div className="mt-4 pt-3 border-t text-xs gp-muted" style={{ borderColor: 'var(--gp-border)' }}>
            {data?.events_24h ?? 0} events in the last 24h · {data?.vulnerabilities ?? 0} vulnerability findings in 30 days
          </div>
        </Card>
      </div>
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <Card title="Active incidents" subtitle="Cross-device correlation from shared indicators" actions={<button className="gp-btn text-xs" onClick={() => goto('incidents')}>Open incidents <ChevronRight size={14} /></button>}>
          {incidents.length === 0 ? <Empty text="No incidents. Cross-device correlation runs when events arrive." /> : (
            <div className="space-y-2">
              {incidents.slice(0, 5).map((i: any) => (
                <div key={i.id} className="gp-card-2 p-3 flex items-start justify-between gap-3">
                  <div className="min-w-0">
                    <div className="font-semibold text-sm truncate">{i.title}</div>
                    <div className="text-xs gp-muted mt-1">{i.devices?.length ?? 0} device(s) · {i.event_count} events · {timeAgo(i.last_seen)}</div>
                  </div>
                  <div className="flex gap-1.5 shrink-0"><Chip tone={severityTone(i.classification)}>{i.classification}</Chip><Chip tone={statusTone(i.status)}>{i.status}</Chip></div>
                </div>
              ))}
            </div>
          )}
        </Card>
        <Card title="Recent response actions" subtitle="Every remote action needs a second approver" actions={<button className="gp-btn text-xs" onClick={() => goto('response')}>Open response <ChevronRight size={14} /></button>}>
          {actions.length === 0 ? <Empty text="No remote actions requested." /> : (
            <div className="space-y-2">
              {actions.slice(0, 5).map((a: any) => (
                <div key={a.id} className="gp-card-2 p-3 flex items-center justify-between gap-3">
                  <div className="min-w-0">
                    <div className="font-semibold text-sm">{a.action_type.replaceAll('_', ' ')} <span className="gp-muted font-normal">on {a.device_id}</span></div>
                    <div className="text-xs gp-muted mt-1 truncate">{a.reason}</div>
                  </div>
                  <Chip tone={statusTone(a.status)}>{a.status}</Chip>
                </div>
              ))}
            </div>
          )}
        </Card>
      </div>
      <p className="text-xs gp-muted">Online means the agent sent a heartbeat within the last {data?.online_window_seconds ?? 300} seconds. Protected counts endpoints that are online and policy-compliant. Values are computed from stored data on your server.</p>
      {user.is_platform_admin && <p className="text-xs gp-muted">Platform administrator view: totals include every organization. Open a list to scope it.</p>}
    </div>
  );
}
function severityColor(s: string): string {
  return ({ critical: 'var(--gp-danger)', high: 'var(--gp-danger)', medium: 'var(--gp-warn)', low: 'var(--gp-info)', info: 'var(--gp-muted)' } as Record<string, string>)[s] ?? 'var(--gp-muted)';
}
function Stat({ label, value, sub, icon: Icon, tone = 'neutral', onClick }: { label: string; value: number; sub: string; icon: any; tone?: string; onClick?: () => void }) {
  const c = tone === 'good' ? 'var(--gp-accent)' : tone === 'warn' ? 'var(--gp-warn)' : 'var(--gp-info)';
  return (
    <button type="button" onClick={onClick} disabled={!onClick} className="gp-card p-4 text-left disabled:cursor-default hover:border-[var(--gp-accent)] transition-colors" style={{ cursor: onClick ? 'pointer' : 'default' }}>
      <div className="flex items-center justify-between mb-2"><span className="text-xs font-semibold gp-muted uppercase tracking-wide">{label}</span><Icon size={16} style={{ color: c }} /></div>
      <div className="stat-value">{value}</div>
      <div className="text-xs gp-muted mt-1">{sub}</div>
    </button>
  );
}

// ------------------------------------------------------------------ devices

function Devices({ user }: { user: User }) {
  const [devices, setDevices] = useState<any[]>([]);
  const [selected, setSelected] = useState<any>(null);
  const [detail, setDetail] = useState<any>(null);
  const [error, setError] = useState('');
  const [revoking, setRevoking] = useState(false);
  const [revokeReason, setRevokeReason] = useState('');
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const load = useCallback(async () => {
    try { const r = await api('/devices'); setDevices(r.devices ?? []); setError(''); } catch (e) { setError(errText(e)); } finally { setLoading(false); }
  }, []);
  useEffect(() => { load(); const t = setInterval(load, 20000); return () => clearInterval(t); }, [load]);
  async function inspect(id: string) {
    setSelected(id); setDetail(null); setRevoking(false); setRevokeReason('');
    try { setDetail(await api(`/devices/${id}`)); setError(''); } catch (e) { setError(errText(e)); }
  }
  async function revoke(id: string) {
    if (revokeReason.trim().length < 3) return;
    setBusy(true);
    try { await api(`/devices/${id}/revoke`, { method: 'POST', body: { reason: revokeReason.trim() } }); setRevoking(false); setRevokeReason(''); await load(); await inspect(id); setError(''); } catch (e) { setError(errText(e)); } finally { setBusy(false); }
  }
  return (
    <div className="space-y-4">
      <ErrorBanner message={error} />
      <div className="grid grid-cols-1 xl:grid-cols-5 gap-4">
        <div className="min-w-0 xl:col-span-3">
          <Card title="Endpoints" subtitle="Enrolled agents and their reported health" actions={<button className="gp-btn text-xs" onClick={load}><RefreshCw size={14} /> Refresh</button>}>
            {loading ? <Empty text="Loading endpoints…" /> : devices.length === 0 ? <Empty text="No endpoints enrolled yet. Create an enrollment token, then start the agent on a computer." /> : (
              <div className="overflow-auto gp-scroll -mx-4">
                <table className="gp-table">
                  <thead><tr><th>Device</th><th>Status</th><th>Policy</th><th>Compliance</th><th>Last seen</th><th /></tr></thead>
                  <tbody>
                    {devices.map(d => {
                      const revoked = !!d.revoked_at;
                      const compliant = d.compliance?.compliant === true;
                      return (
                        <tr key={d.device_id} className={selected === d.device_id ? 'selected' : ''}>
                          <td><div className="font-semibold">{d.display_name}</div><div className="text-xs gp-muted mono">{d.device_id} · {d.os}</div></td>
                          <td>{revoked ? <Chip tone="bad">revoked</Chip> : d.online ? <Chip tone="good">online</Chip> : <Chip>offline</Chip>}</td>
                          <td><div className="text-sm">{d.policy_id}</div><div className="text-xs gp-muted">applied v{d.policy_version}</div></td>
                          <td>{compliant ? <Chip tone="good">compliant</Chip> : d.compliance ? <Chip tone="warn">issues</Chip> : <Chip>no report</Chip>}</td>
                          <td className="text-xs gp-muted">{timeAgo(d.last_seen_at)}</td>
                          <td><button className="gp-btn text-xs" onClick={() => inspect(d.device_id)}>Inspect</button></td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            )}
          </Card>
        </div>
        <div className="min-w-0 xl:col-span-2 space-y-4">
          {!selected && <Card title="Device details"><Empty text="Select a device to inspect its sensors, events, policy compliance and actions." /></Card>}
          {selected && !detail && <Card title="Device details"><Empty text="Loading device details…" /></Card>}
          {detail && (
            <>
              <Card title={detail.device?.display_name ?? selected} subtitle={`${detail.device?.device_id} · ${detail.device?.hostname} · ${detail.device?.os}`}
                actions={canAdmin(user) && !detail.device?.revoked_at ? <button className="gp-btn gp-btn-danger text-xs" disabled={busy} onClick={() => setRevoking(true)}><XCircle size={14} /> Revoke</button> : undefined}>
                {revoking && !detail.device?.revoked_at && (
                  <div className="gp-card-2 p-3 mb-3 space-y-2">
                    <label className="text-xs gp-muted font-semibold block">Reason for revoking this device (required)</label>
                    <input className="gp-input" value={revokeReason} onChange={e => setRevokeReason(e.target.value)} placeholder="The certificate stops working immediately" />
                    <div className="flex flex-wrap gap-2">
                      <button className="gp-btn gp-btn-danger text-xs" disabled={busy || revokeReason.trim().length < 3} onClick={() => revoke(selected)}><XCircle size={14} /> Confirm revoke</button>
                      <button className="gp-btn text-xs" disabled={busy} onClick={() => { setRevoking(false); setRevokeReason(''); }}>Cancel</button>
                    </div>
                  </div>
                )}                <div className="grid grid-cols-2 gap-2 text-xs mb-3">
                  <Info label="Agent version" value={detail.device?.agent_version || 'unknown'} />
                  <Info label="Online" value={detail.device?.online ? 'Yes' : 'No'} />
                  <Info label="Policy" value={`${detail.device?.policy_id} · applied v${detail.device?.policy_version} / current v${detail.policy_current_version ?? '?'}`} />
                  <Info label="Certificate expires" value={formatTime(detail.device?.cert_not_after)} />
                  <Info label="Last seen" value={formatTime(detail.device?.last_seen_at)} />
                  <Info label="Enrolled" value={formatTime(detail.device?.enrolled_at)} />
                </div>
                {detail.device?.revoked_at && <div className="text-xs mb-3" style={{ color: 'var(--gp-danger)' }}>Revoked {formatTime(detail.device.revoked_at)}: {detail.device.revoked_reason}</div>}
                <div className="text-xs font-semibold gp-muted uppercase tracking-wide mb-1.5">Reported sensors</div>
                <div className="space-y-1.5 mb-3">
                  {(detail.device?.sensors ?? []).map((s: any) => (
                    <div key={s.sensor_id} className="flex items-start justify-between gap-2 text-xs">
                      <span className="font-semibold">{s.sensor_id}</span>
                      <span className="text-right gp-muted">{s.active ? <Chip tone="good">active</Chip> : <Chip tone="bad">inactive</Chip>} <span className="block mt-1">{s.detail}</span></span>
                    </div>
                  ))}
                  {(detail.device?.sensors ?? []).length === 0 && <div className="text-xs gp-muted">No heartbeat report received yet.</div>}
                </div>
                <div className="text-xs font-semibold gp-muted uppercase tracking-wide mb-1.5">Policy compliance</div>
                {detail.device?.compliance?.compliant === true ? <div className="text-xs" style={{ color: 'var(--gp-accent)' }}>Compliant. Evaluated {formatTime(detail.device.compliance.evaluated_at)}.</div> : detail.device?.compliance ? (
                  <ul className="text-xs space-y-1 list-disc pl-4" style={{ color: 'var(--gp-warn)' }}>{(detail.device.compliance.issues ?? []).map((x: string, n: number) => <li key={n}>{x}</li>)}</ul>
                ) : <div className="text-xs gp-muted">No compliance report yet. The agent must send a heartbeat.</div>}
              </Card>
              <Card title="Recent events" subtitle={`${detail.events?.length ?? 0} latest on this device`}>
                <div className="space-y-2 max-h-72 overflow-auto gp-scroll pr-1">
                  {(detail.events ?? []).length === 0 ? <Empty text="No events received from this device." /> : detail.events.map((e: any) => (
                    <div key={e.event_id} className="gp-card-2 p-2.5 text-xs">
                      <div className="flex justify-between gap-2"><span className="font-semibold">{e.title ?? e.event_type}</span><Chip tone={severityTone(e.severity ?? e.classification)}>{e.classification}</Chip></div>
                      <div className="gp-muted mt-1">{formatTime(e.timestamp)} · risk {e.risk_score} · confidence {e.confidence}</div>
                    </div>
                  ))}
                </div>
              </Card>
              <Card title="Action history" subtitle="Remote actions for this device">
                {(detail.actions ?? []).length === 0 ? <Empty text="No actions requested for this device." /> : (
                  <div className="space-y-2">{detail.actions.map((a: any) => (
                    <div key={a.id} className="gp-card-2 p-2.5 text-xs">
                      <div className="flex justify-between gap-2"><span className="font-semibold">{a.action_type}</span><Chip tone={statusTone(a.status)}>{a.status}</Chip></div>
                      <div className="gp-muted mt-1">{a.reason}</div>
                      {a.result_message && <div className="mt-1">Result: {a.result_message}</div>}
                    </div>
                  ))}</div>
                )}
              </Card>
              <Card title="Device audit">
                {(detail.device_audit ?? []).length === 0 ? <Empty text="No audit entries for this device." /> : (
                  <div className="space-y-1.5 text-xs max-h-56 overflow-auto gp-scroll pr-1">{detail.device_audit.map((a: any, n: number) => (
                    <div key={n}><span className="gp-muted">{formatTime(a.ts)}</span> · <b>{a.action}</b> by {a.actor} — {a.outcome}{a.details ? ` — ${a.details}` : ''}</div>
                  ))}</div>
                )}
              </Card>
            </>
          )}
        </div>
      </div>
    </div>
  );
}
function Info({ label, value }: { label: string; value: string }) {
  return <div><div className="gp-muted uppercase tracking-wide text-[10px] font-semibold">{label}</div><div className="mt-0.5 break-words">{value}</div></div>;
}

// ------------------------------------------------------------------ incidents

function Incidents({ user }: { user: User }) {
  const [list, setList] = useState<any[]>([]);
  const [filter, setFilter] = useState('');
  const [detail, setDetail] = useState<any>(null);
  const [error, setError] = useState('');
  const [status, setStatus] = useState('open');
  const [note, setNote] = useState('');
  const [busy, setBusy] = useState(false);
  const load = useCallback(async () => {
    try { const r = await api(`/incidents${filter ? `?status=${filter}` : ''}`); setList(r.incidents ?? []); setError(''); } catch (e) { setError(errText(e)); }
  }, [filter]);
  useEffect(() => { load(); }, [load]);
  async function open(id: string) {
    try { const r = await api(`/incidents/${id}`); setDetail(r); setStatus(r.incident.status); setNote(r.incident.analyst_note ?? ''); setError(''); } catch (e) { setError(errText(e)); }
  }
  async function save() {
    if (!detail) return;
    setBusy(true);
    try { await api(`/incidents/${detail.incident.id}`, { method: 'PATCH', body: { status, note } }); await load(); await open(detail.incident.id); } catch (e) { setError(errText(e)); } finally { setBusy(false); }
  }
  return (
    <div className="space-y-4">
      <ErrorBanner message={error} />
      <div className="grid grid-cols-1 xl:grid-cols-5 gap-4">
        <div className="min-w-0 xl:col-span-2">
          <Card title="Correlated incidents" subtitle="Created only from shared indicators of suspicious or malicious events" actions={
            <select className="gp-input !w-auto text-xs" value={filter} onChange={e => setFilter(e.target.value)}>
              <option value="">All statuses</option>{['open', 'investigating', 'contained', 'resolved', 'false_positive'].map(s => <option key={s} value={s}>{s}</option>)}
            </select>}>
            {list.length === 0 ? <Empty text="No incidents for this filter." /> : (
              <div className="space-y-2">{list.map((i: any) => (
                <button key={i.id} onClick={() => open(i.id)} className={`gp-card-2 p-3 w-full text-left ${detail?.incident?.id === i.id ? 'border-[var(--gp-accent)]' : ''}`}>
                  <div className="flex justify-between gap-2 items-start"><span className="font-semibold text-sm">{i.title}</span><Chip tone={severityTone(i.classification)}>{i.classification}</Chip></div>
                  <div className="text-xs gp-muted mt-1.5">{i.devices?.length ?? 0} device(s) · {i.event_count} events · {timeAgo(i.last_seen)}</div>
                  <div className="flex gap-1.5 mt-2"><Chip tone={severityTone(i.severity)}>{i.severity}</Chip><Chip tone={statusTone(i.status)}>{i.status}</Chip></div>
                </button>
              ))}</div>
            )}
          </Card>
        </div>
        <div className="min-w-0 xl:col-span-3">
          {!detail ? <Card title="Incident details"><Empty text="Select an incident to review correlated devices and evidence." /></Card> : (
            <div className="space-y-4">
              <Card title={detail.incident.title} subtitle={`${detail.incident.id} · rule ${detail.incident.rule_id} · ${formatTime(detail.incident.first_seen)} → ${formatTime(detail.incident.last_seen)}`}>
                <p className="text-sm leading-relaxed">{detail.incident.summary}</p>
                <div className="grid sm:grid-cols-3 gap-2 mt-3 text-xs">
                  <Info label="Indicator" value={`${detail.incident.indicator_kind}: ${detail.incident.indicator_value}`} />
                  <Info label="Classification" value={detail.incident.classification} />
                  <Info label="Severity" value={detail.incident.severity} />
                </div>
                <div className="mt-4">
                  <div className="text-xs font-semibold gp-muted uppercase tracking-wide mb-2">Affected devices</div>
                  <div className="space-y-1.5">{detail.devices.map((d: any) => (
                    <div key={d.device_id} className="gp-card-2 p-2.5 flex justify-between text-xs"><span><b>{d.display_name}</b> · {d.hostname} · {d.os} <span className="mono gp-muted">{d.device_id}</span></span><span>{d.revoked ? <Chip tone="bad">revoked</Chip> : <span className="gp-muted">last seen {timeAgo(d.last_seen_at)}</span>}</span></div>
                  ))}</div>
                </div>
              </Card>
              <Card title="Triage">
                {canAnalyst(user) ? (
                  <div className="space-y-3">
                    <div className="grid sm:grid-cols-2 gap-3">
                      <div><label className="text-xs gp-muted font-semibold block mb-1">Status</label>
                        <select className="gp-input" value={status} onChange={e => setStatus(e.target.value)}>{['open', 'investigating', 'contained', 'resolved', 'false_positive'].map(s => <option key={s} value={s}>{s}</option>)}</select></div>
                      <div className="sm:col-span-2"><label className="text-xs gp-muted font-semibold block mb-1">Analyst note</label>
                        <textarea className="gp-input min-h-20" value={note} onChange={e => setNote(e.target.value)} placeholder="What did you verify? What is still unknown?" maxLength={4000} /></div>
                    </div>
                    <button className="gp-btn gp-btn-primary" disabled={busy} onClick={save}>{busy ? 'Saving…' : 'Save triage'}</button>
                  </div>
                ) : <p className="text-xs gp-muted">Viewers can read incidents but cannot change status or notes. Analysts and administrators can triage.</p>}
              </Card>
              <Card title="Correlated events" subtitle={`${detail.events?.length ?? 0} evidence event(s)`}>
                <div className="space-y-2 max-h-96 overflow-auto gp-scroll pr-1">{detail.events.map((e: any) => (
                  <div key={e.event_id} className="gp-card-2 p-3 text-xs">
                    <div className="flex justify-between gap-2"><span className="font-semibold text-sm">{e.title ?? e.event_type}</span><div className="flex gap-1.5"><Chip tone={severityTone(e.severity)}>{e.severity}</Chip><Chip tone={severityTone(e.classification)}>{e.classification}</Chip></div></div>
                    <div className="gp-muted mt-1">{formatTime(e.timestamp)} · device {e.device_id} · sensor {e.sensor_id} · risk {e.risk_score} · confidence {e.confidence}</div>
                    <div className="mt-1.5 space-y-0.5">{(e.evidence_references ?? []).slice(0, 6).map((r: string, n: number) => <div key={n} className="gp-muted break-words">{r}</div>)}</div>
                  </div>
                ))}</div>
              </Card>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}

// ------------------------------------------------------------------ events

function Events() {
  const [filters, setFilters] = useState({ q: '', severity: '', classification: '', device_id: '', category: '' });
  const [events, setEvents] = useState<any[]>([]);
  const [selected, setSelected] = useState<any>(null);
  const [devices, setDevices] = useState<any[]>([]);
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(false);
  const load = useCallback(async () => {
    setLoading(true);
    try {
      const p = new URLSearchParams();
      Object.entries(filters).forEach(([k, v]) => { if (v.trim()) p.set(k, v.trim()); });
      p.set('limit', '200');
      const r = await api(`/events?${p.toString()}`); setEvents(r.events ?? []); setError('');
    } catch (e) { setError(errText(e)); } finally { setLoading(false); }
  }, [filters]);
  useEffect(() => { api('/devices').then(r => setDevices(r.devices ?? [])).catch(() => {}); }, []);
  useEffect(() => { load(); }, [load]);
  return (
    <div className="space-y-4">
      <ErrorBanner message={error} />
      <Card title="Central event log" subtitle="Canonical events received from enrolled agents. Newest first, up to 200 rows.">
        <div className="grid grid-cols-1 md:grid-cols-5 gap-2 mb-3">
          <div className="relative md:col-span-2"><Search size={14} className="absolute left-3 top-1/2 -translate-y-1/2 gp-muted" /><input className="gp-input !pl-8" placeholder="Search title, process, destination…" value={filters.q} onChange={e => setFilters({ ...filters, q: e.target.value })} /></div>
          <select className="gp-input" value={filters.severity} onChange={e => setFilters({ ...filters, severity: e.target.value })}><option value="">All severities</option>{['critical', 'high', 'medium', 'low', 'info'].map(s => <option key={s} value={s}>{s}</option>)}</select>
          <select className="gp-input" value={filters.classification} onChange={e => setFilters({ ...filters, classification: e.target.value })}><option value="">All classifications</option>{['MALICIOUS', 'SUSPICIOUS', 'UNKNOWN', 'NORMAL'].map(s => <option key={s} value={s}>{s}</option>)}</select>
          <select className="gp-input" value={filters.device_id} onChange={e => setFilters({ ...filters, device_id: e.target.value })}><option value="">All devices</option>{devices.map(d => <option key={d.device_id} value={d.device_id}>{d.display_name}</option>)}</select>
        </div>
        <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
          <div className="min-w-0 lg:col-span-2 overflow-auto gp-scroll max-h-[62vh] -mx-4">
            <table className="gp-table">
              <thead><tr><th>Time</th><th>Event</th><th>Device</th><th>Severity</th><th>Class</th></tr></thead>
              <tbody>
                {events.map(e => (
                  <tr key={e.event_id} className={selected?.event_id === e.event_id ? 'selected' : ''} onClick={() => setSelected(e)} style={{ cursor: 'pointer' }}>
                    <td className="text-xs gp-muted whitespace-nowrap">{formatTime(e.timestamp)}</td>
                    <td><div className="font-medium text-sm">{e.title ?? e.event_type}</div><div className="text-xs gp-muted">{e.event_category} · {e.sensor_id}{e.process_name ? ` · ${e.process_name}` : ''}{e.destination_ip ? ` → ${e.destination_ip}` : ''}{e.destination_port ? `:${e.destination_port}` : ''}</div></td>
                    <td className="text-xs mono">{e.device_id}</td>
                    <td><Chip tone={severityTone(e.severity)}>{e.severity}</Chip></td>
                    <td><Chip tone={severityTone(e.classification)}>{e.classification}</Chip></td>
                  </tr>
                ))}
              </tbody>
            </table>
            {events.length === 0 && <Empty text={loading ? 'Loading events…' : 'No events match these filters. Enrolled agents send process, connection and finding events.'} />}
          </div>
          <div className="min-w-0 gp-card-2 p-3 overflow-auto gp-scroll max-h-[62vh]">
            <div className="text-xs font-semibold gp-muted uppercase tracking-wide mb-2">Event detail</div>
            {!selected ? <div className="text-xs gp-muted">Select an event to see its canonical fields and evidence.</div> : (
              <div className="space-y-3 text-xs">
                <div><div className="font-semibold text-sm">{selected.title ?? selected.event_type}</div><div className="gp-muted mt-1">{selected.event_id} · schema {selected.schema_version} · provenance {selected.provenance}</div></div>
                <div className="grid grid-cols-2 gap-2">
                  <Info label="Risk / confidence" value={`${selected.risk_score} / ${selected.confidence}`} />
                  <Info label="Rule" value={selected.detection_rule_id ?? '—'} />
                  <Info label="Process" value={selected.process_name ?? '—'} />
                  <Info label="PID" value={selected.process_id != null ? String(selected.process_id) : '—'} />
                  <Info label="Executable" value={selected.executable_path ?? '—'} />
                  <Info label="SHA-256" value={selected.executable_hash ?? '—'} />
                  <Info label="Destination" value={selected.destination_ip ? `${selected.destination_ip}${selected.destination_port ? ':' + selected.destination_port : ''}` : '—'} />
                  <Info label="Protocol" value={selected.protocol ?? '—'} />
                </div>
                <div><div className="font-semibold gp-muted uppercase text-[10px] mb-1">Evidence references</div>
                  {(selected.evidence_references ?? []).length === 0 ? <span className="gp-muted">None supplied.</span> : <ul className="space-y-1">{(selected.evidence_references ?? []).map((r: string, n: number) => <li key={n} className="break-words">{r}</li>)}</ul>}</div>
                <details><summary className="cursor-pointer font-semibold gp-muted uppercase text-[10px]">Raw canonical JSON</summary><pre className="mono mt-2 whitespace-pre-wrap break-all gp-card p-2 max-h-64 overflow-auto gp-scroll">{JSON.stringify(selected, null, 2)}</pre></details>
              </div>
            )}
          </div>
        </div>
      </Card>
    </div>
  );
}

// ------------------------------------------------------------------ policies

const PROFILES: Record<string, number> = { low: 6000, balanced: 3000, intensive: 1500 };
function Policies({ user, onUsersChanged }: { user: User; onUsersChanged: () => void }) {
  const [policies, setPolicies] = useState<any[]>([]);
  const [devices, setDevices] = useState<any[]>([]);
  const [orgs, setOrgs] = useState<any[]>([]);
  const [orgId, setOrgId] = useState(user.org_id);
  const [selectedId, setSelectedId] = useState<string>('');
  const [draft, setDraft] = useState<any>(null);
  const [assignIds, setAssignIds] = useState<string[]>([]);
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');
  const [busy, setBusy] = useState(false);
  const selected = policies.find(p => p.policy_id === selectedId && p.org_id === draftOrg(draft, orgId)) ?? policies.find(p => p.policy_id === selectedId);
  function draftOrg(_d: any, fallback: string) { return fallback; }
  const load = useCallback(async () => {
    try {
      const q = isPlatform(user) && orgId ? `?org_id=${orgId}` : '';
      const [p, d] = await Promise.all([api(`/policies${q}`), api(`/devices${q}`)]);
      setPolicies(p.policies ?? []); setDevices(d.devices ?? []); setError('');
    } catch (e) { setError(errText(e)); }
  }, [orgId, user]);
  useEffect(() => { load(); }, [load]);
  useEffect(() => { if (isPlatform(user)) { api('/orgs').then(r => setOrgs(r.orgs ?? [])).catch(() => {}); } }, [user]);
  useEffect(() => {
    if (selected && (!draft || draft.policy_id !== selected.policy_id || selected.org_id !== orgId)) {
      const d = JSON.parse(JSON.stringify(selected.document));
      setDraft(d); setAssignIds([]);
    }
  }, [selected, orgId]);
  async function save() {
    if (!draft) return;
    setBusy(true); setNotice('');
    try {
      const body = { ...draft };
      const saved = await api(`/policies${isPlatform(user) ? `?org_id=${orgId}` : ''}`, { method: 'POST', body });
      setNotice(`Saved policy "${saved.document.name}" as version ${saved.version}. Assign it to devices to deliver it.`);
      await load(); setSelectedId(saved.policy_id);
      // Refresh draft version from server response.
      setDraft(null);
    } catch (e) { setError(errText(e)); } finally { setBusy(false); }
  }
  async function assign() {
    if (!draft || assignIds.length === 0) { setNotice('Select at least one device to assign this policy.'); return; }
    setBusy(true); setNotice('');
    try {
      const r = await api(`/policies/${draft.policy_id}/assign${isPlatform(user) ? `?org_id=${orgId}` : ''}`, { method: 'POST', body: { device_ids: assignIds } });
      setNotice(`Assigned version ${r.version} to ${r.assigned} device(s). Devices apply it on their next sync and report compliance by heartbeat.`);
      await load();
    } catch (e) { setError(errText(e)); } finally { setBusy(false); }
  }
  const update = (patch: any) => setDraft((d: any) => ({ ...d, ...patch }));
  const updateMon = (patch: any) => setDraft((d: any) => ({ ...d, monitoring: { ...d.monitoring, ...patch } }));
  return (
    <div className="space-y-4">
      <ErrorBanner message={error} />
      {notice && <div className="gp-card-2 px-3 py-2 text-sm" style={{ color: 'var(--gp-accent)' }}>{notice}</div>}
      {isPlatform(user) && (
        <div className="flex items-center gap-2 text-xs"><span className="gp-muted font-semibold">Organization</span>
          <select className="gp-input !w-auto" value={orgId} onChange={e => { setOrgId(e.target.value); setDraft(null); setSelectedId(''); }}>
            {orgs.map(o => <option key={o.id} value={o.id}>{o.name} ({o.id})</option>)}
            {!orgs.some(o => o.id === orgId) && <option value={orgId}>{orgId}</option>}
          </select></div>
      )}
      <div className="grid grid-cols-1 xl:grid-cols-4 gap-4">
        <Card title="Policies" subtitle="Each save increments the version">
          <div className="space-y-2">
            {policies.map(p => (
              <button key={p.org_id + p.policy_id} onClick={() => { setSelectedId(p.policy_id); setDraft(null); setNotice(''); }} className={`gp-card-2 p-3 w-full text-left ${selectedId === p.policy_id ? 'border-[var(--gp-accent)]' : ''}`}>
                <div className="font-semibold text-sm">{p.name}</div>
                <div className="text-xs gp-muted mt-1 mono">{p.policy_id} · v{p.version}</div>
                <div className="text-xs gp-muted mt-1">{p.assigned_devices} device(s) assigned · {p.document?.monitoring?.profile} profile</div>
              </button>
            ))}
            {policies.length === 0 && <Empty text="No policies found." />}
          </div>
          <div className="text-xs gp-muted mt-3">Policy hash: {selected?.hash ? <span className="mono break-all">{selected.hash}</span> : '—'}</div>
        </Card>
        <div className="min-w-0 xl:col-span-3 space-y-4">
          {!draft ? <Card title="Policy editor"><Empty text="Select a policy to view or edit it." /></Card> : (
            <>
              <Card title={`Edit: ${draft.name}`} subtitle={`Policy id ${draft.policy_id} · current server version ${selected?.version ?? 'new'}. Saving creates the next version.`}>
                <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                  <div><label className="text-xs gp-muted font-semibold block mb-1">Name</label><input className="gp-input" value={draft.name} maxLength={120} onChange={e => update({ name: e.target.value })} /></div>
                  <div><label className="text-xs gp-muted font-semibold block mb-1">Monitoring profile</label>
                    <select className="gp-input" value={draft.monitoring.profile} onChange={e => updateMon({ profile: e.target.value, interval_ms: PROFILES[e.target.value] })}>{Object.keys(PROFILES).map(p => <option key={p} value={p}>{p} ({PROFILES[p]} ms)</option>)}</select></div>
                  <div><label className="text-xs gp-muted font-semibold block mb-1">Event retention (days)</label><input type="number" min={1} max={3650} className="gp-input" value={draft.retention_days} onChange={e => update({ retention_days: Number(e.target.value) })} /></div>
                  <div className="flex flex-col justify-end gap-1.5 text-sm">
                    <label className="flex items-center gap-2"><input type="checkbox" checked={draft.monitoring.collect_processes} onChange={e => updateMon({ collect_processes: e.target.checked })} /> Process monitoring (endpoint sensor)</label>
                    <label className="flex items-center gap-2"><input type="checkbox" checked={draft.monitoring.collect_network} onChange={e => updateMon({ collect_network: e.target.checked })} /> Network metadata monitoring</label>
                    <label className="flex items-center gap-2"><input type="checkbox" checked={draft.monitoring.file_integrity} onChange={e => updateMon({ file_integrity: e.target.checked })} /> File integrity monitoring</label>
                  </div>
                  <div className="md:col-span-2"><label className="text-xs gp-muted font-semibold block mb-1">Protected paths (one absolute path per line; empty uses the platform defaults)</label>
                    <textarea className="gp-input mono min-h-20" value={(draft.monitoring.protected_paths ?? []).join('\n')} onChange={e => updateMon({ protected_paths: e.target.value.split('\n').map(s => s.trim()).filter(Boolean) })} placeholder="/home/alice/Documents" /></div>
                  <div className="md:col-span-2 gp-card-2 p-3">
                    <label className="flex items-center gap-2 text-sm font-semibold"><input type="checkbox" checked={draft.response.allow_remote_actions} onChange={e => setDraft((d: any) => ({ ...d, response: { ...d.response, allow_remote_actions: e.target.checked } }))} /> Allow approved remote actions on devices with this policy</label>
                    <div className="text-xs gp-muted mt-1 mb-2">Remote actions always need two different people: an analyst or admin requests, an admin or owner approves. The agent executes only action types allowed here and reports the real result.</div>
                    <div className="flex flex-wrap gap-3 text-sm">{['block_destination', 'quarantine_file', 'block_app', 'disable_startup'].map(a => (
                      <label key={a} className="flex items-center gap-1.5"><input type="checkbox" checked={(draft.response.allowed_actions ?? []).includes(a)} onChange={e => setDraft((d: any) => ({ ...d, response: { ...d.response, allowed_actions: e.target.checked ? [...new Set([...(d.response.allowed_actions ?? []), a])] : (d.response.allowed_actions ?? []).filter((x: string) => x !== a) } }))} /> {a}</label>
                    ))}</div>
                    <div className="text-xs gp-muted mt-2">Agent 0.1 executes block_destination for IP addresses on Windows (elevated firewall rule with verification) and quarantine_file (move to agent quarantine folder). Other types fail honestly with a reported reason.</div>
                  </div>
                  <div className="md:col-span-2"><label className="text-xs gp-muted font-semibold block mb-1">Notes</label><textarea className="gp-input min-h-16" value={draft.notes ?? ''} onChange={e => update({ notes: e.target.value })} /></div>
                </div>
                <div className="mt-4 flex flex-wrap gap-2">
                  <button className="gp-btn gp-btn-primary" disabled={busy || !canAdmin(user)} onClick={save}>{busy ? 'Saving…' : 'Save as new version'}</button>
                  {!canAdmin(user) && <span className="text-xs gp-muted self-center">Only administrators and owners can save policies.</span>}
                  <button className="gp-btn" onClick={() => { setDraft(null); setNotice(''); }}>Discard changes</button>
                </div>
              </Card>
              <Card title="Assign to devices" subtitle="Assignment sets the desired policy; the device reports applied version, hash and sensor state on heartbeat.">
                {devices.filter(d => !d.revoked_at).length === 0 ? <Empty text="No active devices in this organization." /> : (
                  <div className="space-y-2">
                    {devices.filter(d => !d.revoked_at).map(d => (
                      <label key={d.device_id} className="gp-card-2 p-2.5 flex items-center justify-between gap-3 text-sm">
                        <span className="flex items-center gap-2"><input type="checkbox" checked={assignIds.includes(d.device_id)} onChange={e => setAssignIds(e.target.checked ? [...assignIds, d.device_id] : assignIds.filter(x => x !== d.device_id))} /><b>{d.display_name}</b> <span className="gp-muted text-xs mono">{d.device_id}</span></span>
                        <span className="text-xs gp-muted">current: {d.policy_id} v{d.policy_version} · {d.online ? 'online' : 'offline'}</span>
                      </label>
                    ))}
                    <button className="gp-btn gp-btn-primary" disabled={busy || !canAdmin(user)} onClick={assign}>Assign selected policy</button>
                  </div>
                )}
              </Card>
            </>
          )}
        </div>
      </div>
    </div>
  );
}

// ------------------------------------------------------------------ response actions

function ResponsePage({ user }: { user: User }) {
  const [devices, setDevices] = useState<any[]>([]);
  const [actions, setActions] = useState<any[]>([]);
  const [policies, setPolicies] = useState<any[]>([]);
  const [form, setForm] = useState({ device_id: '', action_type: 'quarantine_file', ip: '', domain: '', process_name: '', path: '', reason: '' });
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');
  const [busy, setBusy] = useState(false);
  const [decision, setDecision] = useState<{ id: string; kind: 'approve' | 'reject' } | null>(null);
  const [decisionNote, setDecisionNote] = useState('');
  const load = useCallback(async () => {
    try {
      const [d, a, p] = await Promise.all([api('/devices'), api('/actions'), api('/policies')]);
      setDevices((d.devices ?? []).filter((x: any) => !x.revoked_at)); setActions(a.actions ?? []); setPolicies(p.policies ?? []);
      setForm(f => f.device_id ? f : { ...f, device_id: (d.devices ?? []).find((x: any) => !x.revoked_at)?.device_id ?? '' });
    } catch (e) { setError(errText(e)); }
  }, []);
  useEffect(() => { load(); const t = setInterval(load, 10000); return () => clearInterval(t); }, [load]);
  const selectedDevice = devices.find(d => d.device_id === form.device_id);
  const devicePolicy = policies.find(p => p.policy_id === selectedDevice?.policy_id && (p.org_id === selectedDevice?.org_id || isPlatform(user)));
  async function request(e: React.FormEvent) {
    e.preventDefault(); setBusy(true); setNotice('');
    try {
      let parameters: any = {};
      if (form.action_type === 'block_destination') parameters = form.ip.trim() ? { ip: form.ip.trim() } : { domain: form.domain.trim() };
      else if (form.action_type === 'block_app') parameters = { process_name: form.process_name.trim() };
      else parameters = { path: form.path.trim() };
      const r = await api('/actions', { method: 'POST', body: { device_id: form.device_id, action_type: form.action_type, parameters, reason: form.reason } });
      setNotice(`Request ${r.id} created. It is waiting for a different administrator to approve it.`);
      setForm(f => ({ ...f, ip: '', domain: '', process_name: '', path: '', reason: '' }));
      await load();
    } catch (e) { setError(errText(e)); } finally { setBusy(false); }
  }
  async function decide(id: string, kind: 'approve' | 'reject') {
    setBusy(true); setNotice('');
    try { await api(`/actions/${id}/${kind}`, { method: 'POST', body: { note: decisionNote } }); setDecision(null); setDecisionNote(''); await load(); } catch (e) { setError(errText(e)); } finally { setBusy(false); }
  }
  return (
    <div className="space-y-4">
      <ErrorBanner message={error} />
      {notice && <div className="gp-card-2 px-3 py-2 text-sm" style={{ color: 'var(--gp-accent)' }}>{notice}</div>}
      <div className="grid grid-cols-1 xl:grid-cols-3 gap-4">
        <Card title="Request a remote action" subtitle="Analysts and administrators can request; a different admin or owner must approve.">
          {!canAnalyst(user) ? <Empty text="Viewers cannot request remote actions." /> : (
            <form onSubmit={request} className="space-y-3">
              <div><label className="text-xs gp-muted font-semibold block mb-1">Device</label>
                <select className="gp-input" value={form.device_id} onChange={e => setForm({ ...form, device_id: e.target.value })} required>
                  <option value="">Select device…</option>{devices.map(d => <option key={d.device_id} value={d.device_id}>{d.display_name} ({d.device_id})</option>)}
                </select>
                {selectedDevice && <div className="text-xs gp-muted mt-1">Policy {selectedDevice.policy_id}: {devicePolicy?.document?.response?.allow_remote_actions ? `remote actions allowed (${(devicePolicy.document.response.allowed_actions ?? []).join(', ')})` : 'remote actions NOT allowed by policy'}</div>}
              </div>
              <div><label className="text-xs gp-muted font-semibold block mb-1">Action</label>
                <select className="gp-input" value={form.action_type} onChange={e => setForm({ ...form, action_type: e.target.value })}>
                  <option value="quarantine_file">quarantine_file — move a file to the agent quarantine folder</option>
                  <option value="block_destination">block_destination — block an IP (Windows agent) </option>
                  <option value="block_app">block_app — not supported by agent 0.1 (will fail honestly)</option>
                  <option value="disable_startup">disable_startup — not supported by agent 0.1 (will fail honestly)</option>
                </select></div>
              {form.action_type === 'block_destination' && <div className="grid grid-cols-2 gap-2">
                <div><label className="text-xs gp-muted font-semibold block mb-1">IP address</label><input className="gp-input mono" placeholder="203.0.113.9" value={form.ip} onChange={e => setForm({ ...form, ip: e.target.value })} /></div>
                <div><label className="text-xs gp-muted font-semibold block mb-1">…or domain</label><input className="gp-input" placeholder="example.com (agent 0.1 reports unsupported)" value={form.domain} onChange={e => setForm({ ...form, domain: e.target.value })} /></div>
              </div>}
              {form.action_type === 'block_app' && <div><label className="text-xs gp-muted font-semibold block mb-1">Process name</label><input className="gp-input mono" placeholder="suspicious.exe" value={form.process_name} onChange={e => setForm({ ...form, process_name: e.target.value })} /></div>}
              {(form.action_type === 'quarantine_file' || form.action_type === 'disable_startup') && <div><label className="text-xs gp-muted font-semibold block mb-1">Absolute file path</label><input className="gp-input mono" placeholder="C:/Users/alice/Downloads/suspicious.exe" value={form.path} onChange={e => setForm({ ...form, path: e.target.value })} /></div>}
              <div><label className="text-xs gp-muted font-semibold block mb-1">Reason (audited)</label><textarea className="gp-input min-h-16" required minLength={5} value={form.reason} onChange={e => setForm({ ...form, reason: e.target.value })} placeholder="What evidence supports this action?" /></div>
              <button className="gp-btn gp-btn-primary" disabled={busy || !form.device_id}>{busy ? 'Requesting…' : 'Request action'}</button>
            </form>
          )}
        </Card>
        <div className="min-w-0 xl:col-span-2">
          <Card title="Remote actions" subtitle="Requested → approved → reported by agent" actions={<button className="gp-btn text-xs" onClick={load}><RefreshCw size={14} /> Refresh</button>}>
            {actions.length === 0 ? <Empty text="No remote actions requested yet." /> : (
              <div className="space-y-2 max-h-[68vh] overflow-auto gp-scroll pr-1">
                {actions.map(a => {
                  const mine = a.requested_by === user.id;
                  const canDecide = canAdmin(user) && a.status === 'requested';
                  const pending = decision && decision.id === a.id ? decision : null;
                  return (
                    <div key={a.id} className="gp-card-2 p-3">
                      <div className="flex flex-wrap items-start justify-between gap-2">
                        <div><div className="font-semibold text-sm">{a.action_type} <span className="gp-muted font-normal">on {a.device_id}</span></div>
                          <div className="text-xs gp-muted mono mt-1">{a.id} · {JSON.stringify(a.parameters)}</div></div>
                        <Chip tone={statusTone(a.status)}>{a.status}</Chip>
                      </div>
                      <div className="text-xs mt-2">{a.reason}</div>
                      <div className="text-xs gp-muted mt-1.5">Requested {formatTime(a.requested_at)} · approval required from a different admin/owner{a.approved_at ? ` · decided ${formatTime(a.approved_at)}${a.decision_note ? ` (${a.decision_note})` : ''}` : ''}</div>
                      {a.executed_at && <div className="text-xs mt-1.5">Agent report {formatTime(a.executed_at)}: {a.result_message || '—'}</div>}
                      {canDecide && (
                        <div className="flex flex-wrap gap-2 mt-2.5 items-center">
                          {mine ? <span className="text-xs" style={{ color: 'var(--gp-warn)' }}>You requested this action. A different administrator or owner must approve it.</span> : pending ? (
                            <div className="space-y-1.5 flex-1">
                              <label className="text-xs gp-muted font-semibold block">{pending.kind === 'approve' ? 'Approval' : 'Rejection'} note (optional)</label>
                              <input className="gp-input" value={decisionNote} onChange={e => setDecisionNote(e.target.value)} placeholder="Why do you approve or reject this action?" />
                              <div className="flex flex-wrap gap-2">
                                <button className={pending.kind === 'approve' ? 'gp-btn gp-btn-primary text-xs' : 'gp-btn gp-btn-danger text-xs'} disabled={busy} onClick={() => decide(a.id, pending.kind)}>{pending.kind === 'approve' ? <><CheckCircle2 size={14} /> Confirm approval</> : <><XCircle size={14} /> Confirm rejection</>}</button>
                                <button className="gp-btn text-xs" disabled={busy} onClick={() => { setDecision(null); setDecisionNote(''); }}>Cancel</button>
                              </div>
                            </div>
                          ) : (
                            <><button className="gp-btn gp-btn-primary text-xs" disabled={busy} onClick={() => { setDecision({ id: a.id, kind: 'approve' }); setDecisionNote(''); }}><CheckCircle2 size={14} /> Approve</button>
                              <button className="gp-btn gp-btn-danger text-xs" disabled={busy} onClick={() => { setDecision({ id: a.id, kind: 'reject' }); setDecisionNote(''); }}><XCircle size={14} /> Reject</button></>
                          )}
                        </div>
                      )}
                    </div>
                  );
                })}
              </div>
            )}
          </Card>
        </div>
      </div>
    </div>
  );
}

// ------------------------------------------------------------------ enrollment

function Enrollment({ user }: { user: User }) {
  const [tokens, setTokens] = useState<any[]>([]);
  const [orgs, setOrgs] = useState<any[]>([]);
  const [form, setForm] = useState({ note: '', ttl_minutes: 15, org_id: user.org_id });
  const [created, setCreated] = useState<any>(null);
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);
  const [copied, setCopied] = useState(false);
  const load = useCallback(async () => {
    try { const r = await api(`/enrollment-tokens${isPlatform(user) ? `?org_id=${form.org_id}` : ''}`); setTokens(r.tokens ?? []); setError(''); } catch (e) { setError(errText(e)); }
  }, [form.org_id, user]);
  useEffect(() => { load(); }, [load]);
  useEffect(() => { if (isPlatform(user)) { api('/orgs').then(r => setOrgs(r.orgs ?? [])).catch(() => {}); } }, [user]);
  async function create(e: React.FormEvent) {
    e.preventDefault(); setBusy(true); setCopied(false);
    try {
      const body: any = { note: form.note, ttl_minutes: form.ttl_minutes };
      if (isPlatform(user)) body.org_id = form.org_id;
      const r = await api('/enrollment-tokens', { method: 'POST', body });
      setCreated(r); setError(''); await load();
    } catch (e) { setError(errText(e)); } finally { setBusy(false); }
  }
  return (
    <div className="space-y-4">
      <ErrorBanner message={error} />
      <div className="grid grid-cols-1 xl:grid-cols-2 gap-4">
        <Card title="Create an enrollment token" subtitle="Tokens are single-use, short-lived, stored only as a hash, and shown once.">
          {!canAdmin(user) ? <Empty text="Only administrators and owners can create enrollment tokens." /> : (
            <form onSubmit={create} className="space-y-3">
              {isPlatform(user) && <div><label className="text-xs gp-muted font-semibold block mb-1">Organization</label>
                <select className="gp-input" value={form.org_id} onChange={e => setForm({ ...form, org_id: e.target.value })}>{orgs.map(o => <option key={o.id} value={o.id}>{o.name} ({o.id})</option>)}</select></div>}
              <div><label className="text-xs gp-muted font-semibold block mb-1">Note (who or what is this for?)</label><input className="gp-input" maxLength={200} value={form.note} onChange={e => setForm({ ...form, note: e.target.value })} placeholder="Alice laptop — Finance" /></div>
              <div><label className="text-xs gp-muted font-semibold block mb-1">Valid for (minutes, 1–60)</label><input className="gp-input" type="number" min={1} max={60} value={form.ttl_minutes} onChange={e => setForm({ ...form, ttl_minutes: Number(e.target.value) })} /></div>
              <button className="gp-btn gp-btn-primary" disabled={busy}>{busy ? 'Creating…' : 'Create token'}</button>
            </form>
          )}
          {created && (
            <div className="gp-card-2 p-3 mt-4">
              <div className="text-xs font-semibold" style={{ color: 'var(--gp-accent)' }}>Token created. Copy it now — it cannot be shown again.</div>
              <div className="mono break-all mt-2 p-2 gp-card">{created.token}</div>
              <div className="flex items-center gap-2 mt-2">
                <button className="gp-btn text-xs" onClick={() => { navigator.clipboard?.writeText(created.token); setCopied(true); }}><Copy size={14} /> {copied ? 'Copied' : 'Copy token'}</button>
                <span className="text-xs gp-muted">Expires {formatTime(created.expires_at)} · single use</span>
              </div>
            </div>
          )}
        </Card>
        <Card title="Enroll an agent" subtitle="Run on the endpoint. The CA certificate file is in the server data directory: tls/ca-cert.pem">
          <pre className="mono text-xs gp-card-2 p-3 whitespace-pre-wrap break-all">{`FLEET_CA_CERT=/path/to/fleet-data/tls/ca-cert.pem \\
FLEET_ADMIN_URL=${window.location.origin && window.location.origin.startsWith('https:') ? window.location.origin : 'https://127.0.0.1:8443'} \\
FLEET_AGENT_URL=${window.location.origin && window.location.origin.startsWith('https:') ? window.location.origin.replace(/:\\d+$/, ':8444') : 'https://127.0.0.1:8444'} \\
FLEET_ENROLL_TOKEN=<token> \\
guardpilot-fleet-agent`}</pre>
          <p className="text-xs gp-muted mt-2">The agent generates its own key and CSR. The server signs a client certificate with CN = device id. The agent then talks to the mTLS listener on port 8444. For services or tests use FLEET_AGENT_DATA_DIR and FLEET_AGENT_ONCE=1.</p>
        </Card>
      </div>
      <Card title="Enrollment history" subtitle="Token values are never listed after creation">
        {tokens.length === 0 ? <Empty text="No enrollment tokens yet." /> : (
          <div className="overflow-auto gp-scroll -mx-4"><table className="gp-table">
            <thead><tr><th>Note</th><th>Created</th><th>Expires</th><th>Status</th><th>Device</th><th>Token id</th></tr></thead>
            <tbody>{tokens.map(t => {
              const used = !!t.used_at; const expired = !used && t.expires_at < Date.now();
              return <tr key={t.id}><td className="break-words">{t.note || '—'}</td><td className="text-xs gp-muted whitespace-nowrap">{formatTime(t.created_at)}</td><td className="text-xs gp-muted whitespace-nowrap">{formatTime(t.expires_at)}</td><td>{used ? <Chip tone="good">used</Chip> : expired ? <Chip tone="bad">expired</Chip> : <Chip tone="info">unused</Chip>}</td><td className="text-xs mono break-all">{t.used_by_device_id ?? '—'}</td><td className="text-xs mono gp-muted break-all">{t.id}</td></tr>;
            })}</tbody>
          </table></div>
        )}
      </Card>
    </div>
  );
}

// ------------------------------------------------------------------ audit

function Audit({ user }: { user: User }) {
  const [rows, setRows] = useState<any[]>([]);
  const [verification, setVerification] = useState<any>(null);
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(false);
  const load = useCallback(async () => {
    setLoading(true);
    try { const r = await api('/audit?verify=true&limit=500'); setRows(r.audit ?? []); setVerification(r.verification); setError(''); } catch (e) { setError(errText(e)); } finally { setLoading(false); }
  }, []);
  useEffect(() => { load(); }, [load]);
  return (
    <div className="space-y-4">
      <ErrorBanner message={error} />
      <Card title="Administrative audit log" subtitle="Hash-chained per organization. Each record commits to the previous record's hash." actions={<button className="gp-btn text-xs" onClick={load}><RefreshCw size={14} /> Refresh</button>}>
        {verification && (
          <div className="mb-3 text-sm flex items-center gap-2" style={{ color: verification.valid ? 'var(--gp-accent)' : 'var(--gp-danger)' }}>
            {verification.valid ? <CheckCircle2 size={16} /> : <XCircle size={16} />}
            {verification.valid ? `Chain verified for ${verification.orgs_checked} organization chain(s).` : `Chain verification failed: ${(verification.errors ?? []).join('; ')}`}
            {verification.note && <span className="gp-muted">{verification.note}</span>}
          </div>
        )}
        {!canAdmin(user) && <p className="text-xs gp-muted mb-2">Administrators and owners can read the audit log. Analysts cannot.</p>}
        {rows.length === 0 ? <Empty text={loading ? 'Loading audit log…' : 'No audit records.'} /> : (
          <div className="overflow-auto gp-scroll max-h-[68vh] -mx-4"><table className="gp-table">
            <thead><tr><th>#</th><th>Time</th><th>Actor</th><th>Action</th><th>Target</th><th>Outcome</th><th>Details</th><th>Org</th></tr></thead>
            <tbody>{rows.map(r => (
              <tr key={r.seq}><td className="text-xs gp-muted">{r.seq}</td><td className="text-xs gp-muted whitespace-nowrap">{formatTime(r.ts)}</td><td className="text-xs break-words">{r.actor}</td><td className="text-xs font-semibold">{r.action}</td><td className="text-xs mono break-all">{r.target}</td><td><Chip tone={statusTone(r.outcome)}>{r.outcome}</Chip></td><td className="text-xs gp-muted max-w-[18rem] break-words">{r.details}</td><td className="text-xs mono gp-muted break-all">{r.org_id}</td></tr>
            ))}</tbody>
          </table></div>
        )}
      </Card>
    </div>
  );
}

// ------------------------------------------------------------------ access

function Access({ user }: { user: User }) {
  const [users, setUsers] = useState<any[]>([]);
  const [orgs, setOrgs] = useState<any[]>([]);
  const [form, setForm] = useState({ email: '', password: '', role: 'viewer', org_id: user.org_id });
  const [orgName, setOrgName] = useState('');
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');
  const [busy, setBusy] = useState(false);
  const load = useCallback(async () => {
    try {
      const [u, o] = await Promise.all([api(`/users${isPlatform(user) ? `?org_id=${form.org_id}` : ''}`), isPlatform(user) ? api('/orgs') : Promise.resolve({ orgs: [] })]);
      setUsers(u.users ?? []); setOrgs(o.orgs ?? []); setError('');
    } catch (e) { setError(errText(e)); }
  }, [user, form.org_id]);
  useEffect(() => { load(); }, [load]);
  async function createUser(e: React.FormEvent) {
    e.preventDefault(); setBusy(true); setNotice('');
    try {
      const body: any = { email: form.email, password: form.password, role: form.role };
      if (isPlatform(user)) body.org_id = form.org_id;
      const r = await api('/users', { method: 'POST', body });
      setNotice(`Created ${r.email} with role ${r.role}.`);
      setForm({ ...form, email: '', password: '' }); await load();
    } catch (e) { setError(errText(e)); } finally { setBusy(false); }
  }
  async function createOrg(e: React.FormEvent) {
    e.preventDefault(); setBusy(true); setNotice('');
    try { const r = await api('/orgs', { method: 'POST', body: { name: orgName } }); setNotice(`Organization "${r.name}" created with id ${r.id}. Create an owner for it in the user form.`); setOrgName(''); await load(); } catch (e) { setError(errText(e)); } finally { setBusy(false); }
  }
  return (
    <div className="space-y-4">
      <ErrorBanner message={error} />
      {notice && <div className="gp-card-2 px-3 py-2 text-sm" style={{ color: 'var(--gp-accent)' }}>{notice}</div>}
      <div className="grid grid-cols-1 xl:grid-cols-2 gap-4">
        <Card title="Create user" subtitle={isPlatform(user) ? 'Platform administrators can create users in any organization.' : 'Administrators create users in their own organization.'}>
          {!canAdmin(user) ? <Empty text="Only administrators and owners can manage users." /> : (
            <form onSubmit={createUser} className="space-y-3">
              {isPlatform(user) && <div><label className="text-xs gp-muted font-semibold block mb-1">Organization</label>
                <select className="gp-input" value={form.org_id} onChange={e => setForm({ ...form, org_id: e.target.value })}>{orgs.map(o => <option key={o.id} value={o.id}>{o.name} ({o.id})</option>)}{!orgs.some(o => o.id === form.org_id) && <option value={form.org_id}>{form.org_id}</option>}</select></div>}
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <div><label className="text-xs gp-muted font-semibold block mb-1">Email</label><input className="gp-input" type="email" required value={form.email} onChange={e => setForm({ ...form, email: e.target.value })} /></div>
                <div><label className="text-xs gp-muted font-semibold block mb-1">Temporary password (min 8 characters)</label><input className="gp-input" type="password" required minLength={8} value={form.password} onChange={e => setForm({ ...form, password: e.target.value })} /></div>
              </div>
              <div><label className="text-xs gp-muted font-semibold block mb-1">Role</label>
                <select className="gp-input" value={form.role} onChange={e => setForm({ ...form, role: e.target.value })}>
                  <option value="viewer">viewer — read-only</option><option value="analyst">analyst — triage incidents, request actions</option><option value="admin">admin — manage devices, policies, users, approve actions</option>
                  {isPlatform(user) && <option value="owner">owner — organization administrator</option>}
                </select>
                <div className="text-xs gp-muted mt-1">Permissions are enforced by the server, not only hidden in this page.</div>
              </div>
              <button className="gp-btn gp-btn-primary" disabled={busy}>Create user</button>
            </form>
          )}
        </Card>
        <div className="space-y-4">
          {isPlatform(user) && (
            <Card title="Create organization" subtitle="Organizations are isolated: devices, events, policies, incidents and audit logs do not cross the boundary.">
              <form onSubmit={createOrg} className="flex gap-2"><input className="gp-input" required maxLength={120} placeholder="Organization name" value={orgName} onChange={e => setOrgName(e.target.value)} /><button className="gp-btn gp-btn-primary shrink-0" disabled={busy}><Plus size={14} /> Create</button></form>
              {orgs.length > 0 && <div className="mt-3 space-y-1.5 text-xs">{orgs.map(o => <div key={o.id} className="gp-card-2 p-2.5 flex justify-between"><span><b>{o.name}</b> <span className="mono gp-muted">{o.id}</span></span><span className="gp-muted">{o.devices} active device(s)</span></div>)}</div>}
            </Card>
          )}
          <Card title="Users" subtitle={isPlatform(user) ? `Showing users in ${form.org_id}` : 'Users in your organization'}>
            <div className="overflow-auto gp-scroll max-h-80 -mx-4"><table className="gp-table">
              <thead><tr><th>Email</th><th>Role</th><th>Flags</th><th>Org</th></tr></thead>
              <tbody>{users.map(u => <tr key={u.id}><td className="text-sm">{u.email}</td><td><Chip tone={u.role === 'owner' ? 'good' : u.role === 'admin' ? 'info' : 'neutral'}>{u.role}</Chip></td><td className="text-xs">{u.is_platform_admin ? 'platform admin' : ''}{u.disabled ? ' disabled' : ''}</td><td className="text-xs mono gp-muted">{u.org_id}</td></tr>)}</tbody>
            </table></div>
          </Card>
        </div>
      </div>
    </div>
  );
}

// ------------------------------------------------------------------ account (two-factor authentication)

function Account({ user, onUserChange }: { user: User; onUserChange: (u: User) => void }) {
  const [secret, setSecret] = useState('');
  const [otpauth, setOtpauth] = useState('');
  const [code, setCode] = useState('');
  const [password, setPassword] = useState('');
  const [disableCode, setDisableCode] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [message, setMessage] = useState('');
  const [copied, setCopied] = useState('');

  async function startSetup() {
    setBusy(true); setError(''); setMessage('');
    try {
      const r = await api('/me/mfa/setup', { method: 'POST', body: {} });
      setSecret(r.secret); setOtpauth(r.otpauth_url); setCode('');
    } catch (e) { setError(errText(e)); } finally { setBusy(false); }
  }
  async function enable(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true); setError(''); setMessage('');
    try {
      await api('/me/mfa/enable', { method: 'POST', body: { code: code.trim() } });
      onUserChange({ ...user, mfa_enabled: true });
      setSecret(''); setOtpauth(''); setCode('');
      setMessage('Two-factor authentication is enabled. You will be asked for a code at the next sign-in.');
    } catch (e) { setError(errText(e)); } finally { setBusy(false); }
  }
  async function disable(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true); setError(''); setMessage('');
    try {
      await api('/me/mfa/disable', { method: 'POST', body: { password, code: disableCode.trim() } });
      onUserChange({ ...user, mfa_enabled: false });
      setPassword(''); setDisableCode('');
      setMessage('Two-factor authentication is disabled.');
    } catch (e) { setError(errText(e)); } finally { setBusy(false); }
  }
  async function copy(text: string, what: string) {
    try { await navigator.clipboard?.writeText(text); setCopied(what); } catch { /* clipboard unavailable */ }
  }

  return (
    <div className="space-y-4 max-w-3xl">
      <Card title="Two-factor authentication" subtitle="Sign-in asks for a 6-digit code from an authenticator app after the password.">
        <div className="flex items-center gap-2 mb-3">
          <span className="text-sm">Status:</span>
          {user.mfa_enabled ? <Chip tone="good">enabled</Chip> : <Chip tone="neutral">disabled</Chip>}
        </div>
        {error && <div className="mb-3"><ErrorBanner message={error} /></div>}
        {message && <div className="gp-card-2 px-3 py-2 text-sm mb-3" style={{ color: 'var(--gp-accent)' }}>{message}</div>}

        {!user.mfa_enabled && !secret && (
          <>
            <p className="text-sm gp-muted mb-3">GuardPilot does not draw a QR code. Add the account in your authenticator app with the setup link or the secret below, then enter a code to finish.</p>
            <button className="gp-btn gp-btn-primary" disabled={busy} onClick={startSetup}>{busy ? 'Preparing…' : 'Start setup'}</button>
          </>
        )}

        {!user.mfa_enabled && secret && (
          <form onSubmit={enable} className="space-y-3">
            <div>
              <div className="text-xs gp-muted font-semibold mb-1">Setup link (otpauth)</div>
              <div className="mono break-all p-2 gp-card text-xs">{otpauth}</div>
              <button type="button" className="gp-btn text-xs mt-1" onClick={() => copy(otpauth, 'link')}><Copy size={14} /> {copied === 'link' ? 'Copied' : 'Copy link'}</button>
            </div>
            <div>
              <div className="text-xs gp-muted font-semibold mb-1">Secret key (base32)</div>
              <div className="mono break-all p-2 gp-card">{secret}</div>
              <button type="button" className="gp-btn text-xs mt-1" onClick={() => copy(secret, 'secret')}><Copy size={14} /> {copied === 'secret' ? 'Copied' : 'Copy secret'}</button>
            </div>
            <div>
              <label className="text-xs gp-muted font-semibold block mb-1" htmlFor="mfa-enable-code">Code from the authenticator app</label>
              <input id="mfa-enable-code" className="gp-input" inputMode="numeric" maxLength={6} value={code} onChange={e => setCode(e.target.value)} required />
            </div>
            <div className="flex gap-2">
              <button className="gp-btn gp-btn-primary" disabled={busy}>{busy ? 'Checking…' : 'Enable two-factor'}</button>
              <button type="button" className="gp-btn" disabled={busy} onClick={() => { setSecret(''); setOtpauth(''); setCode(''); setError(''); }}>Cancel</button>
            </div>
          </form>
        )}

        {user.mfa_enabled && (
          <form onSubmit={disable} className="space-y-3">
            <p className="text-sm gp-muted">To turn two-factor off, confirm your password and a current code.</p>
            <div>
              <label className="text-xs gp-muted font-semibold block mb-1" htmlFor="mfa-disable-password">Password</label>
              <input id="mfa-disable-password" className="gp-input" type="password" autoComplete="current-password" value={password} onChange={e => setPassword(e.target.value)} required />
            </div>
            <div>
              <label className="text-xs gp-muted font-semibold block mb-1" htmlFor="mfa-disable-code">Verification code</label>
              <input id="mfa-disable-code" className="gp-input" inputMode="numeric" maxLength={6} value={disableCode} onChange={e => setDisableCode(e.target.value)} required />
            </div>
            <button className="gp-btn" disabled={busy}>{busy ? 'Checking…' : 'Disable two-factor'}</button>
          </form>
        )}
        <p className="text-xs gp-muted mt-3">The code changes every 30 seconds. No recovery codes are generated yet; keep the secret in a safe place.</p>
      </Card>
    </div>
  );
}

// ------------------------------------------------------------------ shell

export default function App() {
  const [user, setUser] = useState<User | null>(null);
  const [booting, setBooting] = useState(true);
  const [page, setPage] = useState<Page>('overview');
  const [theme, setTheme] = useState<'dark' | 'light'>(() => { try { return localStorage.getItem('guardpilot_fleet_theme') === 'light' ? 'light' : 'dark'; } catch { return 'dark'; } });
  const [error, setError] = useState('');

  useEffect(() => { document.documentElement.dataset.theme = theme; try { localStorage.setItem('guardpilot_fleet_theme', theme); } catch { /* ignore */ } }, [theme]);

  const boot = useCallback(async () => {
    // Remove a token left by older builds that stored sessions in localStorage.
    try { localStorage.removeItem('guardpilot_fleet_token'); } catch { /* storage unavailable */ }
    // The session cookie is HttpOnly; ask the server whether it is still valid.
    try { const me = await api('/me'); setUser(me); } catch { setUser(null); } finally { setBooting(false); }
  }, []);
  useEffect(() => { boot(); }, [boot]);

  function login(u: User) { setUser(u); setPage('overview'); }
  const refreshUser = useCallback(() => { api('/me').then(setUser).catch(() => { /* keep the current view */ }); }, []);
  async function logout() { try { await api('/auth/logout', { method: 'POST' }); } catch { /* ignore */ } setUser(null); setError(''); }

  if (booting) return <div className="min-h-full flex items-center justify-center gp-muted text-sm">Loading GuardPilot Fleet…</div>;
  if (!user) return <Login onLogin={login} />;

  const current = NAV.find(n => n.id === page) ?? NAV[0];
  const nav = (
    <nav className="space-y-1">
      {NAV.map(n => (
        <button key={n.id} className={`nav-item ${page === n.id ? 'active' : ''}`} onClick={() => { setPage(n.id); setError(''); }}>
          <n.icon size={17} /><span className="flex-1">{n.label}</span>
        </button>
      ))}
    </nav>
  );

  return (
    <div className="min-h-full flex">
      <aside className="hidden lg:flex w-60 shrink-0 flex-col border-r p-4 sticky top-0 h-screen" style={{ borderColor: 'var(--gp-border)', background: 'var(--gp-surface)' }}>
        <div className="flex items-center gap-2.5 px-1 mb-1">
          <div className="w-9 h-9 rounded-lg flex items-center justify-center" style={{ background: 'var(--gp-accent-soft)', border: '1px solid color-mix(in srgb, var(--gp-accent) 40%, transparent)' }}><ShieldCheck size={20} style={{ color: 'var(--gp-accent)' }} /></div>
          <div><div className="font-bold tracking-wide text-sm">GUARDPILOT</div><div className="text-[11px] font-semibold tracking-widest" style={{ color: 'var(--gp-accent)' }}>FLEET</div></div>
        </div>
        <div className="gp-card-2 p-2.5 my-3 text-xs">
          <div className="flex items-center gap-1.5 font-semibold"><Lock size={12} /> {user.org_name || user.org_id}</div>
          <div className="gp-muted mt-1 truncate">{user.email}</div>
          <div className="mt-1.5 flex gap-1.5"><Chip tone={user.is_platform_admin ? 'good' : 'info'}>{user.is_platform_admin ? 'platform admin' : user.role}</Chip></div>
        </div>
        {nav}
        <div className="mt-auto pt-3 space-y-1.5">
          <button className="nav-item" onClick={() => setTheme(theme === 'dark' ? 'light' : 'dark')}>{theme === 'dark' ? <Sun size={16} /> : <Moon size={16} />}<span>{theme === 'dark' ? 'Light theme' : 'Dark theme'}</span></button>
          <button className="nav-item" onClick={logout}><LogOut size={16} /><span>Sign out</span></button>
          <div className="px-2 pt-2 text-[10px] gp-muted leading-relaxed">Self-hosted console · v0.1.0<br />One Core. Three Products.</div>
        </div>
      </aside>
      <div className="flex-1 min-w-0 flex flex-col">
        <header className="sticky top-0 z-10 flex items-center gap-3 px-4 lg:px-6 py-3 border-b" style={{ borderColor: 'var(--gp-border)', background: 'color-mix(in srgb, var(--gp-bg) 88%, transparent)', backdropFilter: 'blur(8px)' }}>
          <div className="lg:hidden flex items-center gap-2">
            <ShieldCheck size={20} style={{ color: 'var(--gp-accent)' }} />
            <select aria-label="Page" className="gp-input !w-auto !py-1.5 text-sm" value={page} onChange={e => setPage(e.target.value as Page)}>{NAV.map(n => <option key={n.id} value={n.id}>{n.label}</option>)}</select>
          </div>
          <div className="hidden lg:block">
            <h1 className="text-lg font-semibold leading-tight">{current.label}</h1>
            <p className="text-xs gp-muted">{current.hint}</p>
          </div>
          <div className="ml-auto flex items-center gap-2">
            <button className="gp-btn lg:hidden !p-2" aria-label="Toggle theme" onClick={() => setTheme(theme === 'dark' ? 'light' : 'dark')}>{theme === 'dark' ? <Sun size={16} /> : <Moon size={16} />}</button>
            <span className="hidden sm:inline-flex items-center gap-1.5 text-xs gp-muted"><Activity size={13} style={{ color: 'var(--gp-accent)' }} /> connected · {user.org_id}</span>
            <button className="gp-btn lg:hidden !p-2" aria-label="Sign out" onClick={logout}><LogOut size={16} /></button>
          </div>
        </header>
        <main className="flex-1 p-4 lg:p-6 min-w-0">
          <ErrorBanner message={error} />
          <div className={error ? 'mt-4' : ''}>
            {page === 'overview' && <Overview user={user} goto={setPage} />}
            {page === 'devices' && <Devices user={user} />}
            {page === 'incidents' && <Incidents user={user} />}
            {page === 'events' && <Events />}
            {page === 'policies' && <Policies user={user} onUsersChanged={() => {}} />}
            {page === 'response' && <ResponsePage user={user} />}
            {page === 'enrollment' && <Enrollment user={user} />}
            {page === 'audit' && <Audit user={user} />}
            {page === 'access' && <Access user={user} />}
            {page === 'account' && <Account user={user} onUserChange={u => { setUser(u); refreshUser(); }} />}
          </div>
        </main>
      </div>
    </div>
  );
}
