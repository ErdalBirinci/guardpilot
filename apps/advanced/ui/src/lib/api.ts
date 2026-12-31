// Single IPC bridge for GuardPilot Advanced. Commands are local Tauri IPC calls only.
// No network client exists in this application.
import { invoke } from '@tauri-apps/api/core';

let session = '';

export function setSession(value: string) { session = value; }
export function hasSession() { return !!session; }
export async function boot(): Promise<{ session: string; version: string; product: string; data_dir: string }> {
  const res = await invoke<any>('bootstrap');
  session = res.session;
  return res;
}
export async function call<T = any>(command: string, args: Record<string, unknown> = {}): Promise<T> {
  return invoke<T>(command, { session, ...args });
}
export function errText(e: unknown): string {
  if (typeof e === 'string') return e;
  if (e instanceof Error) return e.message;
  return JSON.stringify(e);
}
export function formatTime(ms?: number | null): string {
  if (!ms) return '—';
  const d = new Date(ms);
  return Number.isNaN(d.getTime()) ? '—' : d.toLocaleString();
}
export function timeShort(ms?: number | null): string {
  if (!ms) return '—';
  const d = new Date(ms);
  return d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' });
}
export function dayLabel(ms: number): string { return new Date(ms).toLocaleDateString([], { weekday: 'short', year: 'numeric', month: 'short', day: 'numeric' }); }
export function timeAgo(ms?: number | null): string {
  if (!ms) return 'never';
  const s = Math.max(0, Math.floor((Date.now() - ms) / 1000));
  if (s < 60) return `${s}s ago`;
  if (s < 3600) return `${Math.floor(s / 60)}m ago`;
  if (s < 86400) return `${Math.floor(s / 3600)}h ago`;
  return `${Math.floor(s / 86400)}d ago`;
}
export function shortHash(h?: string | null): string { return h ? `${h.slice(0, 12)}…` : '—'; }
