export function cx(...values: Array<string | false | null | undefined>): string {
  return values.filter(Boolean).join(" ");
}

export function formatTime(ts: number | null | undefined, withDate = false): string {
  if (!ts) return "—";
  const d = new Date(ts);
  if (Number.isNaN(d.getTime())) return "—";
  return d.toLocaleString(undefined, withDate
    ? { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" }
    : { hour: "2-digit", minute: "2-digit", second: "2-digit" });
}

export function formatDateTime(ts: number | null | undefined): string {
  if (!ts) return "—";
  return new Date(ts).toLocaleString(undefined, { year: "numeric", month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" });
}

export function relativeTime(ts: number | null | undefined): string {
  if (!ts) return "never";
  const diff = Math.max(0, Date.now() - ts);
  const sec = Math.floor(diff / 1000);
  if (sec < 10) return "just now";
  if (sec < 60) return `${sec}s ago`;
  const min = Math.floor(sec / 60);
  if (min < 60) return `${min}m ago`;
  const h = Math.floor(min / 60);
  if (h < 24) return `${h}h ago`;
  return `${Math.floor(h / 24)}d ago`;
}

export function shortHash(hash: string | null | undefined, len = 16): string {
  if (!hash) return "—";
  return hash.length > len ? `${hash.slice(0, len)}…` : hash;
}

export function formatBytes(bytes: number | null | undefined): string {
  if (bytes === null || bytes === undefined) return "Not available";
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}

export function titleCase(value: string): string {
  return value.replace(/(^|[\s_-])([a-z])/g, (_, a: string, b: string) => `${a}${b.toUpperCase()}`).replace(/_/g, " ");
}

export function classificationLabel(c: string): string {
  switch (c) {
    case "NORMAL": return "Normal";
    case "SUSPICIOUS": return "Suspicious";
    case "MALICIOUS": return "Malicious";
    default: return "Unknown";
  }
}

export function classificationClass(c: string): string {
  switch (c) {
    case "NORMAL": return "badge-green";
    case "SUSPICIOUS": return "badge-amber";
    case "MALICIOUS": return "badge-red";
    default: return "badge-grey";
  }
}

export function severityClass(s: string): string {
  switch (s) {
    case "critical":
    case "high": return "badge-red";
    case "medium": return "badge-amber";
    case "low": return "badge-blue";
    case "info": return "badge-grey";
    default: return "badge-grey";
  }
}

export function signatureLabel(s: string): string {
  switch (s) {
    case "valid": return "Valid signature";
    case "unsigned": return "Unsigned";
    case "invalid": return "Invalid signature";
    case "untrusted": return "Untrusted signer";
    case "unknown": return "Not checked";
    default: return titleCase(s);
  }
}

export function signatureClass(s: string): string {
  switch (s) {
    case "valid": return "badge-green";
    case "unsigned": return "badge-amber";
    case "invalid":
    case "untrusted": return "badge-red";
    default: return "badge-grey";
  }
}

export function directionLabel(d: string): string {
  switch (d) {
    case "outbound": return "Outgoing";
    case "inbound": return "Incoming";
    case "listening": return "Listening";
    default: return "Unknown";
  }
}

export function directionClass(d: string): string {
  switch (d) {
    case "outbound": return "badge-blue";
    case "inbound": return "badge-violet";
    case "listening": return "badge-grey";
    default: return "badge-grey";
  }
}

export function capabilityStateLabel(state: string): string {
  switch (state) {
    case "active": return "Active";
    case "partial": return "Partially supported";
    case "permission_required": return "Permission required";
    case "unavailable": return "Unavailable";
    default: return titleCase(state);
  }
}

export function capabilityClass(state: string): string {
  switch (state) {
    case "active": return "badge-green";
    case "partial":
    case "permission_required": return "badge-amber";
    default: return "badge-grey";
  }
}

export function scoreColor(score: number): string {
  if (score >= 85) return "var(--accent)";
  if (score >= 70) return "#7ed6a7";
  if (score >= 50) return "var(--amber)";
  return "var(--red)";
}

export function scoreClass(score: number): string {
  if (score >= 85) return "badge-green";
  if (score >= 70) return "badge-blue";
  if (score >= 50) return "badge-amber";
  return "badge-red";
}

export function destinationLabel(remoteIp: string | null, remoteDomain: string | null, remotePort: number | null): string {
  const host = remoteDomain || remoteIp || "Unknown destination";
  return remotePort ? `${host}:${remotePort}` : host;
}

export function statusLabel(status: string): string {
  return titleCase(status);
}

export function errorMessage(error: unknown): string {
  if (error instanceof Error) return error.message;
  if (typeof error === "string") return error;
  return "Something went wrong.";
}
