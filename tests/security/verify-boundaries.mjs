#!/usr/bin/env node
// Static security-boundary checks for GuardPilot.
// These checks are intentionally conservative and do not replace a full audit.
import { readFileSync, readdirSync, statSync, existsSync } from "node:fs";
import { join, extname } from "node:path";
import { fileURLToPath } from "node:url";

const root = fileURLToPath(new URL("../..", import.meta.url));
const failures = [];
const passes = [];

function check(name, condition, detail) {
  if (condition) passes.push(name);
  else failures.push(`${name}${detail ? ` — ${detail}` : ""}`);
}

function walk(dir, out = []) {
  if (!existsSync(dir)) return out;
  for (const name of readdirSync(dir)) {
    if (["node_modules", "target", "dist", ".git", "gen", "icons"].includes(name)) continue;
    const full = join(dir, name);
    const st = statSync(full);
    if (st.isDirectory()) walk(full, out);
    else out.push(full);
  }
  return out;
}

const read = (p) => readFileSync(join(root, p), "utf8");

// 1. Tauri configuration: strict CSP, no resources, per-user installer, limited capabilities.
const conf = JSON.parse(read("apps/home/desktop/src-tauri/tauri.conf.json"));
const csp = conf.app?.security?.csp ?? "";
check("CSP has default-src 'self'", /default-src 'self'/.test(csp));
check("CSP restricts scripts to self", /script-src 'self'(;|$)/.test(csp));
check("CSP blocks objects, frames and remote connections", /object-src 'none'/.test(csp) && /frame-src 'none'/.test(csp) && /connect-src ipc: http:\/\/ipc\.localhost(;|$)/.test(csp));
check("CSP has no wildcard or unsafe remote origin", !/\*/.test(csp) && !/unsafe-inline[^;]*script/.test(csp));
const cap = JSON.parse(read("apps/home/desktop/src-tauri/capabilities/default.json"));
const perms = cap.permissions ?? [];
check("Capability exposes only core:default", perms.length === 1 && perms[0] === "core:default", JSON.stringify(perms));
check("Capability lists only the local main window", JSON.stringify(cap.windows) === JSON.stringify(["main"]));
check("Capability has no shell/fs/http/dialog plugin permissions", !perms.some((p) => /shell|fs|http|dialog|process|updater/i.test(String(p))));

// 2. Rust production code contains no outbound network client.
// Fleet is the only product family allowed to use HTTP (its server and agent sync). These checks
// cover the shared local core crates, Home and Advanced, which must stay offline-only.
const offlineCrates = [
  "core", "database", "platform", "event-engine", "licensing-engine", "correlation-engine",
  "policy-engine", "audit-engine", "local-ai", "intelligence-engine", "response-engine",
];
const rustFiles = [
  ...walk(join(root, "apps", "home", "desktop", "src-tauri", "src")),
  ...walk(join(root, "apps", "advanced", "desktop", "src-tauri", "src")),
  ...offlineCrates.flatMap((c) => walk(join(root, "crates", c, "src"))),
].filter((f) => extname(f) === ".rs");
const rustNetPatterns = [
  /reqwest::/, /\bureq::/, /\bhyper::/, /\bisahc::/, /\battohttpc::/, /\bsurf::/,
  /TcpStream::connect/, /UdpSocket::bind/, /TcpListener::bind/,
  /curl\s+-/i, /\bwget\s+/i,
];
// Detection rules name these PowerShell commands as suspicious patterns; they are not executed there.
const psFetchPatterns = [/Invoke-WebRequest/i, /Invoke-RestMethod/i, /Net\.WebClient/i, /Start-BitsTransfer/i];
const rustHits = [];
for (const file of rustFiles) {
  const text = readFileSync(file, "utf8");
  const rel = file.replace(root, "");
  for (const pat of rustNetPatterns) if (pat.test(text)) rustHits.push(`${rel} matches ${pat}`);
  const isScriptHost = rel.includes("crates\\platform\\src\\windows.rs") || rel.includes("crates/platform/src/windows.rs") || rel.includes("src-tauri") || rel.includes("src-tauri\\src");
  if (isScriptHost) for (const pat of psFetchPatterns) if (pat.test(text)) rustHits.push(`${rel} matches ${pat}`);
}
check("Rust sources contain no HTTP client or network-fetch helper", rustHits.length === 0, rustHits.join("; "));

// 3. Cargo manifests contain no HTTP client crates.
const manifests = [
  "Cargo.toml", "crates/core/Cargo.toml", "crates/database/Cargo.toml", "crates/platform/Cargo.toml",
  ...offlineCrates.map((c) => `crates/${c}/Cargo.toml`),
  "apps/home/desktop/src-tauri/Cargo.toml", "apps/advanced/desktop/src-tauri/Cargo.toml",
].filter((m) => existsSync(join(root, m)));
const cargoHits = [];
for (const m of manifests) {
  // The workspace root lists Fleet crates as members only; the per-crate Fleet manifests are not checked here.
  const text = m === "Cargo.toml" ? read(m).split("[workspace.dependencies]")[0] : read(m);
  for (const crate of ["reqwest", "ureq", "hyper", "curl", "surf", "isahc", "attohttpc", "tauri-plugin-http", "tauri-plugin-shell", "tauri-plugin-fs"]) {
    if (new RegExp(`^\\s*${crate.replace("-", "\\-")}\\s*=`, "m").test(text)) cargoHits.push(`${m}: ${crate}`);
  }
}
// crates/core uses hyper? (no) — treat any hit as failure.
check("Cargo manifests declare no HTTP/remote-access crates", cargoHits.length === 0, cargoHits.join("; "));

// 4. Frontend sources do not use browser network APIs or remote origins.
const webFiles = [
  ...walk(join(root, "apps/home/ui/src")),
  ...walk(join(root, "apps/advanced/ui/src")),
].filter((f) => [".ts", ".tsx", ".css"].includes(extname(f)));
const webPatterns = [/\bfetch\s*\(/, /XMLHttpRequest/, /new\s+WebSocket/, /\baxios\b/, /EventSource\s*\(/, /navigator\.sendBeacon/, /https?:\/\/(?!127\.0\.0\.1|localhost|ipc\.localhost|asset\.localhost|www\.w3\.org|tauri\.localhost)/];
const webHits = [];
for (const file of webFiles) {
  const text = readFileSync(file, "utf8");
  for (const pat of webPatterns) if (pat.test(text)) webHits.push(`${file.replace(root, "")} matches ${pat}`);
}
check("Home and Advanced frontends make no direct network calls or remote-origin references", webHits.length === 0, webHits.join("; "));
// The Fleet console talks only to its own server with relative /api paths (same origin, no remote host).
// It must use the single guarded API helper and never reference an absolute external origin.
const consoleFiles = walk(join(root, "apps/fleet-console/ui/src")).filter((f) => [".ts", ".tsx"].includes(extname(f)));
const consoleHits = [];
for (const file of consoleFiles) {
  const text = readFileSync(file, "utf8");
  const rel = file.replace(root, "");
  if (/https?:\/\//.test(text) && !/www\.w3\.org|127\.0\.0\.1/.test(text)) consoleHits.push(`${rel} has a remote URL literal`);
  if (/XMLHttpRequest|WebSocket|EventSource|sendBeacon/.test(text)) consoleHits.push(`${rel} uses a disallowed browser API`);
  if (/\bfetch\s*\(/.test(text) && !rel.replace(/\\/g, "/").endsWith("lib/api.ts")) consoleHits.push(`${rel} calls fetch outside lib/api.ts`);
}
if (consoleFiles.length) check("Fleet console calls only same-origin /api via one helper and has no remote origins", consoleHits.length === 0, consoleHits.join("; "));

// 5. No private signing keys committed in the workspace.
const keyPatterns = [/BEGIN PRIVATE KEY/, /BEGIN RSA PRIVATE KEY/, /BEGIN EC PRIVATE KEY/, /BEGIN OPENSSH PRIVATE KEY/];
const keyFiles = walk(root).filter((f) => !f.includes("node_modules") && ![".png", ".ico", ".icns", ".db", ".exe"].includes(extname(f)) && !f.endsWith(".lock") && !f.endsWith("package-lock.json") && !f.endsWith("Cargo.lock"));
const keyHits = [];
for (const file of keyFiles) {
  let text;
  try { text = readFileSync(file, "utf8"); } catch { continue; }
  if (file.endsWith("verify-boundaries.mjs")) continue;
  for (const pat of keyPatterns) if (pat.test(text)) keyHits.push(file.replace(root, ""));
}
check("No private key material is present in the project", keyHits.length === 0, keyHits.join("; "));

// 6. Every non-bootstrap IPC command requires the session token (static presence check).
const commands = read("apps/home/desktop/src-tauri/src/commands.rs");
const commandBlocks = commands.split(/#\[tauri::command\]/).slice(1);
const missingAuth = [];
for (const block of commandBlocks) {
  const nameMatch = block.match(/pub\s+async\s+fn\s+(\w+)|pub\s+fn\s+(\w+)/);
  const name = nameMatch ? (nameMatch[1] || nameMatch[2]) : "unknown";
  if (name === "bootstrap") continue;
  if (!/auth\(&state,\s*&session\)\?/.test(block)) missingAuth.push(name);
}
check("All non-bootstrap Tauri commands call auth(&state, &session)?", missingAuth.length === 0, missingAuth.join(", "));

for (const p of passes) console.log(`PASS  ${p}`);
for (const f of failures) console.error(`FAIL  ${f}`);
console.log(`\n${passes.length} passed, ${failures.length} failed`);
process.exit(failures.length ? 1 : 0);
