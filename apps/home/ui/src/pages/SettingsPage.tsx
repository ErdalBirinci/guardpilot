import { useEffect, useRef, useState } from "react";
import {
  AlertTriangle, Bell, Bot, CheckCircle2, Database, FolderOpen, Globe, HardDrive, KeyRound, Lock, Moon, RefreshCw, Save, ShieldCheck, Sun, Trash2, Upload, Wrench,
} from "lucide-react";
import { call, errorText, onAppEvent } from "../lib/api";
import { capabilityClass, capabilityStateLabel, cx, formatDateTime, formatTime, relativeTime, shortHash, titleCase } from "../lib/format";
import { usePoll } from "../hooks/useApi";
import type { PageProps } from "../nav";
import type { AiSettingsInput, AiSettingsView, DashboardData, FeedInfo, ImportResult, LicenseInfo, MaintenanceResult, SelfProtectionStatus, SensorHealth, SettingsData } from "../types";
import { Badge, ErrorBanner, InfoTip, Spinner, useToast } from "../components/ui";

interface SettingsPageProps extends PageProps {
  settings: SettingsData;
  onSaveSettings: (patch: Partial<SettingsData>) => Promise<void>;
}

const PROFILES = [
  { id: "low", label: "Low", detail: "Polls network and processes about every 6 seconds. Lowest overhead; short-lived activity is more likely to be missed." },
  { id: "balanced", label: "Balanced", detail: "Polls about every 3 seconds. The recommended default for everyday use." },
  { id: "intensive", label: "Intensive", detail: "Polls about every 1.5 seconds. Higher detail for troubleshooting, with more CPU use and more events." },
];

const MODES = [
  { id: "simple", label: "Simple", detail: "Plain language and only what you need to act." },
  { id: "advanced", label: "Advanced", detail: "Adds addresses, paths, ports, rules and evidence." },
  { id: "expert", label: "Expert", detail: "Adds raw records, hashes and scoring detail." },
];

function sensorTone(state: string): "green" | "amber" | "red" | "grey" {
  return state === "active" ? "green" : state === "inactive" || state === "failed" ? "amber" : "grey";
}

function feedKindLabel(kind: string): string {
  return kind === "threat-intel" ? "Threat intelligence" : kind === "vulnerability" ? "Vulnerability advisories" : titleCase(kind);
}

export default function SettingsPage({ mode, bootstrap, settings, onSaveSettings }: SettingsPageProps) {
  const toast = useToast();
  const [retention, setRetention] = useState(String(settings.retentionDays));
  const [keyInput, setKeyInput] = useState(settings.intelPublicKey);
  const [savingKey, setSavingKey] = useState(false);
  const [feedKind, setFeedKind] = useState("threat-intel");
  const [feedText, setFeedText] = useState("");
  const [feedFileName, setFeedFileName] = useState<string | null>(null);
  const [importing, setImporting] = useState(false);
  const [importError, setImportError] = useState<string | null>(null);
  const [importResult, setImportResult] = useState<ImportResult | null>(null);
  const [maintBusy, setMaintBusy] = useState<string | null>(null);
  const [maintResult, setMaintResult] = useState<{ ok: boolean; message: string } | null>(null);
  const [clearText, setClearText] = useState("");
  const [licenseText, setLicenseText] = useState("");
  const [licenseBusy, setLicenseBusy] = useState(false);
  const [licenseError, setLicenseError] = useState<string | null>(null);
  const [aiView, setAiView] = useState<AiSettingsView | null>(null);
  const [aiDraft, setAiDraft] = useState<AiSettingsInput | null>(null);
  const [aiBusy, setAiBusy] = useState(false);
  const [aiError, setAiError] = useState<string | null>(null);
  const fileRef = useRef<HTMLInputElement>(null);

  const license = usePoll(() => call<LicenseInfo>("get_license"), [], 15000);
  const feeds = usePoll(() => call<FeedInfo[]>("list_feeds"), [], 15000);
  const self = usePoll(() => call<SelfProtectionStatus | null>("get_self_protection"), [], 10000);
  const dashboard = usePoll(() => call<DashboardData>("get_dashboard"), [], 10000);

  useEffect(() => { setRetention(String(settings.retentionDays)); }, [settings.retentionDays]);
  useEffect(() => { setKeyInput(settings.intelPublicKey); }, [settings.intelPublicKey]);

  const applyAiView = (v: AiSettingsView) => {
    setAiView(v);
    setAiDraft({ mode: v.mode, runtime: v.runtime, model: v.model, runtimePath: v.runtimePath, maxContextChars: v.maxContextChars, timeoutSeconds: v.timeoutSeconds });
  };
  const loadAi = async () => {
    try {
      setAiError(null);
      applyAiView(await call<AiSettingsView>("get_ai_settings"));
    } catch (e) {
      setAiError(errorText(e));
    }
  };
  useEffect(() => { void loadAi(); }, []);

  const patchAi = (p: Partial<AiSettingsInput>) => setAiDraft((d) => (d ? { ...d, ...p } : d));
  const saveAi = async () => {
    if (!aiDraft) return;
    setAiError(null);
    setAiBusy(true);
    try {
      const v = await call<AiSettingsView>("set_ai_settings", { settings: aiDraft });
      applyAiView(v);
      toast.push(v.mode === "local-llm" && v.localModelReady ? "Local AI settings saved. The assistant will use the configured local model." : "Local AI settings saved.", "success");
    } catch (e) {
      setAiError(errorText(e));
    } finally {
      setAiBusy(false);
    }
  };

  useEffect(() => {
    const unlisteners: Array<() => void> = [];
    let alive = true;
    void (async () => {
      for (const name of ["gp://intel", "gp://ready", "gp://action"]) {
        const un = await onAppEvent(name, () => { feeds.refresh(); self.refresh(); dashboard.refresh(); });
        if (alive) unlisteners.push(un); else un();
      }
    })();
    return () => { alive = false; unlisteners.forEach((un) => un()); };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const ent = license.data?.entitlements;
  const retentionMax = ent?.max_retention_days ?? 3650;

  const saveRetention = async () => {
    const n = Number(retention);
    if (!Number.isInteger(n) || n < 1 || n > retentionMax) {
      toast.push(`Retention must be a whole number of days between 1 and ${retentionMax} on your current plan.`, "error");
      return;
    }
    await onSaveSettings({ retentionDays: n });
  };

  const installLicense = async () => {
    setLicenseError(null);
    if (!licenseText.trim()) { setLicenseError("Paste the contents of your GuardPilot license file first."); return; }
    setLicenseBusy(true);
    try {
      const res = await call<LicenseInfo>("install_license", { licenseText });
      setLicenseText("");
      toast.push(`GuardPilot Home ${res.status.edition} edition activated offline.`, "success");
      license.refresh();
    } catch (e) {
      setLicenseError(errorText(e));
    } finally { setLicenseBusy(false); }
  };

  const removeLicense = async () => {
    setLicenseError(null);
    setLicenseBusy(true);
    try {
      await call<LicenseInfo>("remove_license");
      toast.push("License removed. The free plan is active.", "success");
      license.refresh();
    } catch (e) {
      setLicenseError(errorText(e));
    } finally { setLicenseBusy(false); }
  };

  const saveKey = async () => {
    setSavingKey(true);
    try {
      await onSaveSettings({ intelPublicKey: keyInput.trim() });
    } finally { setSavingKey(false); }
  };

  const pickFile = (file: File | null) => {
    if (!file) return;
    setImportError(null);
    setFeedFileName(file.name);
    if (file.size > 25 * 1024 * 1024) {
      setImportError("That file is larger than the 25 MB import limit. Choose a smaller signed feed package.");
      setFeedText("");
      return;
    }
    const reader = new FileReader();
    reader.onload = () => setFeedText(String(reader.result ?? ""));
    reader.onerror = () => setImportError("The file could not be read. Choose it again or paste its contents.");
    reader.readAsText(file);
  };

  const importFeed = async () => {
    setImportError(null);
    setImportResult(null);
    if (!feedText.trim()) { setImportError("Choose a signed feed file or paste its JSON contents first."); return; }
    setImporting(true);
    try {
      const res = await call<ImportResult>("import_feed", { kind: feedKind, raw_json: feedText });
      setImportResult(res);
      setFeedText("");
      setFeedFileName(null);
      if (fileRef.current) fileRef.current.value = "";
      toast.push(res.message, "success");
      feeds.refresh();
    } catch (e) {
      setImportError(errorText(e));
    } finally { setImporting(false); }
  };

  const runMaint = async (which: "integrity" | "retention" | "clear") => {
    setMaintBusy(which);
    setMaintResult(null);
    try {
      let res: MaintenanceResult;
      if (which === "integrity") res = await call<MaintenanceResult>("check_integrity");
      else if (which === "retention") res = await call<MaintenanceResult>("run_retention");
      else res = await call<MaintenanceResult>("clear_history", { confirmation: clearText });
      setMaintResult({ ok: res.success, message: res.message });
      if (which === "clear" && res.success) setClearText("");
      toast.push(res.success ? "Maintenance task completed." : "The check reported a problem.", res.success ? "success" : "error");
    } catch (e) {
      setMaintResult({ ok: false, message: errorText(e) });
    } finally { setMaintBusy(null); }
  };

  const sensors: SensorHealth[] = dashboard.data?.sensors ?? [];
  const selfData = self.data ?? null;
  const advanced = mode !== "simple";

  return (
    <>
      <div className="between">
        <div>
          <h2 style={{ margin: 0, fontSize: 19, letterSpacing: "-0.02em" }}>Settings, platform limits and self-protection</h2>
          <p className="small muted" style={{ margin: "4px 0 0", maxWidth: 840 }}>Everything here is stored on this computer. Changing the interface mode or theme never changes your security data, and GuardPilot never sends your data anywhere.</p>
        </div>
        <button className="btn btn-sm" onClick={() => { feeds.refresh(); self.refresh(); dashboard.refresh(); }}><RefreshCw size={13} className={feeds.loading ? "spin" : ""} /> Refresh status</button>
      </div>

      <div className="grid-2">
        <div className="card card-pad">
          <div className="card-head"><div><h3 className="card-title">Appearance and interface</h3><p className="card-sub">Applied immediately and saved locally.</p></div></div>
          <div className="toggle-row">
            <div><div className="strong small">Theme</div><div className="hint">Dark is the default. Light mode is available for bright rooms.</div></div>
            <div className="seg" role="group" aria-label="Theme">
              <button className={cx("seg-btn", settings.theme === "dark" && "active")} onClick={() => { if (settings.theme !== "dark") void onSaveSettings({ theme: "dark" }); }}><Moon size={13} /> Dark</button>
              <button className={cx("seg-btn", settings.theme === "light" && "active")} onClick={() => { if (settings.theme !== "light") void onSaveSettings({ theme: "light" }); }}><Sun size={13} /> Light</button>
            </div>
          </div>
          <div className="toggle-row" style={{ flexDirection: "column", alignItems: "stretch" }}>
            <div><div className="strong small">Detail level</div><div className="hint">Changes how much technical detail is shown, never what is monitored. You can also switch this from the top bar on any page.</div></div>
            <div className="grid-3" style={{ gap: 8, marginTop: 10 }}>
              {MODES.map((m) => (
                <button key={m.id} className="panel" style={{ textAlign: "left", borderColor: settings.uiMode === m.id ? "var(--accent)" : undefined, background: settings.uiMode === m.id ? "var(--accent-soft)" : undefined }} onClick={() => { if (settings.uiMode !== m.id) void onSaveSettings({ uiMode: m.id }); }} aria-pressed={settings.uiMode === m.id}>
                  <div className="row" style={{ justifyContent: "space-between" }}><span className="strong small">{m.label}</span>{settings.uiMode === m.id && <CheckCircle2 size={14} style={{ color: "var(--accent)" }} />}</div>
                  <div className="tiny muted" style={{ marginTop: 4, lineHeight: 1.45 }}>{m.detail}</div>
                </button>
              ))}
            </div>
          </div>
        </div>

        <div className="card card-pad">
          <div className="card-head"><div><h3 className="card-title">Monitoring and data retention</h3><p className="card-sub">Balance detail against CPU and disk use.</p></div></div>
          <div className="label" style={{ marginBottom: 6 }}>Monitoring intensity</div>
          <div className="stack-sm">
            {PROFILES.map((p) => (
              <button key={p.id} className="panel" style={{ textAlign: "left", borderColor: settings.monitoringProfile === p.id ? "var(--accent)" : undefined, background: settings.monitoringProfile === p.id ? "var(--accent-soft)" : undefined }} onClick={() => { if (settings.monitoringProfile !== p.id) void onSaveSettings({ monitoringProfile: p.id }); }} aria-pressed={settings.monitoringProfile === p.id}>
                <div className="row" style={{ justifyContent: "space-between" }}><span className="strong small">{p.label}</span>{settings.monitoringProfile === p.id && <Badge tone="green">In use</Badge>}</div>
                <div className="tiny muted" style={{ marginTop: 4, lineHeight: 1.5 }}>{p.detail}</div>
              </button>
            ))}
          </div>
          <hr className="divider" />
          <div className="between" style={{ alignItems: "flex-end" }}>
            <div className="field" style={{ width: 190 }}>
              <label className="label" htmlFor="retention-days">Keep history for (days)</label>
              <input id="retention-days" className="input" type="number" min={1} max={retentionMax} value={retention} onChange={(e) => setRetention(e.target.value)} />
            </div>
            <button className="btn btn-primary" onClick={() => void saveRetention()} disabled={Number(retention) === settings.retentionDays}><Save size={14} /> Save retention</button>
          </div>
          <div className="hint" style={{ marginTop: 7 }}>Automatic cleanup runs about once an hour and on startup. Records older than this limit are removed, except open alerts, recent actions and recent audit entries. Reports on disk are not removed. Your current plan keeps history for up to {retentionMax} day{retentionMax === 1 ? "" : "s"}.</div>
        </div>
      </div>

      <div className="card card-pad">
        <div className="card-head">
          <div><h3 className="card-title">Security assistant and local AI</h3><p className="card-sub">The assistant works fully offline. Deterministic mode uses the built-in engine. Local model mode runs a language model already installed on this computer (Ollama CLI or a local llama.cpp runtime). GuardPilot never downloads models and never contacts an external AI service.</p></div>
          <Bot size={17} className="muted" />
        </div>
        {!aiDraft || !aiView ? (
          <div className="stack-sm">
            {aiError ? <ErrorBanner message={aiError} /> : <div className="row muted small"><Spinner size={14} /> Reading local AI settings…</div>}
          </div>
        ) : (
          <div className="grid-2">
            <div className="stack">
              <div>
                <div className="label" style={{ marginBottom: 6 }}>Assistant mode</div>
                <div className="seg" role="group" aria-label="Assistant mode">
                  <button className={cx("seg-btn", aiDraft.mode === "deterministic" && "active")} onClick={() => patchAi({ mode: "deterministic" })}>Deterministic</button>
                  <button className={cx("seg-btn", aiDraft.mode === "local-llm" && "active")} disabled={!aiView.localAiEntitled} title={aiView.localAiEntitled ? undefined : "Needs a valid Premium license"} onClick={() => patchAi({ mode: "local-llm" })}>Local model</button>
                </div>
                <div className="hint" style={{ marginTop: 7 }}>{aiDraft.mode === "local-llm" ? "The local model rewrites the answer prose from the same GuardPilot evidence. Facts, evidence, classifications and scores still come from the deterministic engine. If the model is missing, slow or fails, the deterministic answer is used with a visible warning." : "Recommended default. The same data and question always give the same answer. No model is needed."}</div>
                {!aiView.localAiEntitled && <div className="hint" style={{ marginTop: 4 }}>Local model mode is a Premium entitlement. Install a valid Premium license to enable it. <InfoTip>Deterministic answers keep working on every plan.</InfoTip></div>}
              </div>
              <div className="row" style={{ alignItems: "flex-end", flexWrap: "wrap", gap: 10 }}>
                <div className="field" style={{ width: 170 }}>
                  <label className="label" htmlFor="ai-runtime">Local runtime</label>
                  <select id="ai-runtime" className="input" value={aiDraft.runtime} onChange={(e) => patchAi({ runtime: e.target.value })}>
                    <option value="ollama">Ollama CLI</option>
                    <option value="llama.cpp">llama.cpp compatible</option>
                  </select>
                </div>
                <div className="field" style={{ width: 220 }}>
                  <label className="label" htmlFor="ai-model">Model name or .gguf path</label>
                  <input id="ai-model" className="input mono" placeholder={aiDraft.runtime === "ollama" ? "for example llama3.2:3b" : "C:\\models\\model.gguf"} value={aiDraft.model} onChange={(e) => patchAi({ model: e.target.value })} spellCheck={false} />
                </div>
              </div>
              {aiDraft.runtime === "llama.cpp" && (
                <div className="field">
                  <label className="label" htmlFor="ai-runtime-path">llama.cpp runtime executable path</label>
                  <input id="ai-runtime-path" className="input mono" placeholder="C:\\tools\\llama-cli.exe" value={aiDraft.runtimePath ?? ""} onChange={(e) => patchAi({ runtimePath: e.target.value })} spellCheck={false} />
                </div>
              )}
              <div className="row" style={{ alignItems: "flex-end", gap: 10, flexWrap: "wrap" }}>
                <div className="field" style={{ width: 150 }}>
                  <label className="label" htmlFor="ai-context">Max evidence characters</label>
                  <input id="ai-context" className="input" type="number" min={1000} max={200000} step={1000} value={aiDraft.maxContextChars} onChange={(e) => patchAi({ maxContextChars: Number(e.target.value) })} />
                </div>
                <div className="field" style={{ width: 140 }}>
                  <label className="label" htmlFor="ai-timeout">Timeout (seconds)</label>
                  <input id="ai-timeout" className="input" type="number" min={5} max={600} value={aiDraft.timeoutSeconds} onChange={(e) => patchAi({ timeoutSeconds: Number(e.target.value) })} />
                </div>
                <button className="btn btn-primary" onClick={() => void saveAi()} disabled={aiBusy}>{aiBusy ? <Spinner size={14} /> : <Save size={14} />} Save AI settings</button>
              </div>
              {aiError && <ErrorBanner message={aiError} />}
            </div>
            <div className="stack">
              <div className="panel">
                <div className="between" style={{ gap: 8 }}>
                  <span className="strong small">Local runtime status</span>
                  <Badge tone={aiView.localModelReady ? "green" : aiView.runtimeFound ? "amber" : "grey"}>{aiView.localModelReady ? "Local model ready" : aiView.runtimeFound ? "Runtime found" : "Not found"}</Badge>
                </div>
                <div className="tiny muted" style={{ marginTop: 5, lineHeight: 1.55 }}>{aiView.runtimeNote}</div>
                {aiDraft.model.trim() !== "" && aiDraft.mode === "local-llm" && !aiView.localModelReady && <div className="hint" style={{ marginTop: 5 }}>The configured local model is not ready. Answers use the deterministic engine with a warning until it is.</div>}
                {aiView.mode === "local-llm" && <div className="hint" style={{ marginTop: 5 }}>Saved mode: local model. If the runtime is missing at question time, the deterministic answer is returned with a warning.</div>}
              </div>
              <div className="panel">
                <div className="strong small" style={{ marginBottom: 5 }}>Setting up a local model (optional)</div>
                <ul className="small muted" style={{ margin: 0, paddingLeft: 18, lineHeight: 1.6 }}>{aiView.guidance.map((g, i) => <li key={i}>{g}</li>)}</ul>
              </div>
            </div>
          </div>
        )}
      </div>

      <div className="card card-pad">
        <div className="card-head">
          <div><h3 className="card-title">Intelligence feeds and trust key</h3><p className="card-sub">Feeds must be signed with Ed25519 and match your trusted public key. Importing works entirely offline from a file.</p></div>
          <KeyRound size={17} className="muted" />
        </div>
        <div className="grid-2">
          <div className="stack">
            <div className="row">
              <span className="label">Feed type</span>
              <div className="seg" role="group" aria-label="Feed type">
                <button className={cx("seg-btn", feedKind === "threat-intel" && "active")} onClick={() => setFeedKind("threat-intel")}>Threat intelligence</button>
                <button className={cx("seg-btn", feedKind === "vulnerability" && "active")} onClick={() => setFeedKind("vulnerability")}>Vulnerability advisories</button>
              </div>
            </div>
            <div className="row">
              <input ref={fileRef} type="file" accept=".json,application/json" style={{ display: "none" }} onChange={(e) => pickFile(e.target.files?.[0] ?? null)} />
              <button className="btn" onClick={() => { setImportError(null); fileRef.current?.click(); }}><FolderOpen size={14} /> Choose signed feed file…</button>
              <span className="tiny muted">{feedFileName ? `Selected: ${feedFileName}` : "No file selected. You can paste JSON below instead."}</span>
            </div>
            <div className="field">
              <label className="label" htmlFor="feed-json">Signed feed package (JSON, max 25 MB)</label>
              <textarea id="feed-json" className="textarea mono" style={{ minHeight: 110, fontSize: 11.5 }} placeholder={'{\n  "format": "guardpilot-feed-v1",\n  "kind": "threat-intel",\n  "version": "1",\n  "generatedAt": "…",\n  "source": "…",\n  "payload": { … },\n  "signature": "…"\n}'} value={feedText} onChange={(e) => { setFeedText(e.target.value); setFeedFileName(null); }} spellCheck={false} />
            </div>
            {importError && <ErrorBanner message={importError} />}
            {importResult && <div className="banner banner-success" role="status"><CheckCircle2 size={16} /><div><strong>Feed accepted:</strong> {importResult.kind === "threat-intel" ? "Threat intelligence" : "Vulnerability advisories"} version {importResult.version} · {importResult.itemCount} item{importResult.itemCount === 1 ? "" : "s"}{importResult.kind === "vulnerability" ? ` · ${importResult.matchedFindings} finding(s) matched installed software` : ""} · signer {importResult.signerFingerprint}.<div style={{ marginTop: 4 }}>{importResult.message}</div></div></div>}
            <div className="row">
              <button className="btn btn-primary" onClick={() => void importFeed()} disabled={importing || !feedText.trim()}>{importing ? <Spinner size={14} /> : <Upload size={14} />} {importing ? "Verifying signature…" : "Verify and import feed"}</button>
              <span className="hint">Nothing is imported if the signature, format or expiry check fails.</span>
            </div>
            <div className="hint">Importing a feed replaces the active set for that type. Earlier feed versions are not kept for one-click rollback in this build: to return to a previously trusted package, keep its signed file and import it again.</div>
          </div>

          <div className="stack">
            <div>
              <div className="between" style={{ marginBottom: 8 }}>
                <div className="label">Feeds on this device</div>
                {feeds.loading && <Spinner size={13} />}
              </div>
              {!feeds.data ? <div className="small muted">Loading feed records…</div> : feeds.data.length === 0 ? <div className="panel small muted">No feeds imported yet.</div> : (
                <div className="stack-sm">
                  {feeds.data.map((f) => (
                    <div className="panel" key={f.kind}>
                      <div className="between" style={{ gap: 8 }}>
                        <span className="strong small">{feedKindLabel(f.kind)} · {f.version}</span>
                        <div className="row" style={{ gap: 5 }}>{f.itemCount === 0 ? <Badge tone="amber">Empty — no coverage</Badge> : f.stale ? <Badge tone="amber">Stale</Badge> : <Badge tone="green">Fresh</Badge>}</div>
                      </div>
                      <div className="tiny muted" style={{ marginTop: 5, lineHeight: 1.55 }}>
                        {f.itemCount} item{f.itemCount === 1 ? "" : "s"} · generated {formatDateTime(f.generatedAt)} · imported {relativeTime(f.importedAt)}<br />
                        signer {f.signerFingerprint} · source {f.source}
                      </div>
                      {mode === "expert" && <div className="hint mono break" style={{ marginTop: 4 }}>sha256 {f.sha256}</div>}
                    </div>
                  ))}
                </div>
              )}
            </div>
            <div className="panel">
              <div className="row" style={{ marginBottom: 6 }}><Lock size={14} className="muted" /><span className="strong small">Trusted feed signing key</span></div>
              <div className="field">
                <label className="label" htmlFor="pubkey">Public key (hex, 32 bytes). Leave empty to use the built-in GuardPilot key.</label>
                <textarea id="pubkey" className="textarea mono" style={{ minHeight: 66, fontSize: 11 }} placeholder="Built-in key in use" value={keyInput} onChange={(e) => setKeyInput(e.target.value)} spellCheck={false} />
              </div>
              <div className="row" style={{ marginTop: 8 }}>
                <button className="btn btn-primary btn-sm" onClick={() => void saveKey()} disabled={savingKey || keyInput.trim() === settings.intelPublicKey}>{savingKey ? <Spinner size={12} /> : <Save size={13} />} Save key</button>
                {settings.intelPublicKey && <button className="btn btn-sm" onClick={() => { setKeyInput(""); void onSaveSettings({ intelPublicKey: "" }); }}>Use built-in key</button>}
              </div>
              <div className="hint" style={{ marginTop: 8 }}>Active fingerprint: <span className="mono break">{settings.intelPublicKeyFingerprint}</span></div>
              <div className="hint" style={{ marginTop: 4 }}>Feeds signed by any other key are rejected. The built-in key only accepts packages signed by the matching GuardPilot feed key.</div>
            </div>
          </div>
        </div>
      </div>

      <div className="card card-pad">
        <div className="card-head">
          <div><h3 className="card-title">License and plan</h3><p className="card-sub">Licenses are verified offline on this computer. No account, server call or internet connection is used. Detection, live monitoring, critical alerts and protection actions are always on in every plan.</p></div>
          <KeyRound size={17} className="muted" />
        </div>
        {!license.data ? (
          <div className="row muted small"><Spinner size={14} /> Reading the local license status…</div>
        ) : (
          <div className="grid-2">
            <div className="stack">
              <div className="row" style={{ gap: 8 }}>
                <Badge tone={license.data.entitlements.edition === "premium" ? "green" : "grey"}>
                  {license.data.entitlements.edition === "premium" ? "Premium" : "Free plan"}
                </Badge>
                <span className="small muted">{license.data.status.reason}</span>
              </div>
              <div className="tech-list">
                <div className="tech-row"><div className="tech-key">Edition</div><div className="tech-val">{titleCase(license.data.status.edition)}</div></div>
                {license.data.status.license_id && <div className="tech-row"><div className="tech-key">License ID</div><div className="tech-val mono">{license.data.status.license_id}</div></div>}
                {license.data.status.subject && <div className="tech-row"><div className="tech-key">Licensed to</div><div className="tech-val">{license.data.status.subject}</div></div>}
                <div className="tech-row"><div className="tech-key">Expires</div><div className="tech-val">{license.data.status.expires_at ? formatDateTime(license.data.status.expires_at) : "No expiry"}</div></div>
                <div className="tech-row"><div className="tech-key">Verified offline</div><div className="tech-val">{license.data.status.verified_offline ? "Yes" : "No"}</div></div>
                <div className="tech-row"><div className="tech-key">License key fingerprint</div><div className="tech-val mono break">{license.data.publicKeyFingerprint}</div></div>
              </div>
              <div className="hint">
                <strong style={{ color: "var(--text)" }}>Always included:</strong> detection, live monitoring, critical alerts and protection actions.{" "}
                <strong style={{ color: "var(--text)" }}>Premium adds:</strong> history retention up to {license.data.entitlements.max_retention_days} day{license.data.entitlements.max_retention_days === 1 ? "" : "s"} and all report types (weekly, monthly, application security and vulnerability reports).
                {!license.data.entitlements.local_ai_available && " Local model mode for the assistant is a Premium entitlement; deterministic explanations work on every plan."}
              </div>
            </div>
            <div className="stack">
              <div className="field">
                <label className="label" htmlFor="license-json">Paste license file contents (JSON)</label>
                <textarea id="license-json" className="textarea mono" style={{ minHeight: 96, fontSize: 11.5 }} placeholder={'{\n  "format": "guardpilot-license-v1",\n  ...\n}'} value={licenseText} onChange={(e) => setLicenseText(e.target.value)} spellCheck={false} />
              </div>
              {licenseError && <ErrorBanner message={licenseError} />}
              <div className="row">
                <button className="btn btn-primary" onClick={() => void installLicense()} disabled={licenseBusy || !licenseText.trim()}>{licenseBusy ? <Spinner size={14} /> : <Upload size={14} />} Install license</button>
                {license.data.installed && <button className="btn btn-sm" onClick={() => void removeLicense()} disabled={licenseBusy}><Trash2 size={13} /> Remove license</button>}
              </div>
              <div className="hint">An invalid, tampered or expired license is rejected with a reason and leaves the current plan unchanged. Removing the license returns to the free plan without deleting any security data. License file: <span className="mono break">{license.data.licensePath}</span></div>
            </div>
          </div>
        )}
      </div>

      <div className="grid-2">
        <div className="card card-pad">
          <div className="card-head">
            <div><h3 className="card-title">Self-protection</h3><p className="card-sub">GuardPilot watches its own executable, ruleset, database and heartbeat. It does not prevent uninstall.</p></div>
            <ShieldCheck size={17} className="muted" />
          </div>
          {!selfData ? (
            <div className="row muted small"><Spinner size={14} /> Self-check results are not available yet. They appear after the first background check completes.</div>
          ) : (
            <div className="stack">
              {!selfData.binaryUnchanged && selfData.baselineRecordedAt !== null && (
                <div className="banner banner-warn"><AlertTriangle size={15} /><div><strong>The GuardPilot executable differs from the recorded baseline.</strong> This is expected after an update or reinstall. If you did not update GuardPilot, verify that you are running the official build. Baseline recorded {formatDateTime(selfData.baselineRecordedAt)}.</div></div>
              )}
              <div className="tech-list">
                <div className="tech-row"><div className="tech-key">Executable integrity</div><div className="tech-val"><Badge tone={selfData.binaryUnchanged ? "green" : "amber"}>{selfData.binaryUnchanged ? "Matches baseline" : selfData.baselineRecordedAt === null ? "Baseline pending" : "Differs from baseline"}</Badge></div></div>
                <div className="tech-row"><div className="tech-key">Executable</div><div className="tech-val">{advanced ? selfData.binaryPath : selfData.binaryPath.split(/[\\/]/).pop()}</div></div>
                <div className="tech-row"><div className="tech-key">Binary SHA-256</div><div className="tech-val">{mode === "expert" ? selfData.binaryHash : shortHash(selfData.binaryHash, 20)}</div></div>
                <div className="tech-row"><div className="tech-key">Baseline recorded</div><div className="tech-val">{selfData.baselineRecordedAt ? formatDateTime(selfData.baselineRecordedAt) : "Not yet recorded"}</div></div>
                <div className="tech-row"><div className="tech-key">Detection ruleset</div><div className="tech-val"><Badge tone={selfData.rulesetOk ? "green" : "red"}>{selfData.rulesetOk ? "Hash verified" : "Hash mismatch"}</Badge> <span>v{selfData.rulesetVersion} · {mode === "expert" ? selfData.rulesetHash : shortHash(selfData.rulesetHash, 16)}</span></div></div>
                <div className="tech-row"><div className="tech-key">Database integrity</div><div className="tech-val"><Badge tone={selfData.databaseOk ? "green" : "red"}>{selfData.databaseOk ? "OK" : "Problem found"}</Badge> <span>{selfData.databaseDetail}</span></div></div>
                <div className="tech-row"><div className="tech-key">Service heartbeat</div><div className="tech-val">{selfData.heartbeatAgeSeconds}s ago · checked {formatTime(selfData.checkedAt, true)}</div></div>
              </div>
              <div className="hint">A baseline is recorded on first run, so the hash comparison shows "differs" only when the executable actually changes after that. After an update, the new hash becomes the baseline once you are informed.</div>
            </div>
          )}
        </div>

        <div className="card card-pad">
          <div className="card-head"><div><h3 className="card-title">Maintenance and local data</h3><p className="card-sub">Checks and cleanup you run yourself.</p></div><Wrench size={17} className="muted" /></div>
          {maintResult && (
            <div className={maintResult.ok ? "banner banner-success" : "banner banner-warn"} style={{ marginBottom: 10 }} role="status">
              {maintResult.ok ? <CheckCircle2 size={15} /> : <AlertTriangle size={15} />}<div>{maintResult.message}</div>
            </div>
          )}
          <div className="stack-sm">
            <div className="panel between">
              <div><div className="strong small">Database integrity check</div><div className="hint">Runs SQLite quick_check and records the result in the audit log.</div></div>
              <button className="btn btn-sm" disabled={maintBusy !== null} onClick={() => void runMaint("integrity")}>{maintBusy === "integrity" ? <Spinner size={13} /> : <Database size={13} />} Run check</button>
            </div>
            <div className="panel between">
              <div><div className="strong small">Apply retention now</div><div className="hint">Removes records older than {settings.retentionDays} days using the current setting.</div></div>
              <button className="btn btn-sm" disabled={maintBusy !== null} onClick={() => void runMaint("retention")}>{maintBusy === "retention" ? <Spinner size={13} /> : <Trash2 size={13} />} Apply now</button>
            </div>
            <div className="panel">
              <div className="strong small">Clear security history</div>
              <div className="hint" style={{ marginTop: 3 }}>Deletes events, alerts, connection records, file-change events, privacy records, configuration history and assistant messages. Keeps protected-folder baselines, feeds, action history, audit records and report files. This cannot be undone.</div>
              <div className="row" style={{ marginTop: 8 }}>
                <input className="input mono" style={{ maxWidth: 200 }} placeholder="CLEAR HISTORY" value={clearText} onChange={(e) => setClearText(e.target.value)} aria-label="Type CLEAR HISTORY to confirm" />
                <button className="btn btn-soft-danger btn-sm" disabled={maintBusy !== null || clearText.trim() !== "CLEAR HISTORY"} onClick={() => void runMaint("clear")}>{maintBusy === "clear" ? <Spinner size={13} /> : <Trash2 size={13} />} Clear history</button>
              </div>
            </div>
          </div>
          <hr className="divider" />
          <div className="label" style={{ marginBottom: 6 }}>Where local data lives</div>
          <div className="tech-list">
            <div className="tech-row"><div className="tech-key">Data folder</div><div className="tech-val">{bootstrap.dataDir}</div></div>
            <div className="tech-row"><div className="tech-key">Database</div><div className="tech-val">{bootstrap.dbPath}</div></div>
            <div className="tech-row"><div className="tech-key">Reports</div><div className="tech-val">{bootstrap.reportsDir}</div></div>
            <div className="tech-row"><div className="tech-key">Quarantine</div><div className="tech-val">{bootstrap.quarantineDir}</div></div>
          </div>
        </div>
      </div>

      <div className="card card-pad">
        <div className="card-head">
          <div><h3 className="card-title">Platform capabilities and live monitors</h3><p className="card-sub">What this operating system supports, and what is running right now. GuardPilot shows a green status only for monitors that are actually active.</p></div>
          <div className="row"><Badge tone={dashboard.data?.monitoringActive ? "green" : "amber"}>{dashboard.data?.sensorsHealthy ?? 0}/{dashboard.data?.sensorsTotal ?? 0} monitors active</Badge></div>
        </div>
        <div className="grid-2">
          <div>
            <div className="label" style={{ marginBottom: 4 }}>Live monitor status</div>
            {sensors.map((s) => (
              <div className="panel between" key={s.id} style={{ marginBottom: 8 }}>
                <div style={{ minWidth: 0 }}>
                  <div className="strong small">{s.name}</div>
                  <div className="tiny muted" style={{ marginTop: 2 }}>{s.detail}</div>
                  {advanced && s.lastHeartbeat > 0 && <div className="hint">Last heartbeat {relativeTime(s.lastHeartbeat)}</div>}
                </div>
                <Badge tone={sensorTone(s.state)}>{titleCase(s.state)}</Badge>
              </div>
            ))}
            {sensors.length === 0 && <div className="small muted">No sensor status has been reported yet.</div>}
            <div className="hint" style={{ marginTop: 4 }}>Computer nickname and account features are deliberately absent: GuardPilot has no accounts, no sign-in and no cloud sync.</div>
          </div>
          <div>
            <div className="label" style={{ marginBottom: 4 }}>Capability registry ({bootstrap.os})</div>
            {bootstrap.capabilities.map((c) => (
              <div className="cap-row" key={c.id}>
                <div><div className="strong">{c.name}</div><div className="hint">{c.group}</div></div>
                <div><Badge tone={c.state === "active" ? "green" : c.state === "partial" || c.state === "permission_required" ? "amber" : "grey"}>{capabilityStateLabel(c.state)}</Badge></div>
                <div className="small muted"><div>{c.detail}</div><div className="hint" style={{ marginTop: 3 }}><strong>Limitation:</strong> {c.limitation}</div></div>
              </div>
            ))}
          </div>
        </div>
      </div>

      <div className="grid-2">
        <div className="card card-pad">
          <div className="card-head"><div><h3 className="card-title">Privacy, telemetry and network use</h3><p className="card-sub">Fixed choices in this build.</p></div><Globe size={17} className="muted" /></div>
          <div className="toggle-row">
            <div><div className="strong small">Cloud services and accounts</div><div className="hint">None. GuardPilot works fully offline; there is no sign-in and no sync.</div></div>
            <Badge tone="green">Not used</Badge>
          </div>
          <div className="toggle-row">
            <div><div className="strong small">Telemetry and analytics</div><div className="hint">GuardPilot contains no telemetry, crash reporting, trackers or advertising SDKs. It makes no outbound network connections of its own.</div></div>
            <Badge tone="green">Always off</Badge>
          </div>
          <div className="toggle-row">
            <div><div className="strong small">External AI services</div><div className="hint">None. The Security Assistant uses the local deterministic engine, plus an optional local model you configure yourself. Nothing is sent to the internet.</div></div>
            <Badge tone="green">Not used</Badge>
          </div>
          <div className="toggle-row">
            <div><div className="strong small">Desktop notifications <InfoTip>Not implemented in this build.</InfoTip></div><div className="hint">Alerts appear inside GuardPilot only. The notification preference is stored as off; GuardPilot does not claim to send system notifications.</div></div>
            <button className="switch" disabled aria-checked={false} role="switch" aria-label="Desktop notifications (not available)" title="Not available in this build"><Bell size={0} /></button>
          </div>
          <div className="hint" style={{ marginTop: 10 }}>What GuardPilot itself contacts on the network: nothing. Intelligence feeds are imported from local files you choose. The application contains no HTTP client and requests no network capabilities in its desktop permission file.</div>
        </div>

        <div className="card card-pad">
          <div className="card-head"><div><h3 className="card-title">About GuardPilot</h3><p className="card-sub">Your computer. Your network. Your security. Explained.</p></div><HardDrive size={17} className="muted" /></div>
          <div className="info-grid small">
            <div><div className="label">Version</div><div className="mono">{bootstrap.version}</div></div>
            <div><div className="label">Operating system</div><div className="mono">{bootstrap.os}</div></div>
            <div><div className="label">Detection ruleset</div><div className="mono">v{bootstrap.rulesetVersion}</div></div>
            <div><div className="label">Ruleset hash</div><div className="mono break">{mode === "expert" ? bootstrap.rulesetHash : shortHash(bootstrap.rulesetHash, 20)}</div></div>
            <div><div className="label">Feed key fingerprint</div><div className="mono break">{bootstrap.publicKeyFingerprint}</div></div>
            <div><div className="label">Data stored</div><div>On this device only</div></div>
          </div>
          <hr className="divider" />
          <div className="hint">All security-critical work runs in the Rust backend. The interface reaches it only through validated commands that require a random session token created at each launch. The interface bundle is compiled into the application and needs no internet connection.</div>
        </div>
      </div>
    </>
  );
}
