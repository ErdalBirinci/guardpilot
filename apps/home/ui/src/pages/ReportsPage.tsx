import { useEffect, useState } from "react";
import { Braces, CheckCircle2, FileText, FolderOpen, Lock, RefreshCw, Table2 } from "lucide-react";
import { call, errorText, onAppEvent } from "../lib/api";
import { cx, formatDateTime, formatBytes, formatTime, relativeTime, titleCase } from "../lib/format";
import { usePoll } from "../hooks/useApi";
import type { PageProps } from "../nav";
import type { LicenseInfo, ReportFile } from "../types";
import { Badge, EmptyState, ErrorBanner, LoadingBlock, PageHeader, Spinner, useToast } from "../components/ui";

const KINDS: Array<{ id: string; label: string; description: string }> = [
  { id: "daily_activity", label: "Daily activity", description: "What GuardPilot observed on this computer in the last 24 hours." },
  { id: "weekly_summary", label: "Weekly security summary", description: "The last 7 days: findings, changes, scores and responses." },
  { id: "monthly_summary", label: "Monthly security summary", description: "The last 30 days in one overview." },
  { id: "network_activity", label: "Network activity", description: "Observed connections, flagged destinations and new destinations." },
  { id: "threat_detections", label: "Threat detections", description: "Every alert with its classification, risk score, confidence and status." },
  { id: "application_security", label: "Application security", description: "Installed and running applications, signatures and network blocks." },
  { id: "vulnerability_findings", label: "Vulnerability findings", description: "Matched advisories with severity and the feed version used." },
  { id: "file_integrity", label: "File integrity changes", description: "Protected folders, file changes and baseline information." },
  { id: "remediation_history", label: "Remediation history", description: "Actions you approved, rollbacks and their outcomes." },
];

const FORMATS: Array<{ id: string; label: string; icon: typeof FileText }> = [
  { id: "pdf", label: "PDF", icon: FileText },
  { id: "csv", label: "CSV", icon: Table2 },
  { id: "json", label: "JSON", icon: Braces },
];

function formatIcon(f: string) {
  if (f === "csv") return <Table2 size={15} />;
  if (f === "json") return <Braces size={15} />;
  return <FileText size={15} />;
}

function kindLabel(k: string): string {
  return KINDS.find((x) => x.id === k)?.label ?? titleCase(k);
}

export default function ReportsPage({ bootstrap, mode }: PageProps) {
  const toast = useToast();
  const [kind, setKind] = useState("daily_activity");
  const [format, setFormat] = useState("pdf");
  const [busy, setBusy] = useState(false);
  const [opening, setOpening] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [last, setLast] = useState<ReportFile | null>(null);

  const reports = usePoll(() => call<ReportFile[]>("list_reports"), [], 10000);
  const license = usePoll(() => call<LicenseInfo>("get_license"), [], 15000);
  const refresh = () => reports.refresh();
  const allowedKinds = license.data?.entitlements.allowed_report_kinds;
  const isLocked = (id: string) => !!allowedKinds && !allowedKinds.includes(id);
  const selectedLocked = isLocked(kind);

  useEffect(() => {
    const unlisteners: Array<() => void> = [];
    let alive = true;
    void (async () => {
      for (const name of ["gp://action", "gp://alert", "gp://vuln"]) {
        const un = await onAppEvent(name, refresh);
        if (alive) unlisteners.push(un); else un();
      }
    })();
    return () => { alive = false; unlisteners.forEach((un) => un()); };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const generate = async () => {
    if (selectedLocked) return;
    setBusy(true);
    setError(null);
    try {
      const file = await call<ReportFile>("generate_report", { kind, format });
      setLast(file);
      toast.push(`Report saved to ${file.path}`, "success");
      refresh();
    } catch (e) {
      setError(errorText(e));
    } finally { setBusy(false); }
  };

  const openFolder = async () => {
    setOpening(true);
    setError(null);
    try {
      await call<string>("open_reports_folder");
    } catch (e) {
      setError(errorText(e));
    } finally { setOpening(false); }
  };

  const selectedKind = KINDS.find((k) => k.id === kind)!;

  if (reports.loading && !reports.data) return <LoadingBlock label="Listing saved reports…" />;

  return (
    <>
      <PageHeader title="Reports built from real local records" subtitle="Every report is generated on this computer from what GuardPilot actually stored. Nothing is uploaded, and an empty period is reported as empty rather than filled with sample data." actions={<button className="btn btn-sm" onClick={() => void openFolder()} disabled={opening}><FolderOpen size={13} /> {opening ? "Opening…" : "Open reports folder"}</button>} />

      {error && <ErrorBanner message={error} />}

      <div className="grid-main">
        <div className="card card-pad">
          <div className="card-head">
            <div><h3 className="card-title">Create a report</h3><p className="card-sub">Choose what to include and a file format, then generate.</p></div>
          </div>
          <div className="grid-2" style={{ gap: 8 }}>
            {KINDS.map((k) => (
              <button key={k.id} className="report-card" style={{ textAlign: "left", cursor: "pointer", borderColor: kind === k.id ? "var(--accent)" : undefined, background: kind === k.id ? "var(--accent-soft)" : undefined, opacity: isLocked(k.id) ? 0.72 : 1 }} onClick={() => setKind(k.id)} aria-pressed={kind === k.id}>
                <div className="report-icon">{isLocked(k.id) ? <Lock size={16} /> : <FileText size={16} />}</div>
                <div style={{ minWidth: 0 }}>
                  <div className="row" style={{ gap: 6, justifyContent: "space-between" }}>
                    <span className="strong small">{k.label}</span>
                    {kind === k.id && <CheckCircle2 size={14} style={{ color: "var(--accent)", flex: "none" }} />}
                    {isLocked(k.id) && <Badge tone="amber">Premium</Badge>}
                  </div>
                  <div className="tiny muted" style={{ marginTop: 3, lineHeight: 1.5 }}>{k.description}</div>
                </div>
              </button>
            ))}
          </div>

          <hr className="divider" />
          <div className="between">
            <div className="row">
              <span className="label">Format</span>
              <div className="seg" role="group" aria-label="Report format">
                {FORMATS.map((f) => { const Icon = f.icon; return <button key={f.id} className={cx("seg-btn", format === f.id && "active")} onClick={() => setFormat(f.id)}><Icon size={13} /> {f.label}</button>; })}
              </div>
            </div>
            <button className="btn btn-primary btn-lg" onClick={() => void generate()} disabled={busy || selectedLocked} title={selectedLocked ? "This report type is included in GuardPilot Home Premium." : undefined}>{busy ? <Spinner size={15} /> : selectedLocked ? <Lock size={15} /> : <FileText size={15} />} {busy ? "Building report…" : selectedLocked ? `${selectedKind.label} needs Premium` : `Generate ${selectedKind.label} (${format.toUpperCase()})`}</button>
          </div>
          {selectedLocked && (
            <div className="banner banner-warn" style={{ marginTop: 10 }}>
              <Lock size={15} />
              <div><strong>Premium report type.</strong> The free plan includes daily activity, threat detections, network activity, file integrity and remediation history reports, which always include critical alerts. Install a Premium license in Settings to unlock this report type.</div>
            </div>
          )}
          <div className="hint" style={{ marginTop: 9 }}>Reports are saved as files under <span className="mono break">{bootstrap.reportsDir}</span>. PDF reports are a readable summary; CSV files contain tabular rows for spreadsheets; JSON files keep the full structured data.</div>

          {last && (
            <div className="banner banner-success" style={{ marginTop: 12 }}>
              <CheckCircle2 size={16} />
              <div><strong>Generated:</strong> {kindLabel(last.kind)} ({last.format.toUpperCase()}, {formatBytes(last.sizeBytes)})<div className="mono tiny break" style={{ marginTop: 4 }}>{last.path}</div><div className="tiny" style={{ marginTop: 2 }}>Covers {formatDateTime(last.periodStart)} to {formatDateTime(last.periodEnd)}</div></div>
            </div>
          )}
        </div>

        <div className="stack">
          <div className="card card-pad">
            <div className="card-head"><div><h3 className="card-title">What is saved here</h3><p className="card-sub">This computer only.</p></div><FolderOpen size={16} className="muted" /></div>
            <div className="stack-sm small muted">
              <div><strong style={{ color: "var(--text)" }}>No upload.</strong> Reports are never sent anywhere. Open the folder to copy or share a file yourself.</div>
              <div><strong style={{ color: "var(--text)" }}>Local records only.</strong> Each report reads the database on this computer at the moment you press Generate.</div>
              <div><strong style={{ color: "var(--text)" }}>Retention.</strong> Old reports stay on disk until you remove them yourself. Clearing security history does not delete report files.</div>
            </div>
            <div className="hint mono break" style={{ marginTop: 10 }}>{bootstrap.reportsDir}</div>
          </div>
          <div className="card card-pad">
            <h3 className="card-title">Report types</h3>
            <p className="card-sub" style={{ marginTop: 3 }}>{KINDS.length} reports × {FORMATS.length} formats = {KINDS.length * FORMATS.length} combinations. All use the same local data.</p>
            {mode === "expert" && <div className="hint" style={{ marginTop: 8 }}>Expert note: generated files are plain PDF, CSV or JSON. PDF output uses a built-in minimal writer without external fonts or network access.</div>}
          </div>
        </div>
      </div>

      <div className="card">
        <div className="card-pad" style={{ paddingBottom: 10 }}>
          <div className="card-head">
            <div><h3 className="card-title">Saved reports</h3><p className="card-sub">Files GuardPilot generated in the local reports folder. Newest first.</p></div>
            <button className="btn btn-sm" onClick={refresh}><RefreshCw size={13} className={reports.loading ? "spin" : ""} /> Refresh</button>
          </div>
        </div>
        <div className="table-wrap" style={{ borderLeft: 0, borderRight: 0, borderRadius: 0, boxShadow: "none" }}>
          <table className="data">
            <thead><tr><th>Report</th><th>Format</th><th>Covers</th><th>Generated</th><th>Size</th><th>File</th></tr></thead>
            <tbody>
              {(reports.data ?? []).map((r) => (
                <tr key={r.id}>
                  <td><div className="row" style={{ gap: 8 }}><span className="report-icon" style={{ width: 28, height: 28 }}>{formatIcon(r.format)}</span><div><div className="cell-main">{kindLabel(r.kind)}</div><div className="cell-sub">{r.id}</div></div></div></td>
                  <td><Badge tone={r.format === "pdf" ? "red" : r.format === "csv" ? "green" : "amber"}>{r.format.toUpperCase()}</Badge></td>
                  <td className="small muted nowrap">{formatTime(r.periodStart, true)} – {formatTime(r.periodEnd, true)}</td>
                  <td className="small muted nowrap" title={formatDateTime(r.createdAt)}>{relativeTime(r.createdAt)}</td>
                  <td className="small muted nowrap">{formatBytes(r.sizeBytes)}</td>
                  <td><div className="mono tiny break" style={{ maxWidth: 340 }}>{r.path}</div></td>
                </tr>
              ))}
            </tbody>
          </table>
          {reports.data && reports.data.length === 0 && (
            <EmptyState icon={<FileText size={20} />} title="No reports generated yet" text="Choose a report above and press Generate. The saved file and its location will appear here." />
          )}
        </div>
      </div>
    </>
  );
}
