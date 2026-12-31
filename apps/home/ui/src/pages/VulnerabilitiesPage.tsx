import { useEffect, useMemo, useState } from "react";
import { AlertTriangle, Bot, Bug, CheckCircle2, Database, RefreshCw, ShieldCheck } from "lucide-react";
import { call, errorText, onAppEvent } from "../lib/api";
import { cx, formatDateTime, relativeTime, statusLabel, titleCase } from "../lib/format";
import { usePoll } from "../hooks/useApi";
import type { PageProps } from "../nav";
import type { FeedInfo, VulnData, VulnFindingRow } from "../types";
import { Badge, Drawer, EmptyState, ErrorBanner, LoadingBlock, SeverityBadge, Spinner, useToast } from "../components/ui";

const STATUS_FILTERS = [
  { id: "open", label: "Open" },
  { id: "resolved", label: "Resolved" },
  { id: "all", label: "All" },
];

function feedAge(f: FeedInfo): string {
  const h = f.ageHours;
  if (h < 1) return "under an hour old";
  if (h < 48) return `${Math.round(h)} hours old`;
  return `${Math.round(h / 24)} days old`;
}

export default function VulnerabilitiesPage({ mode, onNavigate }: PageProps) {
  const toast = useToast();
  const [statusFilter, setStatusFilter] = useState("open");
  const [selected, setSelected] = useState<VulnFindingRow | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const vulns = usePoll(() => call<VulnData>("list_vulnerabilities", { status: "all" }), [], 15000);
  const refresh = () => vulns.refresh();

  useEffect(() => {
    const unlisteners: Array<() => void> = [];
    let alive = true;
    void (async () => {
      for (const name of ["gp://vuln", "gp://intel", "gp://ready"]) {
        const un = await onAppEvent(name, refresh);
        if (alive) unlisteners.push(un); else un();
      }
    })();
    return () => { alive = false; unlisteners.forEach((un) => un()); };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const data = vulns.data;
  const all = data?.findings ?? [];
  const counts = useMemo(() => ({ open: all.filter((f) => f.status === "open").length, resolved: all.filter((f) => f.status === "resolved").length, all: all.length }), [all]);
  const rows = useMemo(() => all.filter((f) => statusFilter === "all" || f.status === statusFilter), [all, statusFilter]);
  const feed = data?.feeds.find((f) => f.kind === "vulnerability");
  const expert = mode === "expert";

  const setStatus = async (f: VulnFindingRow, status: "open" | "resolved") => {
    setBusy(true);
    setError(null);
    try {
      const res = await call<{ success: boolean; message: string }>("set_vulnerability_status", { id: f.id, status });
      toast.push(res.message, "success");
      setSelected((prev) => (prev && prev.id === f.id ? { ...prev, status } : prev));
      refresh();
    } catch (e) {
      setError(errorText(e));
    } finally { setBusy(false); }
  };

  if (vulns.loading && !vulns.data) return <LoadingBlock label="Checking installed software against the local feed…" />;

  return (
    <>
      <div className="between">
        <div>
          <h2 style={{ margin: 0, fontSize: 19, letterSpacing: "-0.02em" }}>Known weaknesses in the software you have installed</h2>
          <p className="small muted" style={{ margin: "4px 0 0", maxWidth: 840 }}>
            GuardPilot compares installed application versions with signed vulnerability advisories stored on this computer. It does not guess from a product name alone, and it never downloads or installs patches for you.
          </p>
        </div>
        <button className="btn btn-sm" onClick={refresh}><RefreshCw size={13} className={vulns.loading ? "spin" : ""} /> Refresh</button>
      </div>

      <ErrorBanner message={vulns.error} onRetry={refresh} />

      {data && !data.installedInventoryOk && (
        <div className="banner banner-warn" role="alert"><AlertTriangle size={16} /><div><strong>The installed-software inventory is not ready yet.</strong> Vulnerability matching runs against installed applications. Until the inventory finishes, an empty list means "not checked", not "no known weaknesses".</div></div>
      )}
      {data && !data.feedPresent && (
        <div className="banner banner-warn" role="alert"><Database size={16} /><div className="grow"><strong>No vulnerability data is loaded.</strong> GuardPilot cannot check your software for known weaknesses without a verified advisory feed. Import a signed feed in Settings, or import the empty starter package. An empty list below means no coverage, not a clean bill of health. <button className="btn btn-sm" style={{ marginLeft: 6 }} onClick={() => onNavigate("settings")}>Open Intelligence feeds</button></div></div>
      )}
      {data && data.feedPresent && !data.feedHasItems && (
        <div className="banner banner-warn" role="alert"><Database size={16} /><div className="grow"><strong>Your vulnerability feed is verified but empty.</strong> The starter package contains 0 advisories, so GuardPilot has no vulnerability coverage right now. Security Health scores this as no coverage. Import a signed feed with advisories in Settings to start matching. <button className="btn btn-sm" style={{ marginLeft: 6 }} onClick={() => onNavigate("settings")}>Open Intelligence feeds</button></div></div>
      )}
      {data && data.feedStale && data.feedPresent && (
        <div className="banner banner-warn" role="alert"><AlertTriangle size={16} /><div><strong>Your vulnerability data is stale.</strong> {feed ? `Feed version ${feed.version} was generated ${feedAge(feed)} (older than GuardPilot's 30-day freshness rule).` : ""} Findings based on stale data may miss newer advisories or include outdated ones. Import a newer signed feed to refresh coverage.</div></div>
      )}

      {feed && (
        <div className="card card-pad">
          <div className="between">
            <div className="row">
              <span className="kpi-icon"><Database size={16} /></span>
              <div>
                <div className="strong small">Local vulnerability feed: {feed.version}</div>
                <div className="tiny muted">Generated {formatDateTime(feed.generatedAt)} ({feedAge(feed)}) · imported {relativeTime(feed.importedAt)} · {feed.itemCount} advisor{feed.itemCount === 1 ? "y" : "ies"} · signed by {feed.signerFingerprint}</div>
              </div>
            </div>
            <div className="row">
              {feed.stale ? <Badge tone="amber">Stale</Badge> : <Badge tone="green">Fresh</Badge>}
              <Badge tone={feed.itemCount > 0 ? "green" : "amber"}>{feed.itemCount > 0 ? "Has advisories" : "Empty — no coverage"}</Badge>
            </div>
          </div>
          {expert && <div className="hint mono" style={{ marginTop: 8 }}>payload sha256 {feed.sha256} · source {feed.source}</div>}
        </div>
      )}

      <div className="filters">
        {STATUS_FILTERS.map((f) => (
          <button key={f.id} className={cx("chip", statusFilter === f.id && "active")} onClick={() => setStatusFilter(f.id)}>{f.label} <span className="count">{counts[f.id as keyof typeof counts]}</span></button>
        ))}
        <span className="hint" style={{ marginLeft: "auto" }}><ShieldCheck size={12} style={{ verticalAlign: "-2px" }} /> Matching requires an exact vendor, product and affected version rule in the signed feed.</span>
      </div>

      <div className="table-wrap">
        <table className="data">
          <thead>
            <tr><th>Advisory</th><th>Affected software</th><th>Severity</th><th>CVSS</th>{mode !== "simple" && <th>Source</th>}<th>Status</th><th>Detected</th></tr>
          </thead>
          <tbody>
            {rows.map((f) => (
              <tr key={f.id} className={cx("clickable", f.status === "open" && (f.severity === "critical" || f.severity === "high") && "flagged", selected?.id === f.id && "selected")} onClick={() => { setSelected(f); setError(null); }}>
                <td style={{ minWidth: 260 }}>
                  <div className="cell-main mono">{f.cveId}</div>
                  <div className="cell-sub" style={{ maxWidth: 480, overflowWrap: "anywhere" }}>{mode === "simple" ? f.summary.split(". ")[0] + "." : f.summary}</div>
                </td>
                <td><div className="cell-main">{f.appName}</div><div className="cell-sub">version {f.appVersion || "unknown"}</div></td>
                <td><SeverityBadge severity={f.severity} /></td>
                <td className="mono strong">{f.cvss !== null ? f.cvss.toFixed(1) : "—"}</td>
                {mode !== "simple" && <td className="small">{f.source}<div className="cell-sub">feed {f.feedVersion}</div></td>}
                <td><Badge tone={f.status === "resolved" ? "grey" : "amber"}>{statusLabel(f.status)}</Badge></td>
                <td className="nowrap small muted" title={formatDateTime(f.detectedAt)}>{relativeTime(f.detectedAt)}</td>
              </tr>
            ))}
          </tbody>
        </table>
        {data && rows.length === 0 && (
          <EmptyState icon={data.feedHasItems ? <ShieldCheck size={20} /> : <Database size={20} />}
            title={statusFilter === "open" && counts.resolved > 0 ? "No open vulnerability findings" : !data.feedHasItems ? "No vulnerability coverage" : "No findings match your installed software"}
            text={!data.feedHasItems ? "The loaded feed contains no advisories, so no match could be made. Use Settings to import a signed vulnerability feed. GuardPilot will not invent findings to fill this space." : data.feedHasItems && all.length === 0 ? "Advisories in the loaded feed did not match the vendor, product and version of any installed application that could be compared safely." : "Switch to another status tab to review resolved findings."} />
        )}
      </div>

      <div className="card card-pad">
        <h3 className="card-title">How matching and prioritisation work</h3>
        <div className="grid-2" style={{ marginTop: 10 }}>
          <div className="stack-sm small muted">
            <div><strong style={{ color: "var(--text)" }}>Only verified matches.</strong> A finding is created only when an advisory names the same vendor and product and the installed version falls in the affected range. Product-name similarity alone is not enough. Apps without a comparable version are skipped instead of guessed.</div>
            <div><strong style={{ color: "var(--text)" }}>Priority.</strong> Start with critical and high findings you can update now. Use severity and CVSS from the advisory, and check the vendor's own security page for a fixed version.</div>
          </div>
          <div className="stack-sm small muted">
            <div><strong style={{ color: "var(--text)" }}>No automatic patching.</strong> GuardPilot never installs updates or changes your software by itself. The recommendation in each advisory is guidance from the feed.</div>
            <div><strong style={{ color: "var(--text)" }}>Stale data.</strong> A feed older than 30 days is marked stale. Stale feeds still show matches, but they may not include recent advisories and their results appear as limited in Security Health.</div>
          </div>
        </div>
      </div>

      <Drawer open={!!selected} onClose={() => setSelected(null)} wide
        headerExtra={selected ? <div className="row" style={{ marginBottom: 7 }}><SeverityBadge severity={selected.severity} /><Badge tone={selected.status === "resolved" ? "grey" : "amber"}>{statusLabel(selected.status)}</Badge>{selected.cvss !== null && <Badge tone="grey">CVSS {selected.cvss.toFixed(1)}</Badge>}</div> : undefined}
        title={selected ? `${selected.cveId} in ${selected.appName}` : ""} subtitle={selected ? `Installed version ${selected.appVersion || "unknown"} · detected ${formatDateTime(selected.detectedAt)}` : undefined}>
        {selected && (
          <div className="stack">
            {error && <ErrorBanner message={error} />}
            <div className="explain-block primary"><h4>What is this weakness?</h4><p>{selected.summary}</p></div>
            <div className="explain-block"><h4>What should you do?</h4><p>{selected.recommendation || "Check the software vendor's security page for a fixed version and update the application."}</p></div>
            <div className="tech-list">
              <div className="tech-row"><div className="tech-key">Affected software</div><div className="tech-val">{selected.appName} {selected.appVersion || "(version unknown)"}</div></div>
              <div className="tech-row"><div className="tech-key">Severity / CVSS</div><div className="tech-val">{titleCase(selected.severity)} / {selected.cvss !== null ? selected.cvss.toFixed(1) : "not provided"}</div></div>
              <div className="tech-row"><div className="tech-key">Advisory source</div><div className="tech-val">{selected.source}</div></div>
              <div className="tech-row"><div className="tech-key">Feed version</div><div className="tech-val">{selected.feedVersion}</div></div>
              {expert && <div className="tech-row"><div className="tech-key">Finding ID</div><div className="tech-val">{selected.id}</div></div>}
            </div>
            <div className="hint">Resolving a finding only marks it as handled in your local records. It does not prove the software was updated. GuardPilot re-checks the installed version when the inventory refreshes or a new feed is imported.</div>
            <div className="row">
              {selected.status === "open" ? (
                <button className="btn btn-primary btn-sm" disabled={busy} onClick={() => void setStatus(selected, "resolved")}>{busy ? <Spinner size={13} /> : <CheckCircle2 size={13} />} Mark as resolved</button>
              ) : (
                <button className="btn btn-sm" disabled={busy} onClick={() => void setStatus(selected, "open")}>Reopen finding</button>
              )}
              <button className="btn btn-sm" onClick={() => onNavigate("assistant", { question: "Which vulnerabilities should I prioritize?" })}><Bot size={13} /> Ask which to fix first</button>
            </div>
          </div>
        )}
      </Drawer>
    </>
  );
}
