import { useEffect, useState } from "react";
import { AlertTriangle, CheckCircle2, Gauge, RefreshCw, ShieldCheck, TrendingDown } from "lucide-react";
import { call, onAppEvent } from "../lib/api";
import { cx, formatDateTime, scoreColor, titleCase } from "../lib/format";
import { usePoll } from "../hooks/useApi";
import type { PageProps } from "../nav";
import type { HealthReport, ScoreComponent } from "../types";
import { Badge, ErrorBanner, LoadingBlock, PageHeader, ScoreRing, Spinner } from "../components/ui";

function componentTone(c: ScoreComponent): "green" | "blue" | "amber" | "red" | "grey" {
  if (c.status === "inactive" || c.score <= 0) return "amber";
  if (c.score >= 85) return "green";
  if (c.score >= 70) return "blue";
  if (c.score >= 50) return "amber";
  return "red";
}

function componentStateLabel(c: ScoreComponent): string {
  if (c.status === "inactive") return "Not active — scores 0";
  if (c.score >= 85) return "Good";
  if (c.score >= 70) return "Fair";
  if (c.score >= 50) return "Needs attention";
  return "Weak";
}

function factorImpact(n: number): string {
  const rounded = Math.round(n * 10) / 10;
  return `${rounded > 0 ? "+" : ""}${rounded}`;
}

export default function SecurityHealthPage({ mode, onNavigate }: PageProps) {
  const health = usePoll(() => call<HealthReport>("get_health"), [], 15000);
  const [showMethod, setShowMethod] = useState(false);

  useEffect(() => {
    const unlisteners: Array<() => void> = [];
    let alive = true;
    void (async () => {
      for (const name of ["gp://alert", "gp://posture", "gp://vuln", "gp://action", "gp://ready"]) {
        const un = await onAppEvent(name, () => health.refresh());
        if (alive) unlisteners.push(un); else un();
      }
    })();
    return () => { alive = false; unlisteners.forEach((un) => un()); };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const h = health.data;
  if (health.loading && !h) return <LoadingBlock label="Calculating your security health from local results…" />;
  if (!h) return <ErrorBanner message={health.error ?? "Security health could not be calculated."} onRetry={health.refresh} />;

  const advanced = mode !== "simple";
  const totalWeight = h.components.reduce((s, c) => s + c.weight, 0);
  const improvements: Array<{ component: string; action: string }> = [];
  for (const c of h.components) {
    for (const a of c.actions) {
      if (!a.startsWith("No action")) improvements.push({ component: c.label, action: a });
    }
  }

  return (
    <>
      <PageHeader title="A score you can question" subtitle="Every point in this assessment comes from a visible check with a stated weight. Nothing is random, and an inactive monitor lowers the score instead of being treated as safe." actions={<button className="btn btn-sm" onClick={health.refresh}><RefreshCw size={13} className={health.loading ? "spin" : ""} /> Recalculate</button>} />

      <ErrorBanner message={health.error} onRetry={health.refresh} />

      <div className="hero">
        <div>
          <div className="hero-kicker"><Gauge size={13} /> Overall security health</div>
          <h2>{h.overallScore} / 100 — {h.overallLabel}</h2>
          <p>{h.summary}</p>
          <div className="hero-actions">
            <button className="btn" onClick={() => setShowMethod((v) => !v)}>{showMethod ? "Hide method" : "How is this calculated?"}</button>
            <button className="btn" onClick={() => onNavigate("assistant", { question: "How can I improve my security score?" })}>Ask what to improve</button>
          </div>
          {showMethod && (
            <div className="panel" style={{ marginTop: 14, background: "rgba(255,255,255,.05)", borderColor: "rgba(180,210,235,.18)", color: "#cfe1f3", fontSize: 12.5, lineHeight: 1.6 }}>
              {h.methodology}
            </div>
          )}
        </div>
        <div className="hero-side">
          <ScoreRing score={h.overallScore} size={112} stroke={9} label={h.overallLabel} />
          <div className="hero-mini">
            <div className="hero-mini-item"><ShieldCheck size={13} /> {h.components.length} scored areas</div>
            <div className="hero-mini-item"><CheckCircle2 size={13} /> Weight total {totalWeight}%</div>
            <div className={cx("hero-mini-item", h.components.some((c) => c.status === "inactive") && "bad")}>
              {h.components.some((c) => c.status === "inactive") ? <AlertTriangle size={13} /> : <CheckCircle2 size={13} />} {h.components.filter((c) => c.status === "inactive").length} inactive area{h.components.filter((c) => c.status === "inactive").length === 1 ? "" : "s"}
            </div>
          </div>
        </div>
      </div>

      {improvements.length > 0 && (
        <div className="card card-pad">
          <div className="card-head">
            <div><h3 className="card-title">What would improve your score most</h3><p className="card-sub">These come from the largest reductions in each area. Fixing an inactive sensor or a weak setting helps more than a small penalty elsewhere.</p></div>
            <TrendingDown size={17} className="muted" />
          </div>
          <div className="rec-list">
            {improvements.slice(0, 6).map((it, i) => (
              <div className="rec-item" key={i}><span className="rec-num">{i + 1}</span><span><strong>{it.component}:</strong> {it.action}</span></div>
            ))}
          </div>
        </div>
      )}

      <div className="grid-2">
        {h.components.map((c) => (
          <div className={cx("card card-pad", c.status === "inactive" && "")} key={c.key} style={c.status === "inactive" ? { borderColor: "color-mix(in srgb, var(--amber) 35%, var(--line))" } : undefined}>
            <div className="score-card" style={{ boxShadow: "none", padding: 0, border: 0, background: "transparent" }}>
              <ScoreRing score={c.score} size={84} stroke={7} label="score" />
              <div className="grow">
                <div className="between" style={{ gap: 8 }}>
                  <div>
                    <h3 className="card-title" style={{ fontSize: 15 }}>{c.label}</h3>
                    <div className="tiny muted" style={{ marginTop: 2 }}>Weight {c.weight}% of overall score</div>
                  </div>
                  <Badge tone={componentTone(c)}>{componentStateLabel(c)}</Badge>
                </div>
                <p className="small muted" style={{ margin: "8px 0 0", lineHeight: 1.55 }}>{c.summary}</p>
              </div>
            </div>

            <div style={{ marginTop: 12 }}>
              <div className="label" style={{ marginBottom: 4 }}>What influenced this score</div>
              {c.factors.length === 0 ? <div className="small muted">No findings affected this score.</div> : c.factors.map((f, i) => (
                <div className="factor" key={i}>
                  <div>
                    <div className="strong small">{f.label}</div>
                    <div className="factor-detail">{f.detail}</div>
                  </div>
                  <div className={cx("factor-impact", f.impact >= 0 && "ok")} title="Points this factor contributes before the category weight is applied">{factorImpact(f.impact)} pts</div>
                </div>
              ))}
            </div>

            {c.actions.length > 0 && !(c.actions.length === 1 && c.actions[0].startsWith("No action")) && (
              <div style={{ marginTop: 11 }}>
                <div className="label" style={{ marginBottom: 4 }}>What would help</div>
                <ul className="small muted" style={{ margin: 0, paddingLeft: 17, lineHeight: 1.55 }}>{c.actions.map((a, i) => <li key={i}>{a}</li>)}</ul>
              </div>
            )}

            <div className="hint" style={{ marginTop: 11, paddingTop: 9, borderTop: "1px solid var(--line)" }}>
              <div><strong>Data freshness:</strong> {c.dataFreshness}</div>
              <div style={{ marginTop: 3 }}><strong>Limits:</strong> {c.limitations}</div>
            </div>
          </div>
        ))}
      </div>

      <div className="card card-pad">
        <div className="between">
          <div>
            <div className="strong small">Calculated {formatDateTime(h.generatedAt)} from local records only</div>
            <div className="hint" style={{ marginTop: 3 }}>Scores describe what GuardPilot can observe on this computer. A high score is not a guarantee that nothing is wrong. Read the limits under each area.</div>
          </div>
          <button className="btn btn-sm" onClick={() => onNavigate("protection")}>See recommended actions</button>
        </div>
      </div>

      {health.loading && <div className="row muted tiny"><Spinner size={12} /> Recalculating…</div>}
      {advanced && mode === "expert" && (
        <div className="hint">Expert note: each component score is clamped to 0–100, multiplied by its weight, and divided by the total weight ({totalWeight}). An inactive or unavailable sensor contributes a score of 0 with its full weight, so missing visibility always lowers the overall result.</div>
      )}
    </>
  );
}
