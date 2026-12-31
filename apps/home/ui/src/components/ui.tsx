import { createContext, useContext, useEffect, useId, useMemo, useRef, useState, type ReactNode } from "react";
import { createPortal } from "react-dom";
import { AlertTriangle, CheckCircle2, Info, Loader2, SearchX, X, XCircle } from "lucide-react";
import { classificationClass, classificationLabel, cx, scoreColor } from "../lib/format";

export function Spinner({ size = 16, className = "" }: { size?: number; className?: string }) {
  return <Loader2 size={size} className={cx("spin", className)} aria-hidden="true" />;
}

export function LoadingBlock({ label = "Loading local records…" }: { label?: string }) {
  return (
    <div className="loading-page">
      <Spinner size={24} />
      <span className="small muted">{label}</span>
    </div>
  );
}

export function ErrorBanner({ message, onRetry }: { message: string | null; onRetry?: () => void }) {
  if (!message) return null;
  return (
    <div className="banner banner-error" role="alert">
      <AlertTriangle size={15} />
      <div className="grow"><strong>Something went wrong.</strong> {message}</div>
      {onRetry && <button className="btn btn-sm" onClick={onRetry}>Try again</button>}
    </div>
  );
}

export function EmptyState({ icon, title, text, action }: { icon?: ReactNode; title: string; text: string; action?: ReactNode }) {
  return (
    <div className="empty">
      <div className="empty-icon">{icon ?? <SearchX size={20} />}</div>
      <div className="empty-title">{title}</div>
      <div className="empty-text">{text}</div>
      {action && <div className="mt-2">{action}</div>}
    </div>
  );
}

export function PageHeader({ title, subtitle, actions }: { title: string; subtitle?: string; actions?: ReactNode }) {
  return (
    <div className="page-head">
      <div>
        <h2>{title}</h2>
        {subtitle && <p>{subtitle}</p>}
      </div>
      {actions && <div className="row">{actions}</div>}
    </div>
  );
}

export type Tone = "green" | "amber" | "red" | "blue" | "violet" | "grey";

export function Badge({ tone = "grey", children, dot = false, title }: { tone?: Tone; children: ReactNode; dot?: boolean; title?: string }) {
  return (
    <span className={`badge badge-${tone}`} title={title}>
      {dot && <span className="dot" />}
      {children}
    </span>
  );
}

export function ClassificationBadge({ value, dot = true }: { value: string; dot?: boolean }) {
  const tone: Tone = value === "NORMAL" ? "green" : value === "SUSPICIOUS" ? "amber" : value === "MALICIOUS" ? "red" : "grey";
  return <Badge tone={tone} dot={dot}>{classificationLabel(value)}</Badge>;
}

export function severityTone(severity: string): Tone {
  switch (severity) {
    case "critical":
    case "high": return "red";
    case "medium": return "amber";
    case "low": return "blue";
    case "info": return "grey";
    default: return "grey";
  }
}

export function SeverityBadge({ severity }: { severity: string }) {
  return <Badge tone={severityTone(severity)}>{severity.charAt(0).toUpperCase() + severity.slice(1)}</Badge>;
}

export function ScoreRing({ score, size = 84, stroke = 7, label, sublabel }: { score: number; size?: number; stroke?: number; label?: string; sublabel?: string }) {
  const id = useId().replace(/:/g, "");
  const radius = (size - stroke) / 2;
  const circumference = 2 * Math.PI * radius;
  const clamped = Math.max(0, Math.min(100, score));
  const offset = circumference - (clamped / 100) * circumference;
  return (
    <div className="relative inline-grid place-items-center" style={{ width: size, height: size }} role="img" aria-label={`${label ?? "Score"}: ${clamped} out of 100`}>
      <svg width={size} height={size} className="score-ring-svg" viewBox={`0 0 ${size} ${size}`} aria-hidden="true">
        <defs>
          <linearGradient id={`ring-${id}`} x1="0" y1="0" x2="1" y2="1">
            <stop offset="0%" stopColor={scoreColor(clamped)} stopOpacity="0.65" />
            <stop offset="100%" stopColor={scoreColor(clamped)} />
          </linearGradient>
        </defs>
        <circle cx={size / 2} cy={size / 2} r={radius} fill="none" stroke="currentColor" strokeOpacity="0.1" strokeWidth={stroke} />
        <circle cx={size / 2} cy={size / 2} r={radius} fill="none" stroke={`url(#ring-${id})`} strokeWidth={stroke} strokeLinecap="round"
          strokeDasharray={circumference} strokeDashoffset={offset} transform={`rotate(-90 ${size / 2} ${size / 2})`} style={{ transition: "stroke-dashoffset .6s cubic-bezier(.22,.8,.3,1)" }} />
      </svg>
      <div className="absolute inset-0 grid place-items-center text-center leading-none">
        <div>
          <div style={{ fontSize: size * 0.27, fontWeight: 750, letterSpacing: "-0.04em", color: scoreColor(clamped) }}>{clamped}</div>
          {(label || sublabel) && <div style={{ fontSize: Math.max(8, size * 0.105), color: "var(--muted)", marginTop: 2 }}>{label ?? sublabel}</div>}
        </div>
      </div>
    </div>
  );
}

function useEscape(onClose: () => void, active: boolean) {
  useEffect(() => {
    if (!active) return;
    const handler = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
    };
    window.addEventListener("keydown", handler);
    return () => window.removeEventListener("keydown", handler);
  }, [active, onClose]);
}

export function Modal({ open, title, subtitle, onClose, children, footer, wide = false }: {
  open: boolean; title: string; subtitle?: string; onClose: () => void; children: ReactNode; footer?: ReactNode; wide?: boolean;
}) {
  const closeRef = useRef<HTMLButtonElement>(null);
  useEscape(onClose, open);
  useEffect(() => {
    if (open) closeRef.current?.focus();
  }, [open]);
  if (!open) return null;
  return createPortal(
    <div className="modal-backdrop" onMouseDown={(e) => { if (e.target === e.currentTarget) onClose(); }}>
      <div className={cx("modal", wide && "wide")} role="dialog" aria-modal="true" aria-label={title}>
        <div className="modal-head">
          <div>
            <h3>{title}</h3>
            {subtitle && <p>{subtitle}</p>}
          </div>
          <button ref={closeRef} className="modal-close" onClick={onClose} aria-label="Close dialog"><X size={17} /></button>
        </div>
        <div className="modal-body">{children}</div>
        {footer && <div className="modal-foot">{footer}</div>}
      </div>
    </div>,
    document.body,
  );
}

export function Drawer({ open, title, subtitle, onClose, children, wide = false, headerExtra }: {
  open: boolean; title: string; subtitle?: ReactNode; onClose: () => void; children: ReactNode; wide?: boolean; headerExtra?: ReactNode;
}) {
  const closeRef = useRef<HTMLButtonElement>(null);
  useEscape(onClose, open);
  useEffect(() => {
    if (open) closeRef.current?.focus();
  }, [open]);
  if (!open) return null;
  return createPortal(
    <div className="drawer-backdrop" onMouseDown={(e) => { if (e.target === e.currentTarget) onClose(); }}>
      <aside className={cx("drawer", wide && "wide")} role="dialog" aria-modal="true" aria-label={title}>
        <div className="drawer-head">
          <div className="grow">
            {headerExtra}
            <h3 className="drawer-title">{title}</h3>
            {subtitle && <div className="small muted mt-1">{subtitle}</div>}
          </div>
          <button ref={closeRef} className="modal-close" onClick={onClose} aria-label="Close panel"><X size={18} /></button>
        </div>
        <div className="drawer-body">{children}</div>
      </aside>
    </div>,
    document.body,
  );
}

// ---------------------------------------------------------------- toasts

type ToastKind = "success" | "error" | "info";
interface ToastItem { id: number; message: string; kind: ToastKind; }
interface ToastContextValue { push: (message: string, kind?: ToastKind) => void; }
const ToastContext = createContext<ToastContextValue>({ push: () => undefined });

export function useToast(): ToastContextValue {
  return useContext(ToastContext);
}

export function ToastProvider({ children }: { children: ReactNode }) {
  const [items, setItems] = useState<ToastItem[]>([]);
  const counter = useRef(0);
  const value = useMemo<ToastContextValue>(() => ({
    push: (message, kind = "info") => {
      const id = ++counter.current;
      setItems((prev) => [...prev.slice(-3), { id, message, kind }]);
      window.setTimeout(() => setItems((prev) => prev.filter((t) => t.id !== id)), kind === "error" ? 8000 : 5000);
    },
  }), []);
  return (
    <ToastContext.Provider value={value}>
      {children}
      {createPortal(
        <div className="toast-stack" aria-live="polite">
          {items.map((t) => (
            <div key={t.id} className={cx("toast", t.kind)} role="status">
              {t.kind === "success" ? <CheckCircle2 size={16} color="var(--green)" /> : t.kind === "error" ? <XCircle size={16} color="var(--red)" /> : <Info size={16} color="var(--blue)" />}
              <div className="grow">{t.message}</div>
              <button className="modal-close" style={{ width: 22, height: 22 }} onClick={() => setItems((prev) => prev.filter((x) => x.id !== t.id))} aria-label="Dismiss notification"><X size={13} /></button>
            </div>
          ))}
        </div>,
        document.body,
      )}
    </ToastContext.Provider>
  );
}

export function StatCard({ icon, label, value, sub, tone = "default" }: { icon: ReactNode; label: string; value: string | number; sub?: string; tone?: "default" | "green" | "amber" | "red" | "blue" }) {
  return (
    <div className="kpi">
      <div className={cx("kpi-icon", tone !== "default" && tone)}>{icon}</div>
      <div className="grow">
        <div className="kpi-label">{label}</div>
        <div className="kpi-value">{value}</div>
        {sub && <div className="kpi-sub" title={sub}>{sub}</div>}
      </div>
    </div>
  );
}

export function InfoTip({ children }: { children: ReactNode }) {
  return <span className="tip"><Info size={12} />{children}</span>;
}
