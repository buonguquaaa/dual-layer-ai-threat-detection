import type { ReactNode } from "react";
import type { Layer, Severity, Triage } from "../lib/api";
import { LAYER_LABEL, SEV_COLOR, TRIAGE_LABEL } from "../lib/format";

export function SeverityBadge({ s }: { s: Severity }) {
  return <span className={`badge sev sev-${s.toLowerCase()}`}>{s}</span>;
}

export function LayerBadge({ l }: { l: Layer }) {
  return <span className={`badge layer layer-${l}`}>[{LAYER_LABEL[l]}]</span>;
}

export function TriageBadge({ t }: { t: Triage }) {
  return <span className={`badge triage triage-${t.toLowerCase()}`}>{TRIAGE_LABEL[t]}</span>;
}

export function ScoreBar({ v, color, label }: { v: number | null | undefined; color?: string; label?: string }) {
  const pct = Math.round(Math.max(0, Math.min(1, v ?? 0)) * 100);
  const c = color ?? (pct >= 90 ? SEV_COLOR.CRITICAL : pct >= 70 ? SEV_COLOR.HIGH : pct >= 50 ? SEV_COLOR.MEDIUM : SEV_COLOR.LOW);
  return (
    <div className="scorebar" title={label ? `${label}: ${(v ?? 0).toFixed(3)}` : undefined}>
      {label && <span className="scorebar-label">{label}</span>}
      <div className="scorebar-track"><div className="scorebar-fill" style={{ width: `${pct}%`, background: c }} /></div>
      <span className="scorebar-val mono">{v === null || v === undefined ? "—" : v.toFixed(2)}</span>
    </div>
  );
}

export function Card({ title, children, actions, className = "" }: { title?: ReactNode; children: ReactNode; actions?: ReactNode; className?: string }) {
  return (
    <section className={`card ${className}`}>
      {(title || actions) && (
        <header className="card-head">
          <h3>{title}</h3>
          <div className="card-actions">{actions}</div>
        </header>
      )}
      {children}
    </section>
  );
}

export function Kpi({ label, value, sub, accent }: { label: string; value: ReactNode; sub?: ReactNode; accent?: string }) {
  return (
    <div className="kpi" style={accent ? { borderTopColor: accent } : undefined}>
      <div className="kpi-label">{label}</div>
      <div className="kpi-value">{value}</div>
      {sub && <div className="kpi-sub">{sub}</div>}
    </div>
  );
}

export function Empty({ children }: { children: ReactNode }) {
  return <div className="empty">{children}</div>;
}

export function ErrorBox({ error }: { error: unknown }) {
  if (!error) return null;
  return <div className="error">{error instanceof Error ? error.message : String(error)}</div>;
}

export function KV({ rows }: { rows: [ReactNode, ReactNode][] }) {
  return (
    <dl className="kv">
      {rows.map(([k, v], i) => (
        <div key={i} className="kv-row"><dt>{k}</dt><dd>{v ?? "—"}</dd></div>
      ))}
    </dl>
  );
}
