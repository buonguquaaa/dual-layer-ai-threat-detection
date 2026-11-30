import type { Layer, Severity, Triage } from "./api";

export const SEV_ORDER: Severity[] = ["CRITICAL", "HIGH", "MEDIUM", "LOW"];
export const SEV_COLOR: Record<Severity, string> = {
  CRITICAL: "#f43f5e", HIGH: "#f97316", MEDIUM: "#eab308", LOW: "#64748b",
};
export const LAYER_COLOR: Record<Layer, string> = { network: "#38bdf8", web_http: "#a78bfa" };
export const LAYER_LABEL: Record<Layer, string> = { network: "MẠNG", web_http: "WEB/HTTP" };
export const TRIAGE_LABEL: Record<Triage, string> = {
  NEW: "Mới", INVESTIGATING: "Đang điều tra", TRUE_POSITIVE: "Tấn công thật (TP)", FALSE_POSITIVE: "Báo nhầm (FP)",
};

export const fmtTime = (iso?: string | null) => {
  if (!iso) return "—";
  const d = new Date(iso);
  return d.toLocaleString("vi-VN", { month: "short", day: "2-digit", hour: "2-digit", minute: "2-digit", second: "2-digit" });
};
export const fmtAgo = (ms: number) => {
  const s = Math.max(0, Math.round((Date.now() - ms) / 1000));
  if (s < 60) return `${s} giây trước`;
  if (s < 3600) return `${Math.round(s / 60)} phút trước`;
  return `${Math.round(s / 3600)} giờ trước`;
};
export const fmtNum = (n?: number | null) => (n === undefined || n === null ? "—" : n.toLocaleString());
export const fmtPct = (n?: number | null, digits = 1) => (n === undefined || n === null || Number.isNaN(n) ? "—" : `${(n * 100).toFixed(digits)}%`);
export const fmtBytes = (b?: number | null) => {
  if (b === undefined || b === null) return "—";
  if (b < 1024) return `${b} B`;
  if (b < 1024 ** 2) return `${(b / 1024).toFixed(1)} KB`;
  return `${(b / 1024 ** 2).toFixed(1)} MB`;
};
export const target = (e: { layer: Layer; dest_ip: string | null; dest_port: number | null; http_method: string | null; http_uri: string | null }) =>
  e.layer === "web_http" ? `${e.http_method ?? ""} ${e.http_uri ?? ""}`.trim() : `${e.dest_ip ?? "?"}:${e.dest_port ?? "?"}`;
