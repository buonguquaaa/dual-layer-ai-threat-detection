// Typed client for the FastAPI backend (same-origin; Vite dev server / nginx proxy /api and /ws).

export type Layer = "network" | "web_http";
export type Severity = "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";
export type Triage = "NEW" | "INVESTIGATING" | "TRUE_POSITIVE" | "FALSE_POSITIVE";

export interface Mitre { id: string; name: string; tactic: string; url: string }

export interface ThreatEvent {
  id: string;
  created_at: string;
  event_time: string;
  layer: Layer;
  sensor: string;
  detection_type: string;
  category: string;
  threat_score: number;
  severity: Severity;
  source_ip: string | null;
  source_port: number | null;
  dest_ip: string | null;
  dest_port: number | null;
  protocol: string | null;
  http_method: string | null;
  http_uri: string | null;
  http_status: number | null;
  user_agent: string | null;
  country: string | null;
  mitre_technique: string | null;
  mitre_tactic: string | null;
  mitre: Mitre[];
  summary: string;
  job_id: string | null;
  triage_status: Triage;
  analyst_notes: string | null;
  triaged_by: string | null;
  triaged_at: string | null;
}

export interface MatchedRule { rule_id: string; name: string; severity: Severity; score: number; mitre: string[]; target: string; evidence: string; crs_ref: string }

export interface NetworkDetails {
  fusion_type: string; original_fusion_type: string; ml_score: number; ml_score_normalised: number; ml_alert: boolean;
  ml_category: string; ml_reasons: string[]; signature: string | null; signature_category: string | null;
  signature_severity: number | null; signature_is_noise: boolean; bundle: string; service: string; flag: string;
  five_tuple: { src_ip: string; src_port: number; dest_ip: string; dest_port: number; proto: string };
  flow_count: number; distinct_dest_ips: number; sample_dest_ips: string[]; distinct_src_ports: number;
  total_src_bytes: number; total_dst_bytes: number; first_seen: number; last_seen: number; duration: number;
}

export interface WebDetails {
  request: { method: string; path: string; query: string; status: number; response_size: number; user_agent: string; referer: string; body: string; raw: string; timestamp: string };
  matched_rules: MatchedRule[]; rule_score: number; ml_score: number | null;
  ml_components: { ae?: number; rf?: number; if?: number }; model_version: string | null;
  window_60s: Record<string, number>; geo: Record<string, unknown>; features: Record<string, number>;
}

export interface ThreatDetail extends ThreatEvent { raw_details: Partial<NetworkDetails & WebDetails> & Record<string, unknown> }
export interface ThreatPage { items: ThreatEvent[]; total: number; limit: number; offset: number }

export interface Job {
  id: string; created_at: string; finished_at: string | null; kind: "pcap" | "eve"; source_name: string; bundle: string;
  status: "queued" | "running" | "done" | "failed"; error: string | null; summary: Record<string, any>;
}

export interface Stats {
  window_hours: number;
  total_events: number;
  by_layer: Record<Layer, { total: number; by_severity: Record<Severity, number> }>;
  combined_by_severity: Record<Severity, number>;
  triage: Record<Triage, number>;
  top_attackers: { source_ip: string; events: number; max_score: number; network: number; web_http: number; country: string | null; both_layers: boolean }[];
  mitre_tactics: { tactic: string; network: number; web_http: number; total: number }[];
  mitre_techniques: { technique: string; count: number }[];
  top_categories: { layer: Layer; category: string; count: number }[];
  timeline: { bucket: string; network: number; web_http: number }[];
  traffic: Partial<Record<Layer, { scored: number; flagged: number }>>;
}

export type Filters = {
  layer?: Layer | ""; severity?: Severity[]; triage_status?: Triage[]; source_ip?: string; q?: string;
  job_id?: string; limit?: number; offset?: number; sort?: string;
};

const API_KEY_STORAGE = "tdp.apiKey";
export const apiKey = {
  get: () => localStorage.getItem(API_KEY_STORAGE) ?? "",
  set: (v: string) => (v ? localStorage.setItem(API_KEY_STORAGE, v) : localStorage.removeItem(API_KEY_STORAGE)),
};

export class ApiError extends Error {
  constructor(public status: number, message: string) { super(message); }
}

async function request<T>(path: string, init: RequestInit = {}): Promise<T> {
  const headers = new Headers(init.headers);
  const key = apiKey.get();
  if (key) headers.set("X-API-Key", key);
  if (init.body && !(init.body instanceof FormData) && !headers.has("Content-Type")) headers.set("Content-Type", "application/json");
  const res = await fetch(path, { ...init, headers });
  if (!res.ok) {
    let msg = res.statusText;
    try { const j = await res.json(); msg = typeof j.detail === "string" ? j.detail : JSON.stringify(j.detail ?? j); } catch { /* not json */ }
    throw new ApiError(res.status, msg);
  }
  const ct = res.headers.get("content-type") ?? "";
  return (ct.includes("application/json") ? res.json() : res.text()) as Promise<T>;
}

function qs(params: Record<string, unknown>): string {
  const p = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) {
    if (v === undefined || v === null || v === "") continue;
    if (Array.isArray(v)) v.forEach((x) => p.append(k, String(x)));
    else p.set(k, String(v));
  }
  const s = p.toString();
  return s ? `?${s}` : "";
}

export const api = {
  health: () => request<any>("/health"),
  stats: (hours = 720) => request<Stats>(`/api/v1/stats${qs({ hours })}`),
  threats: (f: Filters) => request<ThreatPage>(`/api/v1/threats${qs(f)}`),
  threat: (id: string) => request<ThreatDetail>(`/api/v1/threats/${id}`),
  triage: (id: string, status: Triage, analyst_notes?: string, analyst?: string) =>
    request<ThreatEvent>(`/api/v1/threats/${id}/triage`, { method: "PATCH", body: JSON.stringify({ status, analyst_notes, analyst }) }),
  reportUrl: (id: string, format: "markdown" | "json") => `/api/v1/threats/${id}/report?format=${format}`,
  samples: () => request<{ samples: { name: string; kind: "eve" | "pcap"; size_bytes: number; description: string; runnable: boolean }[]; suricata_mode: string }>("/api/v1/network/samples"),
  bundles: () => request<{ default: string; bundles: { name: string; file: string; available: boolean }[] }>("/api/v1/network/bundles"),
  jobs: () => request<Job[]>("/api/v1/network/jobs"),
  job: (id: string) => request<Job>(`/api/v1/network/jobs/${id}`),
  jobFlows: (id: string, onlyFlagged: boolean) => request<{ total: number; rows: Record<string, any>[] }>(`/api/v1/network/jobs/${id}/flows${qs({ only_flagged: onlyFlagged, limit: 1000 })}`),
  flowsCsvUrl: (id: string) => `/api/v1/network/jobs/${id}/flows.csv`,
  analyze: (kind: "eve" | "pcap", opts: { file?: File; sample?: string; bundle: string }) => {
    const fd = new FormData();
    if (opts.file) fd.append("file", opts.file);
    if (opts.sample) fd.append("sample", opts.sample);
    fd.append("bundle", opts.bundle);
    return request<Job>(`/api/v1/network/analyze-${kind}`, { method: "POST", body: fd });
  },
  ingest: (lines: string[]) => request<any>("/api/v1/ingest/http-batch", { method: "POST", body: JSON.stringify({ lines }) }),
  models: () => request<any>("/api/v1/models/status"),
  retrain: (include_feedback = true) => request<{ run_id: string; status: string; feedback_labels: number; message: string }>("/api/v1/models/retrain", { method: "POST", body: JSON.stringify({ include_feedback }) }),
  run: (id: string) => request<any>(`/api/v1/models/runs/${id}`),
};

export async function download(url: string, filename: string) {
  const headers: Record<string, string> = {};
  const key = apiKey.get();
  if (key) headers["X-API-Key"] = key;
  const res = await fetch(url, { headers });
  if (!res.ok) throw new ApiError(res.status, res.statusText);
  const blob = await res.blob();
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download = filename;
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 2000);
}
