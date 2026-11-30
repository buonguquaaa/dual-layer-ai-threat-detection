import { useEffect } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Bar, BarChart, CartesianGrid, Legend, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { api, type Layer } from "../lib/api";
import { onWsMessage, useLive } from "../lib/store";
import { LAYER_COLOR, LAYER_LABEL, SEV_COLOR, SEV_ORDER, fmtNum } from "../lib/format";
import { Card, Empty, ErrorBox, Kpi } from "../components/ui";

const tooltipStyle = { background: "#0f172a", border: "1px solid #1e293b", borderRadius: 8, color: "#e2e8f0" };

export function Overview() {
  const qc = useQueryClient();
  const stats = useQuery({ queryKey: ["stats"], queryFn: () => api.stats(), refetchInterval: 20000 });
  const select = useLive((s) => s.select);
  useEffect(() => onWsMessage((m) => {
    if (m.type === "threat" || m.type === "job" || m.type === "triage") qc.invalidateQueries({ queryKey: ["stats"] });
  }), [qc]);

  const s = stats.data;
  if (stats.error) return <ErrorBox error={stats.error} />;
  if (!s) return <div className="muted">Đang tải…</div>;

  const sevByLayer = SEV_ORDER.map((sev) => ({ severity: sev, network: s.by_layer.network?.by_severity[sev] ?? 0, web_http: s.by_layer.web_http?.by_severity[sev] ?? 0 }));
  const timeline = s.timeline.map((t) => ({ ...t, label: new Date(t.bucket).toLocaleString(undefined, { day: "2-digit", hour: "2-digit" }) }));
  const crit = s.combined_by_severity.CRITICAL + s.combined_by_severity.HIGH;
  const open = s.triage.NEW + s.triage.INVESTIGATING;
  const labelled = s.triage.TRUE_POSITIVE + s.triage.FALSE_POSITIVE;

  return (
    <div className="page">
      <header className="page-head">
        <div><h1>Tổng quan mối đe doạ</h1><p className="muted">Tầng mạng (Suricata + Random Forest) và tầng Web HTTP (rule CRS + ONNX ensemble) trên một màn hình — {Math.round(s.window_hours / 24)} ngày gần nhất.</p></div>
      </header>

      <div className="kpis">
        <Kpi label="Tổng cảnh báo" value={fmtNum(s.total_events)} sub={`đã chấm ${fmtNum(s.traffic.network?.scored)} flow · ${fmtNum(s.traffic.web_http?.scored)} request HTTP`} />
        <Kpi label="Nghiêm trọng + Cao" value={fmtNum(crit)} accent={SEV_COLOR.CRITICAL} sub={`${s.combined_by_severity.CRITICAL} mức CRITICAL`} />
        <Kpi label="Tầng mạng" value={fmtNum(s.by_layer.network?.total)} accent={LAYER_COLOR.network} sub="Sự cố từ Hybrid NIDS" />
        <Kpi label="Tầng Web / HTTP" value={fmtNum(s.by_layer.web_http?.total)} accent={LAYER_COLOR.web_http} sub="Request vượt ngưỡng lưu" />
        <Kpi label="Chờ xử lý" value={fmtNum(open)} accent="#eab308" sub={`${s.triage.NEW} mới · ${s.triage.INVESTIGATING} đang điều tra`} />
        <Kpi label="Tỉ lệ cảnh báo đúng" value={labelled ? `${Math.round((s.triage.TRUE_POSITIVE / labelled) * 100)}%` : "—"} accent="#22c55e" sub={`${s.triage.TRUE_POSITIVE} TP / ${s.triage.FALSE_POSITIVE} FP`} />
      </div>

      <div className="grid-2">
        <Card title="Cảnh báo theo giờ — Mạng vs Web HTTP (48 giờ)">
          {timeline.length ? (
            <ResponsiveContainer width="100%" height={240}>
              <BarChart data={timeline}>
                <CartesianGrid stroke="#1e293b" vertical={false} />
                <XAxis dataKey="label" stroke="#64748b" fontSize={11} />
                <YAxis stroke="#64748b" fontSize={11} allowDecimals={false} />
                <Tooltip contentStyle={tooltipStyle} />
                <Legend formatter={(v) => LAYER_LABEL[v as Layer] ?? v} />
                <Bar dataKey="network" stackId="a" fill={LAYER_COLOR.network} />
                <Bar dataKey="web_http" stackId="a" fill={LAYER_COLOR.web_http} radius={[3, 3, 0, 0]} />
              </BarChart>
            </ResponsiveContainer>
          ) : <Empty>Chưa có cảnh báo trong 48 giờ qua. Chạy <code>python dev-log/simulate.py --scenario mixed</code>.</Empty>}
        </Card>
        <Card title="Mức độ nghiêm trọng theo tầng">
          <ResponsiveContainer width="100%" height={240}>
            <BarChart data={sevByLayer} layout="vertical" margin={{ left: 20 }}>
              <CartesianGrid stroke="#1e293b" horizontal={false} />
              <XAxis type="number" stroke="#64748b" fontSize={11} allowDecimals={false} />
              <YAxis type="category" dataKey="severity" stroke="#64748b" fontSize={11} width={70} />
              <Tooltip contentStyle={tooltipStyle} />
              <Legend formatter={(v) => LAYER_LABEL[v as Layer] ?? v} />
              <Bar dataKey="network" fill={LAYER_COLOR.network} />
              <Bar dataKey="web_http" fill={LAYER_COLOR.web_http} />
            </BarChart>
          </ResponsiveContainer>
        </Card>
      </div>

      <div className="grid-2">
        <Card title="Chiến thuật MITRE ATT&CK">
          {s.mitre_tactics.length ? (
            <ResponsiveContainer width="100%" height={Math.max(180, s.mitre_tactics.length * 34)}>
              <BarChart data={s.mitre_tactics} layout="vertical" margin={{ left: 40 }}>
                <CartesianGrid stroke="#1e293b" horizontal={false} />
                <XAxis type="number" stroke="#64748b" fontSize={11} allowDecimals={false} />
                <YAxis type="category" dataKey="tactic" stroke="#94a3b8" fontSize={11} width={130} />
                <Tooltip contentStyle={tooltipStyle} />
                <Bar dataKey="network" stackId="t" fill={LAYER_COLOR.network} />
                <Bar dataKey="web_http" stackId="t" fill={LAYER_COLOR.web_http} />
              </BarChart>
            </ResponsiveContainer>
          ) : <Empty>Chưa có kỹ thuật nào được ánh xạ.</Empty>}
          <div className="chips mt">
            {s.mitre_techniques.slice(0, 14).map((t) => (
              <a key={t.technique} className="chip" target="_blank" rel="noreferrer" href={`https://attack.mitre.org/techniques/${t.technique.replace(".", "/")}/`}>{t.technique} · {t.count}</a>
            ))}
          </div>
        </Card>
        <Card title="IP tấn công nhiều nhất">
          {s.top_attackers.length ? (
            <table className="table">
              <thead><tr><th>IP nguồn</th><th>Số cảnh báo</th><th>Mạng</th><th>Web</th><th>Điểm cao nhất</th><th /></tr></thead>
              <tbody>
                {s.top_attackers.map((a) => (
                  <tr key={a.source_ip}>
                    <td className="mono">{a.source_ip} {a.country && <span className="muted small">{a.country}</span>}</td>
                    <td>{a.events}</td><td>{a.network}</td><td>{a.web_http}</td>
                    <td><span className="mono" style={{ color: a.max_score >= 0.9 ? SEV_COLOR.CRITICAL : a.max_score >= 0.7 ? SEV_COLOR.HIGH : SEV_COLOR.MEDIUM }}>{a.max_score.toFixed(2)}</span></td>
                    <td>{a.both_layers && <span className="badge both" title="Bị cả 2 sensor phát hiện">CẢ 2 TẦNG</span>}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          ) : <Empty>Chưa có IP tấn công.</Empty>}
        </Card>
      </div>

      <Card title="Loại tấn công phổ biến">
        <div className="chips">
          {s.top_categories.map((c) => (
            <span key={c.layer + c.category} className={`chip static layer-${c.layer}`}>{LAYER_LABEL[c.layer]} · {c.category} · {c.count}</span>
          ))}
        </div>
      </Card>
      <RecentCritical onOpen={select} />
    </div>
  );
}

function RecentCritical({ onOpen }: { onOpen: (id: string) => void }) {
  const q = useQuery({ queryKey: ["threats", "recent-critical"], queryFn: () => api.threats({ severity: ["CRITICAL", "HIGH"], triage_status: ["NEW"], limit: 8 }), refetchInterval: 20000 });
  return (
    <Card title="Cảnh báo Critical / High chưa xử lý">
      {q.data?.items.length ? (
        <table className="table clickable">
          <tbody>{q.data.items.map((e) => (
            <tr key={e.id} onClick={() => onOpen(e.id)}>
              <td><span className={`badge layer layer-${e.layer}`}>[{LAYER_LABEL[e.layer]}]</span></td>
              <td><span className={`badge sev sev-${e.severity.toLowerCase()}`}>{e.severity}</span></td>
              <td>{e.category}</td><td className="mono">{e.source_ip}</td><td className="truncate">{e.summary}</td>
            </tr>
          ))}</tbody>
        </table>
      ) : <Empty>Không còn gì chờ xử lý.</Empty>}
    </Card>
  );
}
