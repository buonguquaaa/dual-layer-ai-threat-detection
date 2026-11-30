import { useEffect, useState } from "react";
import { keepPreviousData, useQuery, useQueryClient } from "@tanstack/react-query";
import { Pause, Play, RefreshCw, Trash2 } from "lucide-react";
import { api, type Filters, type Layer, type Severity, type Triage } from "../lib/api";
import { onWsMessage, useLive } from "../lib/store";
import { fmtAgo, fmtTime, target, TRIAGE_LABEL } from "../lib/format";
import { Card, Empty, ErrorBox, LayerBadge, ScoreBar, SeverityBadge, TriageBadge } from "../components/ui";

const SEVS: Severity[] = ["CRITICAL", "HIGH", "MEDIUM", "LOW"];
const TRIAGES: Triage[] = ["NEW", "INVESTIGATING", "TRUE_POSITIVE", "FALSE_POSITIVE"];

export function Monitor() {
  const { alerts, paused, setPaused, clear, markSeen, select, status } = useLive();
  const qc = useQueryClient();
  const [f, setF] = useState<Filters>({ layer: "", severity: [], triage_status: [], source_ip: "", q: "", limit: 50, offset: 0 });
  const [, tick] = useState(0);
  useEffect(() => { markSeen(); }, [alerts.length, markSeen]);
  useEffect(() => { const t = setInterval(() => tick((x) => x + 1), 5000); return () => clearInterval(t); }, []);
  useEffect(() => onWsMessage((m) => { if (m.type === "threat" || m.type === "triage") qc.invalidateQueries({ queryKey: ["threats", "list"] }); }), [qc]);

  const list = useQuery({ queryKey: ["threats", "list", f], queryFn: () => api.threats(f), placeholderData: keepPreviousData });
  const set = (patch: Partial<Filters>) => setF((x) => ({ ...x, offset: 0, ...patch }));
  const toggle = <T,>(arr: T[] | undefined, v: T) => (arr?.includes(v) ? arr.filter((x) => x !== v) : [...(arr ?? []), v]);

  return (
    <div className="page">
      <header className="page-head">
        <div><h1>Giám sát trực tiếp & xử lý cảnh báo</h1><p className="muted">Cảnh báo từ mức MEDIUM trở lên của cả 2 sensor, đẩy thời gian thực qua <code>/ws/alerts</code>. Bấm vào một dòng để điều tra.</p></div>
      </header>

      <Card title={<>Luồng cảnh báo trực tiếp <span className={`dot dot-${status}`} /> <span className="muted small">đã nhận {alerts.length}</span></>}
        actions={<>
          <button className="btn" onClick={() => setPaused(!paused)}>{paused ? <><Play size={14} /> Tiếp tục</> : <><Pause size={14} /> Tạm dừng</>}</button>
          <button className="btn" onClick={clear}><Trash2 size={14} /> Xoá</button>
        </>}>
        {alerts.length ? (
          <div className="feed">
            {alerts.slice(0, 40).map((a) => (
              <div key={a.id} className={`feed-row sev-row-${a.severity.toLowerCase()} ${Date.now() - a.receivedAt < 4000 ? "flash" : ""}`} onClick={() => select(a.id)}>
                <LayerBadge l={a.layer} />
                <SeverityBadge s={a.severity} />
                <span className="feed-score mono">{a.threat_score.toFixed(2)}</span>
                <span className="feed-cat">{a.category}</span>
                <span className="mono feed-ip">{a.source_ip}</span>
                <span className="feed-target truncate mono">{target(a)}</span>
                {a.mitre_technique && <span className="chip static">{a.mitre_technique}</span>}
                <span className="muted small feed-ago">{fmtAgo(a.receivedAt)}</span>
              </div>
            ))}
          </div>
        ) : <Empty>Đang chờ cảnh báo… thử chạy <code>python dev-log/simulate.py --scenario mixed</code> hoặc phân tích một mẫu mạng.</Empty>}
      </Card>

      <Card title={`Danh sách cảnh báo (${list.data?.total ?? "…"})`} actions={<button className="btn" onClick={() => list.refetch()}><RefreshCw size={14} /> Làm mới</button>}>
        <div className="filters">
          <select value={f.layer} onChange={(e) => set({ layer: e.target.value as Layer | "" })}>
            <option value="">Tất cả các tầng</option><option value="network">Mạng</option><option value="web_http">Web / HTTP</option>
          </select>
          <div className="seg">{SEVS.map((s) => (
            <button key={s} className={f.severity?.includes(s) ? "on" : ""} onClick={() => set({ severity: toggle(f.severity, s) })}>{s}</button>
          ))}</div>
          <div className="seg">{TRIAGES.map((t) => (
            <button key={t} className={f.triage_status?.includes(t) ? "on" : ""} onClick={() => set({ triage_status: toggle(f.triage_status, t) })}>{TRIAGE_LABEL[t]}</button>
          ))}</div>
          <input placeholder="IP nguồn" value={f.source_ip} onChange={(e) => set({ source_ip: e.target.value.trim() })} />
          <input placeholder="Tìm trong mô tả / URI" value={f.q} onChange={(e) => set({ q: e.target.value })} />
        </div>
        <ErrorBox error={list.error} />
        <table className="table clickable">
          <thead><tr><th>Thời điểm</th><th>Tầng</th><th>Mức độ</th><th>Điểm</th><th>Kiểu phát hiện</th><th>Loại</th><th>Nguồn</th><th>Mục tiêu</th><th>MITRE</th><th>Xử lý</th></tr></thead>
          <tbody>
            {list.data?.items.map((e) => (
              <tr key={e.id} onClick={() => select(e.id)}>
                <td className="nowrap small">{fmtTime(e.event_time)}</td>
                <td><LayerBadge l={e.layer} /></td>
                <td><SeverityBadge s={e.severity} /></td>
                <td style={{ minWidth: 110 }}><ScoreBar v={e.threat_score} /></td>
                <td className="small mono">{e.detection_type}</td>
                <td>{e.category}</td>
                <td className="mono">{e.source_ip}</td>
                <td className="mono small truncate" style={{ maxWidth: 320 }} title={target(e)}>{target(e)}</td>
                <td className="mono small">{e.mitre_technique ?? "—"}</td>
                <td><TriageBadge t={e.triage_status} /></td>
              </tr>
            ))}
          </tbody>
        </table>
        {list.data && list.data.total > (f.limit ?? 50) && (
          <div className="pager">
            <button className="btn" disabled={!f.offset} onClick={() => setF((x) => ({ ...x, offset: Math.max(0, (x.offset ?? 0) - (x.limit ?? 50)) }))}>Trước</button>
            <span className="muted small">{(f.offset ?? 0) + 1}–{Math.min((f.offset ?? 0) + (f.limit ?? 50), list.data.total)} / {list.data.total}</span>
            <button className="btn" disabled={(f.offset ?? 0) + (f.limit ?? 50) >= list.data.total} onClick={() => setF((x) => ({ ...x, offset: (x.offset ?? 0) + (x.limit ?? 50) }))}>Sau</button>
          </div>
        )}
      </Card>
    </div>
  );
}
