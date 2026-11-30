import { useEffect, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { CheckCircle2, Download, FileJson, Search, X, XCircle } from "lucide-react";
import { api, download, type ThreatDetail, type Triage } from "../lib/api";
import { useLive } from "../lib/store";
import { fmtBytes, fmtTime } from "../lib/format";
import { ErrorBox, KV, LayerBadge, ScoreBar, SeverityBadge, TriageBadge } from "./ui";

export function ThreatDrawer() {
  const id = useLive((s) => s.selectedId);
  const select = useLive((s) => s.select);
  const qc = useQueryClient();
  const q = useQuery({ queryKey: ["threat", id], queryFn: () => api.threat(id!), enabled: !!id });
  const [notes, setNotes] = useState("");
  const [analyst, setAnalyst] = useState(() => localStorage.getItem("tdp.analyst") ?? "soc-analyst");

  useEffect(() => { setNotes(q.data?.analyst_notes ?? ""); }, [q.data?.id, q.data?.analyst_notes]);
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => e.key === "Escape" && select(null);
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [select]);

  const triage = useMutation({
    mutationFn: (status: Triage) => { localStorage.setItem("tdp.analyst", analyst); return api.triage(id!, status, notes, analyst); },
    onSuccess: () => { qc.invalidateQueries({ queryKey: ["threat", id] }); qc.invalidateQueries({ queryKey: ["threats"] }); qc.invalidateQueries({ queryKey: ["stats"] }); },
  });

  if (!id) return null;
  const e = q.data;
  return (
    <div className="drawer-backdrop" onClick={() => select(null)}>
      <aside className="drawer" onClick={(ev) => ev.stopPropagation()} role="dialog" aria-label="Chi tiết cảnh báo">
        <header className="drawer-head">
          <div>
            {e && <div className="row gap"><LayerBadge l={e.layer} /><SeverityBadge s={e.severity} /><TriageBadge t={e.triage_status} /></div>}
            <h2>{e ? e.category : "Đang tải…"}</h2>
            {e && <p className="muted">{e.summary}</p>}
          </div>
          <button className="icon-btn" onClick={() => select(null)} aria-label="Đóng"><X size={18} /></button>
        </header>
        <ErrorBox error={q.error} />
        {e && (
          <div className="drawer-body">
            <ScoreBar v={e.threat_score} label="Điểm đe doạ" />
            <KV rows={[
              ["Loại phát hiện", <code>{e.detection_type}</code>],
              ["Thời điểm", fmtTime(e.event_time)],
              ["Nguồn", <code>{e.source_ip}{e.source_port ? `:${e.source_port}` : ""}</code>],
              ["Đích", e.dest_ip ? <code>{e.dest_ip}:{e.dest_port}/{e.protocol}</code> : e.protocol],
              ["Sensor", <code>{e.sensor}</code>],
              ["Quốc gia", e.country],
            ]} />
            <h4>MITRE ATT&CK</h4>
            <div className="chips">
              {e.mitre.length ? e.mitre.map((m) => (
                <a key={m.id} className="chip" href={m.url} target="_blank" rel="noreferrer" title={m.tactic}>{m.id} · {m.name}</a>
              )) : <span className="muted">chưa ánh xạ</span>}
            </div>
            {e.layer === "network" ? <NetworkEvidence e={e} /> : <WebEvidence e={e} />}

            <h4>Phân loại của analyst (triage)</h4>
            <div className="triage-box">
              <div className="row gap">
                <label className="field grow">Người xử lý<input value={analyst} onChange={(x) => setAnalyst(x.target.value)} maxLength={64} /></label>
              </div>
              <textarea placeholder="Ghi chú: đã kiểm tra gì, phạm vi ảnh hưởng, quyết định…" value={notes} onChange={(x) => setNotes(x.target.value)} rows={3} />
              <div className="row gap wrap">
                <button className="btn" disabled={triage.isPending} onClick={() => triage.mutate("INVESTIGATING")}><Search size={14} /> Đang điều tra</button>
                <button className="btn btn-danger" disabled={triage.isPending} onClick={() => triage.mutate("TRUE_POSITIVE")}><CheckCircle2 size={14} /> Tấn công thật</button>
                <button className="btn btn-ok" disabled={triage.isPending} onClick={() => triage.mutate("FALSE_POSITIVE")}><XCircle size={14} /> Báo nhầm</button>
              </div>
              <ErrorBox error={triage.error} />
              {e.triaged_at && <p className="muted small">Cập nhật lần cuối {fmtTime(e.triaged_at)} bởi {e.triaged_by}</p>}
              {e.layer === "web_http" && <p className="muted small">Nhãn TP/FP trên cảnh báo web sẽ được dùng khi huấn luyện lại mô hình ONNX (human-in-the-loop).</p>}
            </div>

            <h4>Xuất báo cáo sự cố</h4>
            <div className="row gap">
              <button className="btn" onClick={() => download(api.reportUrl(e.id, "markdown"), `incident_${e.id.slice(0, 8)}.md`)}><Download size={14} /> Markdown</button>
              <button className="btn" onClick={() => download(api.reportUrl(e.id, "json"), `incident_${e.id.slice(0, 8)}.json`)}><FileJson size={14} /> JSON</button>
            </div>
          </div>
        )}
      </aside>
    </div>
  );
}

function NetworkEvidence({ e }: { e: ThreatDetail }) {
  const d = e.raw_details;
  return (
    <>
      <h4>Kết hợp chữ ký Suricata + ML</h4>
      <KV rows={[
        ["Kiểu kết hợp", <code>{d.fusion_type}</code>],
        ["Bộ phát hiện gốc", <code>{d.original_fusion_type}</code>],
        ["5-tuple", d.five_tuple && <code>{d.five_tuple.src_ip}:{d.five_tuple.src_port} → {d.five_tuple.dest_ip}:{d.five_tuple.dest_port}/{d.five_tuple.proto}</code>],
        ["Dịch vụ / cờ TCP", `${d.service ?? "?"} / ${d.flag ?? "?"}`],
        ["Chữ ký Suricata", d.signature ? <span>{d.signature}{d.signature_is_noise && <em className="muted"> (nhiễu decoder, không tính)</em>}</span> : "—"],
        ["Nhóm chữ ký", d.signature_category],
        ["Số flow được gộp", `${d.flow_count ?? 1} flow · ${d.distinct_dest_ips ?? 1} máy đích · ${d.distinct_src_ports ?? 1} cổng nguồn`],
        ["Dung lượng", `${fmtBytes(d.total_src_bytes)} gửi / ${fmtBytes(d.total_dst_bytes)} nhận`],
        ["Bundle", <code>{d.bundle}</code>],
      ]} />
      <h4>Random Forest</h4>
      <ScoreBar v={d.ml_score} label="P(attack)" />
      <ScoreBar v={d.ml_score_normalised} label="Đã hiệu chỉnh" />
      <p className="muted small">Lớp dự đoán <code>{d.ml_category}</code> — các đặc trưng lệch nhiều nhất so với traffic bình thường:</p>
      <ul className="reasons">{(d.ml_reasons ?? []).map((r) => <li key={r}><code>{r}</code></li>)}</ul>
      {!!d.sample_dest_ips?.length && d.sample_dest_ips.length > 1 && (
        <p className="muted small">Máy đích: {d.sample_dest_ips.join(", ")}{(d.distinct_dest_ips ?? 0) > d.sample_dest_ips.length ? " …" : ""}</p>
      )}
    </>
  );
}

function WebEvidence({ e }: { e: ThreatDetail }) {
  const d = e.raw_details;
  const r = d.request;
  const comp = d.ml_components ?? {};
  return (
    <>
      <h4>Request HTTP</h4>
      <pre className="payload">{r ? `${r.method} ${r.path}${r.query ? "?" + r.query : ""}\nStatus: ${r.status}  Size: ${r.response_size}\nUser-Agent: ${r.user_agent || "—"}${r.referer ? "\nReferer: " + r.referer : ""}${r.body ? "\n\n" + r.body : ""}` : e.http_uri}</pre>
      {Number(d.occurrences ?? 1) > 1 && (
        <>
          <h4>Đã gộp ×{String(d.occurrences)} lần lặp</h4>
          <p className="muted small">Cùng IP nguồn · loại tấn công · kiểu phát hiện trong cửa sổ gộp ({String(d.first_seen ?? "")} → {String(d.last_seen ?? "")}).</p>
          <ul className="reasons">{((d.sample_uris as string[]) ?? []).map((u, i) => <li key={i}><code className="break">{u}</code></li>)}</ul>
        </>
      )}
      <h4>Rule (kiểu ModSecurity CRS) bị khớp</h4>
      {d.matched_rules?.length ? (
        <table className="table compact">
          <thead><tr><th>Rule</th><th>Mức</th><th>Vị trí</th><th>Bằng chứng</th></tr></thead>
          <tbody>{d.matched_rules.map((m) => (
            <tr key={m.rule_id + m.target}><td><code>{m.rule_id}</code> {m.name}<div className="muted small">{m.mitre.join(", ")} {m.crs_ref}</div></td>
              <td><SeverityBadge s={m.severity} /></td><td>{m.target}</td><td className="mono small break">{m.evidence}</td></tr>
          ))}</tbody>
        </table>
      ) : <p className="muted">Không rule nào khớp — chỉ ML phát hiện.</p>}
      <h4>Mô hình ONNX ensemble <span className="muted small">{d.model_version}</span></h4>
      <ScoreBar v={comp.ae} label="Autoencoder" color="#22d3ee" />
      <ScoreBar v={comp.rf} label="Random Forest" color="#a78bfa" />
      <ScoreBar v={comp.if} label="Isolation Forest" color="#f472b6" />
      <ScoreBar v={d.ml_score} label="Ensemble (gộp)" />
      <ScoreBar v={d.rule_score} label="Điểm rule" />
      <h4>Thống kê 60 giây của {e.source_ip}</h4>
      <div className="chips">
        {Object.entries(d.window_60s ?? {}).map(([k, v]) => <span key={k} className="chip static">{k}: {typeof v === "number" ? +v.toFixed(3) : String(v)}</span>)}
      </div>
    </>
  );
}
