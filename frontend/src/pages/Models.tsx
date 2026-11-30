import { useEffect, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Bar, BarChart, CartesianGrid, ReferenceLine, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { RotateCw } from "lucide-react";
import { api } from "../lib/api";
import { onWsMessage } from "../lib/store";
import { fmtNum, fmtPct, fmtTime } from "../lib/format";
import { Card, Empty, ErrorBox, KV, Kpi, SeverityBadge } from "../components/ui";

const tooltipStyle = { background: "#0f172a", border: "1px solid #1e293b", borderRadius: 8, color: "#e2e8f0" };

export function Models() {
  const qc = useQueryClient();
  const m = useQuery({ queryKey: ["models"], queryFn: api.models, refetchInterval: (q) => (q.state.data?.web?.retrain_running ? 3000 : 30000) });
  const [runId, setRunId] = useState<string | null>(null);
  const retrain = useMutation({ mutationFn: () => api.retrain(true), onSuccess: (r) => { setRunId(r.run_id); qc.invalidateQueries({ queryKey: ["models"] }); } });
  const run = useQuery({ queryKey: ["run", runId], queryFn: () => api.run(runId!), enabled: !!runId, refetchInterval: (q) => (q.state.data?.status === "running" ? 2500 : false) });
  useEffect(() => onWsMessage((msg) => { if (msg.type === "model") qc.invalidateQueries({ queryKey: ["models"] }); }), [qc]);

  if (m.error) return <ErrorBox error={m.error} />;
  if (!m.data) return <div className="muted">Đang tải…</div>;
  const web = m.data.web;
  const net = m.data.network;
  const ens = web.metrics?.ensemble ?? {};
  const comps = ["ensemble", "rf", "ae", "if"].map((k) => ({ model: k.toUpperCase(), f1: web.metrics?.[k]?.f1, pr_auc: web.metrics?.[k]?.pr_auc, recall: web.metrics?.[k]?.recall }));
  const byKind = Object.entries(web.metrics?.recall_by_kind ?? {}).map(([kind, recall]) => ({ kind, recall: recall as number }));

  return (
    <div className="page">
      <header className="page-head"><div><h1>Sức khoẻ mô hình & Drift</h1><p className="muted">Mô hình Web ONNX ensemble (Autoencoder + Random Forest + Isolation Forest) và các bundle Hybrid NIDS cho tầng mạng.</p></div></header>

      <Card title={<>Web / HTTP — ONNX ensemble <code>{web.version ?? "chưa huấn luyện"}</code></>}
        actions={<button className="btn btn-primary" disabled={retrain.isPending || web.retrain_running} onClick={() => retrain.mutate()}>
          <RotateCw size={14} className={web.retrain_running ? "spin" : ""} /> {web.retrain_running ? "Đang huấn luyện lại…" : "Huấn luyện lại bằng nhãn analyst"}</button>}>
        <div className="kpis">
          <Kpi label="F1 (tập test)" value={ens.f1?.toFixed(3) ?? "—"} accent={ens.f1 >= web.gate?.f1 ? "#22c55e" : "#f43f5e"} sub={`ngưỡng duyệt ≥ ${web.gate?.f1}`} />
          <Kpi label="PR-AUC (tập test)" value={ens.pr_auc?.toFixed(3) ?? "—"} accent={ens.pr_auc >= web.gate?.pr_auc ? "#22c55e" : "#f43f5e"} sub={`ngưỡng duyệt ≥ ${web.gate?.pr_auc}`} />
          <Kpi label="Precision / Recall" value={`${fmtPct(ens.precision)} / ${fmtPct(ens.recall)}`} sub={`FPR ${fmtPct(ens.fpr, 2)} @ ${ens.threshold}`} />
          <Kpi label="Số dòng huấn luyện" value={fmtNum(web.splits?.train)} sub={`test ${fmtNum(web.splits?.test)} · chia theo ${web.splits?.grouped_by}`} />
          <Kpi label="Nhãn từ analyst" value={`${web.feedback_labels.true_positive} TP / ${web.feedback_labels.false_positive} FP`} sub="dùng ở lần huấn luyện tới (trọng số ×5)" />
          <Kpi label="Kiểm duyệt (gate)" value={web.gate?.passed ? "ĐẠT" : "—"} accent={web.gate?.passed ? "#22c55e" : "#64748b"} sub={web.trigger} />
        </div>
        {retrain.error && <ErrorBox error={retrain.error} />}
        {run.data && <div className={`notice ${run.data.status}`}>Run <code>{run.data.id.slice(0, 8)}</code>: <b>{run.data.status}</b> {run.data.message ?? ""}</div>}
        <div className="grid-2">
          <div>
            <h4>Chỉ số từng mô hình trên tập test</h4>
            <ResponsiveContainer width="100%" height={220}>
              <BarChart data={comps}>
                <CartesianGrid stroke="#1e293b" vertical={false} />
                <XAxis dataKey="model" stroke="#64748b" fontSize={11} />
                <YAxis domain={[0, 1]} stroke="#64748b" fontSize={11} />
                <Tooltip contentStyle={tooltipStyle} formatter={(v: any) => (typeof v === "number" ? v.toFixed(3) : v)} />
                <ReferenceLine y={0.8} stroke="#f43f5e" strokeDasharray="4 4" />
                <Bar dataKey="f1" fill="#38bdf8" /><Bar dataKey="pr_auc" fill="#a78bfa" /><Bar dataKey="recall" fill="#22c55e" />
              </BarChart>
            </ResponsiveContainer>
            <p className="muted small">Trọng số ({web.weights_mode === "learned" ? "học từ dữ liệu" : "cố định"}): AE {web.weights?.ae} · RF {web.weights?.rf} · IF {web.weights?.if}{web.blend_threshold ? ` · điểm vận hành ${web.blend_threshold.toFixed(3)} → 0.5 (FPR ≤ ${(web.fpr_budget * 100).toFixed(0)}% trên tập calibration)` : ""}. Sai lệch RF ONNX so với sklearn Δ = {web.metrics?.onnx_parity_max_abs_diff_rf}</p>
          </div>
          <div>
            <h4>Recall theo họ tấn công (tập test)</h4>
            <ResponsiveContainer width="100%" height={220}>
              <BarChart data={byKind}>
                <CartesianGrid stroke="#1e293b" vertical={false} />
                <XAxis dataKey="kind" stroke="#64748b" fontSize={10} interval={0} angle={-30} textAnchor="end" height={50} />
                <YAxis domain={[0, 1]} stroke="#64748b" fontSize={11} />
                <Tooltip contentStyle={tooltipStyle} formatter={(v: any) => (typeof v === "number" ? v.toFixed(3) : v)} />
                <Bar dataKey="recall" fill="#f97316" />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>
        <div className="grid-2">
          <div>
            <h4>Quy trình chống rò rỉ dữ liệu</h4>
            <KV rows={[
              ["Nguồn dữ liệu", (web.dataset?.sources ?? []).join(" + ")],
              ["Số dòng trước / sau khử trùng", `${fmtNum(web.dataset?.rows_before_dedup)} / ${fmtNum(web.dataset?.rows_after_dedup)}`],
              ["Bản trùng đã loại", fmtNum(web.dataset?.duplicates_removed)],
              ["Mẫu mâu thuẫn nhãn đã loại", fmtNum(web.dataset?.label_conflicts_removed)],
              ["Chia tập", "GroupShuffleSplit theo IP nguồn (train / calibration / test)"],
              ["Chuẩn hoá", "log1p + StandardScaler, chỉ fit trên tập train"],
              ["Vector đặc trưng", `${web.n_features} đặc trưng (23 request · 7 cửa sổ · 5 IP/GeoIP)`],
              ["Lưu cửa sổ / GeoIP", `${web.window_backend} / ${web.geoip_mode}`],
            ]} />
          </div>
          <div>
            <h4>Lịch sử huấn luyện</h4>
            {web.runs?.length ? (
              <table className="table compact">
                <thead><tr><th>Thời điểm</th><th>Trạng thái</th><th>Phiên bản</th><th>Số nhãn</th><th>F1</th><th>PR-AUC</th></tr></thead>
                <tbody>{web.runs.map((r: any) => (
                  <tr key={r.id} title={r.message}><td className="small">{fmtTime(r.created_at)}</td><td><span className={`badge run-${r.status}`}>{r.status}</span></td>
                    <td className="mono small">{r.version ?? "—"}</td><td>{r.n_feedback_labels}</td><td>{r.f1?.toFixed(3) ?? "—"}</td><td>{r.pr_auc?.toFixed(3) ?? "—"}</td></tr>
                ))}</tbody>
              </table>
            ) : <Empty>Chưa huấn luyện lại lần nào (đang dùng mô hình khởi tạo).</Empty>}
          </div>
        </div>
        <details className="mt">
          <summary>Danh sách rule kiểu CRS ({web.rules?.length})</summary>
          <table className="table compact">
            <thead><tr><th>ID</th><th>Tên</th><th>Mức độ</th><th>MITRE</th><th>Vị trí kiểm tra</th><th>Mô tả</th></tr></thead>
            <tbody>{web.rules?.map((r: any) => (
              <tr key={r.id}><td className="mono">{r.id}</td><td>{r.name}</td><td><SeverityBadge s={r.severity} /></td><td className="mono small">{r.mitre.join(", ")}</td>
                <td className="small">{r.targets.join(", ")}</td><td className="small">{r.description} <span className="muted">{r.crs_ref}</span></td></tr>
            ))}</tbody>
          </table>
        </details>
      </Card>

      <Card title="Tầng mạng — các bundle Hybrid NIDS (Suricata + Random Forest)">
        <div className="bundle-grid">
          {net.bundles.filter((b: any) => b.available).map((b: any) => (
            <div key={b.name} className={`bundle ${b.name === net.default_bundle ? "default" : ""}`}>
              <div className="row between"><h4>{b.name}</h4>{b.name === net.default_bundle && <span className="badge both">MẶC ĐỊNH</span>}</div>
              <KV rows={[
                ["Ngưỡng", <code>{b.threshold?.toFixed(4)}</code>],
                ["Ngân sách FPR", fmtPct(b.fpr_budget, 0)],
                ["Chính sách", <code>{b.policy}</code>],
                ["Recall / FPR (validation)", `${fmtPct(b.validation?.recall)} / ${fmtPct(b.validation?.fpr, 2)}`],
                ["Macro-F1 (holdout)", b.holdout?.macro_f1?.toFixed(4)],
                ["Recall / FPR cảnh báo (holdout)", `${fmtPct(b.holdout?.alert_recall)} / ${fmtPct(b.holdout?.alert_fpr, 2)}`],
                ["Số dòng train", fmtNum(b.train_rows)],
                ["Dữ liệu", <span className="small">{b.dataset}</span>],
                ["Ngày tạo", b.created],
              ]} />
              {b.per_class && <div className="chips">{Object.entries(b.per_class).map(([c, v]: any) => <span key={c} className="chip static">{c}: {fmtPct(v.recall)} (n={v.support})</span>)}</div>}
            </div>
          ))}
        </div>
        <p className="muted small">Chế độ Suricata: <code>{net.suricata.mode}</code>. Mức PSI: ổn định {net.psi_levels.stable}, vừa {net.psi_levels.moderate}, lớn {net.psi_levels.major}.</p>
      </Card>

      <Card title="Drift PSI tầng mạng — các lần phân tích gần đây">
        {net.drift_history.length ? (
          <>
            <ResponsiveContainer width="100%" height={220}>
              <BarChart data={net.drift_history.slice().reverse().map((d: any) => ({ ...d, label: d.source.replace("_eve.json", "").slice(0, 22) }))}>
                <CartesianGrid stroke="#1e293b" vertical={false} />
                <XAxis dataKey="label" stroke="#64748b" fontSize={10} interval={0} angle={-25} textAnchor="end" height={60} />
                <YAxis stroke="#64748b" fontSize={11} />
                <Tooltip contentStyle={tooltipStyle} />
                <ReferenceLine y={0.1} stroke="#eab308" strokeDasharray="4 4" />
                <ReferenceLine y={0.25} stroke="#f43f5e" strokeDasharray="4 4" />
                <Bar dataKey="score_psi" name="score PSI" fill="#38bdf8" />
              </BarChart>
            </ResponsiveContainer>
            <table className="table compact">
              <thead><tr><th>Lần phân tích</th><th>Bundle</th><th>Flow</th><th>PSI điểm</th><th>Đặc trưng lệch nhất</th><th>PSI đặc trưng</th></tr></thead>
              <tbody>{net.drift_history.map((d: any) => (
                <tr key={d.job_id}><td className="small">{d.source} <span className="muted">{fmtTime(d.created_at)}</span></td><td><code>{d.bundle}</code></td><td>{d.flows}</td>
                  <td><span className={`badge psi-${d.score_level}`}>{d.score_psi?.toFixed(3)} {d.score_level}</span></td>
                  <td className="mono small">{d.worst_feature}</td><td><span className={`badge psi-${d.feature_level}`}>{d.worst_feature_psi?.toFixed(2)}</span></td></tr>
              ))}</tbody>
            </table>
            <p className="muted small">PSI so sánh lô dữ liệu hiện tại với phân phối lúc huấn luyện mà không cần nhãn. Mức "major" nghĩa là RF đang chấm loại traffic khác hẳn những gì nó đã học (mạng mới, cách bắt gói mới) — cần soi kỹ cảnh báo hoặc huấn luyện lại.</p>
          </>
        ) : <Empty>Chạy một lần phân tích mạng có ≥ 50 flow để xem drift.</Empty>}
      </Card>
    </div>
  );
}
