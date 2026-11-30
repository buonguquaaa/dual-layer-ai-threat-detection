import { useEffect, useMemo, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Download, FileUp, Play } from "lucide-react";
import { api, download, type Job } from "../lib/api";
import { onWsMessage, useLive } from "../lib/store";
import { fmtBytes, fmtTime } from "../lib/format";
import { Card, Empty, ErrorBox, Kpi, LayerBadge, ScoreBar, SeverityBadge } from "../components/ui";

export function NetworkAnalyzer() {
  const qc = useQueryClient();
  const samples = useQuery({ queryKey: ["samples"], queryFn: api.samples });
  const bundles = useQuery({ queryKey: ["bundles"], queryFn: api.bundles });
  const jobs = useQuery({ queryKey: ["jobs"], queryFn: api.jobs, refetchInterval: (q) => (q.state.data?.some((j) => j.status === "queued" || j.status === "running") ? 1500 : 15000) });
  const [bundle, setBundle] = useState("fpr02");
  const [file, setFile] = useState<File | null>(null);
  const [selected, setSelected] = useState<string | null>(null);
  useEffect(() => { if (bundles.data?.default) setBundle(bundles.data.default); }, [bundles.data?.default]);
  useEffect(() => onWsMessage((m) => { if (m.type === "job") qc.invalidateQueries({ queryKey: ["jobs"] }); }), [qc]);
  useEffect(() => { if (!selected && jobs.data?.length) setSelected(jobs.data[0].id); }, [jobs.data, selected]);

  const run = useMutation({
    mutationFn: (args: { kind: "eve" | "pcap"; file?: File; sample?: string }) => api.analyze(args.kind, { ...args, bundle }),
    onSuccess: (j) => { setSelected(j.id); setFile(null); qc.invalidateQueries({ queryKey: ["jobs"] }); },
  });
  const suricata = samples.data?.suricata_mode ?? "off";
  const fileKind = file && /\.(pcap|pcapng|cap)$/i.test(file.name) ? "pcap" : "eve";

  return (
    <div className="page">
      <header className="page-head">
        <div><h1>Phân tích lưu lượng mạng (PCAP / EVE)</h1>
          <p className="muted">Engine A: flow của Suricata → 41 đặc trưng NSL-KDD (cửa sổ 2 giây / 100 flow) → Random Forest + kết hợp chữ ký → sự cố có ánh xạ MITRE.</p></div>
      </header>

      <div className="grid-2">
        <Card title="Chạy phân tích">
          <div className="row gap wrap">
            <label className="field">Bộ mô hình (bundle)
              <select value={bundle} onChange={(e) => setBundle(e.target.value)}>
                {bundles.data?.bundles.filter((b) => b.available).map((b) => <option key={b.name} value={b.name}>{b.name} ({b.file})</option>)}
              </select>
            </label>
            <span className="muted small">Suricata: <code>{suricata}</code>{suricata === "off" && " — tải PCAP cần backend Docker hoặc Suricata trong WSL; file eve.json thì luôn chạy được."}</span>
          </div>
          <label className="dropzone">
            <FileUp size={20} />
            <span>{file ? `${file.name} (${fmtBytes(file.size)}) — sẽ chạy dạng ${fileKind.toUpperCase()}` : "Chọn file .pcap / .pcapng hoặc eve.json của Suricata"}</span>
            <input type="file" accept=".pcap,.pcapng,.cap,.json,.jsonl" onChange={(e) => setFile(e.target.files?.[0] ?? null)} />
          </label>
          <button className="btn btn-primary" disabled={!file || run.isPending || (fileKind === "pcap" && suricata === "off")}
            onClick={() => file && run.mutate({ kind: fileKind, file })}><Play size={14} /> Phân tích file đã chọn</button>
          <ErrorBox error={run.error} />
          <h4>Mẫu có sẵn (từ pipeline nghiên cứu)</h4>
          <table className="table compact">
            <tbody>
              {samples.data?.samples.map((s) => (
                <tr key={s.name}>
                  <td><code>{s.name}</code><div className="muted small">{s.description}</div></td>
                  <td className="small nowrap">{s.kind.toUpperCase()} · {fmtBytes(s.size_bytes)}</td>
                  <td><button className="btn" disabled={!s.runnable || run.isPending} onClick={() => run.mutate({ kind: s.kind, sample: s.name })}>Chạy</button></td>
                </tr>
              ))}
            </tbody>
          </table>
        </Card>
        <Card title="Các lần phân tích">
          {jobs.data?.length ? (
            <table className="table clickable compact">
              <thead><tr><th>Tạo lúc</th><th>Nguồn</th><th>Bundle</th><th>Trạng thái</th><th>Flow</th><th>Sự cố</th></tr></thead>
              <tbody>
                {jobs.data.map((j) => (
                  <tr key={j.id} className={selected === j.id ? "selected" : ""} onClick={() => setSelected(j.id)}>
                    <td className="small nowrap">{fmtTime(j.created_at)}</td><td className="truncate" style={{ maxWidth: 220 }}>{j.source_name}</td>
                    <td><code>{j.bundle}</code></td><td><span className={`badge job-${j.status}`}>{j.status}</span></td>
                    <td>{j.summary?.flows ?? "—"}</td><td>{j.summary?.incidents ?? "—"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          ) : <Empty>Chưa có lần phân tích nào — hãy chạy thử một mẫu.</Empty>}
        </Card>
      </div>
      {selected && <JobResult id={selected} />}
    </div>
  );
}

function JobResult({ id }: { id: string }) {
  const job = useQuery({ queryKey: ["job", id], queryFn: () => api.job(id), refetchInterval: (q) => (q.state.data && ["done", "failed"].includes(q.state.data.status) ? false : 1200) });
  const [onlyFlagged, setOnlyFlagged] = useState(true);
  const done = job.data?.status === "done";
  const flows = useQuery({ queryKey: ["flows", id, onlyFlagged], queryFn: () => api.jobFlows(id, onlyFlagged), enabled: done && !!job.data?.summary?.flows });
  const incidents = useQuery({ queryKey: ["threats", "job", id], queryFn: () => api.threats({ job_id: id, limit: 100, sort: "-threat_score" }), enabled: done });
  const select = useLive((s) => s.select);
  const j = job.data;
  const s = j?.summary ?? {};
  const fusion = useMemo(() => Object.entries((s.fusion_counts ?? {}) as Record<string, number>).sort((a, b) => b[1] - a[1]), [s.fusion_counts]);
  if (!j) return null;
  return (
    <Card title={<>Kết quả · <code>{j.source_name}</code> · <span className={`badge job-${j.status}`}>{j.status}</span></>}
      actions={done && s.flows ? <button className="btn" onClick={() => download(api.flowsCsvUrl(id), `flows_${id.slice(0, 8)}.csv`)}><Download size={14} /> Tải CSV flow</button> : null}>
      {j.status === "failed" && <div className="error">{j.error}</div>}
      {!done && j.status !== "failed" && <div className="muted">Đang phân tích… (Suricata + trích đặc trưng + chấm điểm RF chạy ở luồng nền)</div>}
      {done && (
        <>
          <div className="kpis">
            <Kpi label="Số flow" value={s.flows} sub={`${s.lines ?? "?"} dòng eve · ${s.alerts ?? 0} cảnh báo Suricata`} />
            <Kpi label="Sự cố đã lưu" value={s.events_stored} sub={`${s.alerts_published} cảnh báo đẩy trực tiếp`} />
            <Kpi label="Ngưỡng của bundle" value={(s.threshold ?? 0).toFixed(4)} sub={`bundle ${j.bundle}`} />
            <Kpi label="Chữ ký nhiễu đã lọc" value={s.noise_signatures_suppressed ?? 0} sub="sự kiện decoder/stream" />
            <Kpi label="PSI của điểm (drift)" value={s.drift ? s.drift.score_psi.toFixed(3) : "—"} sub={s.drift ? `${s.drift.score_level} · lệch nhất: ${s.drift.worst_feature} (${s.drift.worst_feature_psi.toFixed(2)})` : "cần ≥ 50 flow"}
              accent={s.drift?.score_level === "major" ? "#f43f5e" : s.drift?.score_level === "moderate" ? "#eab308" : "#22c55e"} />
            <Kpi label="Thời gian chạy" value={`${s.elapsed_sec ?? "?"} s`} />
          </div>
          <div className="chips">{fusion.map(([k, v]) => <span key={k} className={`chip static fusion-${k.toLowerCase()}`}>{k}: {v}</span>)}</div>

          <h4>Sự cố (gộp theo nguồn · dịch vụ · kết luận)</h4>
          {incidents.data?.items.length ? (
            <table className="table clickable compact">
              <thead><tr><th>Tầng</th><th>Mức độ</th><th>Điểm</th><th>Kết hợp</th><th>Loại</th><th>Mô tả</th><th>MITRE</th></tr></thead>
              <tbody>{incidents.data.items.map((e) => (
                <tr key={e.id} onClick={() => select(e.id)}>
                  <td><LayerBadge l={e.layer} /></td><td><SeverityBadge s={e.severity} /></td>
                  <td style={{ minWidth: 100 }}><ScoreBar v={e.threat_score} /></td><td className="mono small">{e.detection_type}</td>
                  <td>{e.category}</td><td className="truncate small" style={{ maxWidth: 420 }}>{e.summary}</td><td className="mono small">{e.mitre_technique}</td>
                </tr>
              ))}</tbody>
            </table>
          ) : <Empty>Không có sự cố — mọi flow đều bình thường ở ngưỡng này.</Empty>}

          <div className="row between mt">
            <h4>Bảng flow {flows.data && <span className="muted small">({flows.data.total} dòng{flows.data.total > 1000 ? ", hiển thị 1000 dòng đầu" : ""})</span>}</h4>
            <label className="row gap small"><input type="checkbox" checked={onlyFlagged} onChange={(e) => setOnlyFlagged(e.target.checked)} /> chỉ hiện flow bất thường</label>
          </div>
          <FlowTable rows={flows.data?.rows ?? []} />
        </>
      )}
    </Card>
  );
}

function FlowTable({ rows }: { rows: Record<string, any>[] }) {
  if (!rows.length) return <Empty>Không có flow.</Empty>;
  return (
    <div className="scroll-x">
      <table className="table compact">
        <thead><tr><th>Thời điểm</th><th>Nguồn</th><th>Đích</th><th>Giao thức/DV</th><th>Cờ</th><th>Byte ↑/↓</th><th>Kết hợp</th><th>Mức</th><th>RF</th><th>Lớp</th><th>Chữ ký</th><th>Lý do chính</th></tr></thead>
        <tbody>{rows.map((r, i) => (
          <tr key={i}>
            <td className="small nowrap">{fmtTime(r.timestamp)}</td>
            <td className="mono small">{r.src_ip}:{r.src_port}</td><td className="mono small">{r.dest_ip}:{r.dest_port}</td>
            <td className="small">{r.proto}/{r.service}</td><td className="small">{r.flag}</td>
            <td className="small nowrap">{fmtBytes(r.src_bytes)} / {fmtBytes(r.dst_bytes)}</td>
            <td className="mono small">{r.fusion_type}</td><td>{r.fusion_type !== "BENIGN" ? <SeverityBadge s={r.severity} /> : <span className="muted small">—</span>}</td>
            <td className="mono small">{Number(r.ml_score).toFixed(3)}</td><td className="small">{r.ml_category}</td>
            <td className="small truncate" style={{ maxWidth: 220 }} title={r.signature}>{r.signature}{r.signature_is_noise === true || r.signature_is_noise === "True" ? " (nhiễu)" : ""}</td>
            <td className="small truncate" style={{ maxWidth: 300 }} title={r.ml_reasons}>{r.ml_reasons}</td>
          </tr>
        ))}</tbody>
      </table>
    </div>
  );
}

export type { Job };
