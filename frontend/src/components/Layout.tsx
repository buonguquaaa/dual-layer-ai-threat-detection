import { useEffect, useState } from "react";
import { NavLink, Outlet } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import { Activity, BrainCircuit, KeyRound, LayoutDashboard, Network, ShieldCheck } from "lucide-react";
import { api, apiKey } from "../lib/api";
import { connectAlerts, useLive } from "../lib/store";
import { ThreatDrawer } from "./ThreatDrawer";

export function Layout() {
  const status = useLive((s) => s.status);
  const unseen = useLive((s) => s.unseen);
  const health = useQuery({ queryKey: ["health"], queryFn: api.health, refetchInterval: 15000 });
  const [key, setKey] = useState(apiKey.get());
  useEffect(() => { connectAlerts(); }, []);

  const h = health.data;
  return (
    <div className="app">
      <aside className="sidebar">
        <div className="brand"><ShieldCheck size={22} /><div><strong>TDP</strong><span>SOC phát hiện 2 tầng</span></div></div>
        <nav>
          <NavLink to="/" end><LayoutDashboard size={16} /> Tổng quan</NavLink>
          <NavLink to="/monitor"><Activity size={16} /> Giám sát trực tiếp {unseen > 0 && <span className="pill">{unseen > 99 ? "99+" : unseen}</span>}</NavLink>
          <NavLink to="/network"><Network size={16} /> Phân tích PCAP / EVE</NavLink>
          <NavLink to="/models"><BrainCircuit size={16} /> Mô hình & Drift</NavLink>
        </nav>
        <div className="sidebar-foot">
          <div className="status-row"><span className={`dot dot-${status}`} /> WebSocket {status === "open" ? "đã kết nối" : status === "connecting" ? "đang kết nối" : "mất kết nối"}</div>
          <div className="status-row"><span className={`dot ${h?.database?.ok ? "dot-open" : "dot-closed"}`} /> DB {h?.database?.dialect ?? "…"}</div>
          <div className="status-row"><span className={`dot ${h?.redis?.ok ? "dot-open" : h?.redis?.configured ? "dot-closed" : "dot-idle"}`} /> Redis {h?.redis?.configured ? (h.redis.ok ? "ok" : "lỗi") : "tắt"}</div>
          <div className="status-row"><span className={`dot ${h?.engines?.network?.suricata_mode && h.engines.network.suricata_mode !== "off" ? "dot-open" : "dot-idle"}`} /> Suricata {h?.engines?.network?.suricata_mode ?? "…"}</div>
          <div className="status-row"><span className={`dot ${h?.engines?.web_http?.model_version ? "dot-open" : "dot-closed"}`} /> ONNX {h?.engines?.web_http?.model_version ?? "chưa có"}</div>
          <label className="apikey" title="Chỉ cần khi backend bật TDP_API_KEY">
            <KeyRound size={12} />
            <input type="password" placeholder="API key (không bắt buộc)" value={key}
              onChange={(e) => { setKey(e.target.value); apiKey.set(e.target.value); }} />
          </label>
        </div>
      </aside>
      <main className="main"><Outlet /></main>
      <ThreatDrawer />
    </div>
  );
}
