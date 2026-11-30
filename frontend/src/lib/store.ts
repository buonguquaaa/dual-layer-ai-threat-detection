import { create } from "zustand";
import { apiKey, type Layer, type Severity } from "./api";

export interface LiveAlert {
  type: "threat"; id: string; layer: Layer; severity: Severity; threat_score: number; detection_type: string;
  category: string; source_ip: string | null; dest_ip: string | null; dest_port: number | null; http_method: string | null;
  http_uri: string | null; mitre_technique: string | null; mitre_tactic: string | null; summary: string;
  event_time: string | null; created_at: string | null; receivedAt: number;
}

type WsStatus = "connecting" | "open" | "closed";

interface LiveState {
  status: WsStatus;
  bus: string | null;
  alerts: LiveAlert[];
  paused: boolean;
  unseen: number;
  lastEventAt: number | null;
  setPaused: (p: boolean) => void;
  markSeen: () => void;
  clear: () => void;
  selectedId: string | null;
  select: (id: string | null) => void;
}

export const useLive = create<LiveState>((set) => ({
  status: "connecting",
  bus: null,
  alerts: [],
  paused: false,
  unseen: 0,
  lastEventAt: null,
  setPaused: (paused) => set({ paused }),
  markSeen: () => set({ unseen: 0 }),
  clear: () => set({ alerts: [], unseen: 0 }),
  selectedId: null,
  select: (selectedId) => set({ selectedId }),
}));

type Listener = (msg: any) => void;
const listeners = new Set<Listener>();
export const onWsMessage = (l: Listener) => { listeners.add(l); return () => { listeners.delete(l); }; };

let socket: WebSocket | null = null;
let retry = 0;

export function connectAlerts() {
  if (socket && (socket.readyState === WebSocket.OPEN || socket.readyState === WebSocket.CONNECTING)) return;
  const proto = location.protocol === "https:" ? "wss" : "ws";
  const key = apiKey.get();
  const url = `${proto}://${location.host}/ws/alerts${key ? `?token=${encodeURIComponent(key)}` : ""}`;
  useLive.setState({ status: "connecting" });
  socket = new WebSocket(url);
  socket.onopen = () => { retry = 0; useLive.setState({ status: "open" }); };
  socket.onmessage = (ev) => {
    let msg: any;
    try { msg = JSON.parse(ev.data); } catch { return; }
    if (msg.type === "hello") useLive.setState({ bus: msg.bus });
    if (msg.type === "threat") {
      const st = useLive.getState();
      if (!st.paused) {
        useLive.setState({
          alerts: [{ ...msg, receivedAt: Date.now() }, ...st.alerts].slice(0, 300),
          unseen: st.unseen + 1,
          lastEventAt: Date.now(),
        });
      }
    }
    listeners.forEach((l) => l(msg));
  };
  socket.onclose = () => {
    useLive.setState({ status: "closed" });
    socket = null;
    const delay = Math.min(15000, 1000 * 2 ** retry++);
    setTimeout(connectAlerts, delay);
  };
  socket.onerror = () => socket?.close();
}
