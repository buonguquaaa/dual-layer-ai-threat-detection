"""Bộ phân tích Suricata EVE JSON và trích xuất đặc trưng luồng bằng cửa sổ trượt.

Chuyển luồng thời gian thực của Suricata thành 41 đặc trưng kết nối theo schema
NSL-KDD, kèm các chỉ số giám sát luồng hiện đại.
"""
from __future__ import annotations

import collections
import json
import time
from datetime import datetime
from typing import Any, Dict, Iterator, List, Optional, Tuple

import numpy as np
import pandas as pd


# Port to standard NSL-KDD service name mapping
PORT_SERVICE_MAP = {
    80: "http", 443: "http", 8080: "http", 8443: "http", 8000: "http",
    21: "ftp", 20: "ftp_data",
    22: "ssh", 23: "telnet",
    25: "smtp", 465: "smtp", 587: "smtp",
    53: "domain_u",
    110: "pop_3", 995: "pop_3",
    143: "imap4", 993: "imap4",
    67: "dhcp", 68: "dhcp",
    69: "tftp_u",
    123: "ntp_u",
    161: "snmp", 162: "snmp",
    389: "ldap", 636: "ldap",
    445: "netbios_ssn", 139: "netbios_ssn", 137: "netbios_ns", 138: "netbios_dgm",
    3306: "sql_net", 5432: "sql_net", 1433: "sql_net", 1521: "sql_net",
    3389: "remote_job",
    513: "login", 514: "shell",
    70: "gopher", 79: "finger", 111: "sunrpc",
    515: "printer",
}


def parse_timestamp(ts_str: str) -> float:
    """Parse Suricata ISO8601 timestamp to Unix epoch seconds."""
    if not ts_str:
        return time.time()
    try:
        # Standard Suricata timestamp: 2026-10-22T14:08:59.919697+0700
        # Clean timezone format for python datetime
        clean_ts = ts_str
        if len(clean_ts) > 5 and (clean_ts[-5] in ('+', '-') and ':' not in clean_ts[-5:]):
            clean_ts = clean_ts[:-2] + ':' + clean_ts[-2:]
        dt = datetime.fromisoformat(clean_ts)
        return dt.timestamp()
    except Exception:
        return time.time()


def map_suricata_flag(tcp_dict: dict, flow_dict: dict, proto: str) -> str:
    """Determine connection status flag (SF, S0, REJ, RSTO, etc.) from Suricata TCP flags."""
    if proto.upper() != "TCP":
        return "SF"

    state = tcp_dict.get("state", "").lower()
    syn = tcp_dict.get("syn", False)
    fin = tcp_dict.get("fin", False)
    rst = tcp_dict.get("rst", False)
    ack = tcp_dict.get("ack", False)
    pkts_toclient = flow_dict.get("pkts_toclient", 0)
    pkts_toserver = flow_dict.get("pkts_toserver", 0)

    # 1. SYN sent, no reply received (SYN flood or unopened port)
    if syn and pkts_toclient == 0:
        return "S0"

    # 2. Reset / rejected connection
    if rst:
        if pkts_toclient > 0 and not ack:
            return "REJ"
        if tcp_dict.get("tcp_flags_ts", "").endswith("04"):
            return "RSTO"  # RST by originator
        return "RSTR"      # RST by responder

    # 3. Normal clean termination or established session
    if (fin and ack) or state in ("closed", "established"):
        return "SF"

    # 4. Half-open or unusual
    if syn and fin:
        return "SH"
    if syn and ack and not fin:
        return "S1"

    return "SF"


def map_service(app_proto: Optional[str], dest_port: int, proto: str) -> str:
    """Map Suricata application protocol or port to NSL-KDD service label."""
    proto_u = proto.upper()
    if proto_u == "ICMP":
        return "eco_i"

    if app_proto and app_proto != "failed":
        app_l = app_proto.lower()
        if "http" in app_l:
            return "http"
        if "tls" in app_l or "ssl" in app_l:
            return "http"
        if "dns" in app_l:
            return "domain_u"
        if "ssh" in app_l:
            return "ssh"
        if "ftp" in app_l:
            return "ftp"
        if "smtp" in app_l:
            return "smtp"
        if "dhcp" in app_l:
            return "dhcp"
        if "smb" in app_l:
            return "netbios_ssn"

    # Fallback to destination port
    return PORT_SERVICE_MAP.get(dest_port, "private")


class FlowRecord:
    """Represents a connection event in time."""
    __slots__ = (
        "timestamp", "start_time", "src_ip", "src_port", "dest_ip", "dest_port",
        "proto", "service", "flag", "duration", "src_bytes", "dst_bytes",
        "land", "wrong_fragment", "urgent", "flow_id", "alert_signature",
        "alert_category", "alert_severity", "pkts_toserver", "pkts_toclient",
    )

    def __init__(
        self,
        timestamp: float,
        src_ip: str,
        src_port: int,
        dest_ip: str,
        dest_port: int,
        proto: str,
        service: str,
        flag: str,
        duration: float,
        src_bytes: int,
        dst_bytes: int,
        land: int = 0,
        wrong_fragment: int = 0,
        urgent: int = 0,
        flow_id: Optional[int] = None,
        alert_signature: Optional[str] = None,
        alert_category: Optional[str] = None,
        alert_severity: Optional[int] = None,
        pkts_toserver: int = 0,
        pkts_toclient: int = 0,
        start_time: Optional[float] = None,
    ):
        self.timestamp = timestamp
        self.start_time = start_time if start_time is not None else timestamp
        self.src_ip = src_ip
        self.src_port = src_port
        self.dest_ip = dest_ip
        self.dest_port = dest_port
        self.proto = proto
        self.service = service
        self.flag = flag
        self.duration = duration
        self.src_bytes = src_bytes
        self.dst_bytes = dst_bytes
        self.land = land
        self.wrong_fragment = wrong_fragment
        self.urgent = urgent
        self.flow_id = flow_id
        self.alert_signature = alert_signature
        self.alert_category = alert_category
        self.alert_severity = alert_severity
        self.pkts_toserver = pkts_toserver
        self.pkts_toclient = pkts_toclient

    @property
    def dst_port(self) -> int:
        return self.dest_port


class SuricataFlowAggregator:
    """Sliding-window aggregator that transforms Suricata events into flow-feature records.

    Maintains:
      - 2-second sliding window per destination host to calculate short-term rate metrics:
        count, srv_count, serror_rate, srv_serror_rate, rerror_rate, srv_rerror_rate,
        same_srv_rate, diff_srv_rate, srv_diff_host_rate.
      - 100-connection sliding window per destination host to calculate long-term rate metrics:
        dst_host_count, dst_host_srv_count, dst_host_same_srv_rate, dst_host_diff_srv_rate,
        dst_host_same_src_port_rate, dst_host_srv_diff_host_rate, dst_host_serror_rate, etc.

    The output schema matches ids_core.config.PCAP_FEATURES (SCHEMA_VERSION 2).
    """

    def __init__(self, time_window_sec: float = 2.0, host_window_size: int = 100):
        self.time_window_sec = time_window_sec
        self.host_window_size = host_window_size

        # Memory queues for sliding windows (indexed for O(1) lookups)
        self.recent_dst: Dict[str, collections.deque[FlowRecord]] = collections.defaultdict(
            lambda: collections.deque(maxlen=200)
        )
        self.recent_srv: Dict[str, collections.deque[FlowRecord]] = collections.defaultdict(
            lambda: collections.deque(maxlen=200)
        )
        self.host_flows: Dict[str, collections.deque[FlowRecord]] = collections.defaultdict(
            lambda: collections.deque(maxlen=self.host_window_size)
        )
        self.service_flows: Dict[str, collections.deque[FlowRecord]] = collections.defaultdict(
            lambda: collections.deque(maxlen=self.host_window_size)
        )
        # Store pending alert events to match with flow events by flow_id or 5-tuple
        self.pending_alerts: Dict[Any, dict] = {}
        self._flow_count = 0

    def ingest_line(self, line: str) -> Optional[Tuple[FlowRecord, Dict[str, Any]]]:
        """Parse one raw JSON line from Suricata's eve.json.

        Returns (FlowRecord, 41-features dict) if the line was a completed flow,
        otherwise None (if it was stats, alert, or other event type).
        """
        if '"flow"' not in line and '"alert"' not in line:
            return None

        line = line.strip()
        if not line:
            return None

        try:
            event = json.loads(line)
        except Exception:
            return None

        event_type = event.get("event_type")

        # Catch alerts to associate with subsequent or matching flow
        if event_type == "alert":
            alert_data = event.get("alert", {})
            flow_id = event.get("flow_id")
            tuple_key = (
                event.get("src_ip"), event.get("src_port"),
                event.get("dest_ip"), event.get("dest_port"),
                event.get("proto")
            )
            val = {
                "signature": alert_data.get("signature", "Unknown Signature"),
                "category": alert_data.get("category", "General Attack"),
                "severity": alert_data.get("severity", 3),
            }
            if flow_id:
                self.pending_alerts[flow_id] = val
            self.pending_alerts[tuple_key] = val
            return None

        # Process flow events (completed or netflow)
        if event_type == "flow" or event_type == "netflow":
            return self._process_flow_event(event)

        return None

    def _process_flow_event(self, event: dict) -> Tuple[FlowRecord, Dict[str, Any]]:
        ts = parse_timestamp(event.get("timestamp", ""))
        src_ip = event.get("src_ip", "0.0.0.0")
        src_port = int(event.get("src_port", 0))
        dest_ip = event.get("dest_ip", "0.0.0.0")
        dest_port = int(event.get("dest_port", 0))
        proto = str(event.get("proto", "TCP")).lower()

        flow_data = event.get("flow", {})
        tcp_data = event.get("tcp", {})
        app_proto = event.get("app_proto")

        duration = float(flow_data.get("age", 0.0))
        src_bytes = int(flow_data.get("bytes_toserver", 0))
        dst_bytes = int(flow_data.get("bytes_toclient", 0))

        # Flow start. Suricata 8 carries the authoritative start in flow.start, and some
        # events (8,622 of 34,714 in the CTU-13 Neris capture) have a zeroed top-level
        # timestamp while flow.start is still correct. Deriving the start from the event
        # timestamp therefore pushed those flows into 1970 and broke ground-truth joins.
        start_ts = parse_timestamp(flow_data.get("start", ""))
        if start_ts < 100.0:
            start_ts = ts - duration if ts >= 100.0 else ts

        service = map_service(app_proto, dest_port, proto)
        flag = map_suricata_flag(tcp_data, flow_data, proto)
        land = 1 if (src_ip == dest_ip and src_port == dest_port and src_port != 0) else 0
        urgent = 1 if tcp_data.get("urg", False) else 0

        # Check if an alert was attached to this flow
        flow_id = event.get("flow_id")
        tuple_key = (src_ip, src_port, dest_ip, dest_port, proto.upper())
        alert_info = self.pending_alerts.pop(flow_id, None) or self.pending_alerts.pop(tuple_key, None)

        record = FlowRecord(
            timestamp=ts,
            src_ip=src_ip,
            src_port=src_port,
            dest_ip=dest_ip,
            dest_port=dest_port,
            proto=proto,
            service=service,
            flag=flag,
            duration=duration,
            src_bytes=src_bytes,
            dst_bytes=dst_bytes,
            land=land,
            wrong_fragment=0,
            urgent=urgent,
            flow_id=flow_id,
            alert_signature=alert_info["signature"] if alert_info else None,
            alert_category=alert_info["category"] if alert_info else None,
            alert_severity=alert_info["severity"] if alert_info else None,
            pkts_toserver=int(flow_data.get("pkts_toserver", 0)),
            pkts_toclient=int(flow_data.get("pkts_toclient", 0)),
            start_time=start_ts,
        )

        # Compute sliding-window rate features
        features = self._compute_features(record)
        return record, features

    def _compute_features(self, rec: FlowRecord) -> Dict[str, Any]:
        """Compute the 41 NSL-KDD features for this flow record in O(1) time."""
        ts = rec.timestamp
        dest_ip = rec.dest_ip
        service = rec.service
        flag = rec.flag
        self._flow_count += 1

        # 1. Update 2-second time window per destination and per service
        cutoff = ts - self.time_window_sec

        dst_q_2s = self.recent_dst[dest_ip]
        while dst_q_2s and dst_q_2s[0].timestamp < cutoff:
            dst_q_2s.popleft()
        dst_q_2s.append(rec)
        count = len(dst_q_2s)

        srv_q_2s = self.recent_srv[service]
        while srv_q_2s and srv_q_2s[0].timestamp < cutoff:
            srv_q_2s.popleft()
        srv_q_2s.append(rec)
        srv_count = len(srv_q_2s)

        # Rates within 2s window to same destination
        if count > 0:
            serror_count = sum(1 for f in dst_q_2s if f.flag == "S0")
            rerror_count = sum(1 for f in dst_q_2s if f.flag in ("REJ", "RSTO", "RSTR"))
            same_srv_count = sum(1 for f in dst_q_2s if f.service == service)

            serror_rate = serror_count / count
            rerror_rate = rerror_count / count
            same_srv_rate = same_srv_count / count
            diff_srv_rate = (count - same_srv_count) / count
        else:
            serror_rate = 0.0
            rerror_rate = 0.0
            same_srv_rate = 1.0
            diff_srv_rate = 0.0

        # Rates within 2s window to same service
        if srv_count > 0:
            srv_serror_count = sum(1 for f in srv_q_2s if f.flag == "S0")
            srv_rerror_count = sum(1 for f in srv_q_2s if f.flag in ("REJ", "RSTO", "RSTR"))
            srv_diff_host_count = sum(1 for f in srv_q_2s if f.dest_ip != dest_ip)

            srv_serror_rate = srv_serror_count / srv_count
            srv_rerror_rate = srv_rerror_count / srv_count
            srv_diff_host_rate = srv_diff_host_count / srv_count
        else:
            srv_serror_rate = 0.0
            srv_rerror_rate = 0.0
            srv_diff_host_rate = 0.0

        # 2. Update 100-connection host window
        host_q = self.host_flows[dest_ip]
        host_q.append(rec)
        dst_host_count = len(host_q)

        dst_host_same_srv = sum(1 for f in host_q if f.service == service)
        dst_host_same_src_port = sum(1 for f in host_q if f.src_port == rec.src_port)
        dst_host_serror = sum(1 for f in host_q if f.flag == "S0")
        dst_host_rerror = sum(1 for f in host_q if f.flag in ("REJ", "RSTO", "RSTR"))

        dst_host_same_srv_rate = dst_host_same_srv / dst_host_count if dst_host_count else 1.0
        dst_host_diff_srv_rate = (dst_host_count - dst_host_same_srv) / dst_host_count if dst_host_count else 0.0
        dst_host_same_src_port_rate = dst_host_same_src_port / dst_host_count if dst_host_count else 0.0
        dst_host_serror_rate = dst_host_serror / dst_host_count if dst_host_count else 0.0
        dst_host_rerror_rate = dst_host_rerror / dst_host_count if dst_host_count else 0.0

        # 3. Update 100-connection service window (O(1) instead of nested iteration)
        srv_q_100 = self.service_flows[service]
        srv_q_100.append(rec)
        srv_100_len = len(srv_q_100)

        dst_host_srv_count = dst_host_same_srv
        srv_diff_hosts = sum(1 for f in srv_q_100 if f.dest_ip != dest_ip)
        dst_host_srv_diff_host_rate = srv_diff_hosts / srv_100_len if srv_100_len else 0.0
        dst_host_srv_serror_rate = sum(1 for f in srv_q_100 if f.flag == "S0") / srv_100_len if srv_100_len else 0.0
        dst_host_srv_rerror_rate = sum(1 for f in srv_q_100 if f.flag in ("REJ", "RSTO", "RSTR")) / srv_100_len if srv_100_len else 0.0

        # Periodic dictionary cleanup every 50,000 flows
        if self._flow_count % 50000 == 0:
            empty_dst = [k for k, q in self.recent_dst.items() if not q]
            for k in empty_dst:
                del self.recent_dst[k]
            empty_srv = [k for k, q in self.recent_srv.items() if not q]
            for k in empty_srv:
                del self.recent_srv[k]

        # Construct the complete 41-feature dictionary
        features = {
            "duration": float(rec.duration),
            "protocol_type": str(rec.proto),
            "service": str(rec.service),
            "flag": str(rec.flag),
            "src_bytes": int(rec.src_bytes),
            "dst_bytes": int(rec.dst_bytes),
            "land": int(rec.land),
            "wrong_fragment": int(rec.wrong_fragment),
            "urgent": int(rec.urgent),
            # Content-based features not available from Suricata flow metadata -> default 0
            "hot": 0,
            "num_failed_logins": 0,
            "num_compromised": 0,
            "root_shell": 0,
            "su_attempted": 0,
            "num_root": 0,
            "num_file_creations": 0,
            "num_shells": 0,
            "num_access_files": 0,
            "num_outbound_cmds": 0,
            "is_host_login": 0,
            "is_guest_login": 0,
            "logged_in": 1 if rec.flag == "SF" and (rec.src_bytes > 0 or rec.dst_bytes > 0) else 0,
            "count": int(count),
            "srv_count": int(srv_count),
            "serror_rate": float(serror_rate),
            "srv_serror_rate": float(srv_serror_rate),
            "rerror_rate": float(rerror_rate),
            "srv_rerror_rate": float(srv_rerror_rate),
            "same_srv_rate": float(same_srv_rate),
            "diff_srv_rate": float(diff_srv_rate),
            "srv_diff_host_rate": float(srv_diff_host_rate),
            "dst_host_count": int(dst_host_count),
            "dst_host_srv_count": int(dst_host_srv_count),
            "dst_host_same_srv_rate": float(dst_host_same_srv_rate),
            "dst_host_diff_srv_rate": float(dst_host_diff_srv_rate),
            "dst_host_same_src_port_rate": float(dst_host_same_src_port_rate),
            "dst_host_srv_diff_host_rate": float(dst_host_srv_diff_host_rate),
            "dst_host_serror_rate": float(dst_host_serror_rate),
            "dst_host_srv_serror_rate": float(dst_host_srv_serror_rate),
            "dst_host_rerror_rate": float(dst_host_rerror_rate),
            "dst_host_srv_rerror_rate": float(dst_host_srv_rerror_rate),
        }
        return features


def eve_to_dataframe(eve_file_path: str) -> Tuple[pd.DataFrame, List[FlowRecord]]:
    """Parse an entire Suricata eve.json file into a DataFrame of 41 features and list of records."""
    aggregator = SuricataFlowAggregator()
    feature_rows = []
    records = []

    with open(eve_file_path, "r", encoding="utf-8", errors="replace") as f:
        for line in f:
            res = aggregator.ingest_line(line)
            if res is not None:
                rec, feat = res
                feature_rows.append(feat)
                records.append(rec)

    if not feature_rows:
        return pd.DataFrame(), []

    df = pd.DataFrame(feature_rows)
    return df, records
