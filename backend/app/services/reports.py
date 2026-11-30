"""Incident report export (Markdown / JSON) for one event plus its source-IP context."""
from __future__ import annotations

import json
from datetime import datetime, timezone

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models import ThreatEvent

RESPONSE_PLAYBOOK = {
    "SQL_INJECTION": "Kiểm tra endpoint bị nhắm đã dùng truy vấn tham số hoá (ORM/prepared statement) và WAF chưa; đối chiếu log audit của DB cùng khung giờ.",
    "XSS": "Kiểm tra encode đầu ra ở tham số bị phản chiếu; bật CSP; tìm payload đã bị lưu (stored XSS).",
    "COMMAND_INJECTION": "Coi như có thể đã RCE: cô lập máy chủ, xem cây tiến trình và kết nối ra ngoài, xoay vòng (rotate) secret.",
    "LOG4SHELL": "Tìm callback LDAP/RMI/DNS đi ra từ máy chủ; xác nhận log4j >= 2.17.1; truy tìm payload đã bị thả xuống.",
    "PATH_TRAVERSAL": "Kiểm tra chuẩn hoá đường dẫn; xem file nhạy cảm có bị trả về không (status 200, kích thước response).",
    "LFI_RFI": "Kiểm tra whitelist file được include; rà thư mục web root tìm file lạ; kiểm tra các request tải ra ngoài.",
    "SSRF": "Chặn endpoint metadata (dùng IMDSv2), giới hạn egress, rà soát các chức năng server tự tải URL.",
    "SCANNER_UA": "Giới hạn tốc độ / chặn IP nguồn ở biên; đối chiếu với các lượt quét khác cùng ASN.",
    "RATE_ANOMALY": "Áp dụng rate limit; kiểm tra tình trạng dịch vụ và xem nguồn có phải đối tác/bot hợp lệ không.",
    "CORROBORATED_ATTACK": "Độ tin cậy cao: cô lập máy đích, thu PCAP và telemetry endpoint, chuyển cho đội ứng cứu sự cố (IR).",
    "SIGNATURE_MATCH": "Đối chiếu chữ ký Suricata với payload thực tế; kiểm tra có kết nối C2 hoặc di chuyển ngang (lateral movement) tiếp theo không.",
    "ZERO_DAY_ANOMALY": "Chỉ ML phát hiện: xem các đặc trưng flow và traffic xung quanh trước khi leo thang; gán nhãn TP/FP.",
    "Probe": "Hành vi dò quét mạng: kiểm tra cổng nào đã phản hồi; chặn máy quét nếu là IP bên ngoài.",
    "DoS": "Kiểm tra dịch vụ còn hoạt động không; bật lọc ở upstream / SYN cookies.",
    "R2L": "Có thể là tấn công đăng nhập: xem log xác thực của dịch vụ đích, bật khoá tài khoản / MFA.",
    "U2R": "Có thể là leo thang đặc quyền: kiểm tra máy đích có tiến trình/tài khoản đặc quyền mới không.",
}


async def build_report(session: AsyncSession, ev: ThreatEvent) -> dict:
    related_q = select(ThreatEvent).where(ThreatEvent.source_ip == ev.source_ip, ThreatEvent.id != ev.id) \
        .order_by(ThreatEvent.event_time.desc()).limit(25)
    related = (await session.execute(related_q)).scalars().all() if ev.source_ip else []
    agg = (await session.execute(
        select(ThreatEvent.layer, ThreatEvent.severity, func.count()).where(ThreatEvent.source_ip == ev.source_ip)
        .group_by(ThreatEvent.layer, ThreatEvent.severity))).all() if ev.source_ip else []
    actions = [RESPONSE_PLAYBOOK[k] for k in (ev.detection_type, ev.category) if k in RESPONSE_PLAYBOOK]
    return {
        "report_generated": datetime.now(timezone.utc).isoformat(),
        "incident": {
            "id": ev.id, "layer": ev.layer, "severity": ev.severity, "threat_score": ev.threat_score,
            "detection_type": ev.detection_type, "category": ev.category, "summary": ev.summary,
            "event_time": ev.event_time.isoformat(), "sensor": ev.sensor,
            "source_ip": ev.source_ip, "source_port": ev.source_port, "dest_ip": ev.dest_ip, "dest_port": ev.dest_port,
            "protocol": ev.protocol, "http": {"method": ev.http_method, "uri": ev.http_uri, "status": ev.http_status,
                                              "user_agent": ev.user_agent} if ev.layer == "web_http" else None,
            "country": ev.country, "mitre": ev.mitre,
            "triage": {"status": ev.triage_status, "notes": ev.analyst_notes, "by": ev.triaged_by,
                       "at": ev.triaged_at.isoformat() if ev.triaged_at else None},
        },
        "evidence": ev.raw_details,
        "source_ip_context": {
            "events_by_layer_severity": [{"layer": a, "severity": s, "count": c} for a, s, c in agg],
            "recent_related": [{"id": r.id, "time": r.event_time.isoformat(), "layer": r.layer, "severity": r.severity,
                                "category": r.category, "summary": r.summary} for r in related],
        },
        "recommended_actions": actions or ["Xem bằng chứng, gán nhãn cảnh báo (TP/FP) và leo thang theo quy trình SOC."],
    }


def _fmt_evidence(ev: dict, layer: str) -> list[str]:
    out = []
    if layer == "network":
        ft = ev.get("five_tuple", {})
        out += [f"- **5-tuple:** `{ft.get('src_ip')}:{ft.get('src_port')} → {ft.get('dest_ip')}:{ft.get('dest_port')}/{ft.get('proto')}`",
                f"- **Kiểu kết hợp:** `{ev.get('fusion_type')}` (bộ phát hiện gốc: `{ev.get('original_fusion_type')}`)",
                f"- **Chữ ký Suricata:** {ev.get('signature') or '—'} ({ev.get('signature_category') or '—'})",
                f"- **Random Forest:** điểm {ev.get('ml_score')} (đã hiệu chỉnh {ev.get('ml_score_normalised')}), lớp `{ev.get('ml_category')}`, bundle `{ev.get('bundle')}`",
                f"- **Số flow được gộp:** {ev.get('flow_count')} flow tới {ev.get('distinct_dest_ips')} máy đích, "
                f"{ev.get('total_src_bytes')} B gửi / {ev.get('total_dst_bytes')} B nhận",
                "- **Lý do chính từ Random Forest:**"] + [f"  - `{r}`" for r in ev.get("ml_reasons", [])]
    else:
        req = ev.get("request", {})
        comp = ev.get("ml_components", {})
        out += [f"- **Request:** `{req.get('method')} {req.get('path')}{'?' + req['query'] if req.get('query') else ''}` → {req.get('status')}",
                f"- **User-Agent:** `{req.get('user_agent') or '—'}`",
                f"- **ONNX ensemble:** {ev.get('ml_score')} (AE {comp.get('ae')}, RF {comp.get('rf')}, IF {comp.get('if')}) — mô hình `{ev.get('model_version')}`",
                f"- **Điểm rule:** {ev.get('rule_score')}",
                f"- **Số lần lặp được gộp:** {ev.get('occurrences', 1)}",
                f"- **Thống kê 60 giây:** {json.dumps(ev.get('window_60s', {}))}",
                "- **Rule kiểu CRS bị khớp:**"] + \
               [f"  - `{m['rule_id']}` **{m['name']}** ({m['severity']}, {', '.join(m['mitre'])}) tại `{m['target']}`: `{m['evidence']}`"
                for m in ev.get("matched_rules", [])] + (["  - không có (chỉ ML phát hiện)"] if not ev.get("matched_rules") else [])
    return out


LAYER_VI = {"network": "Mạng (network)", "web_http": "Web / HTTP"}


def to_markdown(rep: dict) -> str:
    i = rep["incident"]
    lines = [
        f"# Báo cáo sự cố — {i['severity']} {i['category']}",
        "",
        f"*Tạo lúc {rep['report_generated']} · Mã sự kiện `{i['id']}` · Tầng `{LAYER_VI.get(i['layer'], i['layer'])}` · Sensor `{i['sensor']}`*",
        "",
        "## Tóm tắt",
        "",
        f"{i['summary']}",
        "",
        "| Trường | Giá trị |", "|---|---|",
        f"| Điểm đe doạ | **{i['threat_score']:.2f}** ({i['severity']}) |",
        f"| Kiểu phát hiện | `{i['detection_type']}` |",
        f"| Thời điểm (UTC) | {i['event_time']} |",
        f"| Nguồn | `{i['source_ip']}`{':' + str(i['source_port']) if i['source_port'] else ''} ({i.get('country') or 'không rõ'}) |",
        f"| Đích | `{i['dest_ip'] or '—'}`{':' + str(i['dest_port']) if i['dest_port'] else ''} |",
        f"| Trạng thái xử lý | {i['triage']['status']}{' — ' + i['triage']['by'] if i['triage']['by'] else ''} |",
        "",
        "## MITRE ATT&CK",
        "",
    ]
    lines += [f"- [{m['id']}]({m['url']}) {m['name']} — *{m['tactic']}*" for m in i["mitre"]] or ["- chưa ánh xạ"]
    lines += ["", "## Bằng chứng", ""] + _fmt_evidence(rep["evidence"], i["layer"])
    ctx = rep["source_ip_context"]
    lines += ["", f"## Bối cảnh IP nguồn ({i['source_ip']})", ""]
    lines += [f"- {LAYER_VI.get(c['layer'], c['layer'])} / {c['severity']}: {c['count']}" for c in ctx["events_by_layer_severity"]] \
        or ["- không có sự kiện nào khác"]
    if ctx["recent_related"]:
        lines += ["", "| Thời điểm | Tầng | Mức độ | Loại | Mô tả |", "|---|---|---|---|---|"]
        lines += [f"| {r['time']} | {r['layer']} | {r['severity']} | {r['category']} | {r['summary'][:90].replace('|', '/')} |"
                  for r in ctx["recent_related"]]
    lines += ["", "## Ghi chú của analyst", "", i["triage"]["notes"] or "_không có_", "", "## Khuyến nghị xử lý", ""]
    lines += [f"{n}. {a}" for n, a in enumerate(rep["recommended_actions"], 1)]
    return "\n".join(lines) + "\n"
