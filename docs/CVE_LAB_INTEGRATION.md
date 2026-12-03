# Liên kết với bài lab phân tích CVE thật (soc-home-lab)

Repo đồng hành: **[github.com/buonguquaaa/soc-home-lab](https://github.com/buonguquaaa/soc-home-lab)
— lab-04-cve-nday**. Ở đó, 3 CVE thật (CVE-2021-44228 Log4Shell, CVE-2021-41773, CVE-2021-42013)
được khai thác thật trong Docker (RCE thật: `id`, `uname -a`, đọc `/etc/passwd`), bắt PCAP thật,
và viết rule Suricata/Sigma được kiểm chứng ngược trên chính PCAP đó.

Hai file PCAP → eve.json từ lab đó đã được thêm làm **mẫu mới** trong dự án này
(`samples/network/cve_2021_44228_log4shell_eve.json`, `cve_2021_41773_apache_rce_eve.json`),
chạy được ngay trong **Network PCAP / EVE Analyzer** trên giao diện.

## Kết quả khi chạy 2 mẫu này qua Engine A (Suricata + Random Forest)

| Mẫu | Kết luận | Severity | MITRE |
|---|---|---|---|
| `cve_2021_44228_log4shell_eve.json` | `CORROBORATED_ATTACK` (chữ ký callback LDAP + RF đồng thuận) | CRITICAL | T1071, T1071.001, T1110 |
| `cve_2021_41773_apache_rce_eve.json` | `CORROBORATED_ATTACK` (chữ ký RCE qua `/bin/sh` + RF đồng thuận) | CRITICAL | T1068 |

Đáng chú ý: tầng mạng (Engine A — Suricata/RF, vốn thiết kế cho giao thức/flow, không đọc payload
HTTP sâu như WAF) **vẫn bắt được cả 2 CVE** nhờ luật Suricata tự viết trong lab CVE, cho thấy giá
trị của việc có **cả hai tầng** (mạng + web) như kiến trúc của dự án này.

## Engine B (rule CRS tầng web) đã có sẵn từ trước

`backend/app/engines/web/rules.py` đã có rule `LOG4SHELL` (CVE-2021-44228) và `PATH_TRAVERSAL`
từ khi xây dựng engine này — nghĩa là dự án **đã** phát hiện được 2 trong 3 CVE của lab trên qua
chính pipeline HTTP log của nó, độc lập với lab CVE. Lab CVE là bằng chứng kiểm chứng chéo:
cùng một lớp tấn công, bị bắt bởi 2 cơ chế phát hiện khác nhau (rule mạng + rule web), xây
dựng ở 2 dự án khác nhau, cho cùng kết quả.
