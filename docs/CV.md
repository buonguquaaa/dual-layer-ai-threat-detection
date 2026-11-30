# Gợi ý đưa dự án vào CV

Chọn bản phù hợp với độ dài CV. Mọi con số dưới đây đều có trong repo và tái lập được, nên khi phỏng vấn bạn giải thích được từng con số (xem [báo cáo dự án](BAO_CAO_DU_AN.md), mục 8).

---

## Bản tiếng Việt

**Nền tảng phát hiện mối đe doạ AI hai tầng (Network + Web)** — *Dự án cá nhân* · [github.com/buonguquaaa/dual-layer-ai-threat-detection](https://github.com/buonguquaaa/dual-layer-ai-threat-detection)
*Python, FastAPI, PostgreSQL, Redis, Suricata, scikit-learn, PyTorch, ONNX, React, Docker*

- Xây dựng nền tảng SOC thu nhỏ hợp nhất 2 sensor: **NIDS** (Suricata + Random Forest trên 41 đặc trưng flow) và **phát hiện tấn công web** (14 rule kiểu ModSecurity CRS + ensemble Autoencoder / Random Forest / Isolation Forest chạy bằng ONNX); mọi cảnh báo được chấm điểm 0–1 và ánh xạ **MITRE ATT&CK**.
- Thiết kế quy trình **triage** cho analyst: cảnh báo thời gian thực qua Redis Pub/Sub + WebSocket, đánh dấu TP/FP, xuất báo cáo sự cố, và **huấn luyện lại từ nhãn analyst** có cổng kiểm duyệt (F1 ≥ 0.80, PR-AUC ≥ 0.85).
- Giảm **alert fatigue** bằng gộp sự cố (botnet 2 889 flow → 8 sự cố) và lọc chữ ký nhiễu của Suricata đang gây báo nhầm HIGH trên traffic bình thường.
- Đánh giá chống rò rỉ dữ liệu trên **CSIC-2010** (khử 64% request trùng, chia tập theo IP, 5 seed): **F1 0.949, PR-AUC 0.987, FPR 0.9%**; thử nghiệm **leave-one-family-out** chứng minh AI bắt được payload chưa từng thấy (recall trung vị 0.99) nhưng cần rule tốc độ cho flood.
- Đóng gói bằng **Docker Compose** (5 dịch vụ, Suricata native), 51 test pytest, giao diện React 19 tiếng Việt.

### Bản ngắn (1 dòng)
Nền tảng SOC phát hiện tấn công 2 tầng (Suricata + RF cho mạng; rule CRS + ensemble ONNX AE/RF/IF cho web), cảnh báo realtime gắn MITRE ATT&CK, triage và học lại từ nhãn analyst; F1 0.949 trên CSIC-2010 với quy trình chống rò rỉ dữ liệu.

---

## English version

**Dual-Layer AI Threat Detection Platform (Network + Web)** — *Personal project* · [github.com/buonguquaaa/dual-layer-ai-threat-detection](https://github.com/buonguquaaa/dual-layer-ai-threat-detection)
*Python, FastAPI, PostgreSQL, Redis, Suricata, scikit-learn, PyTorch, ONNX, React, Docker*

- Built a mini-SOC platform unifying two sensors: a **network IDS** (Suricata signatures + Random Forest on 41 flow features) and a **web-attack detector** (14 ModSecurity-CRS-style rules + an Autoencoder / Random Forest / Isolation Forest ensemble served with ONNX Runtime); every alert gets a 0–1 threat score and **MITRE ATT&CK** mapping.
- Implemented the analyst **triage workflow**: real-time alerts via Redis Pub/Sub + WebSocket, TP/FP labelling, incident report export, and **human-in-the-loop retraining** behind a validation gate (F1 ≥ 0.80, PR-AUC ≥ 0.85, no regression).
- Cut **alert fatigue** with incident grouping (2,889 botnet flows → 8 incidents) and by suppressing Suricata decoder-noise signatures that raised false HIGH alerts on benign traffic.
- Leakage-aware evaluation on **CSIC-2010** (removed 64% duplicate requests, IP-grouped splits, 5 seeds): **F1 0.949, PR-AUC 0.987, FPR 0.9%**; a **leave-one-attack-family-out** study showed ML catches unseen payload families (median recall 0.99) while floods still need rate rules.
- Shipped with **Docker Compose** (5 services, native Suricata), 51 pytest tests and a React 19 dashboard.

---

## Từ khoá để ATS (máy lọc CV) bắt được
SOC, SIEM, IDS/IPS, NIDS, Suricata, Threat Detection, Incident Response, Alert Triage, MITRE ATT&CK, Log Analysis, WAF, OWASP Top 10, SQL Injection, XSS, Log4Shell, Machine Learning, Anomaly Detection, Python, FastAPI, PostgreSQL, Redis, Docker, React.
