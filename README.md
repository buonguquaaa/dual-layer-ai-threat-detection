# 🛡️ Nền tảng phát hiện mối đe doạ AI hai tầng
### Dual-Layer AI Threat Detection Platform — Network Flow + Web HTTP

> Một hệ thống SOC thu nhỏ, chạy được bằng **một lệnh Docker**. Hệ thống phát hiện tấn công ở **hai tầng** — lưu lượng mạng (Suricata + Random Forest) và request web (rule kiểu ModSecurity CRS + 3 mô hình AI xuất ra ONNX). Mọi cảnh báo được chấm điểm 0–1, gắn **MITRE ATT&CK**, đẩy **thời gian thực** lên dashboard để analyst xử lý (TP/FP). Nhãn analyst gán lại được dùng để **huấn luyện lại** mô hình.

![Python](https://img.shields.io/badge/Python-3.13-3776AB?logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-async-009688?logo=fastapi&logoColor=white)
![React](https://img.shields.io/badge/React-19-61DAFB?logo=react&logoColor=black)
![PostgreSQL](https://img.shields.io/badge/PostgreSQL-16-4169E1?logo=postgresql&logoColor=white)
![Redis](https://img.shields.io/badge/Redis-7-DC382D?logo=redis&logoColor=white)
![Suricata](https://img.shields.io/badge/Suricata-7-EF3B2D)
![ONNX](https://img.shields.io/badge/ONNX_Runtime-AE%2BRF%2BIF-005CED?logo=onnx&logoColor=white)
![Tests](https://img.shields.io/badge/pytest-51_passed-brightgreen)

![Tổng quan](docs/images/01_tong_quan.png)

📄 **Đọc thêm:** [Báo cáo phân tích dự án chi tiết](docs/BAO_CAO_DU_AN.md) · [Gợi ý mô tả dự án cho CV](docs/CV.md) · [Pipeline nghiên cứu NIDS gốc](docs/RESEARCH_NIDS.md) · [Liên kết với lab phân tích CVE thật](docs/CVE_LAB_INTEGRATION.md)

---

## Mục lục
1. [Dự án làm gì?](#1-dự-án-làm-gì)
2. [Kiến trúc](#2-kiến-trúc)
3. [Chạy thử trong 5 phút](#3-chạy-thử-trong-5-phút)
4. [Hướng dẫn sử dụng giao diện](#4-hướng-dẫn-sử-dụng-giao-diện)
5. [Kết quả đánh giá](#5-kết-quả-đánh-giá)
6. [API](#6-api)
7. [Cấu trúc thư mục](#7-cấu-trúc-thư-mục)
8. [Hạn chế đã biết](#8-hạn-chế-đã-biết)

---

## 1. Dự án làm gì?

Trong một SOC, analyst phải nhìn nhiều nguồn cảnh báo khác nhau: IDS mạng, WAF, log web… Dự án gom **hai nguồn phổ biến nhất** vào một quy trình duy nhất:

| | **Engine A — Tầng mạng** | **Engine B — Tầng Web/HTTP** |
|---|---|---|
| Đầu vào | File `.pcap` hoặc `eve.json` của Suricata | Log truy cập nginx (đọc liên tục) hoặc API |
| Phát hiện bằng chữ ký | Suricata 7 + luật Emerging Threats | 14 rule kiểu ModSecurity CRS + 2 rule ngưỡng |
| Phát hiện bằng AI | Random Forest trên 41 đặc trưng NSL-KDD | Autoencoder + Random Forest + Isolation Forest (ONNX) trên 35 đặc trưng |
| Kết quả | 4 kiểu: `CORROBORATED_ATTACK`, `SIGNATURE_MATCH`, `ZERO_DAY_ANOMALY`, `BENIGN` | `CORROBORATED_ATTACK`, `RULE_MATCH`, `ML_ANOMALY`, `BENIGN` |

Sau đó cả hai tầng đi chung một đường:

**chấm điểm 0–1 → mức độ (LOW/MEDIUM/HIGH/CRITICAL) → gắn MITRE ATT&CK → lưu PostgreSQL → đẩy WebSocket → analyst xử lý → xuất báo cáo sự cố → huấn luyện lại.**

**Ý tưởng chính:** chữ ký (rule) thì chính xác và dễ giải thích nhưng bỏ sót tấn công mới; AI bắt được cái lạ nhưng hay báo nhầm. Khi **cả hai cùng đồng ý** thì độ tin cậy cao nhất (`CORROBORATED_ATTACK` → CRITICAL). Khi chỉ một bên báo, mức độ sẽ thấp hơn.

## 2. Kiến trúc

```mermaid
flowchart LR
    subgraph A["Engine A — Tầng mạng"]
        P[".pcap"] --> S["Suricata 7"]
        E["eve.json"] --> AG
        S --> AG["Gom flow<br/>cửa sổ 2s / 100 flow<br/>→ 41 đặc trưng"]
        AG --> RF["Random Forest<br/>(bundle fpr02/fpr05)"]
        S -. chữ ký .-> FU
        RF --> FU["Kết hợp chữ ký + ML<br/>+ gộp sự cố + MITRE + PSI drift"]
    end
    subgraph B["Engine B — Tầng Web/HTTP"]
        N["demo-nginx<br/>access.log"] --> T["Tailer<br/>(PollingObserver)"]
        I["POST /ingest/http-batch"] --> F
        T --> F["35 đặc trưng<br/>23 request + 7 cửa sổ Redis 60s + 5 IP/GeoIP"]
        F --> R["14 rule CRS<br/>+ RATE / ERROR"]
        F --> M["ONNX: AE + RF + IF"]
        R --> BL["Trộn điểm"]
        M --> BL
    end
    FU --> DB[("PostgreSQL<br/>threat_events")]
    BL --> DB
    DB --> PS["Redis Pub/Sub"] --> WS["WebSocket /ws/alerts"] --> UI["React 19 SOC Console"]
    UI -- "TP / FP" --> DB
    DB -- "nhãn analyst" --> TR["Huấn luyện lại<br/>+ cổng kiểm duyệt"] --> M
```

| Thành phần | Công nghệ |
|---|---|
| Backend | Python 3.13, **FastAPI (async)**, Pydantic v2, SQLAlchemy 2.0 async + Alembic |
| Lưu trữ | **PostgreSQL 16** (cột JSONB + chỉ mục GIN), **Redis 7** (Pub/Sub + cửa sổ trượt bằng sorted set) |
| AI | scikit-learn, PyTorch → `skl2onnx` / `torch.onnx` → **onnxruntime** (lúc chạy không cần torch/sklearn) |
| Cảm biến mạng | Suricata 7 cài sẵn trong container (hoặc Suricata trong WSL trên Windows) |
| Frontend | **React 19 + TypeScript + Vite**, TanStack Query, Zustand, Recharts |
| Hạ tầng | Docker Compose: `postgres`, `redis`, `backend`, `frontend`, `demo-nginx` |
| Kiểm thử | 51 test `pytest` (engine mạng, engine web, API đầu-cuối, tailer, huấn luyện) |

## 3. Chạy thử trong 5 phút

**Yêu cầu:** Docker Desktop (Windows/macOS) hoặc Docker Engine (Linux), Python 3 (chỉ để chạy script mô phỏng tấn công).

```powershell
git clone https://github.com/buonguquaaa/dual-layer-ai-threat-detection.git
```

```powershell
cd dual-layer-ai-threat-detection
```

```powershell
docker compose up -d --build
```

Lần đầu build mất khoảng 5–10 phút (tải image, cài PyTorch, cập nhật luật Suricata). Sau đó mở:

| Địa chỉ | Là gì |
|---|---|
| http://localhost:8090 | **Giao diện SOC** (đổi cổng bằng biến `TDP_UI_PORT`) |
| http://localhost:8000/docs | Tài liệu API (Swagger) |
| http://localhost:8081 | Website "nạn nhân" — mọi request vào đây đều bị phân tích |

**Tạo dữ liệu tấn công để xem** (chỉ bắn vào container demo trên máy bạn):

```powershell
python dev-log/simulate.py --scenario mixed
```

```powershell
python dev-log/simulate.py --network-demo
```

Lệnh đầu bắn traffic web gồm cả request bình thường lẫn SQLi, XSS, path traversal, command injection, Log4Shell, SSRF, scanner, flood. Lệnh sau chạy các mẫu mạng có sẵn: dò mật khẩu SSH, exploit kit, botnet CTU-13, traffic bình thường. Các kịch bản khác: `--scenario sqli | xss | traversal | cmdi | log4shell | ssrf | scanner | flood | normal`.

<details>
<summary><b>Chạy không cần Docker (để phát triển)</b></summary>

```powershell
python -m venv .venv; .venv\Scripts\python -m pip install -r backend\requirements-dev.txt; .venv\Scripts\python -m pip install torch --index-url https://download.pytorch.org/whl/cpu
```

```powershell
cd backend; ..\.venv\Scripts\python -m uvicorn app.main:app --port 8000
```

```powershell
cd frontend; npm install; npm run dev
```

Khi không đặt `TDP_DATABASE_URL` / `TDP_REDIS_URL`, backend tự dùng SQLite + bus cảnh báo trong bộ nhớ. Giao diện dev chạy ở http://localhost:5173, còn các script mô phỏng thì dùng thêm `--mode api` (gửi thẳng vào API, không cần nginx). Mọi cấu hình đều là biến môi trường có tiền tố `TDP_`, xem [backend/app/core/config.py](backend/app/core/config.py).
</details>

<details>
<summary><b>Chạy test và huấn luyện lại mô hình web</b></summary>

```powershell
cd backend; ..\.venv\Scripts\python -m pytest
```

```powershell
cd backend; ..\.venv\Scripts\python -m app.ml.train --csic ..\dataset\csic2010
```

```powershell
cd backend; ..\.venv\Scripts\python -m app.ml.lofo --csic ..\dataset\csic2010
```

Dữ liệu **CSIC-2010** (3 file `normalTrafficTraining.txt`, `normalTrafficTest.txt`, `anomalousTrafficTest.txt`) đặt vào `dataset/csic2010/`. Bộ dữ liệu không được đưa lên repo; có thể tải từ [trang chính thức](https://www.tic.itefi.csic.es/dataset/) hoặc các bản mirror công khai trên GitHub. Không có CSIC thì mô hình vẫn huấn luyện được bằng dữ liệu tổng hợp.
</details>

## 4. Hướng dẫn sử dụng giao diện

### 4.1 Tổng quan
KPI của cả hai tầng, biểu đồ cảnh báo theo giờ (mạng vs web), mức độ nghiêm trọng, chiến thuật MITRE ATT&CK, danh sách IP tấn công nhiều nhất (IP nào bị **cả hai** sensor bắt được sẽ có nhãn **CẢ 2 TẦNG**), và các cảnh báo nghiêm trọng chưa xử lý.

### 4.2 Giám sát trực tiếp & xử lý cảnh báo
![Giám sát](docs/images/02_giam_sat.png)

Phía trên là luồng cảnh báo **thời gian thực** qua WebSocket; phía dưới là bảng có bộ lọc (tầng, mức độ, trạng thái xử lý, IP, từ khoá). **Bấm một dòng** để mở bảng chi tiết:

![Chi tiết cảnh báo](docs/images/03_chi_tiet_canh_bao.png)

- **Cảnh báo web:** request gốc, các rule CRS bị khớp kèm bằng chứng, điểm của từng mô hình AE / RF / IF, thống kê 60 giây của IP, số lần lặp đã được gộp.
- **Cảnh báo mạng:** 5-tuple, chữ ký Suricata, điểm Random Forest và **các đặc trưng lệch nhiều nhất** (giải thích vì sao RF nghi ngờ), số flow / số máy đích đã gộp.
- **Xử lý:** đánh dấu *Đang điều tra* / *Tấn công thật* / *Báo nhầm* và ghi chú; **xuất báo cáo sự cố** dạng Markdown hoặc JSON (có MITRE, bằng chứng, bối cảnh IP trên cả 2 tầng, khuyến nghị xử lý).

### 4.3 Phân tích PCAP / EVE
![Phân tích mạng](docs/images/04_phan_tich_mang.png)

Tải lên file `.pcap` (chạy Suricata trong container) hoặc `eve.json`, hay chọn một mẫu có sẵn, rồi chọn bundle mô hình (`fpr02`, `fpr05`, `system_traffic_ids`). Kết quả gồm: số flow, sự cố đã gộp, chữ ký nhiễu đã lọc, **PSI drift**, bảng flow chi tiết và nút tải CSV.

### 4.4 Mô hình & Drift
![Mô hình](docs/images/05_mo_hinh.png)

Chỉ số của mô hình web (F1, PR-AUC, recall theo từng họ tấn công, trạng thái cổng kiểm duyệt, quy trình chống rò rỉ dữ liệu, danh sách rule), nút **Huấn luyện lại bằng nhãn analyst**, thông số các bundle mạng (ngưỡng, ngân sách FPR, kết quả holdout) và lịch sử drift PSI.

## 5. Kết quả đánh giá

> Mọi con số đều đo trên tập test **tách theo IP nguồn** (một kẻ tấn công không xuất hiện ở cả train lẫn test), **sau khi đã khử trùng lặp**, và ngưỡng được chọn trên tập calibration riêng — **không bao giờ chỉnh theo tập test**. Chi tiết và cách diễn giải: [báo cáo dự án](docs/BAO_CAO_DU_AN.md).

### 5.1 Tầng web trên CSIC-2010 (bộ dữ liệu thật, 5 seed)

| Cấu hình ensemble | F1 (trung vị [min–max]) | PR-AUC | Recall | FPR | Qua cổng kiểm duyệt |
|---|---|---|---|---|---|
| Trọng số cố định 0.4 / 0.4 / 0.2 | 0.906 [0.768–0.922] | 0.973 | 0.837 | 1.15% | 4/5 |
| **Trọng số học từ dữ liệu (mặc định)** | **0.949 [0.947–0.959]** | **0.987** | **0.915** | **0.90%** | **5/5** |

- CSIC-2010 có **97 065 request nhưng chỉ 34 604 request duy nhất (64% trùng lặp)**. Dự án khử trùng trước khi chia tập; nhiều kết quả công bố trên CSIC bỏ qua bước này.
- **Mô hình đang chạy** (dữ liệu tổng hợp + CSIC): F1 **0.970**, PR-AUC **0.997** trên toàn tập test; riêng phần CSIC F1 0.938.

### 5.2 Thử nghiệm "zero-day": bỏ hẳn một họ tấn công khi huấn luyện (LOFO, 14 họ × 2 seed)

| Bộ phát hiện | Recall trung vị trên họ chưa từng thấy | Recall trung bình | FPR |
|---|---|---|---|
| Random Forest | 0.984 | 0.915 | 0.99% |
| Autoencoder | 0.992 | 0.912 | 1.02% |
| Isolation Forest | 0.754 | 0.675 | 1.04% |
| Ensemble cố định | **1.000** | **0.942** | 0.99% |
| Ensemble học trọng số | 0.993 | 0.932 | 0.94% |

Đọc kết quả: AI tổng quát hoá tốt sang các họ tấn công dạng payload chưa từng thấy. **Riêng flood thì không** (recall 0.06–0.44), vì một request flood đứng riêng trông hoàn toàn bình thường. Chỗ trống này được rule `RATE_ANOMALY` lấp vào, cho thấy rule và AI phải đi cùng nhau. Kết quả đầy đủ: [docs/experiments/](docs/experiments/).

### 5.3 Tầng mạng (bundle `fpr02`, kế thừa từ pipeline nghiên cứu)

| Mẫu | Số flow | Kết quả | Sự cố sau khi gộp |
|---|---|---|---|
| Dò mật khẩu SSH | 62 | 2 `CORROBORATED`, 52 `ZERO_DAY` | 1 CRITICAL, 1 HIGH |
| Exploit kit Neutrino | 20 | 16 `CORROBORATED` | 2 CRITICAL, 1 HIGH |
| Botnet Donbot (CTU-13) | 2 889 | 2 855 `ZERO_DAY` | **8** (gộp từ 2 889 flow) |
| Traffic bình thường CTU-13 | 1 026 | 1.3% bị gắn cờ | 6 |

Holdout của bundle: macro-F1 0.963, recall cảnh báo 97.8%, FPR 0.02%.

## 6. API

| Phương thức | Đường dẫn | Chức năng |
|---|---|---|
| GET | `/health` | Tình trạng DB, Redis, Suricata, phiên bản mô hình, tailer |
| GET | `/api/v1/stats` | Thống kê tách theo tầng và gộp chung, top IP, MITRE, dòng thời gian |
| GET | `/api/v1/threats` | Danh sách cảnh báo, lọc theo `layer`, `severity`, `triage_status`, `source_ip`, `q`… |
| GET | `/api/v1/threats/{id}` | Chi tiết kèm bằng chứng (`raw_details`) |
| PATCH | `/api/v1/threats/{id}/triage` | Cập nhật trạng thái xử lý + ghi chú |
| GET | `/api/v1/threats/{id}/report?format=markdown\|json` | Xuất báo cáo sự cố |
| POST | `/api/v1/network/analyze-pcap` · `/analyze-eve` | Phân tích file mạng (chạy nền, trả về job) |
| GET | `/api/v1/network/jobs/{id}/flows(.csv)` | Bảng flow của một lần phân tích |
| POST | `/api/v1/ingest/http-batch` | Nhận log web (dòng nginx thô hoặc request có cấu trúc) |
| GET | `/api/v1/models/status` | Chỉ số mô hình web + bundle mạng + lịch sử drift |
| POST | `/api/v1/models/retrain` | Huấn luyện lại bằng nhãn analyst (có cổng kiểm duyệt) |
| WS | `/ws/alerts` | Đẩy cảnh báo, kết quả xử lý, tiến độ job, sự kiện mô hình |

Đặt biến `TDP_API_KEY` để bắt buộc header `X-API-Key` với các endpoint thay đổi dữ liệu.

## 7. Cấu trúc thư mục

```
backend/                 FastAPI, 2 engine, ML, Alembic, test, Dockerfile
  app/engines/network/   Engine A (ids_core được đóng gói lại + phân tích, ánh xạ MITRE, chạy Suricata)
  app/engines/web/       Engine B (parser log, tailer, 35 đặc trưng, cửa sổ Redis, GeoIP, rule CRS, bộ phát hiện)
  app/ml/                dữ liệu tổng hợp + CSIC-2010, huấn luyện, ONNX, thử nghiệm LOFO
  models/web/            mô hình ONNX đang dùng (current.json)
frontend/                React 19 SOC Console (4 trang)
dev-log/simulate.py      công cụ mô phỏng tấn công web + demo mạng
infra/                   cấu hình demo-nginx, chỗ đặt GeoIP (tuỳ chọn)
samples/network/         mẫu eve.json / pcap để demo
docs/                    báo cáo, ảnh, kết quả thử nghiệm
ids_core/ 1_training/ 2_detection/ tools/ 3_monitoring/   pipeline nghiên cứu NIDS gốc (giữ nguyên)
outputs/models/          3 bundle Random Forest của tầng mạng
```

## 8. Hạn chế đã biết

Ghi rõ ở đây thay vì giấu đi, vì một SOC cần biết công cụ của mình yếu ở đâu:

- **Dữ liệu tổng hợp dễ hơn traffic thật.** Con số đáng tin nhất là phần CSIC-2010.
- **FPR trên traffic kiểu CSIC là 3.9%.** Mô hình chỉ có một ngưỡng chung cho dữ liệu trộn; khi triển khai thật nên hiệu chỉnh ngưỡng theo traffic của chính website cần bảo vệ.
- **Flood không bị AI bắt** khi xét từng request riêng lẻ; việc này phụ thuộc vào rule ngưỡng tốc độ.
- **Quét cổng nhỏ** (`03_port_scan.pcap`) bị bundle `fpr02` coi là bình thường, nhưng PSI drift báo "major" (13.3) và giao diện tô đỏ — đó chính là tín hiệu để analyst không tin vào chữ "bình thường".
- **Log nginx không chứa body của request POST.** Payload trong body chỉ được phân tích khi gửi qua API ingest.

---

<sub>Dự án cá nhân phục vụ học tập và portfolio vị trí SOC Analyst. Chỉ dùng công cụ mô phỏng tấn công trên hệ thống của chính bạn.</sub>
