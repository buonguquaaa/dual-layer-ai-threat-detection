# HƯỚNG DẪN VẬN HÀNH HỆ THỐNG PHÁT HIỆN XÂM NHẬP MẠNG (HYBRID NIDS)

Hệ thống gồm hai tầng: Suricata 8.0 bắt theo chữ ký, và Random Forest bắt theo hành vi bất thường
trên 41 đặc trưng dựng từ chính luồng gói tin. Toàn bộ pipeline chạy trên PCAP và lưu lượng thật.

## I. Tổng quan

1. **Tầng chữ ký**: Suricata 8.0 trong WSL Kali Linux, 69.197 luật Emerging Threats, bắt tấn công
   đã biết, mã độc, CVE.
2. **Tầng học máy**: Random Forest phân 5 lớp `normal / DoS / Probe / R2L / U2R`, bắt biến thể
   mới và quét cổng lén lút mà luật chưa có.
3. **Bộ tương quan**: hợp nhất hai tầng thành bốn mức `CORROBORATED_ATTACK`, `ZERO_DAY_ANOMALY`,
   `SIGNATURE_MATCH`, `BENIGN`.

## II. Cấu trúc thư mục

- `main.py`: trung tâm điều khiển, menu 1-Click từ 0 đến 9.
- `1_training/`:
  - `pcap_to_train.py`: PCAP hoặc thư mục PCAP sang flow 41 đặc trưng, lưu cache.
  - `train_hybrid_ids.py`: huấn luyện chính trên CIC + CTU + Exploit Kit, chọn ngưỡng theo ngân sách FPR.
- `2_detection/`:
  - `classify_raw_log.py`: phân loại trực tiếp một file `eve.json`.
  - `eval_benchmark.py`: chấm điểm bundle trên tập test tách biệt.
  - `test_accuracy_gate.py`: test case khẳng định recall >= 0,70 trên botnet Neris (botnet khác năm khác), trả mã thoát 0 hoặc 1.
  - `eval_ctu13_botnet.py`: chấm điểm ngoại mạng, bắt buộc ground truth hoặc hash chứng nhận.
  - `eval_external.py`: validate PCAP hoặc `eve.json` bất kỳ.
- `3_monitoring/`: `monitor.py` và `traffic_generator.py`.
- `dashboard/`: giao diện web tại cổng 8088.
- `ids_core/`: thư viện lõi, gồm `dataset.py` (nạp và chia dữ liệu CIC) và `hybrid_dataset.py` (lắp CIC + CTU + Exploit Kit, chia theo nhóm 5-tuple).
- `tools/`: công cụ đo lường và bằng chứng thực nghiệm.
  - `multiseed_operating_point.py`: điểm vận hành qua nhiều seed (Neris recall so với FPR).
  - `compare_bundles.py`: so hai bundle (hai ngân sách FPR) trên cùng tập test.
  - `honest_protocol.py`: chọn ngưỡng trên validation, chấm test một lần.
  - `check_tuple_overlap.py`: đo 5-tuple trùng giữa capture benign và Donbot.
  - `check_threshold_helper.py`: kiểm tra hàm chọn ngưỡng bằng dữ liệu tổng hợp.
- `data for ML/`: PCAP bổ sung cho R2L/U2R.
- `dataset/`: PCAP CIC-IDS2017 và capture CTU-13.
- `outputs/`: model, metric, cache luồng, log Suricata.
- `archive/`: nhánh dữ liệu bảng cũ, không còn dùng.

## III. Các kịch bản sử dụng

### 0. Cài đặt phụ thuộc (làm một lần)

```powershell
python -m pip install -r requirements.txt
```

Suricata 8.0 chạy trong WSL Kali Linux, không cài qua pip. Kiểm tra:

```powershell
wsl -d kali-linux -- suricata --build-info
```

Mở PowerShell tại thư mục dự án:

```powershell
cd "C:\Users\tom\Desktop\đè tem"
```

### 1. Huấn luyện mô hình

Cách nhanh nhất, huấn luyện lại trên toàn bộ cache luồng hiện có:

```powershell
python 1_training/train_hybrid_ids.py
```

Script lắp bốn nguồn dữ liệu (CIC-IDS2017, CTU-13 benign, CTU-13 Donbot, Exploit Kit), khử
vector trùng lặp, loại capture gán nhãn sai, rồi chia train/validation/test theo **nhóm
5-tuple dùng chung** để không luồng nào nằm ở hai phía. Không oversample, không dò siêu tham
số: cấu hình cố định 300 cây, depth 24, min_samples_leaf 3. Ngưỡng cảnh báo được chốt trên
validation theo ngân sách FPR (mặc định 2%), không bao giờ nhìn tập test. Thời gian khoảng 30–40 giây mỗi lần (cache luồng đã trích xuất sẵn), model lưu tại `outputs/models/system_traffic_ids.joblib`.

Tùy chọn:

```powershell
python 1_training/train_hybrid_ids.py --fpr-budget 0.05   # đổi ngân sách báo nhầm
python 1_training/train_hybrid_ids.py --seed 7            # đổi cách chia, để đo khoảng
python 1_training/train_hybrid_ids.py --fast              # giới hạn 60k dòng, thử nhanh
```

So sánh hai ngân sách FPR trên cùng tập test (chạy lần lượt hai lệnh, rồi so):

```powershell
python 1_training/train_hybrid_ids.py --fpr-budget 0.02 --suffix fpr02
python 1_training/train_hybrid_ids.py --fpr-budget 0.05 --suffix fpr05
python tools/compare_bundles.py
```

Hai bundle được lưu thành `system_traffic_ids_fpr02.joblib` và
`system_traffic_ids_fpr05.joblib` nên không ghi đè nhau. Muốn dùng bản nào cho dashboard và
monitor, chép đè lên `outputs/models/system_traffic_ids.joblib`.

Thêm luồng mới từ PCAP trước khi train:

```powershell
python 1_training/pcap_to_train.py "dataset/Friday-WorkingHours.pcap"
python 1_training/pcap_to_train.py "data for ML/4_R2L_U2R_Exploits"
```

### 2. Kiểm định chất lượng: recall >= 70% trên botnet khác năm khác

Cổng kiểm tra báo cáo hai khối. Khối A là CTU Donbot held-out (cùng capture, khác host) và
đạt khoảng 98%. Khối B là CTU-13 Neris, botnet khác hoàn toàn, năm khác, mạng khác. **Khối B
mới là khối quyết định**, vì khối A chỉ chứng minh mô hình nhớ được capture đã học.

Chạy test case tự động, trả mã thoát 0 nếu đạt và 1 nếu không đạt:

```powershell
python 2_detection/test_accuracy_gate.py
```

Muốn xem chi tiết đầy đủ (ma trận nhầm lẫn, recall từng lớp):

```powershell
python 2_detection/eval_benchmark.py
```

Cả hai dùng tập test lai 40.499 luồng (CIC 38.451 + CTU Donbot 1.854 + CTU benign 194), đã khử
trùng lặp và chia theo nhóm 5-tuple nên không dòng nào của tập train lọt vào. Riêng cổng kiểm
tra còn chấm thêm capture Neris 43.620 luồng, là botnet khác hoàn toàn và không nằm trong tập
train lẫn tập test.

### 3. Giám sát thời gian thực

```powershell
python 3_monitoring/monitor.py --mode live --interface eth0
python 3_monitoring/monitor.py --mode pcap --pcap "dataset/Friday-WorkingHours.pcap"
python 3_monitoring/monitor.py --mode demo
```

### 4. Web SOC — upload PCAP để phân tích

```powershell
python dashboard/server.py
```

Mở http://localhost:8088. Giao diện có ba phần:

- **Kéo file `.pcap` vào ô chọn**, hoặc bấm để chọn file (tối đa 200 MB). Có thể chọn một
  PCAP mẫu trong danh sách thay vì upload.
- **Chọn mô hình**: `system_traffic_ids.joblib` (bản CIC cũ), `_fpr02`, hoặc `_fpr05`.
- **Bấm Phân tích**. File đi qua Suricata trong WSL rồi vào mô hình; giao diện hiện tiến trình
  và khi xong thì hiện số luồng, số cảnh báo, phân bố lớp, và bảng từng luồng sắp theo mức ưu
  tiên.

**Xuất CSV:** sau khi phân tích xong, bấm nút "Tải CSV đầy đủ" để tải toàn bộ luồng (không cắt
300 dòng như bảng trên web). File lưu tại `outputs/exports/<job_id>_<tên_pcap>.csv`, mã hoá
UTF-8 có BOM nên mở bằng Excel hiện đúng tiếng Việt. Cột gồm: `time, src, dst, proto, service,
flag, bytes, score, category, severity, fusion, signature`.

Thời gian xử lý khoảng 15–30 giây với PCAP nhỏ, vì phần lớn thời gian là Suricata nạp 69.197
luật. PCAP lớn hơn sẽ lâu hơn đáng kể: file 34 MB có thể mất vài phút. File upload lưu tạm
trong `outputs/uploads/`.

**PCAP để thử** (file nhỏ, chạy nhanh):

| File | Kích thước | Nội dung |
|---|---|---|
| `data for ML/4_R2L_U2R_Exploits/02-ssh-bruteforce.pcap` | 0,01 MB | SSH brute-force, 62 luồng |
| `data for ML/4_R2L_U2R_Exploits/doublepulsar-backdoor-connect-win7.pcap` | 0,01 MB | Backdoor SMB |
| `data for ML/4_R2L_U2R_Exploits/bruteforce.pcap` | 0,05 MB | FTP brute-force |
| `data for ML/3_Malware_Traffic_Analysis/2013-06-18-Neutrino-EK-traffic.pcap` | 0,20 MB | Exploit Kit |
| `data for ML/4_R2L_U2R_Exploits/eternalblue-success-unpatched-win7.pcap` | 0,34 MB | EternalBlue |
| `dataset/test/ctu13_normal_benign.pcap` | 2,5 MB | Lưu lượng sạch CTU-13 |

Ngoài ra web còn có API để dùng từ script: `/api/upload_pcap`, `/api/analyze_sample`,
`/api/job/<id>`, `/api/models`, `/api/samples`, `/api/alerts`, `/api/stats`, và
`/download/<tên_csv>`.

### 5. Phân loại log thô

```powershell
python 2_detection/classify_raw_log.py "outputs/suricata_logs/pcap_02-ssh-bruteforce/eve.json"
```

### 6. Kiểm thử ngoại mạng

Lưu lượng sạch CTU-13:

```powershell
python 2_detection/eval_external.py "samples_pcap/ctu13_new/eve/normal_benign_ctu13_eve.json" --label normal
```

Botnet Neris, xác thực mã băm:

```powershell
python 2_detection/eval_ctu13_botnet.py --pcap "dataset/test/ctu13_neris_botnet.pcap" --certified-capture
```

Botnet kèm ground truth từng luồng:

```powershell
python 2_detection/eval_ctu13_botnet.py --pcap "dataset/test/botnet-capture-20110810-neris.pcap" --ground-truth "dataset/test/capture20110810.binetflow"
```

Lưu ý: mỗi lần chạy Suricata trên một file PCAP, log được ghi vào thư mục riêng
`outputs/suricata_logs/pcap_<tên_file>/eve.json`, nên các lần chạy không ghi đè lên nhau.
Muốn ghép ground truth chỉ cần chạy đúng cặp PCAP và binetflow cùng ngày; bộ chấm tự dò độ
lệch múi giờ giữa hai nguồn.

## IV. Ý nghĩa các mức cảnh báo

| Nhãn | Mức | Ý nghĩa |
|---|---|---|
| `CORROBORATED_ATTACK` | CRITICAL | Cả luật Suricata và ML cùng bắt, độ tin cậy gần như tuyệt đối |
| `ZERO_DAY_ANOMALY` | HIGH hoặc MEDIUM | ML phát hiện bất thường, luật chưa có |
| `SIGNATURE_MATCH` | HIGH hoặc MEDIUM | Khớp luật nhưng ML chưa thấy đủ bất thường |
| `BENIGN` | NORMAL | Lưu lượng khớp baseline sạch |

## V. Cơ chế trích xuất đặc trưng

`ids_core/suricata_parser.py` biến `eve.json` thành 41 đặc trưng NSL-KDD:

1. Cửa sổ 2 giây theo IP đích và theo dịch vụ: `count`, `srv_count`, `serror_rate`,
   `rerror_rate`, `diff_srv_rate`.
2. Cửa sổ 100 kết nối: `dst_host_count`, `dst_host_srv_count`, `dst_host_serror_rate`.
3. Giải thích cảnh báo: so từng đặc trưng với phân phối lưu lượng sạch, ví dụ
   `service=ssh (0.35% of normal traffic)`.

## VI. Câu hỏi thường gặp

**Vì sao kết hợp Suricata với học máy?**
Suricata chính xác với đòn đã biết nhưng mù trước biến thể mới. Học máy bắt bất thường tốt nhưng
đứng một mình thì báo động giả nhiều. Kết hợp cho cả độ chính xác chữ ký lẫn khả năng thích ứng.

**Mô hình có làm chậm đường truyền không?**
Không. Suy luận đạt khoảng 12.500 luồng mỗi giây trên CPU, tức dưới 0,1 mili-giây mỗi luồng.

**Số liệu accuracy lấy ở đâu?**
`outputs/metrics/hybrid_ids_metrics.json`, sinh ra bởi `train_hybrid_ids.py`, đo trên tập test
không trùng vector với tập train. Kiểm tra lại bằng `python 2_detection/test_accuracy_gate.py`
(trả mã thoát 0 khi recall đạt tối thiểu 0,70 và FPR không quá 0,02) hoặc `python 2_detection/eval_benchmark.py`
để xem báo cáo chi tiết.

**Hệ thống là IDS hay IPS?**
Hiện là IDS, chỉ phát hiện và cảnh báo. Muốn nâng lên IPS, cấu hình Suricata chế độ inline
(`NFQueue` trên Linux, `WinDivert` trên Windows) và ra lệnh `DROP` khi nhãn là
`CORROBORATED_ATTACK`.
