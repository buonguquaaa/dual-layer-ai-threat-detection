# Hệ Thống Phát Hiện Xâm Nhập Mạng (Hybrid NIDS: Suricata + Machine Learning)

Hệ thống phát hiện xâm nhập mạng đa tầng, chỉ làm việc trên lưu lượng gói tin thật:

1. **Động cơ chữ ký**: Suricata 8.0 chạy trong WSL Kali Linux, 69.197 luật Emerging Threats.
2. **Học máy phát hiện bất thường**: Random Forest trên 41 đặc trưng NSL-KDD, dựng từ
   `eve.json` bằng cửa sổ trượt 2 giây và 100 kết nối.

## Kiến trúc

```
PCAP / NIC  ->  Suricata 8.0 (WSL Kali)  ->  eve.json
                                                  |
                        +-------------------------+-------------------------+
                        |                                                   |
                 Suricata Alerts                                   Flow events
                 (luật CVE, exploit, scan)                         (5-tuple, bytes, flags, duration)
                        |                                                   |
                        |                                       SuricataFlowAggregator
                        |                                       (cửa sổ trượt 2s và 100 luồng)
                        |                                                   |
                        |                                       41 đặc trưng NSL-KDD
                        |                                                   |
                        |                                       Random Forest (5 lớp)
                        |                                       normal / DoS / Probe / R2L / U2R
                        +-------------------------+-------------------------+
                                                  |
                                     Bộ tương quan cảnh báo
                                     CORROBORATED / ZERO_DAY_ANOMALY /
                                     SIGNATURE_MATCH / BENIGN
                                                  |
                              +-------------------+-------------------+
                              |                                       |
                      CLI Monitor (monitor.py)            Web Dashboard (cổng 8088)
```

## Cài đặt

```
python -m pip install -r requirements.txt
```

Suricata 8.0 chạy trong WSL Kali Linux, không cài qua pip. Kiểm tra:

```
wsl -d kali-linux -- suricata --build-info
```

## Bắt đầu nhanh

```
python main.py
```

Menu 1-Click, không cần nhớ lệnh:

| Phím | Chức năng |
|---|---|
| 1 | Giám sát mạng thời gian thực trên card mạng |
| 2 | Chẩn đoán file PCAP |
| 3 | Phân loại log thô `eve.json` |
| 4 | Mở web SOC tại http://localhost:8088 (upload `.pcap`, tải kết quả CSV) |
| 5 | Trích xuất luồng từ PCAP và huấn luyện lại mô hình |
| 6 | Sinh lưu lượng tấn công giả lập để demo |
| 7 | Kiểm định chất lượng: benchmark và test case recall >= 70% trên Neris |
| 8 | Chấm điểm ngoại mạng CTU-13 Neris, xác thực SHA256 |
| 9 | Validate bất kỳ PCAP hoặc `eve.json` nào |

## Kết quả mô hình

Mô hình trên đĩa hiện vẫn là bản CIC-IDS2017 cũ. Chạy `python 1_training/train_hybrid_ids.py`
để tạo bản lai, sau đó `python 2_detection/eval_benchmark.py` để xem số thật và
`python 2_detection/test_accuracy_gate.py` để kiểm tra mục tiêu.

Muốn so hai ngân sách FPR trên cùng tập test:

```
python 1_training/train_hybrid_ids.py --fpr-budget 0.02 --suffix fpr02
python 1_training/train_hybrid_ids.py --fpr-budget 0.05 --suffix fpr05
python tools/compare_bundles.py
```

Bản CIC cũ đạt accuracy 0,9986 trên tập test CIC, nhưng đó là trong phân phối quen thuộc: khi
gặp botnet khác (CTU-13 Neris) nó chỉ bắt được 1,5%. Bản lai thêm CTU-13 vào train.

Kết quả thật của hai lần chạy seed 42, đo bằng `tools/compare_bundles.py`:

| Bundle | Ngưỡng | CIC recall | Donbot recall | CTU benign FPR | Neris recall |
|---|---|---|---|---|---|
| fpr02 | 0,8546 | 0,9766 | 0,9827 | 0,0155 | 0,2203 |
| fpr05 | 0,7367 | 0,9877 | 0,9838 | 0,0206 | 0,5438 |

Điểm vận hành trên 5 seed, để thấy độ dao động:

| Ngân sách FPR trên validation | Neris recall (trung vị) | Khoảng |
|---|---|---|
| 2% | 0,285 | 0,247 – 0,623 |
| 5% | 0,666 | 0,568 – 0,708 |

Khoảng rộng vì validation chỉ có khoảng 200 luồng sạch: một luồng đổi trạng thái làm FPR đổi
0,5%. Lần chạy seed 42 rơi vào phía thấp của khoảng, nên Neris chỉ 0,5438 chứ không phải 0,666.
Báo cáo phải nêu trung vị kèm khoảng, không nêu một điểm.

## Cấu trúc dự án

```
1_training/
  pcap_to_train.py      PCAP -> eve.json -> flow 41 đặc trưng -> cache .joblib
  train_hybrid_ids.py   huấn luyện chính: CIC + CTU + Exploit Kit, chọn ngưỡng theo ngân sách FPR
2_detection/
  classify_raw_log.py   phân loại trực tiếp một file log eve.json
  eval_benchmark.py     chấm điểm bundle trên tập test tách biệt
  test_accuracy_gate.py test case: recall >= 0,70 trên Neris (botnet khác năm khác)
  eval_ctu13_botnet.py  chấm điểm ngoại mạng CTU-13, bắt buộc ground truth hoặc hash
  eval_external.py      validate PCAP hoặc eve.json bất kỳ
3_monitoring/
  monitor.py            CLI giám sát và tương quan cảnh báo
  traffic_generator.py  sinh lưu lượng benign, port scan, SYN flood, brute force
dashboard/              web SOC: upload .pcap, chọn model, kết quả từng luồng, tải CSV (cổng 8088)
ids_core/
  config.py             hằng số, schema 41 đặc trưng, phân loại tấn công
  dataset.py            nạp cache, khử trùng lặp, chia tập, oversample train
  hybrid_dataset.py     lắp CIC + CTU benign + CTU Donbot + Exploit Kit, chia theo nhóm 5-tuple
  suricata_parser.py    bóc 41 đặc trưng từ eve.json bằng cửa sổ trượt
  suricata_engine.py    điều khiển Suricata trong WSL
  bundle.py             đóng gói và nạp mô hình, chấm điểm, giải thích
  features.py           One-Hot, log1p, StandardScaler
  drift.py              PSI theo dõi lệch phân phối
  metrics.py            ngưỡng cảnh báo, metric nhị phân và đa lớp
  hybrid_detector.py    hợp nhất cảnh báo chữ ký và học máy
tools/                  công cụ đo lường và bằng chứng thực nghiệm
  multiseed_operating_point.py  điểm vận hành qua nhiều seed (Neris recall vs FPR)
  compare_bundles.py    so hai bundle (hai ngân sách FPR) trên cùng tập test
  honest_protocol.py    chọn ngưỡng trên validation, chấm test một lần
  check_tuple_overlap.py  đo 5-tuple trùng giữa capture benign và Donbot
  check_threshold_helper.py  kiểm tra hàm chọn ngưỡng bằng dữ liệu tổng hợp
data for ML/            PCAP bổ sung cho R2L/U2R và kiểm thử ngoại mạng
dataset/                PCAP CIC-IDS2017 5 ngày và các capture CTU-13
outputs/models/         system_traffic_ids.joblib
outputs/metrics/        hybrid_ids_metrics.json (sinh ra sau khi chạy train_hybrid_ids.py)
outputs/extracted_flows/cache luồng 41 đặc trưng
archive/                nhánh bảng NSL-KDD cũ, đã tách khỏi pipeline
```

## Vì sao không còn nhánh dữ liệu bảng

Trước đây dự án có thêm một nhánh huấn luyện trên file đặc trưng NSL-KDD và UNSW-NB15
(`KDDTrain+`, `KDDTest+`). Nhánh đó không đọc gói tin nào, và các script sinh ra nó đã được
chuyển vào `archive/tabular_branch/`. Toàn bộ pipeline hiện tại đi từ PCAP.

## Ghi chú về độ tin cậy của số liệu

Các con số 99,9% từng công bố trước đây bị thổi phồng bởi ba lỗi: 48.509 luồng của capture
DARPA bị gán nhãn R2L sai, oversample chạy trước khi chia tập nên bản sao lọt vào test, và
23% dữ liệu là vector trùng lặp. Cả ba đã được sửa. Con số 0,9986 ở trên đo lại sau khi sửa,
trên tập test không có vector nào trùng với tập train.
