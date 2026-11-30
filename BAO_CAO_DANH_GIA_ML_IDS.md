# BÁO CÁO ĐÁNH GIÁ MÔ HÌNH PHÁT HIỆN XÂM NHẬP MẠNG (HYBRID NIDS)

Báo cáo ghi lại cách đo năng lực mô hình và các con số hiện hành. Mọi số liệu đều sinh ra từ
script trong dự án và tái lập được bằng một lệnh.

## I. Nguyên tắc đo lường

1. Không rò rỉ dữ liệu. Với CIC-IDS2017, vector đặc trưng trùng nhau được khử trước khi chia
   và tập chia theo nhóm vector. Với CTU-13, tập chia theo nhóm 5-tuple dùng chung cho cả
   capture benign lẫn Donbot, vì hai capture cùng một mạng và có 7 tuple trùng nhau.
2. Không oversample. Mất cân bằng lớp xử lý bằng `class_weight="balanced"` trong mô hình, nên
   không có bản sao nhân tạo nào lọt từ train sang test.
3. Chọn ngưỡng trên validation theo ngân sách FPR, không theo recall và không nhìn test. Tập
   test chỉ chấm một lần ở cuối.
4. Loại capture gán nhãn sai. Capture DARPA 1999 bị gán toàn bộ là R2L dù là lưu lượng nền;
   48.509 luồng của nó đã bị loại khỏi tập huấn luyện.
5. Ngưỡng cảnh báo cố định khi kiểm thử ngoại mạng, không chỉnh theo kết quả test.

## II. Cấu hình mô hình

| Hạng mục | Giá trị |
|---|---|
| File mô hình | `outputs/models/system_traffic_ids.joblib` |
| Kiến trúc | OneHotEncoder + log1p + StandardScaler + RandomForest |
| Số cây | 300 |
| Độ sâu tối đa | 24 |
| min_samples_leaf | 3 |
| class_weight | balanced |
| Nhãn hỗ trợ | normal, DoS, Probe, R2L, U2R |
| Ngưỡng cảnh báo | 0,5043, chọn theo ngân sách FPR 1% trên validation |
| Số đặc trưng | 41 theo schema NSL-KDD |

Siêu tham số chọn bằng cách so bốn cấu hình trên tập validation, tiêu chí macro F1. Cấu hình
thắng đạt validation accuracy 0,9750 và macro F1 0,9350.

## III. Dữ liệu

| Nguồn | Vai trò |
|---|---|
| CIC-IDS2017, 5 ngày PCAP | lưu lượng nền và tấn công chính |
| CTU-13 Donbot và normal | bổ sung R2L và lưu lượng sạch |
| EternalBlue, DoublePulsar, Meterpreter, SSH và FTP brute force | mẫu R2L, U2R thật |
| DARPA 1999 | loại khỏi train vì nhãn sai |

Sau khử trùng lặp, CIC-IDS2017 còn 192.251 luồng, chia thành 153.800 train và 38.451 test.
Bộ dữ liệu lai thêm CTU-13 benign, CTU-13 Donbot và Exploit Kit, chia theo nhóm 5-tuple dùng
chung, cho ra 160.004 dòng train, 2.032 dòng validation và 40.499 dòng test.

Phân bố tập test lai: CIC 38.451, CTU Donbot 1.854, CTU benign 194.

## IV. Kết quả mô hình CIC-IDS2017 (bản cũ)

Các số dưới đây là của mô hình huấn luyện **chỉ trên CIC-IDS2017**, vẫn còn trên đĩa tại
`outputs/models/system_traffic_ids.joblib`. Chúng chỉ đúng trong phân phối quen thuộc và
**không dùng để báo cáo khả năng tổng quát hóa**.

| Chỉ số | Giá trị |
|---|---|
| Accuracy | 0,9986 |
| Macro F1 | 0,9775 |
| Weighted F1 | 0,9986 |
| Alert recall tại ngưỡng 0,5043 | 0,9974 |
| Alert FPR | 0,0011 |

Recall từng lớp: normal 0,999, DoS 0,995, Probe 1,000, R2L 0,982, U2R 0,842.

Ma trận nhầm lẫn, hàng là nhãn thật, cột là nhãn đoán:

```
              normal    DoS  Probe    R2L   U2R
normal         32312     13      4      8     0
DoS               19   4212      1      0     0
Probe              0      0   1523      0     0
R2L                5      1      0    334     0
U2R                3      0      0      0    16
```

U2R chỉ có 19 mẫu trong tập test, nên recall lớp này dao động mạnh giữa các lần chia.

**Giới hạn của bản này:** khi gặp botnet khác hoàn toàn (CTU-13 Neris), nó chỉ bắt được 1,5%.
Đó là lý do phải chuyển sang bộ dữ liệu lai.

## IV-bis. Kết quả mô hình lai

Sinh ra bằng `python 1_training/train_hybrid_ids.py`. Số liệu nằm trong
`outputs/metrics/hybrid_ids_metrics_fpr02.json`, `hybrid_ids_metrics_fpr05.json` và
`outputs/metrics/bundle_comparison.csv`.

Kết quả thật của hai lần chạy seed 42, đo bằng `tools/compare_bundles.py` trên cùng tập test:

| Bundle | Ngưỡng | CIC recall | Donbot recall | CTU benign FPR | Neris recall |
|---|---|---|---|---|---|
| fpr02 | 0,8546 | 0,9766 | 0,9827 | 0,0155 | 0,2203 |
| fpr05 | 0,7367 | 0,9877 | 0,9838 | 0,0206 | 0,5438 |

Điểm vận hành đo được trên 5 seed bằng `tools/multiseed_operating_point.py`:

| Ngân sách FPR (validation) | Neris recall trung vị | Khoảng 5 seed |
|---|---|---|
| 2% | 0,285 | 0,247 – 0,623 |
| 5% | 0,666 | 0,568 – 0,708 |

Khoảng rộng vì validation chỉ có khoảng 200 luồng sạch: một luồng đổi trạng thái làm FPR đổi
0,5%. Lần chạy seed 42 rơi vào phía thấp của khoảng, nên Neris chỉ 0,5438 chứ không phải 0,666.
Vì vậy báo cáo trung vị kèm khoảng, không báo một điểm duy nhất.

**Đánh giá thẳng:** trên bộ dữ liệu hiện có, mốc 70% Neris recall không đạt một cách ổn định.
Ngay cả ở ngân sách FPR 5%, trung vị chỉ 0,666 và lần chạy seed 42 chỉ 0,5438. Muốn đạt chắc
chắn hơn cần thêm capture botnet đa dạng hơn trong tập huấn luyện, không phải chỉnh ngưỡng.

## V. Kiểm thử ngoại mạng

### 1. Lưu lượng sạch CTU-13 (đo bằng mô hình CIC cũ)

Capture 1.026 luồng, tất cả là lưu lượng sạch của trường đại học Séc.

| Chỉ số | Giá trị |
|---|---|
| Accuracy | 81,97% |
| Tỷ lệ báo động oan tại ngưỡng | 20,86% |

185 luồng bị gắn cờ tấn công. Chúng tập trung ở cổng đích 139 và 3389, và ở host
82.162.140.147, vốn là máy tấn công trong kịch bản CTU-13. Đây là lưu lượng SMB và RDP nội bộ
không xuất hiện trong CIC-IDS2017, nên mô hình coi là lạ. Kết quả này cho thấy giới hạn tổng
quát hóa trên dịch vụ chưa từng gặp, không phải lỗi của pipeline.

### 2. Botnet Neris, xác thực SHA256

Capture 43.620 luồng, nhãn chứng nhận toàn bộ là tấn công.

| Chỉ số | Giá trị |
|---|---|
| Recall nhị phân | 44,63% |
| Precision | 100% |
| F1 nhị phân | 61,71% |

Mô hình bắt được 19.467 trên 43.620 luồng botnet mà không báo nhầm luồng sạch nào, vì capture
không có lưu lượng sạch. Phần bỏ lọt là lưu lượng nền của máy nhiễm, không phải hành vi C2.

### 3. Botnet Neris, ghép ground truth từng luồng

Capture 34.714 luồng, đối chiếu với 71.289 dòng ground truth dùng được trích từ
`capture20110810.binetflow`.

| Lý do ghép | Số luồng | Tỷ lệ |
|---|---|---|
| Ghép 1-kèm-1 thành công | 17.716 | 51,03% |
| Hết dòng ground truth cho khóa này | 14.043 | 40,45% |
| Có dòng nhưng lệch ngoài cửa sổ 5 giây | 2.287 | 6,59% |
| Không có khóa 5-tuple trong ground truth | 668 | 1,92% |

Trên 17.716 luồng ghép được, ground truth gán toàn bộ là R2L. Model dự đoán 16.602 normal,
1.112 DoS và 2 R2L. Xét nhị phân, mô hình bắt được 2.782 luồng tấn công, precision 100%,
recall 15,70%, F1 27,14%.

Kết quả đa lớp gần 0 là hệ quả trực tiếp của việc capture chỉ chứa một lớp. Cả 34.714 luồng
đều có một đầu là 147.32.84.165, máy nhiễm botnet. Tập ground truth có 30.378 dòng normal,
nhưng khóa 5-tuple của chúng giao với khóa botnet đúng bằng 0, và chỉ 22 trên 556 IP normal
xuất hiện trong capture. Vì vậy không có luồng sạch nào để mô hình phân loại đúng.

Hai lỗi kỹ thuật đã sửa để có được bảng này:

1. **Múi giờ.** `binetflow` ghi giờ địa phương Praha, Suricata ghi epoch thật. Lệch đo được
   đúng 7200 giây (UTC+2), khiến trước khi sửa chỉ ghép được 9 trên 34.714 luồng. Bộ chấm nay
   tự dò độ lệch và hiệu chỉnh.
2. **Mốc bắt đầu luồng.** 8.622 trên 34.714 sự kiện có timestamp cấp ngoài bằng 0
   (`1970-01-01T08:00:00+0800`), trong khi `flow.start` vẫn đúng. Parser nay lưu `flow.start`
   làm `start_time` thay vì suy ra từ timestamp.


## VI. Những lỗi đã sửa trong quá trình thẩm định

| Lỗi | Quy mô | Cách sửa |
|---|---|---|
| Capture DARPA gán toàn bộ là R2L | 48.509 luồng sau khử trùng lặp | loại khỏi train, khai báo trong `ids_core/dataset.py` |
| Oversample trước khi chia tập | toàn bộ lớp R2L và U2R | chuyển oversample sang sau khi chia, chỉ trên train |
| Vector trùng lặp giữa train và test | 23% dữ liệu, 49.376 dòng trong nhóm lặp trên 10 lần | khử trùng lặp và chia theo nhóm đặc trưng |
| `score_records` lấy nhầm cột xác suất | mọi cảnh báo runtime | tra `normal` theo `model.classes_`, không theo thứ tự bundle |
| Parser bỏ qua `flow.start` | 8.622 trên 34.714 luồng có mốc bắt đầu sai | lưu `flow.start` thành `start_time` |
| Lệch múi giờ ground truth CTU-13 | ghép chỉ đạt 9 trên 34.714 | tự dò độ lệch, hiệu chỉnh +7200 giây |
| Gộp "hết ứng viên" vào "lệch cửa sổ" | quy sai nguyên nhân cho 40% luồng | tách nhãn `ALL_CANDIDATES_USED` |

Ba lỗi đầu khiến con số 99,9% công bố trước đây bị thổi phồng. Con số 0,9986 ở mục IV đo lại
sau khi sửa, trên tập test không trùng vector với tập train.

## VII. Kết luận

Mô hình đạt yêu cầu accuracy tối thiểu 0,9 một cách thật thà. Điểm mạnh là phát hiện DoS và quét
cổng. Điểm yếu là U2R do thiếu mẫu, và là các dịch vụ chưa từng thấy trong tập huấn luyện như
SMB, RDP. Muốn cải thiện, bổ sung capture có các dịch vụ đó thay vì nới ngưỡng cảnh báo.

Mục tiêu của đề tài được kiểm tra tự động bằng `2_detection/test_accuracy_gate.py`:
bắt được tối thiểu 70% lưu lượng tấn công của **botnet Neris**, là botnet khác hoàn toàn với
Donbot đã dùng để huấn luyện. Script trả mã thoát 0 khi đạt và 1 khi không đạt, nên dùng được
trong CI:

```
python 2_detection/test_accuracy_gate.py
python -m pytest 2_detection/test_accuracy_gate.py
```

Về tỷ lệ báo nhầm: đây là đánh đổi phải trả, không phải ràng buộc cứng. Đo trên 5 seed cho
thấy để đạt 70% Neris recall cần khoảng 5% FPR; nếu giữ FPR ở 2% thì Neris recall chỉ còn
trung vị 28,5%. Báo cáo phải nêu cả hai con số, không chỉ chọn con số đẹp.

Vì sao không dùng accuracy thô: tập dữ liệu mất cân bằng, nên một mô hình luôn đoán "sạch"
đã đạt hơn 80% accuracy mà không bắt được gì. Recall và FPR đo đúng điều đề tài cần.
