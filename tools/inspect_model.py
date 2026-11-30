"""Cong cu xem toan bo thong tin ben trong file system_traffic_ids.joblib.

Chay:
    python tools/inspect_model.py
"""
import sys
from pathlib import Path
import joblib
import pandas as pd

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

MODEL_PATH = ROOT / "outputs" / "models" / "system_traffic_ids.joblib"

if not MODEL_PATH.exists():
    print(f"[!] Khong tim thay file: {MODEL_PATH}")
    sys.exit(1)

bundle = joblib.load(MODEL_PATH)
model = bundle["model"]
clf = model.named_steps["clf"]
pre = model.named_steps["pre"]

print("=" * 75)
print(f" THONG TIN MO HINH: {MODEL_PATH.name}")
print("=" * 75)
print(f"  * Ngay tao         : {bundle.get('created', 'N/A')}")
print(f"  * Nguon du lieu    : {bundle.get('source', 'CIC-IDS2017')}")
print(f"  * Nguong canh bao  : {bundle.get('threshold', 'N/A'):.4f} (Chon theo {bundle.get('policy', 'N/A')})")
print(f"  * Cac lop ho tro   : {bundle.get('classes', [])}")
print(f"  * Kien truc        : OneHotEncoder -> log1p -> StandardScaler -> RandomForest")

print("\n" + "-" * 75)
print(" CAU HINH RANDOM FOREST (HYPERPARAMETERS):")
print("-" * 75)
print(f"  * So cay (n_estimators)     : {clf.n_estimators}")
print(f"  * Do sau toi da (max_depth) : {clf.max_depth}")
print(f"  * Mau la toi thieu (leaf)   : {clf.min_samples_leaf}")
print(f"  * Can bang lop (class_weight): {clf.class_weight}")

print("\n" + "-" * 75)
print(" TOP 10 DAC TRUNG QUAN TRONG NHAT (FEATURE IMPORTANCE):")
print("-" * 75)
importances = clf.feature_importances_
feature_names = pre.get_feature_names_out()
df_imp = pd.DataFrame({"Dac_trung": feature_names, "Ti_le_%": importances * 100})
df_imp = df_imp.sort_values("Ti_le_%", ascending=False).reset_index(drop=True)
for idx, row in df_imp.head(10).iterrows():
    print(f"  {idx+1:2d}. {row['Dac_trung']:<32}: {row['Ti_le_%']:.2f}%")

if "metrics" in bundle and "holdout" in bundle["metrics"]:
    m = bundle["metrics"]["holdout"]
    print("\n" + "-" * 75)
    print(" KET QUA DANH GIA TREN TAP TEST:")
    print("-" * 75)
    print(f"  * Accuracy         : {m.get('accuracy', 0):.4f}")
    print(f"  * Macro F1         : {m.get('macro_f1', 0):.4f}")
    print(f"  * Alert Recall     : {m.get('alert_recall', 0):.4f}")
    print(f"  * Alert FPR        : {m.get('alert_fpr', 0):.4f}")
print("=" * 75)
