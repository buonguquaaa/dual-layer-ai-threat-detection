"""Kiem tra ham choose_threshold_at_fpr bang du lieu tong hop.

Day la ham de sai nhat trong train_hybrid_ids.py: no quet nguong, tinh FPR va
recall, roi chon nguong dat ngan sach FPR voi recall cao nhat. Kiem tra bang
du lieu gia de biet no lam dung truoc khi ban chay train that.

Cac ca kiem tra:
  1. Tach hoan hao: score sach = 0.1, score tan cong = 0.9 -> phai chon nguong
     trong khoang (0.1, 0.9], dat recall 1.0 va FPR 0.0.
  2. Khong the dat: score sach va tan cong trung nhau -> recall dat duoc phai
     bang FPR, khong co nguong than ky.
  3. Ngan sach chat: chi cho FPR = 0 -> phai chon nguong cao, recall thap hon.
  4. Kiem tra thu tu: nguong chon ra phai thoa FPR <= ngan sach va recall la
     cao nhat co the.
"""
from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

import numpy as np

ROOT = Path.cwd()
spec = importlib.util.spec_from_file_location(
    "train_hybrid", ROOT / "1_training" / "train_hybrid_ids.py")
mod = importlib.util.module_from_spec(spec)
sys.modules["train_hybrid"] = mod
spec.loader.exec_module(mod)

choose = mod.choose_threshold_at_fpr

failures = []


def check(name: str, cond: bool, detail: str = "") -> None:
    print(f"  [{'OK  ' if cond else 'FAIL'}] {name}" + (f"  {detail}" if detail else ""))
    if not cond:
        failures.append(name)


print("=" * 78)
print(" CA 1: tach hoan hao")
print("=" * 78)
y = np.r_[np.zeros(100), np.ones(100)].astype(int)
s = np.r_[np.full(100, 0.1), np.full(100, 0.9)]
thr, rec, fpr = choose(y, s, fpr_budget=0.02)
print(f"  threshold={thr:.4f} recall={rec:.4f} fpr={fpr:.4f}")
check("recall = 1.0", abs(rec - 1.0) < 1e-9, f"nhan duoc {rec}")
check("fpr = 0.0", abs(fpr) < 1e-9, f"nhan duoc {fpr}")
check("threshold trong (0.1, 0.9]", 0.1 < thr <= 0.9 + 1e-9, f"nhan duoc {thr}")

print()
print("=" * 78)
print(" CA 2: khong the tach (score giong nhau)")
print("=" * 78)
y2 = np.r_[np.zeros(100), np.ones(100)].astype(int)
s2 = np.full(200, 0.5)
thr2, rec2, fpr2 = choose(y2, s2, fpr_budget=0.02)
print(f"  threshold={thr2:.4f} recall={rec2:.4f} fpr={fpr2:.4f}")
check("fpr <= 0.02", fpr2 <= 0.02 + 1e-9, f"nhan duoc {fpr2}")
check("recall bang fpr (khong the hon)", abs(rec2 - fpr2) < 1e-9,
      f"recall={rec2} fpr={fpr2}")

print()
print("=" * 78)
print(" CA 3: ngan sach chat hon thi recall khong tang")
print("=" * 78)
rng = np.random.default_rng(0)
y3 = np.r_[np.zeros(200), np.ones(200)].astype(int)
s3 = np.r_[rng.normal(0.3, 0.15, 200), rng.normal(0.7, 0.15, 200)].clip(0, 1)
t_loose, r_loose, f_loose = choose(y3, s3, fpr_budget=0.10)
t_tight, r_tight, f_tight = choose(y3, s3, fpr_budget=0.01)
print(f"  ngan sach 10%: thr={t_loose:.4f} recall={r_loose:.4f} fpr={f_loose:.4f}")
print(f"  ngan sach  1%: thr={t_tight:.4f} recall={r_tight:.4f} fpr={f_tight:.4f}")
check("ngan sach chat hon -> FPR thap hon hoac bang", f_tight <= f_loose + 1e-9)
check("ngan sach chat hon -> recall khong cao hon", r_tight <= r_loose + 1e-9)

print()
print("=" * 78)
print(" CA 4: kiem tra lai rang buoc tren ca ba ca")
print("=" * 78)
for label, (y_, s_, thr_, rec_, fpr_), budget in (
    ("ca 1", (y, s, thr, rec, fpr), 0.02),
    ("ca 2", (y2, s2, thr2, rec2, fpr2), 0.02),
    ("ca 3 tight", (y3, s3, t_tight, r_tight, f_tight), 0.01),
):
    pred = (s_ >= thr_).astype(int)
    tn = int(((y_ == 0) & (pred == 0)).sum())
    fp = int(((y_ == 0) & (pred == 1)).sum())
    fn = int(((y_ == 1) & (pred == 0)).sum())
    tp = int(((y_ == 1) & (pred == 1)).sum())
    real_fpr = fp / max(tn + fp, 1)
    real_rec = tp / max(tp + fn, 1)
    ok = (abs(real_fpr - fpr_) < 1e-9 and abs(real_rec - rec_) < 1e-9
          and real_fpr <= budget + 1e-9)
    check(f"{label}: so lieu tra ve khop voi tinh lai", ok,
          f"fpr {real_fpr:.4f} vs {fpr_:.4f}, recall {real_rec:.4f} vs {rec_:.4f}")

print()
if failures:
    print("THAT BAI:", failures)
    sys.exit(1)
print("TAT CA CA KIEM TRA DEU DAT")
