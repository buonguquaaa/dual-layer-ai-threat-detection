"""Do muc trung 5-tuple giua capture benign va Donbot.

Hai capture cung thuoc mang dai hoc CTU, nen mot so 5-tuple co the xuat hien o ca hai.
Day la ly do phai chia nhom dung chung: neu chia rieng, cung mot tuple co the nam
o benign-train va donbot-test, tuc la ro ri qua ranh gioi sach/tan cong.

Script nay do:
  - so tuple chi co trong benign
  - so tuple chi co trong donbot
  - so tuple xuat hien o CA HAI  (nguy hiem neu chia rieng)
  - trong phan trung, co bao nhieu tuple co ca luong sach lan luong tan cong
"""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path.cwd()
sys.path.insert(0, str(ROOT))

import pandas as pd

from ids_core.suricata_parser import SuricataFlowAggregator

CTU_DIR = ROOT / "samples_pcap" / "ctu13_new" / "eve"


def load_keys(path: Path):
    agg = SuricataFlowAggregator()
    keys = []
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            if '"event_type":"flow"' not in line and '"event_type":"netflow"' not in line:
                continue
            res = agg.ingest_line(line)
            if res is not None:
                rec, _ = res
                keys.append(f"{rec.proto}|{rec.src_ip}:{rec.src_port}|{rec.dest_ip}:{rec.dest_port}")
    return keys


b_keys = load_keys(CTU_DIR / "normal_benign_ctu13_eve.json")
d_keys = load_keys(CTU_DIR / "donbot_eve.json")

b_set, d_set = set(b_keys), set(d_keys)
shared = b_set & d_set

print(f"benign : {len(b_keys):,} luong, {len(b_set):,} 5-tuple")
print(f"donbot : {len(d_keys):,} luong, {len(d_set):,} 5-tuple")
print()
print(f"  tuple chi co trong benign : {len(b_set - d_set):,}")
print(f"  tuple chi co trong donbot : {len(d_set - b_set):,}")
print(f"  tuple xuat hien o CA HAI  : {len(shared):,}")
print()
print(f"  ty le tuple benign cung co trong donbot: {len(shared) / max(len(b_set), 1):.2%}")
print(f"  so luong benign thuoc tuple trung      : {sum(1 for k in b_keys if k in shared):,}")
print(f"  so luong donbot thuoc tuple trung      : {sum(1 for k in d_keys if k in shared):,}")

if shared:
    print()
    print("  10 tuple trung dau tien:")
    for k in sorted(shared)[:10]:
        print("   ", k)
    print()
    print("  => PHAI chia nhom dung chung cho ca hai capture.")
    print("     Chia rieng se de cung tuple nam o benign-train va donbot-test.")
else:
    print()
    print("  => Khong trung tuple. Chia rieng van an toan, nhung dung chung van sach hon.")
