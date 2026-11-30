"""Cham diem mo hinh lai, bao cao TACH RIENG tung mien du lieu.

Vi sao phai tach:
Tap test gop co 32.531 luong CIC (mo hinh da hoc rat tot) va 194 luong CTU benign
+ 1.854 luong CTU Donbot (du lieu moi). Neu tinh recall tren tap gop, CIC DoS/Probe
keo con so len ~99% va che mat su that la CTU chi dat khoang 70%.
Vi vay moi chi so duoc bao cao theo cot __source.

Chay:
    python 2_detection/eval_benchmark.py
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.metrics import accuracy_score, classification_report, confusion_matrix, f1_score

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from ids_core import config as C
from ids_core.bundle import load_bundle
from ids_core.hybrid_dataset import build_hybrid_dataset

CLASSES = list(C.CLASSES)


def block_metrics(y, pred, alert):
    normal = y == 'normal'
    attack = ~normal
    return {
        'n': int(len(y)),
        'benign': int(normal.sum()),
        'attack': int(attack.sum()),
        'accuracy': float(accuracy_score(y, pred)),
        'recall': float((alert & attack).sum()) / max(int(attack.sum()), 1),
        'fpr': float((alert & normal).sum()) / max(int(normal.sum()), 1),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description='Benchmark the hybrid IDS bundle')
    parser.add_argument('--model', default=str(C.MODEL_DIR / 'system_traffic_ids.joblib'))
    args = parser.parse_args()

    model_path = Path(args.model)
    if not model_path.exists():
        print(f'Khong tim thay mo hinh tai {model_path}.')
        print('Huan luyen truoc: python 1_training/train_hybrid_ids.py')
        return

    print('=' * 88)
    print(' CHAM DIEM MO HINH LAI — TACH RIENG TUNG MIEN DU LIEU')
    print('=' * 88)

    bundle = load_bundle(model_path)
    threshold = float(bundle['threshold'])
    model = bundle['model']
    print(f'[*] Mo hinh : {model_path.name} ({model_path.stat().st_size / 1024 / 1024:.1f} MB)')
    print(f'[*] Nguong  : {threshold:.4f}')

    _, _, test_df = build_hybrid_dataset(verbose=False)
    print(f'[*] Tap test: {len(test_df):,} luong')
    print(f'    theo nguon: {test_df["__source"].value_counts().to_dict()}')

    y = test_df['category'].to_numpy()
    pred = model.predict(test_df[C.FEATURES])

    classes = np.asarray(model.named_steps['clf'].classes_)
    normal_idx = int(np.where(classes == 'normal')[0][0])
    score = 1.0 - model.predict_proba(test_df[C.FEATURES])[:, normal_idx]
    alert = score >= threshold

    rows = []
    for src in ['cic', 'ctu_benign', 'ctu_donbot']:
        mask = (test_df['__source'] == src).to_numpy()
        if not mask.any():
            continue
        m = block_metrics(y[mask], pred[mask], alert[mask])
        m['source'] = src
        rows.append(m)

    m_all = block_metrics(y, pred, alert)
    m_all['source'] = 'TAT CA (gop)'
    rows.append(m_all)

    df = pd.DataFrame(rows)[['source', 'n', 'benign', 'attack', 'accuracy', 'recall', 'fpr']]
    print()
    print('KET QUA THEO NGUON:')
    print(df.round(4).to_string(index=False))

    print()
    print('=' * 88)
    print(' CHI TIET TAP GOP')
    print('=' * 88)
    print(classification_report(y, pred, labels=CLASSES, zero_division=0))
    print('Ma tran nham lan (hang = that, cot = doan):')
    cm = confusion_matrix(y, pred, labels=CLASSES)
    print(pd.DataFrame(cm, index=[f'that:{c}' for c in CLASSES],
                       columns=[f'doan:{c}' for c in CLASSES]).to_string())

    ctu_b = next((r for r in rows if r['source'] == 'ctu_benign'), None)
    ctu_d = next((r for r in rows if r['source'] == 'ctu_donbot'), None)

    # Khoi quan trong nhat: botnet khac hoan toan, nam khac, capture khac mang.
    neris_row = None
    neris_eve = ROOT / 'outputs' / 'suricata_logs' / 'pcap_ctu13_neris_botnet' / 'eve.json'
    if neris_eve.exists():
        from ids_core.suricata_parser import SuricataFlowAggregator
        agg = SuricataFlowAggregator()
        n_rows = []
        with open(neris_eve, encoding='utf-8', errors='replace') as f:
            for line in f:
                res = agg.ingest_line(line)
                if res is not None:
                    n_rows.append(res[1])
        n_df = pd.DataFrame(n_rows)
        for c in C.FEATURES:
            if c not in n_df.columns:
                n_df[c] = '-' if c in C.CATEGORICAL else 0
        n_score = 1.0 - model.predict_proba(n_df[C.FEATURES])[:, normal_idx]
        neris_row = {'source': 'NERIS (botnet khac nam khac)', 'n': len(n_df),
                     'benign': 0, 'attack': len(n_df),
                     'accuracy': float('nan'),
                     'recall': float((n_score >= threshold).mean()),
                     'fpr': float('nan')}
        rows.append(neris_row)
        print()
        print('THEO NGUON (kem khoi Neris):')
        df2 = pd.DataFrame(rows)[['source', 'n', 'benign', 'attack',
                                  'accuracy', 'recall', 'fpr']]
        print(df2.round(4).to_string(index=False))

    print()
    print('MUC TIEU: bat >= 70% botnet Neris (botnet khac nam khac)')
    print('Ngan sach FPR <= 2% la muc tieu tham khao; do duoc cho thay phai nang len')
    print('~5% moi dat 70% Neris. Xem tools/multiseed_operating_point.py.')
    if ctu_d is not None:
        ok = ctu_d['recall'] >= 0.70
        print(f'  recall CTU Donbot held-out = {ctu_d["recall"]:.4f}  '
              f'-> {"DAT" if ok else "CHUA DAT"}  (tham khao, cung capture)')
    if ctu_b is not None:
        ok = ctu_b['fpr'] <= 0.05
        print(f'  FPR CTU benign held-out    = {ctu_b["fpr"]:.4f}  '
              f'-> {"DAT" if ok else "CHUA DAT"}  (nguong 0,05)')
    if neris_row is not None:
        ok = neris_row['recall'] >= 0.70
        print(f'  recall NERIS (botnet khac) = {neris_row["recall"]:.4f}  '
              f'-> {"DAT" if ok else "CHUA DAT"}')
        print('  Day la chi so quan trong nhat: botnet khac hoan toan.')
    print()
    print('Luu y: con so tren tap gop bi CIC keo len, khong dung de bao cao.')
    print('Dong quyet dinh la NERIS (botnet khac nam khac), khong phai ctu_donbot:')
    print('  ctu_donbot la cung capture, chi khac host -> de, khong chung minh tong quat hoa.')
    print('  neris la botnet khac, nam khac, mang khac -> day moi la du lieu moi that su.')


if __name__ == '__main__':
    main()
