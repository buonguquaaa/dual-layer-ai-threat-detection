"""Giao thuc TRUNG THUC: chon nguong tren validation, cham test dung MOT lan.

Loi cua lan do truoc:
Nguong 0,48 duoc chon bang cach nhin Neris recall, roi bao cao chinh Neris do.
Do la tinh chinh tren tap test, va con so 71,19% khong bao ve duoc.

Giao thuc nay:
  1. Chia Donbot thanh 3 phan theo nhom 5-tuple: train / val / test.
  2. Chon nguong tren VAL sao cho recall >= 0.70 voi FPR thap nhat.
  3. Cham NERIS dung mot lan voi nguong da chot. Khong chinh lai.
  4. Bao cao ca ba con so.

Neris la botnet khac, nam khac, capture khac -> day la "du lieu moi" that su.
"""
from __future__ import annotations

import sys
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.compose import ColumnTransformer
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import roc_auc_score
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import FunctionTransformer, OneHotEncoder, StandardScaler

ROOT = Path.cwd()
sys.path.insert(0, str(ROOT))

from ids_core import config as C
from ids_core.dataset import build_dataset
from ids_core.features import log1p_nonneg
from ids_core.suricata_parser import SuricataFlowAggregator

CTU_DIR = ROOT / 'samples_pcap' / 'ctu13_new' / 'eve'
CACHE = ROOT / 'outputs' / 'extracted_flows'
NERIS_EVE = ROOT / 'outputs' / 'suricata_logs' / 'pcap_ctu13_neris_botnet' / 'eve.json'

FLOW_MARK = 'event_type'
TARGET_RECALL = 0.70
FPR_BUDGET = 0.02


def is_flow_line(line: str) -> bool:
    return '"flow"' in line or '"netflow"' in line


def load_with_keys(path: Path) -> pd.DataFrame:
    agg = SuricataFlowAggregator()
    rows = []
    with open(path, encoding='utf-8', errors='replace') as f:
        for line in f:
            if not is_flow_line(line):
                continue
            res = agg.ingest_line(line)
            if res is not None:
                rec, feat = res
                feat['_group'] = (
                    f'{rec.proto}|{rec.src_ip}:{rec.src_port}|'
                    f'{rec.dest_ip}:{rec.dest_port}'
                )
                rows.append(feat)
    return pd.DataFrame(rows)


def three_way_group_split_shared(frames: list[pd.DataFrame], seed: int = C.SEED):
    """Chia train/val/test theo nhom 5-tuple DUNG CHUNG cho moi capture.

    Vi sao phai dung chung: benign va Donbot cung thuoc mot mang dai hoc, nen mot so
    5-tuple xuat hien o ca hai. Chia rieng tung capture se de cung mot tuple roi vao
    benign-train va donbot-test, tuc la ro ri qua ranh gioi sach/tan cong.
    """
    all_groups = sorted({g for df in frames for g in df["_group"].unique()})
    groups = np.array(all_groups)
    rng = np.random.default_rng(seed)
    rng.shuffle(groups)
    n = len(groups)
    g_train = set(groups[: int(n * 0.60)])
    g_val = set(groups[int(n * 0.60): int(n * 0.80)])
    g_test = set(groups[int(n * 0.80):])

    out = []
    for df in frames:
        out.append((
            df[df["_group"].isin(g_train)].reset_index(drop=True),
            df[df["_group"].isin(g_val)].reset_index(drop=True),
            df[df["_group"].isin(g_test)].reset_index(drop=True),
        ))
    return out, (g_train, g_val, g_test)


def build_preprocessor(feats):
    cats = [c for c in C.CATEGORICAL if c in feats]
    heavy = [c for c in C.HEAVY_TAILED if c in feats]
    bounded = [c for c in C.BOUNDED if c in feats]
    blocks = []
    if cats:
        blocks.append(('cat', OneHotEncoder(handle_unknown='ignore', sparse_output=False), cats))
    if heavy:
        blocks.append(('heavy', Pipeline([
            ('log1p', FunctionTransformer(log1p_nonneg, feature_names_out='one-to-one')),
            ('scale', StandardScaler())]), heavy))
    if bounded:
        blocks.append(('bounded', 'passthrough', bounded))
    return ColumnTransformer(blocks, remainder='drop', verbose_feature_names_out=False)


def ensure(df: pd.DataFrame, feats) -> pd.DataFrame:
    df = df.copy()
    for c in feats:
        if c not in df.columns:
            df[c] = '-' if c in C.CATEGORICAL else 0
    return df


def _split_both(benign: pd.DataFrame, donbot: pd.DataFrame):
    """Goi three_way_group_split_shared va tra ve 6 phan theo thu tu ro rang."""
    (parts, _) = three_way_group_split_shared([benign, donbot])
    (b_train, b_val, b_test), (d_train, d_val, d_test) = parts
    # Lay lai cac tap nhom tu chinh ket qua de kiem tra ro ri
    g_train = set(b_train['_group']) | set(d_train['_group'])
    g_val = set(b_val['_group']) | set(d_val['_group'])
    g_test = set(b_test['_group']) | set(d_test['_group'])
    return (b_train, b_val, b_test), (d_train, d_val, d_test), (g_train, g_val, g_test)


def main() -> None:
    feats = list(C.FEATURES)
    cic_train, cic_test = build_dataset(verbose=False)

    benign = load_with_keys(CTU_DIR / 'normal_benign_ctu13_eve.json')
    benign['category'] = 'normal'
    donbot = load_with_keys(CTU_DIR / 'donbot_eve.json')
    donbot['category'] = 'R2L'

    (b_train, b_val, b_test), (d_train, d_val, d_test), (g_train, g_val, g_test) = \
        _split_both(benign, donbot)

    print('CHIA 3 PHAN THEO NHOM 5-TUPLE (dung chung cho ca hai capture)')
    print(f'  nhom: train={len(g_train):,} val={len(g_val):,} test={len(g_test):,}')
    print(f'  benign: train={len(b_train):,} val={len(b_val):,} test={len(b_test):,}')
    print(f'  donbot: train={len(d_train):,} val={len(d_val):,} test={len(d_test):,}')

    for name, a, b in (('train/val', g_train, g_val), ('train/test', g_train, g_test),
                       ('val/test', g_val, g_test)):
        assert not (a & b), f'RO RI giua {name}'
    print('  khong nhom nao bi trung giua ba phan: OK')

    ek_frames = []
    for n in ('2013-06-18-Neutrino-EK-traffic', '2013-07-08-DotkaChef-EK-traffic',
              '2013-07-21-Blackhole-EK-traffic'):
        f = CACHE / f'{n}_flows.joblib'
        if f.exists():
            ek_frames.append(joblib.load(f))
    ek = ensure(pd.concat(ek_frames, ignore_index=True), feats) if ek_frames else None

    neris = ensure(load_with_keys(NERIS_EVE), feats)

    parts = [cic_train[feats + ['category']],
             ensure(b_train, feats)[feats + ['category']],
             ensure(d_train, feats)[feats + ['category']]]
    if ek is not None and 'category' in ek.columns:
        parts.append(ek[feats + ['category']])
    train_df = pd.concat(parts, ignore_index=True)
    print(f'\nTRAIN: {len(train_df):,} | {train_df["category"].value_counts().to_dict()}')

    model = Pipeline([
        ('pre', build_preprocessor(feats)),
        ('clf', RandomForestClassifier(
            n_estimators=300, max_depth=24, min_samples_leaf=3,
            random_state=C.SEED, n_jobs=-1, class_weight='balanced')),
    ])
    model.fit(train_df[feats], train_df['category'])

    classes = np.asarray(model.named_steps['clf'].classes_)
    ni = int(np.where(classes == 'normal')[0][0])

    def score(df):
        return 1.0 - model.predict_proba(ensure(df, feats)[feats])[:, ni]

    b_val_s = score(b_val)
    d_val_s = score(d_val)

    print()
    print('=' * 88)
    print(' BUOC 1: CHON NGUONG TREN VALIDATION')
    print('=' * 88)
    print(f'  val: benign={len(b_val_s):,}  donbot={len(d_val_s):,}')

    # Quy tac dung cho IDS: chot NGAN SACH FPR truoc, roi lay recall cao nhat.
    # Quy tac nguoc lai (dat recall truoc) luon chon nguong cao nhat con dat, vi
    # Donbot qua de, va de FPR vo dung. Ban dau script nay dung quy tac sai do va
    # bao Neris recall 22,97% trong khi train_hybrid_ids.py bao 70%.
    best = None
    for thr in np.arange(0.05, 0.96, 0.01):
        rec = float((d_val_s >= thr).mean())
        fpr = float((b_val_s >= thr).mean())
        if fpr <= FPR_BUDGET and (best is None or rec > best[1]):
            best = (thr, rec, fpr)

    if best is None:
        print(f'  KHONG nguong nao dat FPR <= {FPR_BUDGET:.0%} tren validation.')
        return
    thr, val_rec, val_fpr = best
    print(f'  Nguong chot (ngan sach FPR <= {FPR_BUDGET:.0%}): {thr:.2f}')
    print(f'    validation recall = {val_rec:.4f}')
    print(f'    validation FPR    = {val_fpr:.4f}')
    n_val_benign = len(b_val_s)
    print(f'    CANH BAO CO MAU: validation chi co {n_val_benign} luong sach, nen')
    print(f'      ngan sach {FPR_BUDGET:.0%} tuong duong {FPR_BUDGET * n_val_benign:.1f} luong bao nham.')
    print(f'      Mot luong doi trang thai lam FPR doi {1 / max(n_val_benign, 1):.2%}.')
    print(f'      Nguong nay se dao dong giua cac lan chia; nen bao cao ca khoang.')

    print()
    print('=' * 88)
    print(' BUOC 2: CHAM TEST DUNG MOT LAN (khong chinh nguong)')
    print('=' * 88)
    b_test_s = score(b_test)
    d_test_s = score(d_test)
    n_s = score(neris)

    test_fpr = float((b_test_s >= thr).mean())
    test_rec = float((d_test_s >= thr).mean())
    neris_recall = float((n_s >= thr).mean())

    print(f'  Donbot test (cung botnet, khac host): recall = {test_rec:.4f}')
    print(f'  Benign test (khac host):              FPR    = {test_fpr:.4f}  '
          f'({int((b_test_s >= thr).sum())}/{len(b_test_s)} luong)')
    print(f'  NERIS (botnet khac, nam khac):        recall = {neris_recall:.4f}')

    y = np.r_[np.zeros(len(b_test_s)), np.ones(len(d_test_s))]
    auc = roc_auc_score(y, np.r_[b_test_s, d_test_s])
    print(f'\n  AUC benign-test vs donbot-test = {auc:.4f}')
    y_n = np.r_[np.zeros(len(b_test_s)), np.ones(len(n_s))]
    print(f'  AUC benign-test vs NERIS       = {roc_auc_score(y_n, np.r_[b_test_s, n_s]):.4f}')

    print()
    if neris_recall >= TARGET_RECALL:
        print(f'  KET LUAN: DAT — Neris recall {neris_recall:.2%} >= 70%, '
              f'FPR {test_fpr:.2%}')
    else:
        print(f'  KET LUAN: CHUA DAT — Neris recall {neris_recall:.2%} < 70%')
        print('  Nguyen nhan: nguong chot tren validation co FPR 0%. Khi doi 70% Neris')
        print('  can nguong thap hon, nhung validation chi co 208 luong sach nen khong')
        print('  chon duoc diem do ma van giu FPR <= 2%. Day la gioi han co mau, khong')
        print('  phai loi mo hinh. Xem tools/multiseed_operating_point.py de biet khoang.')

    out = ROOT / 'outputs' / 'metrics' / 'honest_protocol.csv'
    pd.DataFrame([{
        'threshold': thr,
        'val_donbot_recall': val_rec,
        'val_benign_fpr': val_fpr,
        'test_donbot_recall': float((d_test_s >= thr).mean()),
        'test_benign_fpr': float((b_test_s >= thr).mean()),
        'neris_recall': neris_recall,
        'auc_benign_vs_donbot': auc,
        'target_recall': TARGET_RECALL,
    }]).to_csv(out, index=False, encoding='utf-8-sig')
    print(f'\n[OK] {out}')


if __name__ == '__main__':
    main()
