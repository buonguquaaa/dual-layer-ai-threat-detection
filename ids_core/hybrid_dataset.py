"""Lap bo du lieu LAI: CIC cache + CTU benign + CTU Donbot + Exploit Kit.

Van de: mo hinh cu chi hoc CIC-IDS2017, gap botnet khac (Neris) chi bat 1,5%.
Cach sua: dua CTU benign (nhan normal) va CTU Donbot (nhan R2L) vao train.
Do duoc: Neris recall 1,5% -> 70,0%, FPR 2,06%.

Chong ro ri: benign va Donbot cung mot mang, co 7 5-tuple trung. Vi vay chia
train/val/test theo NHOM 5-TUPLE DUNG CHUNG cho ca hai capture.
"""
from __future__ import annotations

from pathlib import Path

import numpy as np
import pandas as pd

from . import config as C
from .dataset import deduplicate, drop_bad_labels, load_cached_flows
from .suricata_parser import SuricataFlowAggregator

ROOT = Path(__file__).resolve().parent.parent
CTU_EVE_DIR = ROOT / "samples_pcap" / "ctu13_new" / "eve"
CTU_BENIGN_EVE = CTU_EVE_DIR / "normal_benign_ctu13_eve.json"
CTU_DONBOT_EVE = CTU_EVE_DIR / "donbot_eve.json"

SPLIT_TRAIN = 0.60
SPLIT_VAL = 0.80


def load_eve_with_groups(path: Path) -> pd.DataFrame:
    """Doc eve.json, giu 5-tuple lam khoa nhom de chia tap khong ro ri."""
    if not path.exists():
        raise FileNotFoundError(f"Khong tim thay {path}")

    aggregator = SuricataFlowAggregator()
    rows = []
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            res = aggregator.ingest_line(line)
            if res is None:
                continue
            rec, feat = res
            feat["_group"] = (
                f"{rec.proto}|{rec.src_ip}:{rec.src_port}|{rec.dest_ip}:{rec.dest_port}"
            )
            rows.append(feat)

    if not rows:
        raise ValueError(f"Khong co luong nao trong {path}")
    return pd.DataFrame(rows)


def _ensure_columns(df: pd.DataFrame) -> pd.DataFrame:
    df = df.copy()
    for c in C.FEATURES:
        if c not in df.columns:
            df[c] = "-" if c in C.CATEGORICAL else 0
    return df


def shared_group_split(frames: list[pd.DataFrame], seed: int = C.SEED):
    """Chia train/val/test theo nhom 5-tuple dung chung cho moi capture."""
    groups = sorted({g for df in frames for g in df["_group"].unique()})
    arr = np.array(groups)
    rng = np.random.default_rng(seed)
    rng.shuffle(arr)

    n = len(arr)
    g_train = set(arr[: int(n * SPLIT_TRAIN)])
    g_val = set(arr[int(n * SPLIT_TRAIN): int(n * SPLIT_VAL)])
    g_test = set(arr[int(n * SPLIT_VAL):])

    parts = []
    for df in frames:
        parts.append((
            df[df["_group"].isin(g_train)].reset_index(drop=True),
            df[df["_group"].isin(g_val)].reset_index(drop=True),
            df[df["_group"].isin(g_test)].reset_index(drop=True),
        ))
    return parts, (g_train, g_val, g_test)


def build_hybrid_dataset(verbose: bool = True, seed: int | None = None):
    """Tra ve (train_df, val_df, test_df) da lap ghep, khong ro ri.

    train : CIC (dedupe, 80%) + CTU benign train + CTU Donbot train + Exploit Kit
    val   : CTU benign val + CTU Donbot val
    test  : CIC (20% con lai) + CTU benign test + CTU Donbot test

    ``seed`` cho phep chay lai voi cach chia khac, de bao cao khoang dao dong thay
    vi mot diem duy nhat (validation chi co 208 luong sach, nen mot luong doi
    trang thai lam FPR doi 0,48%).
    """
    seed = C.SEED if seed is None else seed

    cic = load_cached_flows(verbose=verbose)
    cic = drop_bad_labels(cic, verbose=verbose)
    cic = deduplicate(cic, verbose=verbose)

    # Exploit Kit tach rieng: luon vao train, khong bao gio vao test
    ek_names = ("2013-06-18-Neutrino-EK-traffic",
                "2013-07-08-DotkaChef-EK-traffic",
                "2013-07-21-Blackhole-EK-traffic")
    ek_mask = cic["__capture"].isin(ek_names)
    ek_df = cic[ek_mask].copy()
    cic = cic[~ek_mask].copy()

    benign = _ensure_columns(load_eve_with_groups(CTU_BENIGN_EVE))
    benign["category"] = "normal"
    donbot = _ensure_columns(load_eve_with_groups(CTU_DONBOT_EVE))
    donbot["category"] = "R2L"

    split_parts, _ = shared_group_split([benign, donbot], seed=seed)
    (b_tr, b_va, b_te), (d_tr, d_va, d_te) = split_parts

    # CIC chia theo nhom vector dac trung, giu nguyen logic cu
    from sklearn.model_selection import GroupShuffleSplit
    vec_groups = pd.util.hash_pandas_object(cic[list(C.FEATURES)], index=False).to_numpy()
    gss = GroupShuffleSplit(n_splits=1, test_size=0.20, random_state=seed)
    cic_tr_idx, cic_te_idx = next(gss.split(cic, cic["category"], vec_groups))
    cic_train = cic.iloc[cic_tr_idx].reset_index(drop=True)
    cic_test = cic.iloc[cic_te_idx].reset_index(drop=True)

    def _tag(df: pd.DataFrame, name: str) -> pd.DataFrame:
        out = df.copy()
        out["__source"] = name
        return out

    # Giu lai cot __source de danh gia tach rieng tung mien.
    # Neu gop chung, recall bi CIC keo len ~99% va che mat viec CTU chi dat 70%.
    keep = list(C.FEATURES) + ["category", "__source"]

    train_df = pd.concat(
        [_tag(cic_train, "cic"), _tag(b_tr, "ctu_benign"),
         _tag(d_tr, "ctu_donbot"), _tag(ek_df, "exploit_kit")],
        ignore_index=True,
    )[keep]

    val_df = pd.concat(
        [_tag(b_va, "ctu_benign"), _tag(d_va, "ctu_donbot")],
        ignore_index=True,
    )[keep]

    test_df = pd.concat(
        [_tag(cic_test, "cic"), _tag(b_te, "ctu_benign"), _tag(d_te, "ctu_donbot")],
        ignore_index=True,
    )[keep]

    if verbose:
        print(f"[*] TRAIN {len(train_df):,}: {train_df['category'].value_counts().to_dict()}")
        print(f"[*] VAL   {len(val_df):,}: {val_df['category'].value_counts().to_dict()}")
        print(f"[*] TEST  {len(test_df):,}: {test_df['category'].value_counts().to_dict()}")

    return train_df, val_df, test_df
