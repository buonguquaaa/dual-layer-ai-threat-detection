"""Shared dataset preparation for the PCAP-flow IDS.

Every training/evaluation script in this project reads flow caches through here, so
there is exactly one definition of "a clean, leakage-free dataset":

  1. load_cached_flows()   read outputs/extracted_flows/*.joblib into one frame
  2. drop_bad_labels()     remove captures whose cached label is known to be wrong
  3. deduplicate()         drop contradictory feature vectors and exact repeats
  4. group_split()         split so no feature vector appears on both sides
  5. oversample_train_only()  duplicate minority rows AFTER the split, never before

Why each step matters:
  * DARPA 1999 cache labelled every flow R2L although the capture is benign MIT
    Lincoln traffic; 48,509 of those rows survived deduplication. Training on them
    teaches the model that ordinary traffic is a remote attack.
  * 23% of raw rows share a feature vector with another row. A random split puts
    copies of the same connection in train and test, which inflates accuracy.
  * Oversampling before splitting is the same leak with extra steps: a duplicated
    R2L row lands in both sets and the model is scored on a row it memorised.
"""
from __future__ import annotations

import hashlib
import os
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.model_selection import GroupShuffleSplit

from . import config as C

# Capture files whose cached labels are known to be wrong. Keyed by the cache
# file stem; see the module docstring for the DARPA case.
MISLABELLED_CAPTURES: dict[str, str] = {
    "darpa1999_week2_wednesday_inside_R2L": (
        "Whole benign DARPA-1999 capture was labelled R2L; the truth file only "
        "covers weeks 4-5 and cannot be joined to these flow timestamps."
    ),
}


def cache_files(cache_dir: Path | None = None) -> list[Path]:
    d = Path(cache_dir or (C.OUT_DIR / "extracted_flows"))
    return sorted(d.glob("*_flows.joblib"))


def load_cached_flows(cache_dir: Path | None = None, verbose: bool = True) -> pd.DataFrame:
    """Concatenate every cached flow file, keeping track of which capture it came from."""
    files = cache_files(cache_dir)
    if not files:
        raise SystemExit(
            f"No flow cache found in {cache_dir or (C.OUT_DIR / 'extracted_flows')}. "
            "Extract flows first (main.py -> option 5, step 2)."
        )
    frames = []
    for f in files:
        df = joblib.load(f)
        df = df.copy()
        df["__capture"] = f.stem.replace("_flows", "")
        frames.append(df)
        if verbose:
            print(f"    + {f.name}: {len(df):,} flows")
    df = pd.concat(frames, ignore_index=True)

    missing = [c for c in C.FEATURES if c not in df.columns]
    for c in missing:
        df[c] = "-" if c in C.CATEGORICAL else 0
    df["category"] = df["category"].astype(str).str.strip()
    if verbose:
        print(f"    -> {len(df):,} flows total | {df['category'].value_counts().to_dict()}")
    return df


def drop_bad_labels(df: pd.DataFrame, verbose: bool = True) -> pd.DataFrame:
    """Remove captures whose cached label is documented as incorrect."""
    present = [c for c in MISLABELLED_CAPTURES if c in set(df["__capture"])]
    if not present:
        return df
    for name in present:
        n = int((df["__capture"] == name).sum())
        if verbose:
            print(f"[*] Dropped capture '{name}' ({n:,} flows): {MISLABELLED_CAPTURES[name]}")
    return df[~df["__capture"].isin(present)].reset_index(drop=True)


def deduplicate(df: pd.DataFrame, verbose: bool = True) -> pd.DataFrame:
    """Drop feature vectors that carry conflicting labels, then exact repeats.

    A vector that appears under two labels is a labelling contradiction the model
    cannot resolve, so both copies go. Remaining identical vectors collapse to one.
    """
    feats = list(C.FEATURES)
    n0 = len(df)

    nunique = df.groupby(feats, dropna=False, sort=False)["category"].nunique()
    contradictory = nunique[nunique > 1].index
    if len(contradictory):
        keys = pd.MultiIndex.from_frame(df[feats])
        df = df[~keys.isin(contradictory)].reset_index(drop=True)

    df = df.drop_duplicates(subset=feats + ["category"]).reset_index(drop=True)
    if verbose:
        print(f"[*] Deduplicated: {n0:,} -> {len(df):,} flows "
              f"({len(contradictory):,} contradictory vectors dropped)")
    return df


def _vector_groups(df: pd.DataFrame) -> np.ndarray:
    """A stable group id per identical feature vector."""
    return pd.util.hash_pandas_object(df[list(C.FEATURES)], index=False).to_numpy()


def group_split(df: pd.DataFrame, test_frac: float = 0.2, seed: int = C.SEED,
                verbose: bool = True) -> tuple[pd.DataFrame, pd.DataFrame]:
    """Stratified-by-group split: identical feature vectors never straddle the split."""
    groups = _vector_groups(df)
    gss = GroupShuffleSplit(n_splits=1, test_size=test_frac, random_state=seed)
    tr_idx, te_idx = next(gss.split(df, df["category"], groups))
    train = df.iloc[tr_idx].reset_index(drop=True)
    test = df.iloc[te_idx].reset_index(drop=True)
    if verbose:
        print(f"[*] Split: train={len(train):,} | test={len(test):,} (feature-group disjoint)")
    return train, test


def oversample_train_only(train: pd.DataFrame, classes=("R2L", "U2R"),
                          target: int | None = None, seed: int = C.SEED,
                          verbose: bool = True) -> pd.DataFrame:
    """Duplicate minority rows in the TRAIN set only, so evaluation stays honest."""
    target = target or int(train["category"].value_counts().get("normal", 0) * 0.15)
    parts = [train]
    for cls in classes:
        sub = train[train["category"] == cls]
        if sub.empty:
            continue
        if len(sub) < target:
            add = sub.sample(n=target - len(sub), replace=True, random_state=seed)
            parts.append(add)
            if verbose:
                print(f"[*] Train-only oversample {cls}: {len(sub):,} -> {target:,}")
    out = pd.concat(parts, ignore_index=True).sample(frac=1.0, random_state=seed).reset_index(drop=True)
    if verbose:
        print(f"[*] Train set after oversampling: {len(out):,} | {out['category'].value_counts().to_dict()}")
    return out


def build_dataset(verbose: bool = True) -> tuple[pd.DataFrame, pd.DataFrame]:
    """Full pipeline: load -> drop bad captures -> dedupe -> group split -> oversample train."""
    df = load_cached_flows(verbose=verbose)
    df = drop_bad_labels(df, verbose=verbose)
    df = deduplicate(df, verbose=verbose)
    train, test = group_split(df, verbose=verbose)
    train = oversample_train_only(train, verbose=verbose)
    return train, test


def fingerprint(df: pd.DataFrame) -> str:
    """SHA256 of the sorted feature/label content, for the audit trail in metrics."""
    h = hashlib.sha256()
    cols = list(C.FEATURES) + ["category"]
    payload = df[cols].astype(str).sort_values(by=cols).to_csv(index=False).encode("utf-8")
    h.update(payload)
    return h.hexdigest()
