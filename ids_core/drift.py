"""Distribution shift: Population Stability Index (PSI) for inputs and model scores.

PSI = sum_i (cur_i - ref_i) * ln(cur_i / ref_i) over bins fixed on the reference data.
Rule of thumb: < 0.10 stable, 0.10-0.25 moderate shift, > 0.25 major shift.
PSI needs no labels, so it can run on live traffic long before analysts confirm alerts.
"""
from __future__ import annotations

import numpy as np
import pandas as pd

EPS = 1e-4
SCORE_EDGES = [0.1, 0.2, 0.3, 0.4, 0.5, 0.6, 0.7, 0.8, 0.9]   # fixed bins for P(attack)


def psi_level(value: float) -> str:
    if value < 0.10:
        return "stable"
    if value < 0.25:
        return "moderate"
    return "major"


def _psi(ref: np.ndarray, cur: np.ndarray) -> float:
    ref = np.clip(np.asarray(ref, dtype=float), EPS, None)
    cur = np.clip(np.asarray(cur, dtype=float), EPS, None)
    return float(np.sum((cur - ref) * np.log(cur / ref)))


def _bin_counts(values, edges) -> np.ndarray:
    # right-closed bins: (-inf, e0], (e0, e1], ..., (e_k, inf)
    idx = np.searchsorted(np.asarray(edges, dtype=float), np.asarray(values, dtype=float), side="left")
    return np.bincount(idx, minlength=len(edges) + 1)


def numeric_profile(values, n_bins: int = 10) -> dict:
    v = np.asarray(values, dtype=float)
    if v.size == 0 or np.all(v == v[0]):
        return {"kind": "numeric", "edges": [], "ref": [1.0]}
    edges = np.unique(np.quantile(v, np.linspace(0, 1, n_bins + 1)))[1:-1]
    counts = _bin_counts(v, edges)
    return {"kind": "numeric", "edges": edges.tolist(), "ref": (counts / counts.sum()).tolist()}


def categorical_profile(values, top: int = 30) -> dict:
    freq = pd.Series(values).astype(str).value_counts(normalize=True)
    kept = freq.iloc[:top]
    return {"kind": "categorical", "categories": kept.index.tolist(),
            "ref": kept.tolist() + [float(max(0.0, 1.0 - kept.sum()))]}


def profile_psi(profile: dict, values) -> float:
    if profile["kind"] == "numeric":
        counts = _bin_counts(values, profile["edges"])
        cur = counts / max(counts.sum(), 1)
    else:
        s = pd.Series(values).astype(str)
        cats = profile["categories"]
        known = s.value_counts().reindex(cats, fill_value=0).to_numpy()
        cur = np.append(known, len(s) - known.sum()) / max(len(s), 1)
    return _psi(profile["ref"], cur)


def build_profile(df: pd.DataFrame, numeric: list[str], categorical: list[str]) -> dict:
    prof = {c: numeric_profile(df[c]) for c in numeric}
    prof.update({c: categorical_profile(df[c]) for c in categorical})
    return prof


def psi_table(profile: dict, df: pd.DataFrame) -> pd.DataFrame:
    rows = [{"feature": f, "psi": profile_psi(p, df[f])} for f, p in profile.items() if f in df.columns]
    out = pd.DataFrame(rows).sort_values("psi", ascending=False).reset_index(drop=True)
    out["level"] = out["psi"].map(psi_level)
    return out


def score_profile(scores) -> dict:
    counts = _bin_counts(scores, SCORE_EDGES)
    return {"kind": "numeric", "edges": SCORE_EDGES, "ref": (counts / counts.sum()).tolist()}
