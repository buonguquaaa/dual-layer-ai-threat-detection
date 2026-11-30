"""Evaluation helpers: multiclass and binary metrics, base-rate precision, threshold policies.

Binary view: "attack score" = 1 - P(normal) from the 5-class model, so one model gives
both the per-category report and the normal-vs-attack detection curve.
"""
from __future__ import annotations

import numpy as np
import pandas as pd
from sklearn.metrics import (accuracy_score, average_precision_score, balanced_accuracy_score,
                             confusion_matrix, f1_score, matthews_corrcoef,
                             precision_recall_fscore_support, roc_auc_score, roc_curve)

from . import config as C


def attack_score(model, X) -> np.ndarray:
    proba = model.predict_proba(X)
    return 1.0 - proba[:, list(model.classes_).index("normal")]


# ----------------------------------------------------------------------------- multiclass
def multiclass_metrics(y_true, y_pred) -> dict:
    return {
        "accuracy": accuracy_score(y_true, y_pred),
        "balanced_accuracy": balanced_accuracy_score(y_true, y_pred),
        "macro_f1": f1_score(y_true, y_pred, labels=C.CLASSES, average="macro", zero_division=0),
        "weighted_f1": f1_score(y_true, y_pred, labels=C.CLASSES, average="weighted", zero_division=0),
        "mcc": matthews_corrcoef(y_true, y_pred),
    }


def per_class_table(y_true, y_pred, labels=C.CLASSES) -> pd.DataFrame:
    p, r, f, s = precision_recall_fscore_support(y_true, y_pred, labels=labels, zero_division=0)
    return pd.DataFrame({"precision": p, "recall": r, "f1": f, "support": s}, index=labels)


def confusion(y_true, y_pred, labels=C.CLASSES) -> pd.DataFrame:
    cm = confusion_matrix(y_true, y_pred, labels=labels)
    return pd.DataFrame(cm, index=pd.Index(labels, name="true"), columns=pd.Index(labels, name="predicted"))


# ----------------------------------------------------------------------------- binary
def binary_metrics(y_true, score, threshold: float = 0.5) -> dict:
    """Detection metrics at one threshold. recall = detection rate (DR), fpr = false-alarm rate."""
    y = np.asarray(y_true).astype(int)
    s = np.asarray(score, dtype=float)
    pred = (s >= threshold).astype(int)
    tn, fp, fn, tp = confusion_matrix(y, pred, labels=[0, 1]).ravel()
    pos, neg = tp + fn, tn + fp
    out = {
        "threshold": float(threshold),
        "tp": int(tp), "fp": int(fp), "fn": int(fn), "tn": int(tn),
        "precision": tp / (tp + fp) if tp + fp else float("nan"),
        "recall": tp / pos if pos else float("nan"),
        "fpr": fp / neg if neg else float("nan"),
        "f1": 2 * tp / (2 * tp + fp + fn) if tp + fp + fn else float("nan"),
        "mcc": matthews_corrcoef(y, pred),
        "alert_rate": float(pred.mean()),
    }
    if 0 < pos < len(y):
        out["roc_auc"] = roc_auc_score(y, s)
        out["average_precision"] = average_precision_score(y, s)
    return out


def precision_at_prevalence(recall: float, fpr: float, prevalence: float) -> float:
    """Precision the same detector would have if attacks were `prevalence` of the traffic.

    precision = TPR*p / (TPR*p + FPR*(1-p)). ROC is independent of p; precision is not
    (the base-rate fallacy, Axelsson 2000).
    """
    tp = recall * prevalence
    fp = fpr * (1.0 - prevalence)
    return tp / (tp + fp) if tp + fp > 0 else float("nan")


# ----------------------------------------------------------------------------- thresholds
def threshold_candidates(y_true, score) -> pd.DataFrame:
    """Every distinct threshold with its recall, FPR, precision and F1 (alert if score >= threshold)."""
    y = np.asarray(y_true).astype(int)
    fpr, tpr, thr = roc_curve(y, score, drop_intermediate=False)
    pos, neg = y.sum(), len(y) - y.sum()
    tp, fp = tpr * pos, fpr * neg
    fn = pos - tp
    with np.errstate(divide="ignore", invalid="ignore"):
        precision = np.where(tp + fp > 0, tp / (tp + fp), np.nan)
        f1 = np.where(tp + fp + fn > 0, 2 * tp / (2 * tp + fp + fn), np.nan)
    table = pd.DataFrame({"threshold": thr, "recall": tpr, "fpr": fpr, "precision": precision,
                          "f1": f1, "tp": tp, "fp": fp, "fn": fn})
    # drop roc_curve's artificial first row (inf or max+1): it means "never alert"
    return table[np.isfinite(table["threshold"]) & (table["threshold"] <= 1.0)].reset_index(drop=True)


POLICIES = {
    "default": "0.5 on P(attack)",
    "max_f1": "maximise F1 on validation",
    "fpr_budget": "highest recall with FPR <= budget on validation",
    "min_cost": "minimise cost_fn*FN + cost_fp*FP on validation",
}


def choose_threshold(y_true, score, policy: str, fpr_budget: float = 0.01,
                     cost_fn: float = 10.0, cost_fp: float = 1.0) -> float:
    if policy == "default":
        return 0.5
    cand = threshold_candidates(y_true, score)  # sorted by decreasing threshold
    if policy == "max_f1":
        row = cand.loc[cand["f1"].idxmax()]
    elif policy == "fpr_budget":
        ok = cand[cand["fpr"] <= fpr_budget]
        if ok.empty:
            return 1.0 + 1e-9
        row = ok.loc[ok["recall"].idxmax()]  # first max -> the most conservative such threshold
    elif policy == "min_cost":
        cost = cost_fn * cand["fn"] + cost_fp * cand["fp"]
        row = cand.loc[cost.idxmin()]
    else:
        raise ValueError(f"unknown policy {policy!r}; choose from {list(POLICIES)}")
    return float(row["threshold"])


def threshold_sweep(y_true, score, n: int = 201) -> pd.DataFrame:
    """Precision / recall / FPR on a fixed threshold grid (for plotting)."""
    y = np.asarray(y_true).astype(int)
    s = np.asarray(score, dtype=float)
    rows = []
    for t in np.linspace(0.0, 1.0, n):
        pred = s >= t
        tp = int((pred & (y == 1)).sum())
        fp = int((pred & (y == 0)).sum())
        pos, neg = int(y.sum()), int(len(y) - y.sum())
        rows.append({"threshold": t, "recall": tp / pos if pos else np.nan,
                     "fpr": fp / neg if neg else np.nan,
                     "precision": tp / (tp + fp) if tp + fp else np.nan})
    return pd.DataFrame(rows)
