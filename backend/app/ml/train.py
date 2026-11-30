"""Train the 3-model Web ensemble and export it to ONNX.

    Autoencoder (PyTorch, benign-only)  -> ae.onnx   weight 0.4
    Random Forest (sklearn, supervised) -> rf.onnx   weight 0.4
    Isolation Forest (sklearn, benign)  -> if.onnx   weight 0.2

Validation gate: ensemble F1 >= 0.80 and PR-AUC >= 0.85 on a held-out, IP-grouped test
split (and, for retraining, no F1 regression > 0.02 vs. the current model). Only a model
that passes is promoted (``current.json`` pointer swap); otherwise the old one stays live.

CLI:  python -m app.ml.train [--csic path/to/csic_database.csv] [--out models/web]
"""
from __future__ import annotations

import argparse
import json
import logging
import os
import shutil
import time
from datetime import datetime, timezone
from pathlib import Path

import numpy as np
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.metrics import average_precision_score, f1_score, precision_score, recall_score, roc_auc_score
from sklearn.model_selection import GroupShuffleSplit

from app.engines.web.features import FEATURE_NAMES

from .dataset import build
from .preprocess import Scaler, calibrate

log = logging.getLogger(__name__)
WEIGHTS = {"ae": 0.4, "rf": 0.4, "if": 0.2}
GATE = {"f1": 0.80, "pr_auc": 0.85, "max_f1_regression": 0.02}
DECISION_THRESHOLD = 0.5
FPR_BUDGET = 0.01


def _learn_weights(y: np.ndarray, comp: dict[str, np.ndarray], floor: float = 0.10, step: float = 0.05) -> dict:
    """Grid-search ensemble weights on the calibration split (simplex, each model >= ``floor``).

    Objective: average precision (threshold-free, so it does not interact with the FPR-budget
    threshold chosen afterwards). Ties go to the weights closest to the spec's 0.4/0.4/0.2.
    """
    if len(set(y)) < 2:
        return dict(WEIGHTS)
    best, best_key = dict(WEIGHTS), None
    grid = np.round(np.arange(floor, 1 - 2 * floor + 1e-9, step), 4)
    for w_ae in grid:
        for w_rf in grid:
            w_if = round(1 - w_ae - w_rf, 4)
            if w_if < floor - 1e-9:
                continue
            s = w_ae * comp["ae"] + w_rf * comp["rf"] + w_if * comp["if"]
            ap = average_precision_score(y, s)
            dist = abs(w_ae - 0.4) + abs(w_rf - 0.4) + abs(w_if - 0.2)
            key = (round(ap, 5), -dist)
            if best_key is None or key > best_key:
                best_key, best = key, {"ae": float(w_ae), "rf": float(w_rf), "if": float(w_if)}
    return best


def _holdout_report(ens, Z_cal, y_cal, comp_te, y_te, held) -> dict:
    """Recall on a family never seen in training, for each single model and both weighting modes.

    Every detector is judged at its own operating point (chosen on calibration, FPR <= budget),
    so single models and blends are compared on equal footing; benign test FPR is reported too.
    """
    comp_cal = ens.component_scores(Z_cal)
    benign_te = y_te == 0
    out = {"n_heldout": int(held.sum())}
    detectors = {k: (comp_cal[k], comp_te[k]) for k in ("rf", "ae", "if")}
    for mode, w in (("fixed", dict(WEIGHTS)), ("learned", _learn_weights(y_cal, comp_cal))):
        blend = lambda c: sum(w[k] * c[k] for k in ("ae", "rf", "if"))  # noqa: E731
        detectors[f"ensemble_{mode}"] = (blend(comp_cal), blend(comp_te))
        out[f"weights_{mode}"] = w
    for name, (s_cal, s_te) in detectors.items():
        thr = _choose_threshold(y_cal, s_cal, FPR_BUDGET)
        out[name] = {"recall_heldout": round(float((s_te[held] >= thr).mean()), 4),
                     "fpr_benign": round(float((s_te[benign_te] >= thr).mean()), 4),
                     "median_score_heldout": round(float(np.median(s_te[held])), 4), "threshold": round(thr, 4)}
    return out


def _choose_threshold(y: np.ndarray, s: np.ndarray, budget: float) -> float:
    """Max recall subject to FPR <= budget on the calibration split (falls back to 0.5 if one class missing)."""
    if len(set(y)) < 2:
        return 0.5
    neg = np.sort(s[y == 0])
    k = int(np.floor(budget * len(neg)))
    thr = float(neg[-k - 1]) + 1e-6 if k < len(neg) else float(neg[0])   # at most k negatives strictly above
    return float(min(max(thr, 0.05), 0.95))


# ------------------------------------------------------------------------- autoencoder
def _train_autoencoder(Xb: np.ndarray, seed: int, epochs: int = 40):
    import torch
    from torch import nn

    torch.manual_seed(seed)
    d = Xb.shape[1]

    class AE(nn.Module):
        def __init__(self):
            super().__init__()
            self.enc = nn.Sequential(nn.Linear(d, 24), nn.ReLU(), nn.Linear(24, 12), nn.ReLU(), nn.Linear(12, 6))
            self.dec = nn.Sequential(nn.Linear(6, 12), nn.ReLU(), nn.Linear(12, 24), nn.ReLU(), nn.Linear(24, d))

        def forward(self, x):
            return self.dec(self.enc(x))

    class ReconError(nn.Module):
        """Exported graph: input x [N, 35] -> per-sample reconstruction MSE [N]."""

        def __init__(self, ae):
            super().__init__()
            self.ae = ae

        def forward(self, x):
            return torch.mean((x - self.ae(x)) ** 2, dim=1)

    model = AE()
    opt = torch.optim.Adam(model.parameters(), lr=2e-3, weight_decay=1e-5)
    X = torch.from_numpy(Xb)
    loss_fn = nn.MSELoss()
    bs = 256
    for ep in range(epochs):
        perm = torch.randperm(len(X))
        tot = 0.0
        for i in range(0, len(X), bs):
            xb = X[perm[i:i + bs]]
            opt.zero_grad()
            loss = loss_fn(model(xb), xb)
            loss.backward()
            opt.step()
            tot += float(loss) * len(xb)
        if ep % 10 == 0 or ep == epochs - 1:
            log.info("AE epoch %d loss %.5f", ep, tot / len(X))
    model.eval()
    return ReconError(model)


def _export_torch(module, path: Path, n_features: int) -> None:
    import torch
    dummy = torch.zeros(2, n_features, dtype=torch.float32)
    kwargs = dict(input_names=["x"], output_names=["recon_error"], dynamic_axes={"x": {0: "n"}, "recon_error": {0: "n"}},
                  opset_version=17)
    try:
        torch.onnx.export(module, (dummy,), str(path), dynamo=False, **kwargs)
    except Exception as e:  # newer torch without the TorchScript exporter
        log.info("legacy ONNX exporter unavailable (%s); using dynamo exporter", e)
        torch.onnx.export(module, (dummy,), str(path), dynamo=True, input_names=["x"], output_names=["recon_error"],
                          dynamic_shapes={"x": {0: torch.export.Dim("n")}})


# ------------------------------------------------------------------------- helpers
def _export_sklearn(model, path: Path, n_features: int) -> None:
    from skl2onnx import convert_sklearn
    from skl2onnx.common.data_types import FloatTensorType
    opts = {id(model): {"zipmap": False}} if isinstance(model, RandomForestClassifier) else None
    onx = convert_sklearn(model, initial_types=[("x", FloatTensorType([None, n_features]))], options=opts,
                          target_opset={"": 17, "ai.onnx.ml": 3})
    path.write_bytes(onx.SerializeToString())


def _metrics(y: np.ndarray, s: np.ndarray, thr: float = DECISION_THRESHOLD) -> dict:
    pred = (s >= thr).astype(int)
    out = {"f1": f1_score(y, pred, zero_division=0), "precision": precision_score(y, pred, zero_division=0),
           "recall": recall_score(y, pred, zero_division=0), "pr_auc": average_precision_score(y, s),
           "roc_auc": roc_auc_score(y, s) if len(set(y)) > 1 else float("nan"),
           "fpr": float(((pred == 1) & (y == 0)).sum() / max((y == 0).sum(), 1)), "n": int(len(y)),
           "threshold": thr}
    return {k: (round(float(v), 4) if isinstance(v, (float, np.floating)) else v) for k, v in out.items()}


def current_version(model_dir: Path) -> str | None:
    p = Path(model_dir) / "current.json"
    if p.exists():
        return json.loads(p.read_text())["version"]
    return None


def load_metadata(model_dir: Path, version: str | None = None) -> dict | None:
    version = version or current_version(model_dir)
    if not version:
        return None
    p = Path(model_dir) / version / "metadata.json"
    return json.loads(p.read_text()) if p.exists() else None


# ------------------------------------------------------------------------- main entry
def train(out_dir: Path, seed: int = 42, csic_path: Path | None = None, trigger: str = "bootstrap",
          feedback: list[tuple[dict, int]] | None = None, n_benign_sessions: int = 2200,
          n_attack_sessions: int = 700, promote: bool = True, use_synthetic: bool = True,
          weights: str = "learned", exclude_kinds: tuple[str, ...] = (), dataset=None) -> dict:
    """Train, evaluate, gate and (optionally) promote.

    ``exclude_kinds`` removes those attack families from train AND calibration while keeping them in
    the test split — a leave-one-family-out (zero-day) experiment. Such runs are never promoted.
    ``dataset`` lets an experiment reuse one featurised ``Dataset`` across many runs.
    """
    t0 = time.perf_counter()
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    version = datetime.now(timezone.utc).strftime("v%Y%m%d-%H%M%S")
    vdir = out_dir / version
    vdir.mkdir(parents=True, exist_ok=True)

    ds = dataset if dataset is not None else build(
        seed=seed, csic_path=csic_path, n_benign_sessions=n_benign_sessions, n_attack_sessions=n_attack_sessions,
        use_synthetic=use_synthetic)
    # grouped split: 70 % train / 10 % calibration (benign scores) / 20 % test, by source IP
    gss = GroupShuffleSplit(n_splits=1, test_size=0.2, random_state=seed)
    tr_idx, te_idx = next(gss.split(ds.X, ds.y, ds.groups))
    gss2 = GroupShuffleSplit(n_splits=1, test_size=0.125, random_state=seed + 1)
    tr2, cal = next(gss2.split(ds.X[tr_idx], ds.y[tr_idx], ds.groups[tr_idx]))
    cal_idx, tr_idx = tr_idx[cal], tr_idx[tr2]
    assert not (set(ds.groups[tr_idx]) & set(ds.groups[te_idx])), "IP leakage between train and test"
    if exclude_kinds:
        promote = False
        tr_idx = tr_idx[~np.isin(ds.kinds[tr_idx], exclude_kinds)]
        cal_idx = cal_idx[~np.isin(ds.kinds[cal_idx], exclude_kinds)]

    X_tr, y_tr = ds.X[tr_idx], ds.y[tr_idx]
    sample_w = np.ones(len(y_tr))
    n_fb = 0
    if feedback:
        Xf = np.array([[float(f.get(k, 0.0)) for k in FEATURE_NAMES] for f, _ in feedback], dtype=np.float32)
        yf = np.array([lab for _, lab in feedback], dtype=np.int64)
        X_tr, y_tr = np.vstack([X_tr, Xf]), np.concatenate([y_tr, yf])
        sample_w = np.concatenate([sample_w, np.full(len(yf), 5.0)])    # analyst labels weigh 5x
        n_fb = len(yf)

    scaler = Scaler().fit(X_tr)                                           # fitted on TRAIN only
    Z_tr, Z_cal, Z_te = scaler.transform(X_tr), scaler.transform(ds.X[cal_idx]), scaler.transform(ds.X[te_idx])
    y_cal, y_te = ds.y[cal_idx], ds.y[te_idx]
    benign_tr = Z_tr[y_tr == 0]

    rf = RandomForestClassifier(n_estimators=120, max_depth=16, min_samples_leaf=2, class_weight="balanced_subsample",
                                n_jobs=-1, random_state=seed).fit(Z_tr, y_tr, sample_weight=sample_w)
    iso = IsolationForest(n_estimators=200, max_samples=min(2048, len(benign_tr)), random_state=seed).fit(benign_tr)
    ae = _train_autoencoder(benign_tr, seed)

    _export_sklearn(rf, vdir / "rf.onnx", Z_tr.shape[1])
    _export_sklearn(iso, vdir / "if.onnx", Z_tr.shape[1])
    _export_torch(ae, vdir / "ae.onnx", Z_tr.shape[1])

    # calibration on benign rows of the calibration split, using the exported ONNX graphs
    from .ensemble import OnnxEnsemble
    meta = {"version": version, "feature_names": FEATURE_NAMES, "scaler": scaler.to_dict(), "weights": WEIGHTS,
            "decision_threshold": DECISION_THRESHOLD, "calibration": {}}
    ens = OnnxEnsemble.from_parts(vdir, meta)
    raw_cal = ens.raw_scores(Z_cal[y_cal == 0])
    for k in ("ae", "if"):
        base, ref = float(np.percentile(raw_cal[k], 50)), float(np.percentile(raw_cal[k], 99))
        meta["calibration"][k] = {"base": base, "ref": max(ref - base, 1e-6)}
    ens = OnnxEnsemble.from_parts(vdir, meta)
    meta["weights_mode"] = weights
    if weights == "learned":
        meta["weights"] = _learn_weights(y_cal, ens.component_scores(Z_cal))
        meta["weights_spec"] = dict(WEIGHTS)
        ens = OnnxEnsemble.from_parts(vdir, meta)
    # Operating point chosen on the CALIBRATION split (never on test): highest recall with FPR <= budget,
    # then the blend is mapped piecewise-linearly so that threshold -> 0.5 (MEDIUM boundary).
    s_cal = ens.blend(ens.component_scores(Z_cal), calibrated=False)
    meta["blend_threshold"] = _choose_threshold(y_cal, s_cal, FPR_BUDGET)
    meta["fpr_budget"] = FPR_BUDGET
    ens = OnnxEnsemble.from_parts(vdir, meta)

    comp_te = ens.component_scores(Z_te)
    s_te = ens.blend(comp_te)
    metrics = {"ensemble": _metrics(y_te, s_te), **{k: _metrics(y_te, v) for k, v in comp_te.items()}}
    # per attack family recall on test
    kinds_te = ds.kinds[te_idx]
    metrics["recall_by_kind"] = {k: round(float((s_te[(kinds_te == k)] >= DECISION_THRESHOLD).mean()), 4)
                                 for k in sorted(set(kinds_te)) if not k.endswith("benign")}
    if exclude_kinds:
        metrics["holdout"] = _holdout_report(ens, Z_cal, y_cal, comp_te, y_te, np.isin(kinds_te, exclude_kinds))
    # per data source (the CSIC slice is the honest benchmark; synthetic is easier)
    src_te = ds.source[te_idx]
    metrics["by_source"] = {}
    for src in sorted(set(src_te)):
        m_ = src_te == src
        if len(set(y_te[m_])) > 1:
            metrics["by_source"][src] = {"ensemble": _metrics(y_te[m_], s_te[m_]),
                                         **{k: _metrics(y_te[m_], v[m_]) for k, v in comp_te.items()}}
    # parity check: ONNX RF vs sklearn RF
    sk = rf.predict_proba(Z_te[:500])[:, 1]
    metrics["onnx_parity_max_abs_diff_rf"] = round(float(np.max(np.abs(sk - comp_te["rf"][:500]))), 6)

    prev = load_metadata(out_dir)
    gate = {"f1_ok": metrics["ensemble"]["f1"] >= GATE["f1"], "pr_auc_ok": metrics["ensemble"]["pr_auc"] >= GATE["pr_auc"]}
    if prev and trigger != "bootstrap":
        prev_f1 = prev.get("metrics", {}).get("ensemble", {}).get("f1", 0)
        gate["no_regression_ok"] = metrics["ensemble"]["f1"] >= prev_f1 - GATE["max_f1_regression"]
        gate["previous_f1"] = prev_f1
    passed = all(v for k, v in gate.items() if k.endswith("_ok"))

    meta.update({
        "created": datetime.now(timezone.utc).isoformat(), "trigger": trigger, "seed": seed,
        "dataset": ds.stats, "splits": {"train": int(len(tr_idx)), "calibration": int(len(cal_idx)), "test": int(len(te_idx)),
                                        "grouped_by": "source_ip", "feedback_rows": n_fb},
        "metrics": metrics, "gate": {**GATE, **gate, "passed": passed},
        "elapsed_sec": round(time.perf_counter() - t0, 1),
        "versions": {"onnxruntime": __import__("onnxruntime").__version__, "sklearn": __import__("sklearn").__version__},
    })
    (vdir / "metadata.json").write_text(json.dumps(meta, indent=2))

    promoted = bool(passed and promote)
    if promoted:
        tmp = out_dir / "current.json.tmp"
        tmp.write_text(json.dumps({"version": version}))
        os.replace(tmp, out_dir / "current.json")
        _prune(out_dir, keep=4)
    return {"version": version, "promoted": promoted, "passed": passed, "gate": meta["gate"], "metrics": metrics,
            "dataset": ds.stats, "feedback_rows": n_fb, "elapsed_sec": meta["elapsed_sec"]}


def _prune(out_dir: Path, keep: int) -> None:
    cur = current_version(out_dir)
    versions = sorted(p for p in out_dir.iterdir() if p.is_dir() and p.name.startswith("v"))
    for p in versions[:-keep]:
        if p.name != cur:
            shutil.rmtree(p, ignore_errors=True)


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--out", default=str(Path(__file__).resolve().parents[2] / "models" / "web"))
    ap.add_argument("--csic", default=os.environ.get("TDP_CSIC_PATH"))
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--benign-sessions", type=int, default=2200)
    ap.add_argument("--attack-sessions", type=int, default=700)
    ap.add_argument("--no-synthetic", action="store_true", help="CSIC-only benchmark")
    ap.add_argument("--weights", choices=["fixed", "learned"], default=os.environ.get("TDP_ENSEMBLE_WEIGHTS", "learned"),
                    help="fixed = spec 0.4/0.4/0.2; learned = grid-searched on the calibration split")
    ap.add_argument("--no-promote", action="store_true", help="evaluate only, keep the current model live")
    args = ap.parse_args()
    res = train(Path(args.out), seed=args.seed, csic_path=Path(args.csic) if args.csic else None,
                n_benign_sessions=args.benign_sessions, n_attack_sessions=args.attack_sessions,
                use_synthetic=not args.no_synthetic, promote=not args.no_promote,
                weights=args.weights)
    print(json.dumps({k: res[k] for k in ("version", "promoted", "gate", "metrics", "dataset", "elapsed_sec")}, indent=2))
    if not res["passed"]:
        raise SystemExit(2)


if __name__ == "__main__":
    main()
