"""Leave-one-attack-family-out (LOFO) experiment: how well does the web ensemble catch an attack
family it has never seen in training? (The closest offline proxy for "zero-day" detection.)

    python -m app.ml.lofo [--csic ../dataset/csic2010] [--seed 42] [--out results.json]

For every synthetic family F: F is removed from train + calibration, kept in test; the 3 models
are retrained; recall on F (and benign FPR) is measured for RF / AE / IF alone and for the
fixed (0.4/0.4/0.2) and learned blends, each at its own FPR <= 1 % operating point.
Signature rules are deliberately left out: this measures the ML layer alone.
"""
from __future__ import annotations

import argparse
import json
import logging
import statistics as st
import tempfile
import time
from pathlib import Path

from .dataset import build
from .synthetic import ATTACK_KINDS
from .train import train

DETECTORS = ["rf", "ae", "if", "ensemble_fixed", "ensemble_learned"]


def run(csic_path: Path | None, seed: int, families: list[str]) -> dict:
    t0 = time.perf_counter()
    ds = build(seed=seed, csic_path=csic_path)
    results = {}
    with tempfile.TemporaryDirectory() as tmp:
        for fam in families:
            res = train(Path(tmp) / fam, seed=seed, exclude_kinds=(fam,), dataset=ds, promote=False)
            results[fam] = res["metrics"]["holdout"]
            h = results[fam]
            logging.info("%-10s n=%-5d " + "  ".join(f"{d}={h[d]['recall_heldout']:.3f}" for d in DETECTORS),
                         fam, h["n_heldout"])
    summary = {d: {"median_recall": round(st.median(r[d]["recall_heldout"] for r in results.values()), 4),
                   "mean_recall": round(st.mean(r[d]["recall_heldout"] for r in results.values()), 4),
                   "min_recall": round(min(r[d]["recall_heldout"] for r in results.values()), 4),
                   "median_fpr_benign": round(st.median(r[d]["fpr_benign"] for r in results.values()), 4)}
               for d in DETECTORS}
    return {"seed": seed, "sources": ds.stats["sources"], "families": results, "summary": summary,
            "elapsed_sec": round(time.perf_counter() - t0, 1)}


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(message)s")
    for noisy in ("app.ml.train", "app.ml.dataset"):
        logging.getLogger(noisy).setLevel(logging.WARNING)
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--csic", default=None)
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--families", nargs="*", default=ATTACK_KINDS)
    ap.add_argument("--out", default="lofo_results.json")
    a = ap.parse_args()
    res = run(Path(a.csic) if a.csic else None, a.seed, a.families)
    Path(a.out).write_text(json.dumps(res, indent=2))
    print(json.dumps(res["summary"], indent=2))


if __name__ == "__main__":
    main()
