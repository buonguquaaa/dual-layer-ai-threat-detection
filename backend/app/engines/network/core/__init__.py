"""Vendored copy of the original ``ids_core`` package (Hybrid NIDS).

The research scripts in ``1_training/``, ``2_detection/`` and ``tools/`` keep using the
original ``ids_core`` at the repository root; the platform backend uses this copy so it
can ship inside a container without the 50 GB dataset tree. ``install_alias()`` maps the
module name ``ids_core`` onto this package because the trained ``.joblib`` bundles pickle
references such as ``ids_core.features.log1p_nonneg``.
"""
from __future__ import annotations

import importlib
import sys

_SUBMODULES = ("config", "features", "drift", "bundle", "suricata_parser", "hybrid_detector")


def install_alias() -> None:
    """Make ``import ids_core.*`` resolve to this package unless the real one is importable."""
    if "ids_core" in sys.modules:
        return
    try:  # running from the repo root: prefer the original package (identical code)
        importlib.import_module("ids_core.features")
        return
    except Exception:
        pass
    pkg = sys.modules[__name__]
    sys.modules["ids_core"] = pkg
    for name in _SUBMODULES:
        sys.modules[f"ids_core.{name}"] = importlib.import_module(f"{__name__}.{name}")
