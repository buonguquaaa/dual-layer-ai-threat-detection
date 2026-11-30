"""Central configuration: paths, dataset schema, attack taxonomy and run settings.

Everything that more than one step needs lives here, so a student can read one
file and know every constant the system uses.
"""
from __future__ import annotations

import os
from pathlib import Path

# ----------------------------------------------------------------------------- paths
ROOT = Path(__file__).resolve().parent.parent
OUT_DIR = Path(os.environ.get("IDS_OUT_DIR", ROOT / "outputs"))
FIG_DIR = OUT_DIR / "figures"
TABLE_DIR = OUT_DIR / "tables"
MODEL_DIR = OUT_DIR / "models"
METRIC_DIR = OUT_DIR / "metrics"
BUNDLE_PATH = MODEL_DIR / "system_traffic_ids.joblib"

SEED = 42          # one seed for every random operation -> reproducible numbers

# ----------------------------------------------------------------------------- schema
FEATURES = [
    "duration", "protocol_type", "service", "flag", "src_bytes", "dst_bytes", "land",
    "wrong_fragment", "urgent", "hot", "num_failed_logins", "logged_in", "num_compromised",
    "root_shell", "su_attempted", "num_root", "num_file_creations", "num_shells",
    "num_access_files", "num_outbound_cmds", "is_host_login", "is_guest_login", "count",
    "srv_count", "serror_rate", "srv_serror_rate", "rerror_rate", "srv_rerror_rate",
    "same_srv_rate", "diff_srv_rate", "srv_diff_host_rate", "dst_host_count",
    "dst_host_srv_count", "dst_host_same_srv_rate", "dst_host_diff_srv_rate",
    "dst_host_same_src_port_rate", "dst_host_srv_diff_host_rate", "dst_host_serror_rate",
    "dst_host_srv_serror_rate", "dst_host_rerror_rate", "dst_host_srv_rerror_rate",
]

CATEGORICAL = ["protocol_type", "service", "flag"]
# num_outbound_cmds is always 0 for every flow Suricata produces, so it carries no signal.
NUMERIC = [c for c in FEATURES if c not in CATEGORICAL + ["num_outbound_cmds"]]   # 37 columns

# Counts, byte volumes and durations: heavy right tail -> log1p before scaling.
HEAVY_TAILED = [
    "duration", "src_bytes", "dst_bytes", "wrong_fragment", "urgent", "hot",
    "num_failed_logins", "num_compromised", "su_attempted", "num_root",
    "num_file_creations", "num_shells", "num_access_files", "count", "srv_count",
    "dst_host_count", "dst_host_srv_count",
]
# Rates (already in [0, 1]) and 0/1 flags: used as they are.
BOUNDED = [c for c in NUMERIC if c not in HEAVY_TAILED]                     # 20 columns

# ----------------------------------------------------------------------------- labels
CLASSES = ["normal", "DoS", "Probe", "R2L", "U2R"]

# Alert severity used by the detector (a SOC triage convention, not part of the dataset).
SEVERITY = {"Probe": "low", "DoS": "medium", "R2L": "high", "U2R": "critical"}


def ensure_dirs() -> None:
    for d in (FIG_DIR, TABLE_DIR, MODEL_DIR, METRIC_DIR):
        d.mkdir(parents=True, exist_ok=True)
