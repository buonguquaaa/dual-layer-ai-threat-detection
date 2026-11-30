"""Dataset assembly for the Web ensemble: synthetic + optional CSIC-2010 + analyst feedback.

Anti-leakage protocol (enforced in this order):
1. Features are computed in time order per source IP (same code path as live inference).
2. Exact duplicates (canonical request string + feature row) are dropped; feature rows that
   appear with *both* labels are removed entirely (label noise).
3. Split is grouped by source IP (GroupShuffleSplit) -> a session never spans train/test.
4. The scaler is fitted on the training split only (see train.py).
"""
from __future__ import annotations

import csv
import hashlib
import logging
import random
import re
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path

import numpy as np
import pandas as pd

from app.engines.web.features import FEATURE_NAMES, build_vector
from app.engines.web.geoip import GeoIPResolver
from app.engines.web.log_parser import HttpRequest, split_uri
from app.engines.web.window import MemoryWindow

from .synthetic import BROWSER_UA, LabeledRequest, generate

log = logging.getLogger(__name__)


@dataclass
class Dataset:
    X: np.ndarray
    y: np.ndarray
    groups: np.ndarray
    kinds: np.ndarray
    source: np.ndarray
    stats: dict


def featurize(rows: list[LabeledRequest], window_seconds: int = 60, geo: GeoIPResolver | None = None) -> pd.DataFrame:
    geo = geo or GeoIPResolver(None)
    win = MemoryWindow(window_seconds)
    recs = []
    for lr in sorted(rows, key=lambda r: r.req.timestamp):
        r = lr.req
        ws = win.observe(r.source_ip, r.timestamp.timestamp(), r.path, r.status, r.method)
        _, d = build_vector(r, ws, geo.lookup(r.source_ip))
        d.update(_label=lr.label, _kind=lr.kind, _ip=r.source_ip,
                 _canon=f"{r.method}|{r.uri}|{r.user_agent}|{r.status}|{r.body[:200]}")
        recs.append(d)
    return pd.DataFrame(recs)


CSIC_FILES = {"normalTrafficTraining.txt": 0, "normalTrafficTest.txt": 0, "anomalousTrafficTest.txt": 1}
REQ_LINE = re.compile(r"^(GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH) (\S+) HTTP/\d\.\d$")


def _read_csic_raw(path: Path, label: int):
    """Raw CSIC-2010 text: request line, headers, blank line, optional body line (POST/PUT)."""
    with open(path, encoding="latin-1") as fh:
        lines = fh.read().splitlines()
    i, n = 0, len(lines)
    while i < n:
        m = REQ_LINE.match(lines[i])
        if not m:
            i += 1
            continue
        method, url = m.group(1), m.group(2)
        ua, body = "", ""
        i += 1
        while i < n and lines[i].strip():
            if lines[i].lower().startswith("user-agent:"):
                ua = lines[i].split(":", 1)[1].strip()
            i += 1
        while i < n and not lines[i].strip():
            i += 1
        if method in ("POST", "PUT") and i < n and not REQ_LINE.match(lines[i]):
            body = lines[i].strip()
            i += 1
        yield method, url, ua, body, label


def _read_csic_csv(path: Path):
    with open(path, newline="", encoding="utf-8", errors="replace") as fh:
        reader = csv.DictReader(fh)
        cols = {c.lower().strip(): c for c in (reader.fieldnames or [])}
        url_c = cols.get("url") or cols.get("uri")
        lab_c = cols.get("classification") or cols.get("label") or cols.get("class")
        if not url_c or not lab_c:
            raise ValueError(f"CSIC CSV needs URL + classification columns, got {reader.fieldnames}")
        for row in reader:
            lab = 0 if str(row[lab_c]).strip().lower() in ("0", "normal", "valid", "norm") else 1
            yield ((row.get(cols.get("method", ""), "GET") or "GET").upper(), row[url_c].split(" HTTP/")[0],
                   row.get(cols.get("user-agent", ""), "") or "", row.get(cols.get("content", ""), "") or "", lab)


CSIC_STATS: dict = {}


def load_csic(path: Path, max_rows: int | None = None, seed: int = 7) -> list[LabeledRequest]:
    """CSIC-2010 HTTP dataset — a directory with the 3 original .txt files, one .txt, or a CSV export.

    Leakage controls specific to CSIC:
    * exact duplicates (method + URL + body) are removed *before* anything else, and requests that
      appear with both labels are dropped;
    * CSIC has no responses, so status is 200 and response size follows one distribution for both labels
      (assigning error codes only to attacks would hand the model the label);
    * no client IPs/timestamps: label-pure pseudo-sessions of 5–25 consecutive requests get a random IP
      and session start drawn from the same diurnal sampler for both classes.
    """
    path = Path(path)
    if path.is_dir():
        recs = [r for f, lab in CSIC_FILES.items() if (path / f).exists() for r in _read_csic_raw(path / f, lab)]
    elif path.suffix.lower() == ".txt":
        recs = list(_read_csic_raw(path, 1 if "anomal" in path.name.lower() else 0))
    else:
        recs = list(_read_csic_csv(path))
    n_raw = len(recs)
    by_key: dict = {}
    for method, url, ua, body, lab in recs:
        if url.startswith("http"):
            url = "/" + url.split("/", 3)[-1]
        by_key.setdefault(f"{method}|{url}|{body}", []).append((method, url, ua, body, lab))
    uniq, conflicts = [], 0
    for items in by_key.values():
        if len({x[4] for x in items}) > 1:
            conflicts += 1
            continue
        uniq.append(items[0])
    CSIC_STATS.update(raw_requests=n_raw, unique_requests=len(uniq), exact_duplicates_removed=n_raw - len(uniq) - conflicts,
                      label_conflict_keys_removed=conflicts, anomalous=sum(x[4] for x in uniq),
                      normal=sum(1 for x in uniq if x[4] == 0))
    rnd = random.Random(seed)
    if max_rows and len(uniq) > max_rows:
        uniq = rnd.sample(uniq, max_rows)
        uniq.sort(key=lambda x: x[4])
    # label-pure pseudo-sessions over consecutive requests, sessions placed at random times
    sessions, cur = [], []
    for rec in uniq:
        if cur and (len(cur) >= cur_len or rec[4] != cur[-1][4]):
            sessions.append(cur)
            cur = []
        if not cur:
            cur_len = rnd.randint(5, 25)
        cur.append(rec)
    if cur:
        sessions.append(cur)
    t0 = datetime(2026, 10, 5, tzinfo=timezone.utc)
    out: list[LabeledRequest] = []
    for sess in sessions:
        ip = f"{rnd.randint(11, 220)}.{rnd.randint(0,255)}.{rnd.randint(0,255)}.{rnd.randint(1,254)}"
        t = t0 + timedelta(days=rnd.randint(0, 6), hours=rnd.choices(range(24), weights=[2, 1, 1, 1, 1, 2, 3, 5, 7, 8, 8, 8, 8, 8, 8, 8, 8, 7, 7, 6, 5, 4, 3, 2])[0],
                           minutes=rnd.randint(0, 59))
        for method, url, ua, body, lab in sess:
            path_, query = split_uri(url)
            req = HttpRequest(source_ip=ip, timestamp=t, method=method, path=path_, query=query, protocol="HTTP/1.1",
                              status=200, response_size=int(rnd.lognormvariate(8.0, 1.0)),
                              user_agent=ua or rnd.choice(BROWSER_UA), body=body)
            out.append(LabeledRequest(req, lab, "csic_attack" if lab else "csic_benign"))
            t += timedelta(seconds=rnd.expovariate(1 / 3.0))
    log.info("CSIC-2010: %s", CSIC_STATS)
    return out


def dedup(df: pd.DataFrame) -> tuple[pd.DataFrame, dict]:
    n0 = len(df)
    key = df[FEATURE_NAMES].round(5).astype(str).agg("|".join, axis=1) + "#" + df["_canon"]
    df = df.assign(_key=key.map(lambda s: hashlib.blake2b(s.encode(), digest_size=12).hexdigest()))
    df = df.drop_duplicates(subset=["_key", "_label"])
    feat_key = df[FEATURE_NAMES].round(5).astype(str).agg("|".join, axis=1)
    conflicted = feat_key.map(df.groupby(feat_key)["_label"].nunique()) > 1
    n_conf = int(conflicted.sum())
    df = df[~conflicted]
    return df.drop(columns=["_key"]), {"rows_before_dedup": n0, "duplicates_removed": n0 - len(df) - n_conf,
                                       "label_conflicts_removed": n_conf, "rows_after_dedup": len(df)}


def build(seed: int = 42, csic_path: Path | None = None, csic_max_rows: int | None = None,
          n_benign_sessions: int = 2200, n_attack_sessions: int = 700, use_synthetic: bool = True) -> Dataset:
    rows: list[LabeledRequest] = []
    sources = []
    if use_synthetic:
        rows += generate(n_benign_sessions, n_attack_sessions, seed=seed)
        sources.append("synthetic")
    if csic_path and Path(csic_path).exists():
        csic_rows = load_csic(Path(csic_path), csic_max_rows, seed=seed)
        if csic_rows:
            rows += csic_rows
            sources.append("csic2010")
    if not rows:
        raise ValueError("No training data: enable synthetic data or pass a CSIC path")
    df = featurize(rows)
    df, dstats = dedup(df)
    stats = {"sources": sources, **dstats, "n_attack": int(df["_label"].sum()), "n_benign": int((df["_label"] == 0).sum()),
             "attack_kinds": df.loc[df["_label"] == 1, "_kind"].value_counts().to_dict(),
             "n_source_ips": int(df["_ip"].nunique())}
    if "csic2010" in sources:
        stats["csic2010"] = dict(CSIC_STATS)
    return Dataset(X=df[FEATURE_NAMES].to_numpy(np.float32), y=df["_label"].to_numpy(np.int64),
                   groups=df["_ip"].to_numpy(), kinds=df["_kind"].to_numpy(),
                   source=np.where(df["_kind"].str.startswith("csic"), "csic2010", "synthetic"), stats=stats)
