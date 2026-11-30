"""Preprocessing: one ColumnTransformer that is fitted on training data only.

    protocol_type, service, flag  -> one-hot (unseen values -> all zeros)
    heavy-tailed counts/bytes/pkts -> log1p, then StandardScaler
    rates and 0/1 flags            -> unchanged (already in [0, 1])

Total: len(C.FEATURES) model inputs. Because it lives inside a Pipeline, the same
fitted transformer is reused at inference time, so train/test/stream columns always
match (the classic pd.get_dummies() mismatch cannot happen).
"""
from __future__ import annotations

import numpy as np
from sklearn.base import BaseEstimator, TransformerMixin
from sklearn.compose import ColumnTransformer
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import FunctionTransformer, OneHotEncoder, StandardScaler

from . import config as C


def log1p_nonneg(x):
    """log(1 + x) with negatives clipped to 0 (counters can never be negative)."""
    return np.log1p(np.clip(x, 0, None))


def _one_hot() -> OneHotEncoder:
    try:
        return OneHotEncoder(handle_unknown="ignore", sparse_output=False)
    except TypeError:  # scikit-learn < 1.2
        return OneHotEncoder(handle_unknown="ignore", sparse=False)


def build_preprocessor() -> ColumnTransformer:
    heavy = Pipeline([
        ("log1p", FunctionTransformer(log1p_nonneg, feature_names_out="one-to-one")),
        ("scale", StandardScaler()),
    ])
    return ColumnTransformer(
        [
            ("cat", _one_hot(), C.CATEGORICAL),
            ("heavy", heavy, C.HEAVY_TAILED),
            ("bounded", "passthrough", C.BOUNDED),
        ],
        remainder="drop",                 # label, difficulty, num_outbound_cmds, ...
        verbose_feature_names_out=False,  # "service_http" instead of "cat__service_http"
    )


def features_only(df):
    """The 41 raw input columns (what a sensor actually sends).

    Lives here rather than in the old NSL-KDD loader so the flow pipeline has no
    dependency on the tabular branch that was removed.
    """
    missing = [c for c in C.FEATURES if c not in df.columns]
    if missing:
        raise ValueError(f"Input is missing NSL-KDD columns: {missing}")
    return df[C.FEATURES]


def output_names(preprocessor: ColumnTransformer) -> list[str]:
    return list(preprocessor.get_feature_names_out())


def raw_feature(encoded_name: str) -> str:
    """Map an encoded column back to its raw feature ("service_http" -> "service")."""
    for col in C.CATEGORICAL:
        if encoded_name.startswith(col + "_"):
            return col
    return encoded_name


class ColumnSelector(BaseEstimator, TransformerMixin):
    """Keep a fixed subset of columns (used to train on RFE-selected features)."""

    def __init__(self, indices=None):
        self.indices = indices

    def fit(self, X, y=None):
        return self

    def transform(self, X):
        return np.asarray(X)[:, self.indices]
