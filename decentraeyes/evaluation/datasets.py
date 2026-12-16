"""Dataset loaders (UNSW-NB15 / CICIDS2017 CSV adapters) and train/val/test splitters."""

from __future__ import annotations

from pathlib import Path

import numpy as np
import pandas as pd

from decentraeyes.backend.detection.ml import FEATURE_NAMES


def split_train_val_test(
    X: np.ndarray,
    y: np.ndarray,
    train_ratio: float = 0.6,
    val_ratio: float = 0.2,
    seed: int = 42,
) -> tuple[tuple[np.ndarray, np.ndarray], tuple[np.ndarray, np.ndarray], tuple[np.ndarray, np.ndarray]]:
    """Deterministically split features and labels into train, validation, and test sets."""
    rng = np.random.default_rng(seed)
    idx = rng.permutation(len(X))
    n_train = int(len(X) * train_ratio)
    n_val = int(len(X) * val_ratio)
    train_idx = idx[:n_train]
    val_idx = idx[n_train : n_train + n_val]
    test_idx = idx[n_train + n_val :]
    return (
        (X[train_idx], y[train_idx]),
        (X[val_idx], y[val_idx]),
        (X[test_idx], y[test_idx]),
    )


def load_flow_dataset_csv(csv_path: Path | str) -> tuple[np.ndarray, np.ndarray]:
    """Load UNSW-NB15, CICIDS2017, or AWID Wi-Fi CSV columns into the canonical 10-feature matrix."""
    df = pd.read_csv(csv_path)
    cols = {c.strip().lower(): c for c in df.columns}

    def _col(*candidates: str, default: float = 0.0) -> np.ndarray:
        for cand in candidates:
            if cand in cols:
                return pd.to_numeric(df[cols[cand]], errors="coerce").fillna(default).to_numpy(dtype=np.float64)
        return np.full(len(df), default, dtype=np.float64)

    bytes_total = _col("sbytes", "total length of fwd packets", "frame.len", default=0.0) + _col(
        "dbytes", "total length of bwd packets", default=0.0
    )
    pkt_count = _col("spkts", "total fwd packets", default=0.0) + _col(
        "dpkts", "total backward packets", default=0.0
    )
    duration = _col("dur", "flow duration", "frame.time_delta", default=1.0)
    dst_ports = _col("ct_dst_sport_ltm", "unique_dst_ports", default=1.0)
    deauth_rate = _col("wlan.fc.type_subtype", "deauth_count", default=0.0)

    X = np.zeros((len(df), len(FEATURE_NAMES)), dtype=np.float64)
    X[:, 1] = bytes_total
    X[:, 2] = pkt_count
    X[:, 3] = dst_ports
    X[:, 4] = duration
    X[:, 9] = deauth_rate

    label_col = cols.get("label") or cols.get("attack_cat") or cols.get("class")
    if label_col is None:
        raise ValueError("CSV dataset must include a 'label', 'Label', 'attack_cat', or 'class' column")
    raw_labels = df[label_col]
    if pd.api.types.is_numeric_dtype(raw_labels):
        y = (raw_labels.fillna(0).to_numpy() != 0).astype(np.int32)
    else:
        y = (~raw_labels.astype(str).str.strip().str.upper().isin({"BENIGN", "NORMAL", "0"})).astype(
            np.int32
        )
    return X, y
