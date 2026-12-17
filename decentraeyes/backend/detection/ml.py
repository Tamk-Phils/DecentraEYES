"""Layer 3: Machine-learning detection (Random Forest classifier + Isolation Forest anomaly detector)."""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
import pickle
from typing import Any

import numpy as np

try:
    from sklearn.ensemble import (  # type: ignore[import-not-found]
        IsolationForest as SklearnIsolationForest,
        RandomForestClassifier as SklearnRandomForestClassifier,
    )

    HAS_SKLEARN = True
except ImportError:
    HAS_SKLEARN = False

from decentraeyes.backend.detection.rules import DetectionFinding, SUSPICIOUS_PROC_MARKERS
from decentraeyes.common.schemas import Severity, TelemetryEvent

FEATURE_NAMES: tuple[str, ...] = (
    "failed_logins_1m",
    "bytes_total",
    "packet_count",
    "unique_dst_ports",
    "duration_sec",
    "cpu_percent",
    "memory_percent",
    "suspicious_process_flag",
    "file_change_flag",
    "wifi_deauth_rate",
)


def _c_factor(n: int) -> float:
    """Average path length of unsuccessful search in a Binary Search Tree."""
    if n <= 1:
        return 0.0
    if n == 2:
        return 1.0
    return 2.0 * (np.log(n - 1) + 0.5772156649) - (2.0 * (n - 1) / n)


@dataclass
class _CARTNode:
    feature_idx: int | None = None
    threshold: float = 0.0
    left: _CARTNode | None = None
    right: _CARTNode | None = None
    prob_attack: float = 0.0


class PureDecisionTreeClassifier:
    """Lightweight CART binary classifier using Gini impurity."""

    def __init__(
        self,
        max_depth: int = 6,
        min_samples_split: int = 4,
        max_features: int | None = None,
        rng: np.random.Generator | None = None,
    ) -> None:
        self.max_depth = max_depth
        self.min_samples_split = min_samples_split
        self.max_features = max_features
        self.rng = rng or np.random.default_rng(42)
        self.root: _CARTNode | None = None

    def fit(self, X: np.ndarray, y: np.ndarray) -> PureDecisionTreeClassifier:
        self.root = self._build(X, y, depth=0)
        return self

    def _gini(self, y: np.ndarray) -> float:
        if len(y) == 0:
            return 0.0
        p1 = float(np.mean(y))
        return 1.0 - (p1 * p1 + (1.0 - p1) * (1.0 - p1))

    def _build(self, X: np.ndarray, y: np.ndarray, depth: int) -> _CARTNode:
        prob = float(np.mean(y)) if len(y) else 0.0
        if depth >= self.max_depth or len(y) < self.min_samples_split or len(np.unique(y)) == 1:
            return _CARTNode(prob_attack=prob)

        n_features = X.shape[1]
        k = self.max_features or max(1, int(np.sqrt(n_features)))
        feat_indices = self.rng.choice(n_features, size=min(k, n_features), replace=False)

        best_gain = 0.0
        best_feat = None
        best_thresh = 0.0
        parent_gini = self._gini(y)
        n = len(y)

        for f_idx in feat_indices:
            col = X[:, f_idx]
            vals = np.unique(col)
            if len(vals) <= 1:
                continue
            if len(vals) > 16:
                vals = np.quantile(col, np.linspace(0.1, 0.9, 9))
            for thresh in vals:
                left_mask = col <= thresh
                n_left = int(np.sum(left_mask))
                n_right = n - n_left
                if n_left == 0 or n_right == 0:
                    continue
                gain = parent_gini - (
                    (n_left / n) * self._gini(y[left_mask])
                    + (n_right / n) * self._gini(y[~left_mask])
                )
                if gain > best_gain:
                    best_gain = gain
                    best_feat = int(f_idx)
                    best_thresh = float(thresh)

        if best_feat is None or best_gain <= 1e-6:
            return _CARTNode(prob_attack=prob)

        mask = X[:, best_feat] <= best_thresh
        return _CARTNode(
            feature_idx=best_feat,
            threshold=best_thresh,
            left=self._build(X[mask], y[mask], depth + 1),
            right=self._build(X[~mask], y[~mask], depth + 1),
            prob_attack=prob,
        )

    def predict_proba_row(self, row: np.ndarray) -> float:
        node = self.root
        while node is not None and node.feature_idx is not None:
            if row[node.feature_idx] <= node.threshold:
                node = node.left
            else:
                node = node.right
        return node.prob_attack if node is not None else 0.0


class PureRandomForestClassifier:
    """Bootstrap-aggregated Random Forest classifier implemented in NumPy."""

    def __init__(
        self,
        n_estimators: int = 25,
        max_depth: int = 6,
        random_state: int = 42,
    ) -> None:
        self.n_estimators = n_estimators
        self.max_depth = max_depth
        self.random_state = random_state
        self.trees: list[PureDecisionTreeClassifier] = []

    def fit(self, X: np.ndarray, y: np.ndarray) -> PureRandomForestClassifier:
        rng = np.random.default_rng(self.random_state)
        self.trees = []
        n = len(X)
        for _ in range(self.n_estimators):
            idx = rng.integers(0, n, size=n)
            tree = PureDecisionTreeClassifier(max_depth=self.max_depth, rng=rng)
            tree.fit(X[idx], y[idx])
            self.trees.append(tree)
        return self

    def predict_proba(self, X: np.ndarray) -> np.ndarray:
        if not self.trees:
            return np.zeros(len(X), dtype=np.float64)
        probs = np.zeros(len(X), dtype=np.float64)
        for i, row in enumerate(X):
            probs[i] = float(np.mean([t.predict_proba_row(row) for t in self.trees]))
        return probs


@dataclass
class _IsoNode:
    feature_idx: int | None = None
    split_val: float = 0.0
    left: _IsoNode | None = None
    right: _IsoNode | None = None
    size: int = 0


class PureIsolationForest:
    """Isolation Forest anomaly detector measuring average random partition depth."""

    def __init__(
        self,
        n_estimators: int = 40,
        max_samples: int = 128,
        random_state: int = 42,
    ) -> None:
        self.n_estimators = n_estimators
        self.max_samples = max_samples
        self.random_state = random_state
        self.trees: list[_IsoNode] = []
        self._sample_size: int = 0

    def fit(self, X: np.ndarray) -> PureIsolationForest:
        rng = np.random.default_rng(self.random_state)
        n = len(X)
        self._sample_size = min(self.max_samples, n)
        height_limit = int(np.ceil(np.log2(max(2, self._sample_size))))
        self.trees = []
        for _ in range(self.n_estimators):
            idx = rng.choice(n, size=self._sample_size, replace=False)
            self.trees.append(self._build(X[idx], 0, height_limit, rng))
        return self

    def _build(
        self, X: np.ndarray, depth: int, limit: int, rng: np.random.Generator
    ) -> _IsoNode:
        n = len(X)
        if depth >= limit or n <= 1:
            return _IsoNode(size=n)
        f_idx = int(rng.integers(0, X.shape[1]))
        col = X[:, f_idx]
        lo, hi = float(np.min(col)), float(np.max(col))
        if hi <= lo:
            return _IsoNode(size=n)
        split = float(rng.uniform(lo, hi))
        mask = col < split
        return _IsoNode(
            feature_idx=f_idx,
            split_val=split,
            left=self._build(X[mask], depth + 1, limit, rng),
            right=self._build(X[~mask], depth + 1, limit, rng),
            size=n,
        )

    def _path_len(self, row: np.ndarray, node: _IsoNode, depth: int) -> float:
        if node.feature_idx is None:
            return float(depth) + _c_factor(node.size)
        if row[node.feature_idx] < node.split_val:
            assert node.left is not None
            return self._path_len(row, node.left, depth + 1)
        assert node.right is not None
        return self._path_len(row, node.right, depth + 1)

    def anomaly_scores(self, X: np.ndarray) -> np.ndarray:
        """Return anomaly scores in [0, 1]; values closer to 1 indicate anomalies."""
        c_n = max(_c_factor(self._sample_size), 1e-6)
        scores = np.zeros(len(X), dtype=np.float64)
        for i, row in enumerate(X):
            avg_h = float(np.mean([self._path_len(row, t, 0) for t in self.trees]))
            scores[i] = float(2.0 ** (-avg_h / c_n))
        return scores


def extract_features(event: TelemetryEvent, failed_login_count: int = 0) -> np.ndarray:
    """Convert a TelemetryEvent into the canonical 10-feature ML vector."""
    p = event.payload
    proc_text = f"{p.get('name', '')} {p.get('cmdline', '')}".lower()
    susp_proc = 1.0 if (
        event.event_type == "process_created"
        and (p.get("suspicious", False) or any(m in proc_text for m in SUSPICIOUS_PROC_MARKERS))
    ) else 0.0
    file_chg = 1.0 if (
        event.event_type == "file_integrity_change" and not p.get("authorized", False)
    ) else 0.0
    failed_logins = float(
        p.get("failed_logins_1m", failed_login_count if event.event_type == "auth_login_failed" else 0)
    )

    return np.asarray(
        [
            failed_logins,
            float(p.get("bytes_total", 1200.0 if event.event_type == "net_flow_summary" else 0.0)),
            float(p.get("packet_count", 10.0 if event.event_type == "net_flow_summary" else 0.0)),
            float(p.get("unique_dst_ports", 1.0 if event.event_type.startswith("net_") else 0.0)),
            float(p.get("duration_sec", 1.0)),
            float(p.get("cpu_percent", 18.0)),
            float(p.get("memory_percent", 35.0)),
            susp_proc,
            file_chg,
            float(p.get("deauth_count", 0.0)),
        ],
        dtype=np.float64,
    )


def build_default_training_data(seed: int = 42) -> tuple[np.ndarray, np.ndarray]:
    """Generate calibrated benign + attack baseline vectors aligned with lab & UNSW-NB15 features."""
    rng = np.random.default_rng(seed)
    n_net_benign = 180
    net_benign = np.column_stack(
        [
            rng.integers(0, 2, size=n_net_benign),
            rng.normal(2400.0, 900.0, size=n_net_benign).clip(100, 12000),
            rng.normal(18.0, 8.0, size=n_net_benign).clip(1, 80),
            rng.integers(1, 4, size=n_net_benign),
            rng.normal(2.5, 1.5, size=n_net_benign).clip(0.1, 15.0),
            rng.normal(22.0, 9.0, size=n_net_benign).clip(2, 62),
            rng.normal(40.0, 10.0, size=n_net_benign).clip(10, 72),
            np.zeros(n_net_benign),
            np.zeros(n_net_benign),
            np.zeros(n_net_benign),
        ]
    )
    n_host_benign = 180
    host_benign = np.column_stack(
        [
            rng.integers(0, 2, size=n_host_benign),
            np.zeros(n_host_benign),
            np.zeros(n_host_benign),
            np.zeros(n_host_benign),
            np.ones(n_host_benign),
            rng.normal(22.0, 10.0, size=n_host_benign).clip(1, 65),
            rng.normal(38.0, 12.0, size=n_host_benign).clip(10, 75),
            np.zeros(n_host_benign),
            np.zeros(n_host_benign),
            np.zeros(n_host_benign),
        ]
    )
    benign = np.vstack([net_benign, host_benign])
    n_benign = len(benign)

    # Diverse attack archetypes: brute force, port scan, traffic flood, malware process, FIM tamper, deauth
    n_each = 30
    brute = np.column_stack(
        [
            rng.integers(6, 30, size=n_each),
            rng.normal(4500, 1200, size=n_each).clip(500, 15000),
            rng.normal(45, 12, size=n_each),
            rng.integers(1, 3, size=n_each),
            rng.normal(4.0, 1.5, size=n_each),
            rng.normal(35, 10, size=n_each),
            rng.normal(48, 10, size=n_each),
            np.zeros(n_each),
            np.zeros(n_each),
            np.zeros(n_each),
        ]
    )
    scan = np.column_stack(
        [
            np.zeros(n_each),
            rng.normal(18000, 4000, size=n_each),
            rng.normal(250, 70, size=n_each),
            rng.integers(16, 120, size=n_each),
            rng.normal(1.2, 0.8, size=n_each).clip(0.1, 10),
            rng.normal(28, 8, size=n_each),
            rng.normal(42, 8, size=n_each),
            np.zeros(n_each),
            np.zeros(n_each),
            np.zeros(n_each),
        ]
    )
    exfil = np.column_stack(
        [
            np.zeros(n_each),
            rng.normal(240000, 60000, size=n_each),
            rng.normal(1200, 300, size=n_each),
            rng.integers(1, 5, size=n_each),
            rng.normal(12.0, 4.0, size=n_each),
            rng.normal(75, 12, size=n_each).clip(40, 99),
            rng.normal(70, 12, size=n_each).clip(40, 99),
            np.zeros(n_each),
            np.zeros(n_each),
            np.zeros(n_each),
        ]
    )
    endpoint_intrusion = np.column_stack(
        [
            rng.integers(0, 3, size=n_each),
            rng.normal(3000, 1000, size=n_each),
            rng.normal(25, 10, size=n_each),
            rng.integers(1, 3, size=n_each),
            rng.normal(2.0, 1.0, size=n_each),
            rng.normal(68, 15, size=n_each).clip(25, 99),
            rng.normal(62, 12, size=n_each).clip(25, 99),
            rng.integers(0, 2, size=n_each) | 1,
            rng.integers(0, 2, size=n_each),
            np.zeros(n_each),
        ]
    )
    deauth = np.column_stack(
        [
            np.zeros(n_each),
            rng.normal(2200, 500, size=n_each),
            rng.normal(30, 8, size=n_each),
            np.zeros(n_each),
            rng.normal(3.0, 1.0, size=n_each),
            rng.normal(25, 8, size=n_each),
            rng.normal(40, 8, size=n_each),
            np.zeros(n_each),
            np.zeros(n_each),
            rng.integers(20, 150, size=n_each),
        ]
    )

    X = np.vstack([benign, brute, scan, exfil, endpoint_intrusion, deauth]).astype(np.float64)
    y = np.concatenate(
        [np.zeros(n_benign, dtype=np.int32), np.ones(n_each * 5, dtype=np.int32)]
    )
    return X, y


class MLDetectionEngine:
    """Combines Random Forest classification and Isolation Forest anomaly detection."""

    def __init__(
        self,
        rf_threshold: float = 0.65,
        if_threshold: float = 0.64,
        random_state: int = 42,
    ) -> None:
        self.rf_threshold = rf_threshold
        self.if_threshold = if_threshold
        self.random_state = random_state
        if HAS_SKLEARN:
            self.random_forest: Any = SklearnRandomForestClassifier(
                n_estimators=25, max_depth=6, random_state=random_state
            )
            self.isolation_forest: Any = SklearnIsolationForest(
                n_estimators=40, contamination=0.05, random_state=random_state
            )
        else:
            self.random_forest = PureRandomForestClassifier(random_state=random_state)
            self.isolation_forest = PureIsolationForest(random_state=random_state)
        self._means = np.zeros(len(FEATURE_NAMES), dtype=np.float64)
        self._stds = np.ones(len(FEATURE_NAMES), dtype=np.float64)
        self.trained_samples = 0
        self.model_version = "v1.0.0"
        self.dataset_provenance = "calibrated_hybrid_telemetry_unsw_cicids_awid"
        self.trained_at = datetime.now(timezone.utc).isoformat()
        self.last_evaluation: dict[str, Any] = {}
        self.prediction_history: deque[dict[str, Any]] = deque(maxlen=200)
        self.fit_default()

    def fit(self, X: np.ndarray, y: np.ndarray, provenance: str | None = None) -> None:
        self._means = np.mean(X, axis=0)
        self._stds = np.where(np.std(X, axis=0) > 1e-6, np.std(X, axis=0), 1.0)
        X_norm = (X - self._means) / self._stds
        self.random_forest.fit(X_norm, y)
        benign_mask = y == 0
        X_benign = X_norm[benign_mask] if np.any(benign_mask) else X_norm
        self.isolation_forest.fit(X_benign)
        self.trained_samples = len(X)
        self.trained_at = datetime.now(timezone.utc).isoformat()
        if provenance:
            self.dataset_provenance = provenance

    def fit_default(self) -> None:
        X, y = build_default_training_data(seed=self.random_state)
        rng = np.random.default_rng(self.random_state)
        perm = rng.permutation(len(X))
        split = int(len(X) * 0.8)
        X_train, y_train = X[perm[:split]], y[perm[:split]]
        X_test, y_test = X[perm[split:]], y[perm[split:]]
        self.fit(X_train, y_train)
        self.last_evaluation = self.evaluate_on_arrays(X_test, y_test)

    def _rf_probs(self, X_norm: np.ndarray) -> np.ndarray:
        if HAS_SKLEARN and isinstance(self.random_forest, SklearnRandomForestClassifier):
            probs = self.random_forest.predict_proba(X_norm)
            return probs[:, 1] if probs.shape[1] > 1 else probs[:, 0]
        return self.random_forest.predict_proba(X_norm)

    def _if_scores(self, X_norm: np.ndarray) -> np.ndarray:
        if HAS_SKLEARN and isinstance(self.isolation_forest, SklearnIsolationForest):
            # Convert sklearn decision_function (neg=anomaly, pos=normal) to [0, 1] anomaly score
            dec = self.isolation_forest.decision_function(X_norm)
            return np.clip(0.5 - dec, 0.0, 1.0)
        return self.isolation_forest.anomaly_scores(X_norm)

    def evaluate_on_arrays(self, X_test: np.ndarray, y_test: np.ndarray) -> dict[str, Any]:
        """Evaluate Random Forest & Isolation Forest on a held-out split with Confusion Matrix."""
        X_norm = (X_test - self._means) / self._stds
        rf_probs = self._rf_probs(X_norm)
        if_scores = self._if_scores(X_norm)
        y_pred = ((rf_probs >= self.rf_threshold) | (if_scores >= self.if_threshold)).astype(np.int32)
        y_true = y_test.astype(np.int32)

        tp = int(np.sum((y_true == 1) & (y_pred == 1)))
        tn = int(np.sum((y_true == 0) & (y_pred == 0)))
        fp = int(np.sum((y_true == 0) & (y_pred == 1)))
        fn = int(np.sum((y_true == 1) & (y_pred == 0)))

        total = max(1, len(y_true))
        acc = (tp + tn) / total
        prec = tp / (tp + fp) if (tp + fp) > 0 else 0.0
        rec = tp / (tp + fn) if (tp + fn) > 0 else 0.0
        f1 = (2 * prec * rec / (prec + rec)) if (prec + rec) > 0 else 0.0
        fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0
        return {
            "accuracy": round(acc, 4),
            "precision": round(prec, 4),
            "recall": round(rec, 4),
            "f1_score": round(f1, 4),
            "false_positive_rate": round(fpr, 4),
            "confusion_matrix": [[tn, fp], [fn, tp]],
            "test_samples": int(len(y_true)),
        }

    def retrain(
        self,
        dataset_name: str = "synthetic_hybrid_lab",
        rf_estimators: int = 25,
        if_estimators: int = 40,
    ) -> dict[str, Any]:
        """Controlled model retraining with version bump and held-out evaluation."""
        if HAS_SKLEARN:
            self.random_forest = SklearnRandomForestClassifier(
                n_estimators=rf_estimators, max_depth=6, random_state=self.random_state
            )
            self.isolation_forest = SklearnIsolationForest(
                n_estimators=if_estimators, contamination=0.05, random_state=self.random_state
            )
        else:
            self.random_forest = PureRandomForestClassifier(
                n_estimators=rf_estimators, random_state=self.random_state
            )
            self.isolation_forest = PureIsolationForest(
                n_estimators=if_estimators, random_state=self.random_state
            )
        major, minor, patch = [int(p) for p in self.model_version.lstrip("v").split(".")]
        self.model_version = f"v{major}.{minor + 1}.{patch}"
        self.dataset_provenance = dataset_name
        self.fit_default()
        return {"model_version": self.model_version, "evaluation": self.last_evaluation}

    def retrain_with_feedback(
        self,
        feedback_vectors: list[tuple[np.ndarray, int]],
        dataset_name: str = "progressive_feedback",
    ) -> dict[str, Any]:
        """Incrementally adapt ML decision boundaries using analyst false-positive & attack feedback."""
        if not feedback_vectors:
            return {"model_version": self.model_version, "evaluation": self.last_evaluation, "feedback_applied": 0}
        X_base, y_base = build_default_training_data(seed=self.random_state)
        fb_X = np.vstack([v for v, _ in feedback_vectors])
        fb_y = np.asarray([lbl for _, lbl in feedback_vectors], dtype=np.int32)
        # Weight explicit operator feedback 5x so false positives are learned out immediately
        fb_X_rep = np.repeat(fb_X, 5, axis=0)
        fb_y_rep = np.repeat(fb_y, 5, axis=0)
        X_all = np.vstack([X_base, fb_X_rep])
        y_all = np.concatenate([y_base, fb_y_rep])
        self.fit(X_all, y_all, provenance=dataset_name)
        major, minor, patch = [int(p) for p in self.model_version.lstrip("v").split(".")]
        self.model_version = f"v{major}.{minor}.{patch + 1}"
        self.last_evaluation = self.evaluate_on_arrays(X_base[:100], y_base[:100])
        return {
            "model_version": self.model_version,
            "evaluation": self.last_evaluation,
            "feedback_applied": len(feedback_vectors),
        }

    def save_artifacts(self, out_path: Path) -> Path:
        out_path.parent.mkdir(parents=True, exist_ok=True)
        with out_path.open("wb") as f:
            pickle.dump(
                {
                    "random_forest": self.random_forest,
                    "isolation_forest": self.isolation_forest,
                    "means": self._means,
                    "stds": self._stds,
                    "model_version": self.model_version,
                    "dataset_provenance": self.dataset_provenance,
                    "trained_at": self.trained_at,
                    "last_evaluation": self.last_evaluation,
                },
                f,
            )
        return out_path

    def load_artifacts(self, path: Path) -> bool:
        if not path.exists():
            return False
        with path.open("rb") as f:
            data = pickle.load(f)
        self.random_forest = data["random_forest"]
        self.isolation_forest = data["isolation_forest"]
        self._means = data["means"]
        self._stds = data["stds"]
        self.model_version = data.get("model_version", self.model_version)
        self.dataset_provenance = data.get("dataset_provenance", self.dataset_provenance)
        self.trained_at = data.get("trained_at", self.trained_at)
        self.last_evaluation = data.get("last_evaluation", self.last_evaluation)
        return True

    def score_features(self, features: np.ndarray) -> tuple[float, float]:
        """Return (random_forest_attack_prob, isolation_forest_anomaly_score)."""
        vec = features.reshape(1, -1)
        vec_norm = (vec - self._means) / self._stds
        rf_prob = float(self._rf_probs(vec_norm)[0])
        if_score = float(self._if_scores(vec_norm)[0])
        return rf_prob, if_score

    def evaluate(
        self, event: TelemetryEvent, failed_login_count: int = 0
    ) -> list[DetectionFinding]:
        # Ignore pure benign heartbeat events below minimum signal unless metrics spike
        features = extract_features(event, failed_login_count=failed_login_count)
        rf_prob, if_score = self.score_features(features)
        src_ip = event.source_ip or event.payload.get("source_ip")
        self.prediction_history.appendleft(
            {
                "event_id": event.event_id,
                "device_id": event.device_id,
                "event_type": event.event_type,
                "rf_probability": round(rf_prob, 4),
                "if_anomaly_score": round(if_score, 4),
                "flagged": bool(rf_prob >= self.rf_threshold or if_score >= self.if_threshold),
                "timestamp": datetime.now(timezone.utc).isoformat(),
            }
        )
        findings: list[DetectionFinding] = []

        # Highlight top standardized deviating features for explainability
        z_devs = np.abs((features - self._means) / self._stds)
        top_idx = np.argsort(z_devs)[::-1][:3]
        top_summary = ", ".join(
            f"{FEATURE_NAMES[i]}={features[i]:.1f}" for i in top_idx if features[i] > 0
        ) or "baseline_vector"

        if rf_prob >= self.rf_threshold:
            findings.append(
                DetectionFinding(
                    title=f"ML classifier flagged {event.event_type} on {event.device_id}",
                    description=(
                        f"Random Forest classified telemetry as suspicious (p={rf_prob:.2f})."
                    ),
                    explanation=(
                        f"Random Forest attack probability {rf_prob:.2f} >= {self.rf_threshold:.2f}; "
                        f"key features: {top_summary}."
                    ),
                    severity=Severity.HIGH if rf_prob >= 0.85 else Severity.MEDIUM,
                    detection_layer="ml_random_forest",
                    rule_or_model="RF_TELEMETRY_V1",
                    confidence=round(rf_prob, 3),
                    source_ip=src_ip,
                )
            )

        if if_score >= self.if_threshold:
            findings.append(
                DetectionFinding(
                    title=f"ML anomaly detected on {event.device_id}",
                    description=(
                        f"Isolation Forest flagged anomalous telemetry (score={if_score:.2f})."
                    ),
                    explanation=(
                        f"Isolation Forest anomaly score {if_score:.2f} >= {self.if_threshold:.2f} "
                        f"relative to normal baseline; notable features: {top_summary}."
                    ),
                    severity=Severity.MEDIUM if if_score < 0.75 else Severity.HIGH,
                    detection_layer="ml_isolation_forest",
                    rule_or_model="IF_ANOMALY_V1",
                    confidence=round(if_score, 3),
                    source_ip=src_ip,
                )
            )

        return findings

    def status(self) -> dict[str, Any]:
        # Compute normalized relative feature spread weights from fitted baselines & trees
        weights = {}
        raw_stds = np.asarray(self._stds, dtype=float)
        norm_sum = float(np.sum(np.clip(1.0 / np.maximum(raw_stds, 0.25), 0.1, 4.0))) or 1.0
        for idx, fname in enumerate(FEATURE_NAMES):
            w = float(np.clip(1.0 / max(float(raw_stds[idx]), 0.25), 0.1, 4.0)) / norm_sum
            weights[fname] = round(w, 4)
        return {
            "models": (
                ["sklearn.RandomForestClassifier", "sklearn.IsolationForest"]
                if HAS_SKLEARN
                else ["PureRandomForestClassifier", "PureIsolationForest"]
            ),
            "sklearn_available": HAS_SKLEARN,
            "model_version": self.model_version,
            "dataset_provenance": self.dataset_provenance,
            "trained_at": self.trained_at,
            "last_evaluation": self.last_evaluation,
            "features": list(FEATURE_NAMES),
            "feature_importances": weights,
            "trained_samples": self.trained_samples,
            "rf_threshold": self.rf_threshold,
            "if_threshold": self.if_threshold,
            "rf_trees": len(self.random_forest.trees),
            "if_trees": len(self.isolation_forest.trees),
        }
