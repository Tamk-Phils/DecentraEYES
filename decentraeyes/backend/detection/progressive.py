"""Progressive baseline learning & false-positive suppression for low-noise IDPS."""

from __future__ import annotations

import ipaddress
import time
from collections import defaultdict, deque
from typing import Any

import numpy as np

from decentraeyes.backend.detection.ml import extract_features
from decentraeyes.backend.detection.rules import DetectionFinding
from decentraeyes.common.schemas import TelemetryEvent


class ProgressiveLearner:
    """Tracks per-device traffic baselines, analyst feedback, and consensus gating.

    Goals:
      1. Warm-up Learning: observe early samples for unseen devices/networks before triggering
         uncorroborated soft statistical/ML anomalies.
      2. Consensus & Cooldown: suppress isolated single-point jitter unless confirmed across
         multiple signals or consecutive windows; deduplicate alert floods per cooldown window.
      3. Feedback Adaptation: when an analyst marks an alert as a false positive, permanently
         adapt the device/signature allowlist and add benign training samples for ML retraining.
    """

    def __init__(self, warmup_events: int = 4, cooldown_seconds: float = 45.0) -> None:
        self.warmup_events = warmup_events
        self.cooldown_seconds = cooldown_seconds
        self._device_counts: dict[str, int] = defaultdict(int)
        self._last_alert_ts: dict[tuple[str, str, str], float] = {}
        self._soft_streak: dict[str, deque[float]] = defaultdict(lambda: deque(maxlen=4))

        # Allowlists populated by defaults + analyst false-positive feedback
        self.trusted_ips: set[str] = {"127.0.0.1", "::1"}
        self.suppressed_signatures: set[tuple[str, str, str]] = set()
        self.feedback_vectors: list[tuple[np.ndarray, int]] = []
        self.stats_suppressed_count: int = 0
        self.feedback_fp_count: int = 0
        self.feedback_tp_count: int = 0

    @staticmethod
    def is_loopback_or_private_safe(ip: str | None) -> bool:
        if not ip:
            return False
        try:
            addr = ipaddress.ip_address(ip)
            return addr.is_loopback
        except ValueError:
            return False

    def load_trusted_baselines(self, rows: list[dict[str, str]]) -> None:
        """Load persisted TrustedBaselineRow entries on startup."""
        for r in rows:
            scope = r.get("scope", "")
            dev = r.get("device_id", "*")
            pat = r.get("pattern_key", "")
            if scope == "ip" and pat:
                self.trusted_ips.add(pat)
            elif scope == "rule_signature" and pat:
                self.suppressed_signatures.add((dev, pat, "*"))

    def record_observation(self, event: TelemetryEvent) -> int:
        self._device_counts[event.device_id] += 1
        return self._device_counts[event.device_id]

    def is_suppressed(self, device_id: str, finding: DetectionFinding) -> bool:
        src = finding.source_ip or "*"
        if src in self.trusted_ips:
            return True
        if (device_id, finding.rule_or_model, src) in self.suppressed_signatures:
            return True
        if (device_id, finding.rule_or_model, "*") in self.suppressed_signatures:
            return True
        if ("*", finding.rule_or_model, src) in self.suppressed_signatures:
            return True
        return False

    def filter_findings(
        self,
        event: TelemetryEvent,
        findings: list[DetectionFinding],
        use_progressive_gate: bool = True,
    ) -> list[DetectionFinding]:
        """Apply warm-up learning, multi-signal consensus, allowlist, and cooldown deduplication."""
        obs_count = self.record_observation(event)
        if not findings:
            self._soft_streak[event.device_id].append(0.0)
            return []

        rule_findings = [f for f in findings if f.detection_layer == "rule"]
        stat_findings = [f for f in findings if f.detection_layer == "statistical"]
        ml_findings = [f for f in findings if f.detection_layer.startswith("ml_")]

        # Direct intrusion rules pass immediately unless explicitly trusted/suppressed
        accepted: list[DetectionFinding] = []
        for f in rule_findings:
            if self.is_suppressed(event.device_id, f):
                self.stats_suppressed_count += 1
                continue
            accepted.append(f)

        soft_candidates = stat_findings + ml_findings
        if not use_progressive_gate:
            for f in soft_candidates:
                if self.is_suppressed(event.device_id, f):
                    self.stats_suppressed_count += 1
                else:
                    accepted.append(f)
            return accepted

        has_rule = len(rule_findings) > 0
        has_stat = len(stat_findings) > 0
        has_ml = len(ml_findings) > 0
        max_ml_conf = max((f.confidence for f in ml_findings), default=0.0)

        streak_buf = self._soft_streak[event.device_id]
        streak_buf.append(1.0 if soft_candidates else 0.0)
        consecutive_soft = len(streak_buf) >= 2 and streak_buf[-1] == 1.0 and streak_buf[-2] == 1.0

        # Accept soft anomalies if:
        #   - Corroborated by a deterministic rule OR (stat + ML consensus)
        #   - OR consecutive soft anomalies after baseline warm-up
        #   - OR extreme ML confidence (>= 0.90) after warm-up
        warmed_up = obs_count >= self.warmup_events
        allow_soft = (
            has_rule
            or (has_stat and has_ml)
            or (warmed_up and consecutive_soft)
            or (warmed_up and max_ml_conf >= 0.90)
        )

        now = time.monotonic()
        for f in soft_candidates:
            if self.is_suppressed(event.device_id, f):
                self.stats_suppressed_count += 1
                continue
            if not allow_soft:
                self.stats_suppressed_count += 1
                continue
            ckey = (event.device_id, f.rule_or_model, f.source_ip or "*")
            prev = self._last_alert_ts.get(ckey)
            if prev is not None and (now - prev) < self.cooldown_seconds and not has_rule:
                self.stats_suppressed_count += 1
                continue
            self._last_alert_ts[ckey] = now
            accepted.append(f)

        return accepted

    def register_feedback(
        self,
        event: TelemetryEvent,
        rule_or_model: str,
        label: str,
        source_ip: str | None = None,
        failed_login_count: int = 0,
    ) -> dict[str, Any]:
        """Record analyst false-positive / true-positive feedback for progressive learning."""
        vec = extract_features(event, failed_login_count=failed_login_count)
        is_attack = label == "confirmed_intrusion"
        self.feedback_vectors.append((vec, 1 if is_attack else 0))

        if is_attack:
            self.feedback_tp_count += 1
            return {"learned": "confirmed_intrusion", "suppressed": False}

        self.feedback_fp_count += 1
        src = source_ip or event.source_ip or "*"
        self.suppressed_signatures.add((event.device_id, rule_or_model, src))
        return {
            "learned": "false_positive",
            "suppressed": True,
            "pattern": f"{event.device_id}:{rule_or_model}:{src}",
        }

    def status(self) -> dict[str, Any]:
        return {
            "devices_tracked": len(self._device_counts),
            "warmup_events": self.warmup_events,
            "cooldown_seconds": self.cooldown_seconds,
            "trusted_ips_count": len(self.trusted_ips),
            "suppressed_signatures_count": len(self.suppressed_signatures),
            "suppressed_noise_events": self.stats_suppressed_count,
            "feedback_false_positives": self.feedback_fp_count,
            "feedback_confirmed_intrusions": self.feedback_tp_count,
            "feedback_samples_collected": len(self.feedback_vectors),
            "device_baselines": [
                {
                    "device_id": dev,
                    "observations": cnt,
                    "warmup_target": self.warmup_events,
                    "warmed_up": cnt >= self.warmup_events,
                }
                for dev, cnt in sorted(self._device_counts.items())
            ],
        }
