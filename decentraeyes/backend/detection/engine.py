"""Unified 3-layer detection engine supporting hybrid, rules_only, and ml_only modes."""

from __future__ import annotations

from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone

from decentraeyes.backend.detection.correlator import IncidentCorrelator
from decentraeyes.backend.detection.ml import MLDetectionEngine
from decentraeyes.backend.detection.progressive import ProgressiveLearner
from decentraeyes.backend.detection.rules import DetectionFinding, RuleDetector
from decentraeyes.backend.detection.statistics import StatisticalDetector
from decentraeyes.common.schemas import TelemetryEvent


class HybridDetectionEngine:
    """Orchestrates Rule, Statistical, ML, and Progressive Low-FP Learning layers."""

    def __init__(self, mode: str = "hybrid") -> None:
        if mode not in {"hybrid", "rules_only", "ml_only"}:
            raise ValueError(f"Unsupported detection mode: {mode}")
        self.mode = mode
        self.rules = RuleDetector()
        self.stats = StatisticalDetector()
        self.ml = MLDetectionEngine()
        self.progressive = ProgressiveLearner()
        self.correlator = IncidentCorrelator()
        self._login_windows: dict[str, deque[datetime]] = defaultdict(deque)

    def _track_failed_logins(self, event: TelemetryEvent) -> int:
        if event.event_type != "auth_login_failed":
            return 0
        ts = event.timestamp
        if ts.tzinfo is None:
            ts = ts.replace(tzinfo=timezone.utc)
        key = f"{event.device_id}:{event.source_ip or 'local'}"
        q = self._login_windows[key]
        q.append(ts)
        cutoff = ts - timedelta(seconds=60)
        while q and q[0] < cutoff:
            q.popleft()
        return len(q)

    def apply_feedback(
        self,
        event: TelemetryEvent,
        rule_or_model: str,
        label: str,
        source_ip: str | None = None,
    ) -> dict[str, object]:
        """Feed analyst decision back into progressive learner and incremental ML model."""
        res = self.progressive.register_feedback(
            event=event,
            rule_or_model=rule_or_model,
            label=label,
            source_ip=source_ip,
        )
        retrain_info = self.ml.retrain_with_feedback(self.progressive.feedback_vectors)
        return {**res, "ml_update": retrain_info}

    def evaluate(
        self,
        event: TelemetryEvent,
        approved_aps: list[dict[str, str]] | None = None,
        mode_override: str | None = None,
    ) -> list[DetectionFinding]:
        mode = mode_override or self.mode
        findings: list[DetectionFinding] = []
        failed_1m = self._track_failed_logins(event)

        if mode in {"hybrid", "rules_only"}:
            findings.extend(self.rules.evaluate(event, approved_aps=approved_aps))

        if mode == "hybrid":
            findings.extend(self.stats.evaluate(event))

        if mode in {"hybrid", "ml_only"}:
            findings.extend(self.ml.evaluate(event, failed_login_count=failed_1m))

        return self.progressive.filter_findings(
            event=event,
            findings=findings,
            use_progressive_gate=(mode == "hybrid"),
        )
