"""Layer 2: Rolling statistical baseline anomaly detector (EWMA + Z-score)."""

from __future__ import annotations

from collections import defaultdict, deque
from dataclasses import dataclass

import numpy as np

from decentraeyes.backend.detection.rules import DetectionFinding
from decentraeyes.common.schemas import Severity, TelemetryEvent


@dataclass(slots=True)
class MetricBaseline:
    count: int
    mean: float
    std: float


class StatisticalDetector:
    """Compares incoming numerical metrics against rolling device/source baselines."""

    def __init__(
        self,
        window_size: int = 50,
        min_samples: int = 6,
        z_threshold: float = 3.0,
    ) -> None:
        self.window_size = window_size
        self.min_samples = min_samples
        self.z_threshold = z_threshold
        self._series: dict[tuple[str, str], deque[float]] = defaultdict(
            lambda: deque(maxlen=self.window_size)
        )

    def _extract_metrics(self, event: TelemetryEvent) -> dict[str, tuple[float, float]]:
        """Return metric_name -> (observed_value, minimum_meaningful_value)."""
        p = event.payload
        metrics: dict[str, tuple[float, float]] = {}
        if event.event_type == "host_metrics":
            if "cpu_percent" in p:
                metrics["cpu_percent"] = (float(p["cpu_percent"]), 75.0)
            if "memory_percent" in p:
                metrics["memory_percent"] = (float(p["memory_percent"]), 80.0)
        elif event.event_type == "net_flow_summary":
            if "bytes_total" in p:
                metrics["bytes_total"] = (float(p["bytes_total"]), 50_000.0)
            if "packet_count" in p:
                metrics["packet_count"] = (float(p["packet_count"]), 200.0)
        elif event.event_type.startswith("wifi_"):
            if "deauth_count" in p:
                metrics["deauth_count"] = (float(p["deauth_count"]), 10.0)
        return metrics

    def get_baseline(self, device_id: str, metric: str) -> MetricBaseline | None:
        buf = self._series.get((device_id, metric))
        if not buf:
            return None
        arr = np.asarray(buf, dtype=np.float64)
        return MetricBaseline(count=len(arr), mean=float(arr.mean()), std=float(arr.std()))

    def evaluate(self, event: TelemetryEvent) -> list[DetectionFinding]:
        findings: list[DetectionFinding] = []
        metrics = self._extract_metrics(event)
        src_ip = event.source_ip or event.payload.get("source_ip")

        for metric_name, (value, min_abs) in metrics.items():
            buf = self._series[(event.device_id, metric_name)]
            if len(buf) >= self.min_samples:
                arr = np.asarray(buf, dtype=np.float64)
                mean = float(arr.mean())
                std = max(float(arr.std()), 1.0)
                z_score = (value - mean) / std
                if z_score >= self.z_threshold and value >= min_abs:
                    severity = Severity.HIGH if z_score >= 5.0 else Severity.MEDIUM
                    findings.append(
                        DetectionFinding(
                            title=f"Statistical spike in {metric_name} on {event.device_id}",
                            description=(
                                f"Observed {metric_name}={value:.1f} significantly above baseline "
                                f"mean={mean:.1f}."
                            ),
                            explanation=(
                                f"Statistical Z-score check triggered: {metric_name}={value:.2f} vs "
                                f"rolling baseline mean={mean:.2f}, std={std:.2f} "
                                f"(z={z_score:.2f} >= {self.z_threshold:.1f})."
                            ),
                            severity=severity,
                            detection_layer="statistical",
                            rule_or_model=f"STAT_ZSCORE_{metric_name.upper()}",
                            confidence=min(0.99, round(0.6 + 0.05 * z_score, 3)),
                            source_ip=src_ip,
                        )
                    )
            buf.append(value)

        return findings
