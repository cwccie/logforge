"""Anomaly detection for log streams.

Detects anomalies through:
- New template appearance (never-before-seen log patterns)
- Template frequency spikes (sudden increase in a template's occurrence rate)
- Rare template detection (templates below a frequency threshold)
- Volume anomalies (log volume deviating from baseline)
- Time gap anomalies (unusually long gaps between log entries)
"""

from __future__ import annotations

import math
from collections import Counter, defaultdict
from datetime import datetime, timedelta

from logforge.models import Anomaly, LogTemplate, ParsedLog


class AnomalyDetector:
    """Frequency-based anomaly detector for parsed log streams.

    Tracks template frequencies over time windows and flags deviations
    from established baselines.
    """

    def __init__(
        self,
        window_seconds: int = 300,
        spike_threshold: float = 3.0,
        rare_threshold: int = 2,
        volume_z_threshold: float = 2.5,
        gap_multiplier: float = 5.0,
    ) -> None:
        """Initialize the anomaly detector.

        Args:
            window_seconds: Time window for frequency analysis.
            spike_threshold: Multiple of baseline rate to trigger spike alert.
            rare_threshold: Templates with <= this many occurrences are "rare".
            volume_z_threshold: Z-score threshold for volume anomalies.
            gap_multiplier: Multiple of average gap to flag as anomalous.
        """
        self._window_seconds = window_seconds
        self._spike_threshold = spike_threshold
        self._rare_threshold = rare_threshold
        self._volume_z_threshold = volume_z_threshold
        self._gap_multiplier = gap_multiplier

        # Running state
        self._template_total_counts: Counter[int] = Counter()
        self._template_window_counts: dict[int, list[datetime]] = defaultdict(list)
        self._known_template_ids: set[int] = set()
        self._timestamps: list[datetime] = []
        self._window_volumes: list[int] = []

    def analyze(
        self,
        logs: list[ParsedLog],
        templates: list[LogTemplate] | None = None,
    ) -> list[Anomaly]:
        """Analyze a batch of parsed logs for anomalies.

        Args:
            logs: Parsed log entries to analyze.
            templates: Optional template list from the miner for context.

        Returns:
            A list of detected Anomaly objects.
        """
        anomalies: list[Anomaly] = []

        if not logs:
            return anomalies

        # Index templates by ID for lookup
        template_map: dict[int, LogTemplate] = {}
        if templates:
            template_map = {t.template_id: t for t in templates}

        # Collect timestamps
        for log in logs:
            if log.timestamp:
                self._timestamps.append(log.timestamp)

        # Sort timestamps for time-series analysis
        self._timestamps.sort()

        # --- Per-log analysis ---
        batch_template_counts: Counter[int] = Counter()
        for log in logs:
            tid = log.template_id
            if tid is None:
                continue

            batch_template_counts[tid] += 1
            self._template_total_counts[tid] += 1

            if log.timestamp:
                self._template_window_counts[tid].append(log.timestamp)

            # New template detection
            if tid not in self._known_template_ids:
                self._known_template_ids.add(tid)
                tmpl = template_map.get(tid)
                pattern = tmpl.pattern if tmpl else f"template-{tid}"
                anomalies.append(
                    Anomaly(
                        anomaly_type="new_template",
                        description=f"New log template discovered: {pattern}",
                        severity="info",
                        timestamp=log.timestamp,
                        template_id=tid,
                        score=0.5,
                        context={"pattern": pattern},
                    )
                )

        # --- Spike detection ---
        anomalies.extend(self._detect_spikes(batch_template_counts, template_map))

        # --- Rare template detection ---
        if templates:
            anomalies.extend(self._detect_rare_templates(templates))

        # --- Volume anomaly detection ---
        anomalies.extend(self._detect_volume_anomalies(logs))

        # --- Time gap anomalies ---
        anomalies.extend(self._detect_gap_anomalies())

        return anomalies

    def _detect_spikes(
        self,
        batch_counts: Counter[int],
        template_map: dict[int, LogTemplate],
    ) -> list[Anomaly]:
        """Detect templates with abnormally high occurrence rates in this batch."""
        anomalies: list[Anomaly] = []

        if not batch_counts:
            return anomalies

        total_in_batch = sum(batch_counts.values())
        if total_in_batch < 10:
            return anomalies

        avg_per_template = total_in_batch / max(len(batch_counts), 1)

        for tid, count in batch_counts.items():
            if avg_per_template > 0 and count > avg_per_template * self._spike_threshold:
                tmpl = template_map.get(tid)
                pattern = tmpl.pattern if tmpl else f"template-{tid}"
                anomalies.append(
                    Anomaly(
                        anomaly_type="frequency_spike",
                        description=(
                            f"Template spike: {count} occurrences "
                            f"(avg {avg_per_template:.1f}): {pattern}"
                        ),
                        severity="warning",
                        template_id=tid,
                        score=min(count / max(avg_per_template, 1), 10.0),
                        context={
                            "count": count,
                            "average": round(avg_per_template, 2),
                            "pattern": pattern,
                        },
                    )
                )

        return anomalies

    def _detect_rare_templates(
        self,
        templates: list[LogTemplate],
    ) -> list[Anomaly]:
        """Identify templates that have occurred very few times (possibly one-shot errors)."""
        anomalies: list[Anomaly] = []

        for tmpl in templates:
            if 0 < tmpl.occurrences <= self._rare_threshold:
                anomalies.append(
                    Anomaly(
                        anomaly_type="rare_template",
                        description=(
                            f"Rare template (seen {tmpl.occurrences}x): {tmpl.pattern}"
                        ),
                        severity="info",
                        template_id=tmpl.template_id,
                        score=1.0 / max(tmpl.occurrences, 1),
                        context={
                            "occurrences": tmpl.occurrences,
                            "pattern": tmpl.pattern,
                        },
                    )
                )

        return anomalies

    def _detect_volume_anomalies(
        self,
        logs: list[ParsedLog],
    ) -> list[Anomaly]:
        """Detect overall log volume anomalies using simple z-score."""
        anomalies: list[Anomaly] = []

        # Bucket logs into time windows
        timed = [log for log in logs if log.timestamp is not None]
        if len(timed) < 2:
            return anomalies

        timed.sort(key=lambda x: x.timestamp)  # type: ignore[arg-type]
        window_td = timedelta(seconds=self._window_seconds)

        window_counts: list[int] = []
        current_start = timed[0].timestamp
        current_count = 0

        for log in timed:
            ts = log.timestamp
            while ts >= current_start + window_td:  # type: ignore[operator]
                window_counts.append(current_count)
                current_start = current_start + window_td  # type: ignore[operator]
                current_count = 0
            current_count += 1
        window_counts.append(current_count)

        if len(window_counts) < 3:
            return anomalies

        self._window_volumes.extend(window_counts)

        mean = sum(self._window_volumes) / len(self._window_volumes)
        variance = sum((x - mean) ** 2 for x in self._window_volumes) / len(self._window_volumes)
        std = math.sqrt(variance) if variance > 0 else 0

        if std == 0:
            return anomalies

        for i, count in enumerate(window_counts):
            z = (count - mean) / std
            if abs(z) >= self._volume_z_threshold:
                direction = "spike" if z > 0 else "drop"
                anomalies.append(
                    Anomaly(
                        anomaly_type=f"volume_{direction}",
                        description=(
                            f"Log volume {direction}: {count} events in window "
                            f"(mean={mean:.1f}, z={z:.2f})"
                        ),
                        severity="warning" if abs(z) < 4 else "error",
                        score=abs(z),
                        context={
                            "window_count": count,
                            "mean": round(mean, 2),
                            "std": round(std, 2),
                            "z_score": round(z, 2),
                            "window_index": i,
                        },
                    )
                )

        return anomalies

    def _detect_gap_anomalies(self) -> list[Anomaly]:
        """Detect unusually long gaps between consecutive log entries."""
        anomalies: list[Anomaly] = []

        if len(self._timestamps) < 10:
            return anomalies

        gaps: list[float] = []
        for i in range(1, len(self._timestamps)):
            gap = (self._timestamps[i] - self._timestamps[i - 1]).total_seconds()
            gaps.append(gap)

        if not gaps:
            return anomalies

        avg_gap = sum(gaps) / len(gaps)
        if avg_gap <= 0:
            return anomalies

        for i, gap in enumerate(gaps):
            if gap > avg_gap * self._gap_multiplier and gap > 1.0:
                anomalies.append(
                    Anomaly(
                        anomaly_type="time_gap",
                        description=(
                            f"Unusual time gap: {gap:.1f}s between entries "
                            f"(avg={avg_gap:.1f}s)"
                        ),
                        severity="warning",
                        timestamp=self._timestamps[i + 1],
                        score=gap / max(avg_gap, 0.001),
                        context={
                            "gap_seconds": round(gap, 2),
                            "avg_gap_seconds": round(avg_gap, 2),
                        },
                    )
                )

        return anomalies
