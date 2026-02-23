"""Tests for logforge.anomaly."""

from __future__ import annotations

from datetime import datetime, timedelta

from logforge.anomaly import AnomalyDetector
from logforge.models import LogTemplate, ParsedLog


class TestNewTemplateDetection:
    def test_detects_new_template(self) -> None:
        detector = AnomalyDetector()
        logs = [
            ParsedLog(raw="test", message="test", template_id=1),
            ParsedLog(raw="test2", message="test2", template_id=2),
        ]
        anomalies = detector.analyze(logs)
        new_template_anomalies = [a for a in anomalies if a.anomaly_type == "new_template"]
        assert len(new_template_anomalies) == 2

    def test_known_template_not_flagged(self) -> None:
        detector = AnomalyDetector()
        logs1 = [ParsedLog(raw="t", message="t", template_id=1)]
        detector.analyze(logs1)
        logs2 = [ParsedLog(raw="t", message="t", template_id=1)]
        anomalies = detector.analyze(logs2)
        new_template_anomalies = [a for a in anomalies if a.anomaly_type == "new_template"]
        assert len(new_template_anomalies) == 0


class TestSpikeDetection:
    def test_detects_spike(self) -> None:
        detector = AnomalyDetector(spike_threshold=2.0)
        # Create logs where template 1 has a massive spike
        logs = []
        for _ in range(50):
            logs.append(ParsedLog(raw="spike", message="spike", template_id=1))
        for i in range(2, 12):
            logs.append(ParsedLog(raw=f"t{i}", message=f"t{i}", template_id=i))
        anomalies = detector.analyze(logs)
        spike_anomalies = [a for a in anomalies if a.anomaly_type == "frequency_spike"]
        assert len(spike_anomalies) >= 1


class TestRareTemplateDetection:
    def test_detects_rare(self) -> None:
        detector = AnomalyDetector(rare_threshold=2)
        templates = [
            LogTemplate(template_id=1, pattern="common <*>", token_count=2, occurrences=100),
            LogTemplate(template_id=2, pattern="rare event", token_count=2, occurrences=1),
        ]
        logs = [ParsedLog(raw="t", message="t", template_id=1)]
        anomalies = detector.analyze(logs, templates=templates)
        rare = [a for a in anomalies if a.anomaly_type == "rare_template"]
        assert len(rare) == 1
        assert rare[0].template_id == 2


class TestVolumeAnomaly:
    def test_detects_volume_spike(self) -> None:
        detector = AnomalyDetector(window_seconds=60, volume_z_threshold=2.0)
        base = datetime(2026, 2, 22, 14, 0, 0)
        logs = []
        # Normal volume: 1 per minute for 10 minutes
        for i in range(10):
            logs.append(
                ParsedLog(
                    raw=f"n{i}",
                    message=f"n{i}",
                    template_id=1,
                    timestamp=base + timedelta(minutes=i),
                )
            )
        # Spike: 50 logs in one minute
        for i in range(50):
            logs.append(
                ParsedLog(
                    raw=f"s{i}",
                    message=f"s{i}",
                    template_id=1,
                    timestamp=base + timedelta(minutes=11, seconds=i),
                )
            )
        anomalies = detector.analyze(logs)
        volume_anomalies = [a for a in anomalies if a.anomaly_type.startswith("volume_")]
        assert len(volume_anomalies) >= 1


class TestGapAnomaly:
    def test_detects_time_gap(self) -> None:
        detector = AnomalyDetector(gap_multiplier=3.0)
        base = datetime(2026, 2, 22, 14, 0, 0)
        logs = []
        # Regular 1-second intervals
        for i in range(20):
            logs.append(
                ParsedLog(
                    raw=f"l{i}",
                    message=f"l{i}",
                    template_id=1,
                    timestamp=base + timedelta(seconds=i),
                )
            )
        # Big gap
        logs.append(
            ParsedLog(
                raw="gap",
                message="gap",
                template_id=1,
                timestamp=base + timedelta(seconds=120),
            )
        )
        anomalies = detector.analyze(logs)
        gap_anomalies = [a for a in anomalies if a.anomaly_type == "time_gap"]
        assert len(gap_anomalies) >= 1


class TestEmptyInput:
    def test_no_logs(self) -> None:
        detector = AnomalyDetector()
        anomalies = detector.analyze([])
        assert len(anomalies) == 0
