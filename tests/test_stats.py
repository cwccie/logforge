"""Tests for logforge.stats."""

from __future__ import annotations

from datetime import datetime

from logforge.models import ParsedLog, Severity
from logforge.stats import (
    compute_stats,
    error_rate_by_window,
    severity_breakdown,
    source_distribution,
    top_templates,
)


class TestComputeStats:
    def test_basic_stats(self, parsed_logs_with_timestamps: list[ParsedLog]) -> None:
        stats = compute_stats(parsed_logs_with_timestamps)
        assert stats.total_count == 100
        assert stats.unique_sources == 3  # service-0, service-1, service-2
        assert stats.unique_templates == 10  # template_id 0-9
        assert stats.error_rate > 0
        assert stats.time_span_seconds > 0

    def test_empty_input(self) -> None:
        stats = compute_stats([])
        assert stats.total_count == 0
        assert stats.error_rate == 0.0

    def test_severity_counts(self, parsed_logs_with_timestamps: list[ParsedLog]) -> None:
        stats = compute_stats(parsed_logs_with_timestamps)
        assert "ERROR" in stats.severity_counts
        assert "INFO" in stats.severity_counts
        assert stats.severity_counts["ERROR"] + stats.severity_counts["INFO"] == 100

    def test_hourly_volumes(self, parsed_logs_with_timestamps: list[ParsedLog]) -> None:
        stats = compute_stats(parsed_logs_with_timestamps)
        assert len(stats.hourly_volumes) > 0

    def test_to_dict(self, parsed_logs_with_timestamps: list[ParsedLog]) -> None:
        stats = compute_stats(parsed_logs_with_timestamps)
        d = stats.to_dict()
        assert isinstance(d["total_count"], int)
        assert isinstance(d["error_rate"], float)


class TestTopTemplates:
    def test_top_n(self, parsed_logs_with_timestamps: list[ParsedLog]) -> None:
        result = top_templates(parsed_logs_with_timestamps, n=5)
        assert len(result) == 5
        # Results should be sorted by count descending
        counts = [count for _, count in result]
        assert counts == sorted(counts, reverse=True)

    def test_empty(self) -> None:
        result = top_templates([], n=10)
        assert len(result) == 0


class TestSeverityBreakdown:
    def test_breakdown(self, parsed_logs_mixed_severity: list[ParsedLog]) -> None:
        result = severity_breakdown(parsed_logs_mixed_severity)
        assert result["ERROR"] == 2
        assert result["INFO"] == 3
        assert result["CRITICAL"] == 1
        assert "UNKNOWN" in result


class TestSourceDistribution:
    def test_distribution(self) -> None:
        logs = [
            ParsedLog(raw="a", message="a", source="nginx"),
            ParsedLog(raw="b", message="b", source="nginx"),
            ParsedLog(raw="c", message="c", source="postgres"),
        ]
        result = source_distribution(logs)
        assert result["nginx"] == 2
        assert result["postgres"] == 1

    def test_fallback_to_process(self) -> None:
        logs = [
            ParsedLog(raw="a", message="a", process="java"),
        ]
        result = source_distribution(logs)
        assert "java" in result


class TestErrorRateByWindow:
    def test_basic(self) -> None:
        base = datetime(2026, 2, 22, 14, 0, 0)
        logs = [
            ParsedLog(raw="e", message="e", severity=Severity.ERROR, timestamp=base),
            ParsedLog(raw="i", message="i", severity=Severity.INFO, timestamp=base),
            ParsedLog(raw="i2", message="i2", severity=Severity.INFO, timestamp=base),
        ]
        result = error_rate_by_window(logs, window_minutes=60)
        assert len(result) > 0
        # 1 error out of 3 = ~0.3333
        for rate in result.values():
            assert 0.0 <= rate <= 1.0
