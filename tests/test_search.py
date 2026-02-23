"""Tests for logforge.search."""

from __future__ import annotations

from datetime import datetime

from logforge.models import ParsedLog, Severity
from logforge.search import (
    group_by_severity,
    group_by_source,
    group_by_template,
    search_logs,
)


class TestSearchFullText:
    def test_query_match(self, parsed_logs_mixed_severity: list[ParsedLog]) -> None:
        results = search_logs(parsed_logs_mixed_severity, query="error")
        assert len(results) >= 2

    def test_query_no_match(self, parsed_logs_mixed_severity: list[ParsedLog]) -> None:
        results = search_logs(parsed_logs_mixed_severity, query="nonexistent_xyz")
        assert len(results) == 0

    def test_query_case_insensitive(self) -> None:
        logs = [ParsedLog(raw="ERROR", message="ERROR happened")]
        results = search_logs(logs, query="error")
        assert len(results) == 1


class TestSearchSeverity:
    def test_severity_exact(self, parsed_logs_mixed_severity: list[ParsedLog]) -> None:
        results = search_logs(parsed_logs_mixed_severity, severity_exact=Severity.ERROR)
        assert all(log.severity == Severity.ERROR for log in results)
        assert len(results) == 2

    def test_severity_min(self, parsed_logs_mixed_severity: list[ParsedLog]) -> None:
        results = search_logs(parsed_logs_mixed_severity, severity_min=Severity.WARNING)
        for log in results:
            assert log.severity is not None
            assert log.severity.value <= Severity.WARNING.value


class TestSearchSource:
    def test_source_filter(self) -> None:
        logs = [
            ParsedLog(raw="a", message="a", source="nginx"),
            ParsedLog(raw="b", message="b", source="postgres"),
            ParsedLog(raw="c", message="c", process="nginx-worker"),
        ]
        results = search_logs(logs, source="nginx")
        assert len(results) == 2  # matches "nginx" and "nginx-worker"


class TestSearchHostname:
    def test_hostname_filter(self) -> None:
        logs = [
            ParsedLog(raw="a", message="a", hostname="web01.corp.local"),
            ParsedLog(raw="b", message="b", hostname="db01.corp.local"),
        ]
        results = search_logs(logs, hostname="web01")
        assert len(results) == 1


class TestSearchTimeRange:
    def test_time_range(self) -> None:
        logs = [
            ParsedLog(raw="a", message="a", timestamp=datetime(2026, 2, 22, 10, 0)),
            ParsedLog(raw="b", message="b", timestamp=datetime(2026, 2, 22, 12, 0)),
            ParsedLog(raw="c", message="c", timestamp=datetime(2026, 2, 22, 14, 0)),
        ]
        results = search_logs(
            logs,
            time_start=datetime(2026, 2, 22, 11, 0),
            time_end=datetime(2026, 2, 22, 13, 0),
        )
        assert len(results) == 1


class TestSearchTemplateID:
    def test_template_filter(self) -> None:
        logs = [
            ParsedLog(raw="a", message="a", template_id=1),
            ParsedLog(raw="b", message="b", template_id=2),
            ParsedLog(raw="c", message="c", template_id=1),
        ]
        results = search_logs(logs, template_id=1)
        assert len(results) == 2


class TestSearchRegex:
    def test_regex_match(self) -> None:
        logs = [
            ParsedLog(raw="a", message="Error code: E1234"),
            ParsedLog(raw="b", message="All good"),
            ParsedLog(raw="c", message="Error code: E5678"),
        ]
        results = search_logs(logs, regex=r"E\d{4}")
        assert len(results) == 2


class TestSearchLimit:
    def test_limit(self, parsed_logs_with_timestamps: list[ParsedLog]) -> None:
        results = search_logs(parsed_logs_with_timestamps, limit=5)
        assert len(results) == 5


class TestSearchCombined:
    def test_multiple_filters(self) -> None:
        logs = [
            ParsedLog(
                raw="a", message="error db", severity=Severity.ERROR, source="postgres",
                timestamp=datetime(2026, 2, 22, 14, 0),
            ),
            ParsedLog(
                raw="b", message="error web", severity=Severity.ERROR, source="nginx",
                timestamp=datetime(2026, 2, 22, 14, 0),
            ),
            ParsedLog(
                raw="c", message="info db", severity=Severity.INFO, source="postgres",
                timestamp=datetime(2026, 2, 22, 14, 0),
            ),
        ]
        results = search_logs(logs, query="error", source="postgres")
        assert len(results) == 1
        assert results[0].raw == "a"


class TestGroupByTemplate:
    def test_grouping(self) -> None:
        logs = [
            ParsedLog(raw="a", message="a", template_id=1),
            ParsedLog(raw="b", message="b", template_id=2),
            ParsedLog(raw="c", message="c", template_id=1),
            ParsedLog(raw="d", message="d", template_id=None),
        ]
        groups = group_by_template(logs)
        assert len(groups[1]) == 2
        assert len(groups[None]) == 1


class TestGroupBySeverity:
    def test_grouping(self, parsed_logs_mixed_severity: list[ParsedLog]) -> None:
        groups = group_by_severity(parsed_logs_mixed_severity)
        assert "ERROR" in groups
        assert len(groups["ERROR"]) == 2
        assert "UNKNOWN" in groups


class TestGroupBySource:
    def test_grouping(self) -> None:
        logs = [
            ParsedLog(raw="a", message="a", source="nginx"),
            ParsedLog(raw="b", message="b", source="nginx"),
            ParsedLog(raw="c", message="c", process="postgres"),
        ]
        groups = group_by_source(logs)
        assert len(groups["nginx"]) == 2
