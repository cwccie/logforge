"""Tests for logforge.models."""

from __future__ import annotations

from datetime import datetime

from logforge.models import Anomaly, LogFormat, LogStats, LogTemplate, ParsedLog, Severity


class TestSeverity:
    def test_from_string_standard(self) -> None:
        assert Severity.from_string("error") == Severity.ERROR
        assert Severity.from_string("ERROR") == Severity.ERROR
        assert Severity.from_string("warn") == Severity.WARNING
        assert Severity.from_string("info") == Severity.INFO

    def test_from_string_aliases(self) -> None:
        assert Severity.from_string("emerg") == Severity.EMERGENCY
        assert Severity.from_string("crit") == Severity.CRITICAL
        assert Severity.from_string("err") == Severity.ERROR
        assert Severity.from_string("informational") == Severity.INFO

    def test_from_string_unknown_raises(self) -> None:
        import pytest
        with pytest.raises(ValueError, match="Unknown severity"):
            Severity.from_string("bogus")

    def test_severity_values(self) -> None:
        assert Severity.EMERGENCY.value == 0
        assert Severity.DEBUG.value == 7


class TestParsedLog:
    def test_to_dict_minimal(self) -> None:
        log = ParsedLog(raw="test line", message="test")
        d = log.to_dict()
        assert d["raw"] == "test line"
        assert d["message"] == "test"
        assert d["timestamp"] is None
        assert d["severity"] is None

    def test_to_dict_full(self) -> None:
        log = ParsedLog(
            raw="raw",
            timestamp=datetime(2026, 2, 22, 14, 5, 1),
            severity=Severity.ERROR,
            source="myapp",
            hostname="host01",
            process="java",
            pid=1234,
            message="something broke",
            format_type=LogFormat.JSON,
            structured_data={"key": "val"},
            template_id=42,
            entities={"ipv4_addresses": ["10.0.0.1"]},
        )
        d = log.to_dict()
        assert d["severity"] == "ERROR"
        assert d["format_type"] == "json"
        assert d["template_id"] == 42
        assert d["entities"]["ipv4_addresses"] == ["10.0.0.1"]


class TestLogTemplate:
    def test_to_dict(self) -> None:
        t = LogTemplate(
            template_id=1,
            pattern="GET <*> <*>",
            token_count=3,
            occurrences=50,
            first_seen=datetime(2026, 1, 1),
        )
        d = t.to_dict()
        assert d["template_id"] == 1
        assert d["occurrences"] == 50
        assert d["sample_count"] == 0


class TestAnomaly:
    def test_to_dict(self) -> None:
        a = Anomaly(
            anomaly_type="new_template",
            description="New template found",
            severity="info",
            score=0.5,
        )
        d = a.to_dict()
        assert d["anomaly_type"] == "new_template"
        assert d["score"] == 0.5


class TestLogStats:
    def test_to_dict_empty(self) -> None:
        s = LogStats()
        d = s.to_dict()
        assert d["total_count"] == 0
        assert d["error_rate"] == 0.0
