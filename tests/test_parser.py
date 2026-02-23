"""Tests for logforge.parser."""

from __future__ import annotations

import io

from logforge.models import LogFormat, Severity
from logforge.parser import detect_format, parse_file, parse_line


class TestDetectFormat:
    def test_detect_json(self) -> None:
        assert detect_format('{"key": "value"}') == LogFormat.JSON

    def test_detect_cef(self) -> None:
        assert detect_format("CEF:0|Vendor|Product|1.0|100|Name|5|ext") == LogFormat.CEF

    def test_detect_leef(self) -> None:
        assert detect_format("LEEF:1.0|Vendor|Product|1.0|Event|attrs") == LogFormat.LEEF

    def test_detect_windows_xml(self) -> None:
        assert detect_format("<Event>...</Event>") == LogFormat.WINDOWS_EVENT_XML

    def test_detect_rfc3164(self) -> None:
        line = "<134>Feb 22 14:05:01 host01 app[123]: message"
        assert detect_format(line) == LogFormat.SYSLOG_RFC3164

    def test_detect_rfc5424(self) -> None:
        line = "<165>1 2026-02-22T14:05:01Z host app 123 ID47 - message"
        assert detect_format(line) == LogFormat.SYSLOG_RFC5424

    def test_detect_plain_text(self) -> None:
        assert detect_format("Just a plain log line") == LogFormat.PLAIN_TEXT

    def test_detect_empty(self) -> None:
        assert detect_format("") == LogFormat.PLAIN_TEXT


class TestParseRFC3164:
    def test_basic_parse(self, sample_syslog_rfc3164_lines: list[str]) -> None:
        log = parse_line(sample_syslog_rfc3164_lines[0])
        assert log.format_type == LogFormat.SYSLOG_RFC3164
        assert log.hostname == "webserver01"
        assert log.process == "nginx"
        assert log.pid == 12345
        assert "GET" in log.message

    def test_severity_from_pri(self, sample_syslog_rfc3164_lines: list[str]) -> None:
        log = parse_line(sample_syslog_rfc3164_lines[0])
        assert log.severity == Severity.INFO  # PRI 134 -> severity 6

    def test_error_severity(self, sample_syslog_rfc3164_lines: list[str]) -> None:
        log = parse_line(sample_syslog_rfc3164_lines[1])
        assert log.severity == Severity.ERROR  # PRI 131 -> severity 3


class TestParseRFC5424:
    def test_basic_parse(self, sample_syslog_rfc5424_line: str) -> None:
        log = parse_line(sample_syslog_rfc5424_line)
        assert log.format_type == LogFormat.SYSLOG_RFC5424
        assert log.hostname == "webserver01"
        assert log.process == "myapp"
        assert log.pid == 1234
        assert "Connection timeout" in log.message

    def test_structured_data(self, sample_syslog_rfc5424_line: str) -> None:
        log = parse_line(sample_syslog_rfc5424_line)
        assert "iut" in log.structured_data
        assert log.structured_data["iut"] == "3"

    def test_timestamp_parsed(self, sample_syslog_rfc5424_line: str) -> None:
        log = parse_line(sample_syslog_rfc5424_line)
        assert log.timestamp is not None
        assert log.timestamp.year == 2026


class TestParseJSON:
    def test_basic_parse(self, sample_json_log_line: str) -> None:
        log = parse_line(sample_json_log_line)
        assert log.format_type == LogFormat.JSON
        assert log.severity == Severity.ERROR
        assert "Connection refused" in log.message
        assert log.hostname == "db01"

    def test_structured_fields(self, sample_json_log_line: str) -> None:
        log = parse_line(sample_json_log_line)
        assert "request_id" in log.structured_data
        assert log.structured_data["request_id"] == "abc-123"

    def test_timestamp_parsed(self, sample_json_log_line: str) -> None:
        log = parse_line(sample_json_log_line)
        assert log.timestamp is not None


class TestParseCEF:
    def test_basic_parse(self, sample_cef_line: str) -> None:
        log = parse_line(sample_cef_line)
        assert log.format_type == LogFormat.CEF
        assert "SecurityVendor" in log.source
        assert "Intrusion Detected" in log.message

    def test_severity_mapping(self, sample_cef_line: str) -> None:
        log = parse_line(sample_cef_line)
        assert log.severity == Severity.ERROR  # CEF severity 8

    def test_extensions(self, sample_cef_line: str) -> None:
        log = parse_line(sample_cef_line)
        assert "src" in log.structured_data
        assert log.structured_data["src"] == "10.0.0.1"


class TestParseLEEF:
    def test_basic_parse(self, sample_leef_line: str) -> None:
        log = parse_line(sample_leef_line)
        assert log.format_type == LogFormat.LEEF
        assert "Vendor" in log.source


class TestParseWindowsEvent:
    def test_basic_parse(self, sample_windows_event_xml: str) -> None:
        log = parse_line(sample_windows_event_xml)
        assert log.format_type == LogFormat.WINDOWS_EVENT_XML
        assert log.hostname == "DC01.corp.local"
        assert log.pid == 636
        assert "Microsoft-Windows-Security-Auditing" in log.source

    def test_event_data(self, sample_windows_event_xml: str) -> None:
        log = parse_line(sample_windows_event_xml)
        assert "TargetUserName" in log.structured_data
        assert log.structured_data["TargetUserName"] == "admin"

    def test_event_id(self, sample_windows_event_xml: str) -> None:
        log = parse_line(sample_windows_event_xml)
        assert log.structured_data.get("EventID") == "4625"


class TestParsePlainText:
    def test_timestamp_extraction(self, sample_plain_text_lines: list[str]) -> None:
        log = parse_line(sample_plain_text_lines[0])
        assert log.timestamp is not None
        assert log.timestamp.year == 2026

    def test_severity_extraction(self, sample_plain_text_lines: list[str]) -> None:
        log = parse_line(sample_plain_text_lines[0])
        assert log.severity == Severity.ERROR

    def test_info_severity(self, sample_plain_text_lines: list[str]) -> None:
        log = parse_line(sample_plain_text_lines[1])
        assert log.severity == Severity.INFO


class TestParseFile:
    def test_parse_file_basic(self, sample_plain_text_lines: list[str]) -> None:
        content = "\n".join(sample_plain_text_lines)
        logs = parse_file(io.StringIO(content))
        assert len(logs) == 4

    def test_parse_file_max_lines(self, sample_plain_text_lines: list[str]) -> None:
        content = "\n".join(sample_plain_text_lines)
        logs = parse_file(io.StringIO(content), max_lines=2)
        assert len(logs) == 2

    def test_parse_file_empty(self) -> None:
        logs = parse_file(io.StringIO(""))
        assert len(logs) == 0

    def test_parse_file_with_format_hint(self, sample_syslog_rfc3164_lines: list[str]) -> None:
        content = "\n".join(sample_syslog_rfc3164_lines)
        logs = parse_file(io.StringIO(content), format_hint=LogFormat.SYSLOG_RFC3164)
        assert all(log.format_type == LogFormat.SYSLOG_RFC3164 for log in logs)
