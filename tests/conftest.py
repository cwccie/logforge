"""Shared test fixtures for LogForge tests."""

from __future__ import annotations

from datetime import datetime, timedelta

import pytest

from logforge.models import LogFormat, ParsedLog, Severity


@pytest.fixture
def sample_syslog_rfc3164_lines() -> list[str]:
    """Sample RFC3164 syslog lines."""
    return [
        '<134>Feb 22 14:05:01 webserver01 nginx[12345]: GET /api/v1/health 200 0.002s',
        '<131>Feb 22 14:05:02 webserver01 nginx[12345]: POST /api/v1/login 500 1.234s',
        '<134>Feb 22 14:05:03 dbserver01 postgres[9876]: LOG: connection received: host=10.0.1.5',
        '<132>Feb 22 14:05:04 appserver01 java[5555]: CRITICAL out of memory error',
    ]


@pytest.fixture
def sample_syslog_rfc5424_line() -> str:
    """A sample RFC5424 syslog line."""
    return (
        '<165>1 2026-02-22T14:05:01.123Z webserver01 myapp 1234 ID47 '
        '[exampleSDID@32473 iut="3" eventSource="Application"] '
        'Connection timeout from 192.168.1.100'
    )


@pytest.fixture
def sample_json_log_line() -> str:
    """A sample JSON structured log line."""
    return (
        '{"timestamp":"2026-02-22T14:05:01Z","level":"error",'
        '"message":"Connection refused to database","hostname":"db01",'
        '"service":"api-gateway","request_id":"abc-123"}'
    )


@pytest.fixture
def sample_cef_line() -> str:
    """A sample CEF log line."""
    return (
        'CEF:0|SecurityVendor|SecurityProduct|1.0|100|Intrusion Detected|8|'
        'src=10.0.0.1 dst=192.168.1.1 dpt=443 dvchost=fw01'
    )


@pytest.fixture
def sample_leef_line() -> str:
    """A sample LEEF log line."""
    return (
        'LEEF:1.0|Vendor|Product|1.0|EventID|'
        'src=10.0.0.5\tdst=192.168.1.10\tsev=5\tdevName=scanner01'
    )


@pytest.fixture
def sample_windows_event_xml() -> str:
    """A sample Windows Event XML entry."""
    return (
        '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">'
        '<System>'
        '<Provider Name="Microsoft-Windows-Security-Auditing"/>'
        '<EventID>4625</EventID>'
        '<Level>2</Level>'
        '<TimeCreated SystemTime="2026-02-22T14:05:01.000Z"/>'
        '<Computer>DC01.corp.local</Computer>'
        '<Execution ProcessID="636"/>'
        '</System>'
        '<EventData>'
        '<Data Name="TargetUserName">admin</Data>'
        '<Data Name="IpAddress">10.0.0.99</Data>'
        '</EventData>'
        '</Event>'
    )


@pytest.fixture
def sample_plain_text_lines() -> list[str]:
    """Sample plain text log lines."""
    return [
        '2026-02-22 14:05:01 ERROR Failed to connect to database at 10.0.1.5:5432',
        '2026-02-22 14:05:02 INFO Request processed successfully in 45ms',
        '2026-02-22 14:05:03 WARNING Disk usage above 90% on /dev/sda1',
        '2026-02-22 14:05:04 DEBUG Received heartbeat from node-03',
    ]


@pytest.fixture
def parsed_logs_with_timestamps() -> list[ParsedLog]:
    """A list of parsed logs with timestamps for statistics and anomaly tests."""
    base = datetime(2026, 2, 22, 14, 0, 0)
    logs = []
    for i in range(100):
        severity = Severity.INFO if i % 5 != 0 else Severity.ERROR
        source = f"service-{i % 3}"
        logs.append(
            ParsedLog(
                raw=f"log line {i}",
                timestamp=base + timedelta(seconds=i * 10),
                severity=severity,
                source=source,
                message=f"Event {i} occurred on component-{i % 5}",
                format_type=LogFormat.PLAIN_TEXT,
                template_id=i % 10,
            )
        )
    return logs


@pytest.fixture
def parsed_logs_mixed_severity() -> list[ParsedLog]:
    """Logs with a known severity distribution for testing filters."""
    return [
        ParsedLog(raw="e1", severity=Severity.ERROR, message="error 1"),
        ParsedLog(raw="e2", severity=Severity.ERROR, message="error 2"),
        ParsedLog(raw="w1", severity=Severity.WARNING, message="warning 1"),
        ParsedLog(raw="i1", severity=Severity.INFO, message="info 1"),
        ParsedLog(raw="i2", severity=Severity.INFO, message="info 2"),
        ParsedLog(raw="i3", severity=Severity.INFO, message="info 3"),
        ParsedLog(raw="d1", severity=Severity.DEBUG, message="debug 1"),
        ParsedLog(raw="c1", severity=Severity.CRITICAL, message="critical 1"),
        ParsedLog(raw="n1", severity=None, message="no severity"),
    ]
