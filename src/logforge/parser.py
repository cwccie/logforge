"""Multi-format log parser supporting syslog, JSON, CEF, LEEF, Windows Event XML, and plain text."""

from __future__ import annotations

import contextlib
import json
import re
import xml.etree.ElementTree as ET
from datetime import datetime
from typing import TextIO

from logforge.models import LogFormat, ParsedLog, Severity

# --- Timestamp patterns ---

_SYSLOG_MONTH_MAP: dict[str, int] = {
    "Jan": 1, "Feb": 2, "Mar": 3, "Apr": 4, "May": 5, "Jun": 6,
    "Jul": 7, "Aug": 8, "Sep": 9, "Oct": 10, "Nov": 11, "Dec": 12,
}

# RFC3164: "Feb 22 14:05:01"
_RFC3164_RE = re.compile(
    r"^<(?P<pri>\d{1,3})>"
    r"(?P<month>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+"
    r"(?P<time>\d{2}:\d{2}:\d{2})\s+"
    r"(?P<hostname>\S+)\s+"
    r"(?P<process>[^\[:]+)(?:\[(?P<pid>\d+)\])?:\s*"
    r"(?P<message>.*)"
)

# RFC5424: "2026-02-22T14:05:01.123456+00:00"
_RFC5424_RE = re.compile(
    r"^<(?P<pri>\d{1,3})>"
    r"(?P<version>\d+)\s+"
    r"(?P<timestamp>\S+)\s+"
    r"(?P<hostname>\S+)\s+"
    r"(?P<appname>\S+)\s+"
    r"(?P<procid>\S+)\s+"
    r"(?P<msgid>\S+)\s*"
    r"(?P<sd>(?:\[.*?\])*|-)\s*"
    r"(?P<message>.*)"
)

# CEF: CEF:Version|Device Vendor|Device Product|Device Version|Signature ID|Name|Severity|Extension
_CEF_RE = re.compile(
    r"^CEF:(?P<version>\d+)\|"
    r"(?P<vendor>[^|]*)\|"
    r"(?P<product>[^|]*)\|"
    r"(?P<dev_version>[^|]*)\|"
    r"(?P<sig_id>[^|]*)\|"
    r"(?P<name>[^|]*)\|"
    r"(?P<severity>[^|]*)\|"
    r"(?P<extension>.*)"
)

# LEEF: LEEF:Version|Vendor|Product|Version|EventID|
_LEEF_RE = re.compile(
    r"^LEEF:(?P<version>[\d.]+)\|"
    r"(?P<vendor>[^|]*)\|"
    r"(?P<product>[^|]*)\|"
    r"(?P<dev_version>[^|]*)\|"
    r"(?P<event_id>[^|]*)\|"
    r"(?P<attributes>.*)"
)

# Generic timestamp patterns for plain text
_PLAIN_TS_PATTERNS: list[tuple[re.Pattern, str]] = [
    (re.compile(r"(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)"),
     "iso8601"),
    (re.compile(r"(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})"), "datetime"),
    (re.compile(r"([A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})"), "syslog_ts"),
]

_SEVERITY_RE = re.compile(
    r"\b(EMERGENCY|EMERG|ALERT|CRITICAL|CRIT|ERROR|ERR|WARNING|WARN|NOTICE|INFO|DEBUG)\b",
    re.IGNORECASE,
)


def _pri_to_severity(pri: int) -> Severity:
    """Convert syslog PRI value to Severity."""
    severity_val = pri & 0x07
    try:
        return Severity(severity_val)
    except ValueError:
        return Severity.INFO


def _parse_rfc3164_timestamp(month_str: str, day_str: str, time_str: str) -> datetime:
    """Parse RFC3164 timestamp components into a datetime."""
    month = _SYSLOG_MONTH_MAP.get(month_str, 1)
    day = int(day_str)
    parts = time_str.split(":")
    now = datetime.now()
    return datetime(now.year, month, day, int(parts[0]), int(parts[1]), int(parts[2]))


def _parse_iso_timestamp(ts_str: str) -> datetime | None:
    """Parse an ISO 8601 timestamp string."""
    ts_str = ts_str.strip()
    # Remove trailing Z and replace with +00:00
    if ts_str.endswith("Z"):
        ts_str = ts_str[:-1] + "+00:00"
    for fmt in (
        "%Y-%m-%dT%H:%M:%S%z",
        "%Y-%m-%dT%H:%M:%S.%f%z",
        "%Y-%m-%dT%H:%M:%S",
        "%Y-%m-%dT%H:%M:%S.%f",
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%d %H:%M:%S.%f",
    ):
        try:
            return datetime.strptime(ts_str, fmt)
        except ValueError:
            continue
    return None


def _parse_cef_extensions(ext_str: str) -> dict[str, str]:
    """Parse CEF extension key=value pairs."""
    result: dict[str, str] = {}
    # CEF extensions are key=value separated by spaces, values can contain spaces
    # Keys are always single tokens
    parts = re.split(r"\s+(?=\w+=)", ext_str.strip())
    for part in parts:
        if "=" in part:
            key, _, value = part.partition("=")
            result[key.strip()] = value.strip()
    return result


def _parse_leef_attributes(attr_str: str, delimiter: str = "\t") -> dict[str, str]:
    """Parse LEEF attribute key=value pairs."""
    result: dict[str, str] = {}
    for pair in attr_str.split(delimiter):
        if "=" in pair:
            key, _, value = pair.partition("=")
            result[key.strip()] = value.strip()
    return result


def detect_format(line: str) -> LogFormat:
    """Detect the format of a log line."""
    stripped = line.strip()
    if not stripped:
        return LogFormat.PLAIN_TEXT

    # JSON
    if stripped.startswith("{"):
        try:
            json.loads(stripped)
            return LogFormat.JSON
        except json.JSONDecodeError:
            pass

    # CEF
    if stripped.startswith("CEF:"):
        return LogFormat.CEF

    # LEEF
    if stripped.startswith("LEEF:"):
        return LogFormat.LEEF

    # Windows Event XML
    if stripped.startswith("<Event") or stripped.startswith("<?xml"):
        return LogFormat.WINDOWS_EVENT_XML

    # RFC5424 (starts with <PRI>VERSION)
    if _RFC5424_RE.match(stripped):
        return LogFormat.SYSLOG_RFC5424

    # RFC3164 (starts with <PRI>)
    if _RFC3164_RE.match(stripped):
        return LogFormat.SYSLOG_RFC3164

    return LogFormat.PLAIN_TEXT


def parse_line(line: str, format_hint: LogFormat | None = None) -> ParsedLog:
    """Parse a single log line into a ParsedLog object.

    Args:
        line: The raw log line to parse.
        format_hint: Optional format hint. If None, auto-detects.

    Returns:
        A ParsedLog with extracted fields.
    """
    stripped = line.strip()
    if not stripped:
        return ParsedLog(raw=line, message="", format_type=LogFormat.PLAIN_TEXT)

    fmt = format_hint or detect_format(stripped)

    if fmt == LogFormat.SYSLOG_RFC3164:
        return _parse_rfc3164(stripped, line)
    if fmt == LogFormat.SYSLOG_RFC5424:
        return _parse_rfc5424(stripped, line)
    if fmt == LogFormat.JSON:
        return _parse_json(stripped, line)
    if fmt == LogFormat.CEF:
        return _parse_cef(stripped, line)
    if fmt == LogFormat.LEEF:
        return _parse_leef(stripped, line)
    if fmt == LogFormat.WINDOWS_EVENT_XML:
        return _parse_windows_event(stripped, line)
    return _parse_plain_text(stripped, line)


def _parse_rfc3164(stripped: str, raw: str) -> ParsedLog:
    """Parse a syslog RFC3164 formatted line."""
    match = _RFC3164_RE.match(stripped)
    if not match:
        return _parse_plain_text(stripped, raw)

    pri = int(match.group("pri"))
    timestamp = _parse_rfc3164_timestamp(
        match.group("month"), match.group("day"), match.group("time")
    )
    pid_str = match.group("pid")

    return ParsedLog(
        raw=raw,
        timestamp=timestamp,
        severity=_pri_to_severity(pri),
        hostname=match.group("hostname"),
        process=match.group("process").strip(),
        pid=int(pid_str) if pid_str else None,
        message=match.group("message"),
        format_type=LogFormat.SYSLOG_RFC3164,
    )


def _parse_rfc5424(stripped: str, raw: str) -> ParsedLog:
    """Parse a syslog RFC5424 formatted line."""
    match = _RFC5424_RE.match(stripped)
    if not match:
        return _parse_plain_text(stripped, raw)

    pri = int(match.group("pri"))
    ts_str = match.group("timestamp")
    timestamp = _parse_iso_timestamp(ts_str) if ts_str != "-" else None

    procid = match.group("procid")
    pid = int(procid) if procid not in ("-", "") and procid.isdigit() else None

    # Parse structured data
    sd_str = match.group("sd")
    structured: dict[str, str] = {}
    if sd_str and sd_str != "-":
        sd_pairs = re.findall(r'(\w+)="([^"]*)"', sd_str)
        for key, val in sd_pairs:
            structured[key] = val

    return ParsedLog(
        raw=raw,
        timestamp=timestamp,
        severity=_pri_to_severity(pri),
        hostname=match.group("hostname"),
        process=match.group("appname") if match.group("appname") != "-" else "",
        pid=pid,
        message=match.group("message"),
        format_type=LogFormat.SYSLOG_RFC5424,
        structured_data=structured,
    )


def _parse_json(stripped: str, raw: str) -> ParsedLog:
    """Parse a JSON structured log line."""
    try:
        data = json.loads(stripped)
    except json.JSONDecodeError:
        return _parse_plain_text(stripped, raw)

    if not isinstance(data, dict):
        return _parse_plain_text(stripped, raw)

    # Extract common fields with various key conventions
    timestamp = None
    for ts_key in ("timestamp", "time", "ts", "@timestamp", "datetime", "date"):
        if ts_key in data:
            timestamp = _parse_iso_timestamp(str(data[ts_key]))
            if timestamp:
                break

    severity = None
    for sev_key in ("level", "severity", "loglevel", "log_level", "lvl"):
        if sev_key in data:
            with contextlib.suppress(ValueError):
                severity = Severity.from_string(str(data[sev_key]))
            if severity:
                break

    message = ""
    for msg_key in ("message", "msg", "text", "log", "body"):
        if msg_key in data:
            message = str(data[msg_key])
            break

    hostname = str(data.get("hostname", data.get("host", "")))
    source = str(data.get("source", data.get("logger", data.get("service", ""))))
    process = str(data.get("process", data.get("app", data.get("application", ""))))

    # Everything else goes into structured_data
    reserved = {
        "timestamp", "time", "ts", "@timestamp", "datetime", "date",
        "level", "severity", "loglevel", "log_level", "lvl",
        "message", "msg", "text", "log", "body",
        "hostname", "host", "source", "logger", "service",
        "process", "app", "application",
    }
    structured = {k: str(v) for k, v in data.items() if k not in reserved}

    return ParsedLog(
        raw=raw,
        timestamp=timestamp,
        severity=severity,
        source=source,
        hostname=hostname,
        process=process,
        message=message,
        format_type=LogFormat.JSON,
        structured_data=structured,
    )


def _parse_cef(stripped: str, raw: str) -> ParsedLog:
    """Parse a CEF formatted log line."""
    match = _CEF_RE.match(stripped)
    if not match:
        return _parse_plain_text(stripped, raw)

    extensions = _parse_cef_extensions(match.group("extension"))

    # Extract timestamp from extensions
    timestamp = None
    for ts_key in ("rt", "deviceReceiptTime", "start", "end"):
        if ts_key in extensions:
            timestamp = _parse_iso_timestamp(extensions[ts_key])
            if timestamp:
                break

    # Map CEF severity (0-10) to syslog severity
    cef_sev_str = match.group("severity").strip()
    severity = _map_cef_severity(cef_sev_str)

    source = f"{match.group('vendor')}|{match.group('product')}"

    return ParsedLog(
        raw=raw,
        timestamp=timestamp,
        severity=severity,
        source=source,
        hostname=extensions.get("dvchost", extensions.get("dvc", "")),
        message=match.group("name"),
        format_type=LogFormat.CEF,
        structured_data=extensions,
    )


def _map_cef_severity(sev_str: str) -> Severity:
    """Map a CEF severity string (0-10 or named) to Severity enum."""
    try:
        return Severity.from_string(sev_str)
    except ValueError:
        pass
    try:
        val = int(sev_str)
    except ValueError:
        return Severity.INFO
    if val <= 3:
        return Severity.INFO
    if val <= 6:
        return Severity.WARNING
    if val <= 8:
        return Severity.ERROR
    return Severity.CRITICAL


def _parse_leef(stripped: str, raw: str) -> ParsedLog:
    """Parse a LEEF formatted log line."""
    match = _LEEF_RE.match(stripped)
    if not match:
        return _parse_plain_text(stripped, raw)

    # LEEF 2.0 supports custom delimiter as 6th pipe field
    version = match.group("version")
    attr_str = match.group("attributes")
    delimiter = "\t"
    if version.startswith("2") and attr_str and len(attr_str) > 1 and not attr_str[0].isalpha():
        # Custom delimiter prefix in LEEF 2.0
        delimiter = attr_str[0]
        attr_str = attr_str[1:]

    attributes = _parse_leef_attributes(attr_str, delimiter)

    timestamp = None
    for ts_key in ("devTime", "devTimeFormat"):
        if ts_key in attributes:
            timestamp = _parse_iso_timestamp(attributes[ts_key])
            if timestamp:
                break

    severity = None
    if "sev" in attributes:
        try:
            severity = Severity.from_string(attributes["sev"])
        except ValueError:
            severity = _map_cef_severity(attributes["sev"])

    source = f"{match.group('vendor')}|{match.group('product')}"

    return ParsedLog(
        raw=raw,
        timestamp=timestamp,
        severity=severity,
        source=source,
        hostname=attributes.get("devName", ""),
        message=match.group("event_id"),
        format_type=LogFormat.LEEF,
        structured_data=attributes,
    )


def _find_xml_el(
    parent: ET.Element, ns_tag: str, plain_tag: str, ns: dict[str, str],
) -> ET.Element | None:
    """Find an XML element trying namespace first, then plain tag."""
    el = parent.find(ns_tag, ns)
    if el is not None:
        return el
    return parent.find(plain_tag)


def _parse_windows_event(stripped: str, raw: str) -> ParsedLog:
    """Parse a Windows Event XML log entry."""
    try:
        # Handle potential XML declaration prefix
        xml_str = stripped
        if xml_str.startswith("<?xml"):
            idx = xml_str.index("?>")
            xml_str = xml_str[idx + 2:].strip()
        root = ET.fromstring(xml_str)
    except (ET.ParseError, ValueError):
        return _parse_plain_text(stripped, raw)

    # Windows Event Log XML uses namespaces
    ns = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}

    system = _find_xml_el(root, "e:System", "System", ns)
    structured: dict[str, str] = {}
    timestamp = None
    hostname = ""
    source = ""
    severity = None
    pid = None
    message = ""

    if system is not None:
        # TimeCreated
        tc = _find_xml_el(system, "e:TimeCreated", "TimeCreated", ns)
        if tc is not None:
            ts_str = tc.get("SystemTime", "")
            timestamp = _parse_iso_timestamp(ts_str)

        # Computer
        comp = _find_xml_el(system, "e:Computer", "Computer", ns)
        if comp is not None and comp.text:
            hostname = comp.text

        # Provider
        prov = _find_xml_el(system, "e:Provider", "Provider", ns)
        if prov is not None:
            source = prov.get("Name", "")

        # Level
        level_el = _find_xml_el(system, "e:Level", "Level", ns)
        if level_el is not None and level_el.text:
            severity = _map_windows_level(level_el.text)

        # ProcessID
        exec_el = _find_xml_el(system, "e:Execution", "Execution", ns)
        if exec_el is not None:
            pid_str = exec_el.get("ProcessID", "")
            if pid_str.isdigit():
                pid = int(pid_str)

        # EventID
        eid = _find_xml_el(system, "e:EventID", "EventID", ns)
        if eid is not None and eid.text:
            structured["EventID"] = eid.text

    # EventData
    event_data = _find_xml_el(root, "e:EventData", "EventData", ns)
    if event_data is not None:
        for data_el in event_data:
            name = data_el.get("Name", data_el.tag)
            val = data_el.text or ""
            structured[name] = val
            if not message and val:
                message = val

    return ParsedLog(
        raw=raw,
        timestamp=timestamp,
        severity=severity,
        source=source,
        hostname=hostname,
        pid=pid,
        message=message,
        format_type=LogFormat.WINDOWS_EVENT_XML,
        structured_data=structured,
    )


def _map_windows_level(level: str) -> Severity:
    """Map Windows Event level to Severity."""
    mapping: dict[str, Severity] = {
        "1": Severity.CRITICAL,
        "2": Severity.ERROR,
        "3": Severity.WARNING,
        "4": Severity.INFO,
        "5": Severity.DEBUG,
        "critical": Severity.CRITICAL,
        "error": Severity.ERROR,
        "warning": Severity.WARNING,
        "information": Severity.INFO,
        "verbose": Severity.DEBUG,
    }
    return mapping.get(level.lower(), Severity.INFO)


def _parse_plain_text(stripped: str, raw: str) -> ParsedLog:
    """Parse a plain text log line with heuristic extraction."""
    timestamp = None
    message = stripped

    # Try to extract timestamp
    for pattern, _kind in _PLAIN_TS_PATTERNS:
        match = pattern.search(stripped)
        if match:
            timestamp = _parse_iso_timestamp(match.group(1))
            if timestamp:
                # Remove timestamp from message
                message = stripped[:match.start()] + stripped[match.end():]
                message = message.strip(" -:")
                break
            # Try syslog-style timestamp
            if _kind == "syslog_ts":
                ts_str = match.group(1)
                parts = ts_str.split()
                if len(parts) == 3:
                    timestamp = _parse_rfc3164_timestamp(parts[0], parts[1], parts[2])
                    message = stripped[:match.start()] + stripped[match.end():]
                    message = message.strip(" -:")
                    break

    # Try to extract severity
    severity = None
    sev_match = _SEVERITY_RE.search(message)
    if sev_match:
        with contextlib.suppress(ValueError):
            severity = Severity.from_string(sev_match.group(1))

    return ParsedLog(
        raw=raw,
        timestamp=timestamp,
        severity=severity,
        message=message,
        format_type=LogFormat.PLAIN_TEXT,
    )


def parse_file(
    file: TextIO,
    format_hint: LogFormat | None = None,
    max_lines: int | None = None,
) -> list[ParsedLog]:
    """Parse all lines from a file-like object.

    Args:
        file: An open text file or stream.
        format_hint: Optional format hint applied to all lines.
        max_lines: Maximum number of lines to parse.

    Returns:
        A list of ParsedLog objects.
    """
    results: list[ParsedLog] = []
    for i, line in enumerate(file):
        if max_lines is not None and i >= max_lines:
            break
        if line.strip():
            results.append(parse_line(line, format_hint))
    return results
