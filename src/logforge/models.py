"""Data models for LogForge."""

from __future__ import annotations

import enum
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from datetime import datetime


class Severity(enum.Enum):
    """Log severity levels following syslog convention."""

    EMERGENCY = 0
    ALERT = 1
    CRITICAL = 2
    ERROR = 3
    WARNING = 4
    NOTICE = 5
    INFO = 6
    DEBUG = 7

    @classmethod
    def from_string(cls, value: str) -> Severity:
        """Parse a severity string into a Severity enum value."""
        mapping: dict[str, Severity] = {
            "emerg": cls.EMERGENCY,
            "emergency": cls.EMERGENCY,
            "alert": cls.ALERT,
            "crit": cls.CRITICAL,
            "critical": cls.CRITICAL,
            "err": cls.ERROR,
            "error": cls.ERROR,
            "warn": cls.WARNING,
            "warning": cls.WARNING,
            "notice": cls.NOTICE,
            "info": cls.INFO,
            "informational": cls.INFO,
            "debug": cls.DEBUG,
        }
        normalized = value.strip().lower()
        if normalized in mapping:
            return mapping[normalized]
        raise ValueError(f"Unknown severity: {value!r}")


class LogFormat(enum.Enum):
    """Supported log formats."""

    SYSLOG_RFC3164 = "syslog_rfc3164"
    SYSLOG_RFC5424 = "syslog_rfc5424"
    JSON = "json"
    CEF = "cef"
    LEEF = "leef"
    WINDOWS_EVENT_XML = "windows_event_xml"
    PLAIN_TEXT = "plain_text"


@dataclass
class ParsedLog:
    """A single parsed log entry."""

    raw: str
    timestamp: datetime | None = None
    severity: Severity | None = None
    source: str = ""
    hostname: str = ""
    process: str = ""
    pid: int | None = None
    message: str = ""
    format_type: LogFormat = LogFormat.PLAIN_TEXT
    structured_data: dict[str, str] = field(default_factory=dict)
    template_id: int | None = None
    entities: dict[str, list[str]] = field(default_factory=dict)

    def to_dict(self) -> dict:
        """Serialize to a plain dictionary."""
        return {
            "raw": self.raw,
            "timestamp": self.timestamp.isoformat() if self.timestamp else None,
            "severity": self.severity.name if self.severity else None,
            "source": self.source,
            "hostname": self.hostname,
            "process": self.process,
            "pid": self.pid,
            "message": self.message,
            "format_type": self.format_type.value,
            "structured_data": self.structured_data,
            "template_id": self.template_id,
            "entities": self.entities,
        }


@dataclass
class LogTemplate:
    """A mined log template representing a class of similar log lines."""

    template_id: int
    pattern: str
    token_count: int
    occurrences: int = 0
    first_seen: datetime | None = None
    last_seen: datetime | None = None
    sample_logs: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        """Serialize to a plain dictionary."""
        return {
            "template_id": self.template_id,
            "pattern": self.pattern,
            "token_count": self.token_count,
            "occurrences": self.occurrences,
            "first_seen": self.first_seen.isoformat() if self.first_seen else None,
            "last_seen": self.last_seen.isoformat() if self.last_seen else None,
            "sample_count": len(self.sample_logs),
        }


@dataclass
class Anomaly:
    """A detected anomaly in log data."""

    anomaly_type: str
    description: str
    severity: str
    timestamp: datetime | None = None
    template_id: int | None = None
    score: float = 0.0
    context: dict[str, str | int | float] = field(default_factory=dict)

    def to_dict(self) -> dict:
        """Serialize to a plain dictionary."""
        return {
            "anomaly_type": self.anomaly_type,
            "description": self.description,
            "severity": self.severity,
            "timestamp": self.timestamp.isoformat() if self.timestamp else None,
            "template_id": self.template_id,
            "score": self.score,
            "context": self.context,
        }


@dataclass
class LogStats:
    """Aggregated statistics over a set of log entries."""

    total_count: int = 0
    severity_counts: dict[str, int] = field(default_factory=dict)
    source_counts: dict[str, int] = field(default_factory=dict)
    template_counts: dict[int, int] = field(default_factory=dict)
    hourly_volumes: dict[str, int] = field(default_factory=dict)
    error_rate: float = 0.0
    time_span_seconds: float = 0.0
    unique_sources: int = 0
    unique_templates: int = 0

    def to_dict(self) -> dict:
        """Serialize to a plain dictionary."""
        return {
            "total_count": self.total_count,
            "severity_counts": self.severity_counts,
            "source_counts": self.source_counts,
            "template_counts": {str(k): v for k, v in self.template_counts.items()},
            "hourly_volumes": self.hourly_volumes,
            "error_rate": round(self.error_rate, 4),
            "time_span_seconds": round(self.time_span_seconds, 2),
            "unique_sources": self.unique_sources,
            "unique_templates": self.unique_templates,
        }
