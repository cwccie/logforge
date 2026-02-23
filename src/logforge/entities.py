"""Entity extraction from log lines.

Extracts IPs, hostnames, timestamps, error codes, stack traces, usernames,
and other structured entities from unstructured log text.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

# --- Compiled patterns ---

_IPV4_RE = re.compile(
    r"\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b"
)

_IPV6_RE = re.compile(
    r"\b(?:[0-9a-fA-F]{1,4}:){2,7}[0-9a-fA-F]{1,4}\b"
    r"|"
    r"\b::(?:[0-9a-fA-F]{1,4}:){0,5}[0-9a-fA-F]{1,4}\b"
    r"|"
    r"\b(?:[0-9a-fA-F]{1,4}:){1,6}:\b"
)

_HOSTNAME_RE = re.compile(
    r"\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}\b"
)

_EMAIL_RE = re.compile(
    r"\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b"
)

_TIMESTAMP_RE = re.compile(
    r"\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?\b"
    r"|"
    r"\b[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\b"
)

_ERROR_CODE_RE = re.compile(
    r"\b(?:E(?:RROR)?|ERR)[- _]?\d{3,6}\b"
    r"|"
    r"\bHTTP[/ ]\d{3}\b"
    r"|"
    r"\b(?:errno|error[_ ]?code|rc|status)[=: ]+(-?\d+)\b",
    re.IGNORECASE,
)

_MAC_ADDRESS_RE = re.compile(
    r"\b(?:[0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}\b"
)

_PORT_RE = re.compile(
    r"\bport[= ]+(\d{1,5})\b",
    re.IGNORECASE,
)

_USERNAME_RE = re.compile(
    r"\b(?:user|username|uid|login|account)[=: ]+['\"]?(\S+?)['\"]?(?:\s|$|,|;)",
    re.IGNORECASE,
)

_PID_RE = re.compile(
    r"\b(?:pid|process[_ ]?id)[=: ]+(\d+)\b",
    re.IGNORECASE,
)

_PATH_RE = re.compile(
    r"(?:/[\w.+-]+){2,}"
    r"|"
    r"[A-Z]:\\(?:[\w.+-]+\\)+"
)

# Stack trace detection: Java, Python, Go, C-style
_STACK_TRACE_RE = re.compile(
    r"(?:Traceback \(most recent call last\))"
    r"|"
    r"(?:^\s+at\s+[\w.$]+\([\w.]+:\d+\))",
    re.MULTILINE,
)

_JAVA_EXCEPTION_RE = re.compile(
    r"\b(?:[a-z]+\.)+[A-Z]\w*(?:Exception|Error|Fault)(?:\b|:)"
)

_URL_RE = re.compile(
    r"\bhttps?://[^\s<>\"']+\b"
)


@dataclass
class ExtractedEntities:
    """Container for all entities extracted from a log line or block."""

    ipv4_addresses: list[str] = field(default_factory=list)
    ipv6_addresses: list[str] = field(default_factory=list)
    hostnames: list[str] = field(default_factory=list)
    emails: list[str] = field(default_factory=list)
    timestamps: list[str] = field(default_factory=list)
    error_codes: list[str] = field(default_factory=list)
    mac_addresses: list[str] = field(default_factory=list)
    ports: list[str] = field(default_factory=list)
    usernames: list[str] = field(default_factory=list)
    pids: list[str] = field(default_factory=list)
    paths: list[str] = field(default_factory=list)
    urls: list[str] = field(default_factory=list)
    stack_traces: list[str] = field(default_factory=list)
    java_exceptions: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, list[str]]:
        """Serialize to a dictionary, omitting empty fields."""
        result: dict[str, list[str]] = {}
        for attr_name in (
            "ipv4_addresses", "ipv6_addresses", "hostnames", "emails",
            "timestamps", "error_codes", "mac_addresses", "ports",
            "usernames", "pids", "paths", "urls", "stack_traces",
            "java_exceptions",
        ):
            values = getattr(self, attr_name)
            if values:
                result[attr_name] = values
        return result

    @property
    def total_count(self) -> int:
        """Return the total number of extracted entities across all types."""
        return sum(
            len(getattr(self, attr))
            for attr in (
                "ipv4_addresses", "ipv6_addresses", "hostnames", "emails",
                "timestamps", "error_codes", "mac_addresses", "ports",
                "usernames", "pids", "paths", "urls", "stack_traces",
                "java_exceptions",
            )
        )


def extract_entities(text: str) -> ExtractedEntities:
    """Extract all recognizable entities from a text block.

    Args:
        text: The log line or block of text to analyze.

    Returns:
        An ExtractedEntities object with all found entities.
    """
    entities = ExtractedEntities()

    if not text:
        return entities

    # Extract emails first (they contain @ which overlaps with hostnames)
    entities.emails = _unique_matches(_EMAIL_RE, text)

    # IPs
    entities.ipv4_addresses = _unique_matches(_IPV4_RE, text)
    entities.ipv6_addresses = _unique_matches(_IPV6_RE, text)

    # Hostnames (exclude emails)
    all_hostnames = _unique_matches(_HOSTNAME_RE, text)
    email_domains = {e.split("@")[1] for e in entities.emails}
    entities.hostnames = [h for h in all_hostnames if h not in email_domains]

    # Timestamps
    entities.timestamps = _unique_matches(_TIMESTAMP_RE, text)

    # Error codes
    entities.error_codes = _unique_matches(_ERROR_CODE_RE, text)

    # MAC addresses
    entities.mac_addresses = _unique_matches(_MAC_ADDRESS_RE, text)

    # Ports (capture group)
    entities.ports = _unique_group_matches(_PORT_RE, text, group=1)

    # Usernames (capture group)
    entities.usernames = _unique_group_matches(_USERNAME_RE, text, group=1)

    # PIDs (capture group)
    entities.pids = _unique_group_matches(_PID_RE, text, group=1)

    # File paths
    entities.paths = _unique_matches(_PATH_RE, text)

    # URLs
    entities.urls = _unique_matches(_URL_RE, text)

    # Stack traces
    if _STACK_TRACE_RE.search(text):
        entities.stack_traces = ["detected"]

    # Java exceptions
    entities.java_exceptions = _unique_matches(_JAVA_EXCEPTION_RE, text)

    return entities


def _unique_matches(pattern: re.Pattern, text: str) -> list[str]:
    """Return unique full matches for a regex pattern."""
    seen: set[str] = set()
    results: list[str] = []
    for match in pattern.finditer(text):
        val = match.group(0)
        if val not in seen:
            seen.add(val)
            results.append(val)
    return results


def _unique_group_matches(pattern: re.Pattern, text: str, group: int = 1) -> list[str]:
    """Return unique capture group matches for a regex pattern."""
    seen: set[str] = set()
    results: list[str] = []
    for match in pattern.finditer(text):
        try:
            val = match.group(group)
        except IndexError:
            continue
        if val and val not in seen:
            seen.add(val)
            results.append(val)
    return results
