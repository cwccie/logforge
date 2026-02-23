"""Search and filter engine for parsed log entries.

Supports full-text search, time-range filtering, severity filtering,
source filtering, and template-based grouping.
"""

from __future__ import annotations

import re
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from datetime import datetime

    from logforge.models import ParsedLog, Severity


def search_logs(
    logs: list[ParsedLog],
    query: str | None = None,
    severity_min: Severity | None = None,
    severity_exact: Severity | None = None,
    source: str | None = None,
    hostname: str | None = None,
    time_start: datetime | None = None,
    time_end: datetime | None = None,
    template_id: int | None = None,
    regex: str | None = None,
    limit: int | None = None,
) -> list[ParsedLog]:
    """Search and filter parsed log entries.

    All filter criteria are AND-combined. A log must match every specified
    filter to be included in results.

    Args:
        logs: The list of parsed logs to search.
        query: Full-text substring search (case-insensitive) on message + raw.
        severity_min: Minimum severity level (inclusive, lower number = higher severity).
        severity_exact: Exact severity match.
        source: Source/process substring match (case-insensitive).
        hostname: Hostname substring match (case-insensitive).
        time_start: Include logs at or after this timestamp.
        time_end: Include logs at or before this timestamp.
        template_id: Filter by template ID.
        regex: Regex pattern to match against the message field.
        limit: Maximum number of results to return.

    Returns:
        Filtered list of ParsedLog objects.
    """
    results: list[ParsedLog] = []
    compiled_regex: re.Pattern | None = None

    if regex:
        compiled_regex = re.compile(regex, re.IGNORECASE)

    query_lower = query.lower() if query else None
    source_lower = source.lower() if source else None
    hostname_lower = hostname.lower() if hostname else None

    for log in logs:
        if not _matches(
            log,
            query_lower=query_lower,
            severity_min=severity_min,
            severity_exact=severity_exact,
            source_lower=source_lower,
            hostname_lower=hostname_lower,
            time_start=time_start,
            time_end=time_end,
            template_id=template_id,
            compiled_regex=compiled_regex,
        ):
            continue

        results.append(log)
        if limit is not None and len(results) >= limit:
            break

    return results


def group_by_template(logs: list[ParsedLog]) -> dict[int | None, list[ParsedLog]]:
    """Group parsed logs by their template ID.

    Args:
        logs: The list of parsed logs to group.

    Returns:
        A dictionary mapping template_id to the list of matching logs.
        Logs without a template_id are grouped under None.
    """
    groups: dict[int | None, list[ParsedLog]] = {}
    for log in logs:
        tid = log.template_id
        if tid not in groups:
            groups[tid] = []
        groups[tid].append(log)
    return groups


def group_by_severity(logs: list[ParsedLog]) -> dict[str, list[ParsedLog]]:
    """Group parsed logs by severity level.

    Args:
        logs: The list of parsed logs to group.

    Returns:
        A dictionary mapping severity name to the list of matching logs.
        Logs without severity are grouped under "UNKNOWN".
    """
    groups: dict[str, list[ParsedLog]] = {}
    for log in logs:
        key = log.severity.name if log.severity else "UNKNOWN"
        if key not in groups:
            groups[key] = []
        groups[key].append(log)
    return groups


def group_by_source(logs: list[ParsedLog]) -> dict[str, list[ParsedLog]]:
    """Group parsed logs by source.

    Args:
        logs: The list of parsed logs to group.

    Returns:
        A dictionary mapping source string to the list of matching logs.
    """
    groups: dict[str, list[ParsedLog]] = {}
    for log in logs:
        key = log.source or log.process or "unknown"
        if key not in groups:
            groups[key] = []
        groups[key].append(log)
    return groups


def _matches(
    log: ParsedLog,
    *,
    query_lower: str | None,
    severity_min: Severity | None,
    severity_exact: Severity | None,
    source_lower: str | None,
    hostname_lower: str | None,
    time_start: datetime | None,
    time_end: datetime | None,
    template_id: int | None,
    compiled_regex: re.Pattern | None,
) -> bool:
    """Check if a log entry matches all specified filters."""
    # Full-text search
    if query_lower:
        text = (log.message + " " + log.raw).lower()
        if query_lower not in text:
            return False

    # Severity exact
    if severity_exact is not None and log.severity != severity_exact:
        return False

    # Severity minimum (lower value = higher severity)
    if severity_min is not None:
        if log.severity is None:
            return False
        if log.severity.value > severity_min.value:
            return False

    # Source
    if source_lower:
        combined = (log.source + " " + log.process).lower()
        if source_lower not in combined:
            return False

    # Hostname
    if hostname_lower and hostname_lower not in log.hostname.lower():
        return False

    # Time range
    if time_start is not None and (log.timestamp is None or log.timestamp < time_start):
        return False
    if time_end is not None and (log.timestamp is None or log.timestamp > time_end):
        return False

    # Template ID
    if template_id is not None and log.template_id != template_id:
        return False

    # Regex
    return not (compiled_regex is not None and not compiled_regex.search(log.message))
