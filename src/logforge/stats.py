"""Statistics computation for parsed log data.

Produces aggregate metrics including volume over time, severity breakdown,
source distribution, template frequency, and error rates.
"""

from __future__ import annotations

from collections import Counter

from logforge.models import LogStats, ParsedLog, Severity


def compute_stats(logs: list[ParsedLog]) -> LogStats:
    """Compute aggregate statistics over a list of parsed log entries.

    Args:
        logs: The parsed log entries to analyze.

    Returns:
        A LogStats object with all computed metrics.
    """
    if not logs:
        return LogStats()

    severity_counter: Counter[str] = Counter()
    source_counter: Counter[str] = Counter()
    template_counter: Counter[int] = Counter()
    hourly_counter: Counter[str] = Counter()
    error_count = 0
    timestamps: list = []

    error_severities = {Severity.EMERGENCY, Severity.ALERT, Severity.CRITICAL, Severity.ERROR}

    for log in logs:
        # Severity
        sev_name = log.severity.name if log.severity else "UNKNOWN"
        severity_counter[sev_name] += 1
        if log.severity in error_severities:
            error_count += 1

        # Source
        src = log.source or log.process or "unknown"
        if src:
            source_counter[src] += 1

        # Template
        if log.template_id is not None:
            template_counter[log.template_id] += 1

        # Hourly volume
        if log.timestamp is not None:
            timestamps.append(log.timestamp)
            hour_key = log.timestamp.strftime("%Y-%m-%d %H:00")
            hourly_counter[hour_key] += 1

    # Time span
    time_span = 0.0
    if len(timestamps) >= 2:
        timestamps.sort()
        time_span = (timestamps[-1] - timestamps[0]).total_seconds()

    # Unique counts
    unique_sources = len(source_counter)
    unique_templates = len(template_counter)

    # Error rate
    error_rate = error_count / len(logs) if logs else 0.0

    return LogStats(
        total_count=len(logs),
        severity_counts=dict(severity_counter.most_common()),
        source_counts=dict(source_counter.most_common(50)),
        template_counts=dict(template_counter.most_common(50)),
        hourly_volumes=dict(sorted(hourly_counter.items())),
        error_rate=error_rate,
        time_span_seconds=time_span,
        unique_sources=unique_sources,
        unique_templates=unique_templates,
    )


def top_templates(
    logs: list[ParsedLog],
    n: int = 10,
) -> list[tuple[int, int]]:
    """Return the top-N most frequent template IDs.

    Args:
        logs: Parsed log entries.
        n: Number of top templates to return.

    Returns:
        A list of (template_id, count) tuples sorted by count descending.
    """
    counter: Counter[int] = Counter()
    for log in logs:
        if log.template_id is not None:
            counter[log.template_id] += 1
    return counter.most_common(n)


def severity_breakdown(logs: list[ParsedLog]) -> dict[str, int]:
    """Return a count of logs per severity level.

    Args:
        logs: Parsed log entries.

    Returns:
        A dictionary mapping severity name to count.
    """
    counter: Counter[str] = Counter()
    for log in logs:
        key = log.severity.name if log.severity else "UNKNOWN"
        counter[key] += 1
    return dict(counter.most_common())


def source_distribution(logs: list[ParsedLog], n: int = 20) -> dict[str, int]:
    """Return the top-N log sources by frequency.

    Args:
        logs: Parsed log entries.
        n: Maximum number of sources to return.

    Returns:
        A dictionary mapping source name to count.
    """
    counter: Counter[str] = Counter()
    for log in logs:
        src = log.source or log.process or "unknown"
        counter[src] += 1
    return dict(counter.most_common(n))


def error_rate_by_window(
    logs: list[ParsedLog],
    window_minutes: int = 60,
) -> dict[str, float]:
    """Compute error rate per time window.

    Args:
        logs: Parsed log entries.
        window_minutes: Size of each time window in minutes.

    Returns:
        A dictionary mapping window label to error rate (0.0-1.0).
    """
    error_severities = {Severity.EMERGENCY, Severity.ALERT, Severity.CRITICAL, Severity.ERROR}

    window_total: Counter[str] = Counter()
    window_errors: Counter[str] = Counter()

    for log in logs:
        if log.timestamp is None:
            continue
        # Bucket by window
        minute = log.timestamp.minute
        bucket_minute = (minute // window_minutes) * window_minutes
        key = log.timestamp.strftime(f"%Y-%m-%d %H:{bucket_minute:02d}")
        window_total[key] += 1
        if log.severity in error_severities:
            window_errors[key] += 1

    result: dict[str, float] = {}
    for key in sorted(window_total.keys()):
        total = window_total[key]
        errors = window_errors.get(key, 0)
        result[key] = round(errors / total, 4) if total > 0 else 0.0
    return result
