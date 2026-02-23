"""LogForge CLI - Command-line interface for log analysis.

Commands:
    parse   - Parse log files and output structured data
    mine    - Extract log templates using Drain3-inspired algorithm
    search  - Search and filter parsed logs
    stats   - Compute and display log statistics
    anomaly - Detect anomalies in log data
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import click

from logforge import __version__
from logforge.anomaly import AnomalyDetector
from logforge.entities import extract_entities
from logforge.miner import TemplateMiner
from logforge.models import LogFormat, Severity
from logforge.search import group_by_severity, group_by_source, group_by_template, search_logs
from logforge.stats import compute_stats, severity_breakdown, source_distribution, top_templates


def _output_json(data: object, output: str | None = None) -> None:
    """Write JSON data to stdout or a file."""
    text = json.dumps(data, indent=2, default=str)
    if output:
        Path(output).write_text(text + "\n")
    else:
        click.echo(text)


def _read_logs(
    files: tuple[str, ...],
    format_hint: str | None,
    max_lines: int | None,
) -> list:
    """Read and parse log lines from files or stdin."""
    from logforge.parser import parse_file as pf

    fmt = None
    if format_hint:
        try:
            fmt = LogFormat(format_hint)
        except ValueError:
            click.echo(f"Unknown format: {format_hint}", err=True)
            sys.exit(1)

    all_logs = []

    if not files or files == ("-",):
        all_logs.extend(pf(sys.stdin, format_hint=fmt, max_lines=max_lines))
    else:
        for fpath in files:
            p = Path(fpath)
            if not p.exists():
                click.echo(f"File not found: {fpath}", err=True)
                continue
            with p.open() as f:
                remaining = None
                if max_lines is not None:
                    remaining = max_lines - len(all_logs)
                    if remaining <= 0:
                        break
                all_logs.extend(pf(f, format_hint=fmt, max_lines=remaining))

    return all_logs


@click.group()
@click.version_option(version=__version__, prog_name="logforge")
def cli() -> None:
    """LogForge - Hybrid log parser for production log analysis."""


@cli.command()
@click.argument("files", nargs=-1)
@click.option("--format", "format_hint", type=str, default=None, help="Force log format.")
@click.option("--max-lines", type=int, default=None, help="Maximum lines to parse.")
@click.option("--output", "-o", type=str, default=None, help="Output file (default: stdout).")
@click.option("--extract-entities", "do_entities", is_flag=True, help="Extract entities from logs.")
def parse(
    files: tuple[str, ...],
    format_hint: str | None,
    max_lines: int | None,
    output: str | None,
    do_entities: bool,
) -> None:
    """Parse log files into structured JSON.

    Reads from FILES or stdin if no files specified. Auto-detects format
    (syslog RFC3164/5424, JSON, CEF, LEEF, Windows Event XML, plain text).
    """
    logs = _read_logs(files, format_hint, max_lines)

    if do_entities:
        for log in logs:
            ents = extract_entities(log.message or log.raw)
            log.entities = ents.to_dict()

    result = [log.to_dict() for log in logs]
    _output_json(result, output)
    click.echo(f"Parsed {len(logs)} log entries.", err=True)


@cli.command()
@click.argument("files", nargs=-1)
@click.option("--format", "format_hint", type=str, default=None, help="Force log format.")
@click.option("--max-lines", type=int, default=None, help="Maximum lines to parse.")
@click.option("--threshold", type=float, default=0.5, help="Similarity threshold (0.0-1.0).")
@click.option("--depth", type=int, default=4, help="Parse tree depth.")
@click.option("--output", "-o", type=str, default=None, help="Output file.")
def mine(
    files: tuple[str, ...],
    format_hint: str | None,
    max_lines: int | None,
    threshold: float,
    depth: int,
    output: str | None,
) -> None:
    """Extract log templates using Drain3-inspired algorithm.

    Processes log files and discovers recurring patterns, replacing
    variable parts with <*> wildcards.
    """
    logs = _read_logs(files, format_hint, max_lines)

    miner = TemplateMiner(similarity_threshold=threshold, tree_depth=depth)
    for log in logs:
        tid = miner.add_log_message(log.message or log.raw, timestamp=log.timestamp)
        log.template_id = tid

    templates = miner.get_templates()
    templates.sort(key=lambda t: t.occurrences, reverse=True)

    result = {
        "total_logs": len(logs),
        "unique_templates": len(templates),
        "templates": [t.to_dict() for t in templates],
    }
    _output_json(result, output)
    click.echo(
        f"Mined {len(templates)} templates from {len(logs)} log entries.",
        err=True,
    )


@cli.command()
@click.argument("files", nargs=-1)
@click.option("--format", "format_hint", type=str, default=None, help="Force log format.")
@click.option("--max-lines", type=int, default=None, help="Maximum lines to parse.")
@click.option("--query", "-q", type=str, default=None, help="Full-text search query.")
@click.option("--severity", "-s", type=str, default=None, help="Exact severity filter.")
@click.option("--severity-min", type=str, default=None, help="Minimum severity (e.g. WARNING).")
@click.option("--source", type=str, default=None, help="Source/process filter.")
@click.option("--hostname", type=str, default=None, help="Hostname filter.")
@click.option("--regex", "-r", type=str, default=None, help="Regex pattern for message field.")
@click.option("--template-id", type=int, default=None, help="Template ID filter.")
@click.option("--group-by", type=click.Choice(["template", "severity", "source"]), default=None)
@click.option("--limit", "-n", type=int, default=None, help="Maximum results.")
@click.option("--output", "-o", type=str, default=None, help="Output file.")
def search(
    files: tuple[str, ...],
    format_hint: str | None,
    max_lines: int | None,
    query: str | None,
    severity: str | None,
    severity_min: str | None,
    source: str | None,
    hostname: str | None,
    regex: str | None,
    template_id: int | None,
    group_by: str | None,
    limit: int | None,
    output: str | None,
) -> None:
    """Search and filter log entries.

    Supports full-text search, severity filtering, source filtering,
    regex matching, and grouping by template/severity/source.
    """
    logs = _read_logs(files, format_hint, max_lines)

    sev_exact = None
    if severity:
        try:
            sev_exact = Severity.from_string(severity)
        except ValueError:
            click.echo(f"Unknown severity: {severity}", err=True)
            sys.exit(1)

    sev_min = None
    if severity_min:
        try:
            sev_min = Severity.from_string(severity_min)
        except ValueError:
            click.echo(f"Unknown severity: {severity_min}", err=True)
            sys.exit(1)

    filtered = search_logs(
        logs,
        query=query,
        severity_exact=sev_exact,
        severity_min=sev_min,
        source=source,
        hostname=hostname,
        template_id=template_id,
        regex=regex,
        limit=limit,
    )

    if group_by == "template":
        groups = group_by_template(filtered)
        result = {
            str(k): [log.to_dict() for log in v]
            for k, v in groups.items()
        }
    elif group_by == "severity":
        groups_s = group_by_severity(filtered)
        result = {
            k: [log.to_dict() for log in v]
            for k, v in groups_s.items()
        }
    elif group_by == "source":
        groups_src = group_by_source(filtered)
        result = {
            k: [log.to_dict() for log in v]
            for k, v in groups_src.items()
        }
    else:
        result = [log.to_dict() for log in filtered]

    _output_json(result, output)
    click.echo(f"Found {len(filtered)} matching entries.", err=True)


@cli.command()
@click.argument("files", nargs=-1)
@click.option("--format", "format_hint", type=str, default=None, help="Force log format.")
@click.option("--max-lines", type=int, default=None, help="Maximum lines to parse.")
@click.option("--output", "-o", type=str, default=None, help="Output file.")
def stats(
    files: tuple[str, ...],
    format_hint: str | None,
    max_lines: int | None,
    output: str | None,
) -> None:
    """Compute statistics over log data.

    Outputs severity breakdown, source distribution, hourly volumes,
    error rate, and template frequency.
    """
    logs = _read_logs(files, format_hint, max_lines)

    # Run template mining first so stats can include template info
    miner = TemplateMiner()
    for log in logs:
        tid = miner.add_log_message(log.message or log.raw, timestamp=log.timestamp)
        log.template_id = tid

    log_stats = compute_stats(logs)
    sev = severity_breakdown(logs)
    src = source_distribution(logs)
    top = top_templates(logs)

    result = {
        "summary": log_stats.to_dict(),
        "severity_breakdown": sev,
        "source_distribution": src,
        "top_templates": [{"template_id": tid, "count": cnt} for tid, cnt in top],
    }
    _output_json(result, output)
    click.echo(f"Statistics computed over {len(logs)} log entries.", err=True)


@cli.command()
@click.argument("files", nargs=-1)
@click.option("--format", "format_hint", type=str, default=None, help="Force log format.")
@click.option("--max-lines", type=int, default=None, help="Maximum lines to parse.")
@click.option("--window", type=int, default=300, help="Time window in seconds.")
@click.option("--spike-threshold", type=float, default=3.0, help="Spike detection multiplier.")
@click.option("--output", "-o", type=str, default=None, help="Output file.")
def anomaly(
    files: tuple[str, ...],
    format_hint: str | None,
    max_lines: int | None,
    window: int,
    spike_threshold: float,
    output: str | None,
) -> None:
    """Detect anomalies in log data.

    Identifies new templates, frequency spikes, rare patterns,
    volume anomalies, and unusual time gaps.
    """
    logs = _read_logs(files, format_hint, max_lines)

    # Mine templates first
    miner = TemplateMiner()
    for log in logs:
        tid = miner.add_log_message(log.message or log.raw, timestamp=log.timestamp)
        log.template_id = tid

    templates = miner.get_templates()

    detector = AnomalyDetector(
        window_seconds=window,
        spike_threshold=spike_threshold,
    )
    anomalies = detector.analyze(logs, templates=templates)

    result = {
        "total_logs": len(logs),
        "anomaly_count": len(anomalies),
        "anomalies": [a.to_dict() for a in anomalies],
    }
    _output_json(result, output)
    click.echo(f"Detected {len(anomalies)} anomalies in {len(logs)} log entries.", err=True)
