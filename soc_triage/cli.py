"""Command-line interface for the SOC Log Triage & Detection Engine."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Sequence

from rich.console import Console
from rich.table import Table

from soc_triage.correlator import CORRELATION_MODES, Correlator, Incident
from soc_triage.parsers import SUPPORTED_FORMATS, parse_files
from soc_triage.reporter import export_report
from soc_triage.rules import VALID_SEVERITIES, DetectionRule, load_rules

_SEVERITY_STYLES = {
    "CRITICAL": "bold red",
    "HIGH": "red",
    "MEDIUM": "yellow",
    "LOW": "cyan",
}


def _resolve_input_files(inputs: Sequence[str]) -> list[Path]:
    resolved: list[Path] = []
    for raw in inputs:
        p = Path(raw)
        if p.is_dir():
            for child in sorted(p.iterdir()):
                if child.is_file():
                    resolved.append(child)
        elif p.is_file():
            resolved.append(p)
        else:
            raise FileNotFoundError(f"Input path does not exist: {raw}")
    if not resolved:
        raise FileNotFoundError("No log files found in the specified input paths")
    return resolved


def _render_rich_incidents(console: Console, incidents: list[Incident], event_count: int, alert_count: int) -> None:
    console.print(
        f"[bold]Triage Complete:[/bold] {event_count} events -> {alert_count} alerts -> {len(incidents)} incidents"
    )
    if not incidents:
        return

    table = Table(title="Prioritized SOC Incidents")
    table.add_column("ID", style="bold")
    table.add_column("Severity")
    table.add_column("Score", justify="right")
    table.add_column("Entity")
    table.add_column("Techniques")
    table.add_column("Alerts", justify="right")
    table.add_column("Events", justify="right")
    table.add_column("Title")

    for inc in incidents:
        style = _SEVERITY_STYLES.get(inc.severity, "")
        techs = ", ".join(m.technique_id for m in inc.mitre_techniques)
        table.add_row(
            inc.incident_id,
            f"[{style}]{inc.severity}[/{style}]" if style else inc.severity,
            str(inc.priority_score),
            inc.entity,
            techs,
            str(len(inc.alerts)),
            str(inc.event_count),
            inc.title,
        )
    console.print(table)


def _handle_list_rules(args: argparse.Namespace, console: Console) -> int:
    rules = load_rules(args.rules, include_disabled=args.include_disabled)
    fmt = args.format.lower()

    if fmt == "json":
        payload = {"rule_count": len(rules), "rules": [r.to_dict() for r in rules]}
        print(json.dumps(payload, indent=2))
        return 0

    if fmt in ("md", "markdown"):
        lines = [
            "# SOC Detection Rules",
            "",
            "| ID | Name | Severity | Type | Tactic | Technique | Enabled |",
            "| --- | --- | --- | --- | --- | --- | --- |",
        ]
        for r in rules:
            lines.append(
                f"| {r.id} | {r.name} | {r.severity} | {r.rule_type} | "
                f"{r.mitre.tactic} | {r.mitre.technique_id} ({r.mitre.technique_name}) | {r.enabled} |"
            )
        print("\n".join(lines))
        return 0

    table = Table(title=f"SOC Detection Rules ({len(rules)} loaded)")
    table.add_column("ID", style="bold")
    table.add_column("Name")
    table.add_column("Severity")
    table.add_column("Type")
    table.add_column("MITRE Tactic")
    table.add_column("Technique")
    table.add_column("Enabled")

    for rule in rules:
        style = _SEVERITY_STYLES.get(rule.severity, "")
        table.add_row(
            rule.id,
            rule.name,
            f"[{style}]{rule.severity}[/{style}]" if style else rule.severity,
            rule.rule_type,
            rule.mitre.tactic,
            f"{rule.mitre.technique_id}: {rule.mitre.technique_name}",
            "yes" if rule.enabled else "no",
        )
    console.print(table)
    return 0


def _handle_triage(args: argparse.Namespace, console: Console) -> int:
    input_files = _resolve_input_files(args.inputs)
    rules: list[DetectionRule] = load_rules(args.rules)
    events, stats = parse_files(
        input_files,
        fmt=args.log_format,
        default_year=args.year,
    )

    correlator = Correlator(rules, correlate_by=args.correlate_by)
    alerts, incidents = correlator.run(events, min_severity=args.min_severity)

    rendered = export_report(
        events=events,
        alerts=alerts,
        incidents=incidents,
        fmt=args.format,
        output_path=args.output,
    )

    if args.output:
        _render_rich_incidents(console, incidents, stats.parsed_events, len(alerts))
        console.print(f"[green]Report written to:[/green] {args.output}")
    else:
        print(rendered)

    return 0


def build_parser() -> argparse.ArgumentParser:
    """Create the argument parser for the soc-triage CLI."""
    parser = argparse.ArgumentParser(
        prog="soc-triage",
        description="SOC Log Triage & Detection Engine — normalize logs, evaluate YAML rules, and correlate incidents.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    # triage subcommand
    triage_cmd = subparsers.add_parser(
        "triage",
        help="Parse log files, run detection rules, correlate incidents, and export a triage report.",
    )
    triage_cmd.add_argument(
        "inputs",
        nargs="+",
        help="One or more log files or directories containing logs.",
    )
    triage_cmd.add_argument(
        "--rules",
        default=None,
        help="Path to YAML detection rules file (defaults to bundled rules/default_rules.yaml).",
    )
    triage_cmd.add_argument(
        "--format",
        choices=("markdown", "md", "json"),
        default="markdown",
        help="Output report format (default: markdown).",
    )
    triage_cmd.add_argument(
        "--output",
        "-o",
        default=None,
        help="Write report to the specified file path instead of stdout.",
    )
    triage_cmd.add_argument(
        "--log-format",
        choices=SUPPORTED_FORMATS,
        default="auto",
        help="Force input log format instead of auto-detecting (default: auto).",
    )
    triage_cmd.add_argument(
        "--correlate-by",
        choices=CORRELATION_MODES,
        default="auto",
        help="Alert correlation grouping strategy (default: auto).",
    )
    triage_cmd.add_argument(
        "--min-severity",
        choices=VALID_SEVERITIES,
        default=None,
        help="Filter alerts and incidents to at least this severity level.",
    )
    triage_cmd.add_argument(
        "--year",
        type=int,
        default=None,
        help="Default year for BSD syslog timestamps lacking a year.",
    )

    # list-rules subcommand
    list_cmd = subparsers.add_parser(
        "list-rules",
        help="List loaded YAML detection rules and their MITRE ATT&CK metadata.",
    )
    list_cmd.add_argument(
        "--rules",
        default=None,
        help="Path to YAML detection rules file (defaults to bundled rules/default_rules.yaml).",
    )
    list_cmd.add_argument(
        "--format",
        choices=("table", "json", "markdown", "md"),
        default="table",
        help="Output format for rule listing (default: table).",
    )
    list_cmd.add_argument(
        "--include-disabled",
        action="store_true",
        help="Include disabled rules in the output.",
    )

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entrypoint returning process exit code."""
    parser = build_parser()
    args = parser.parse_args(argv)
    console = Console(stderr=bool(args.command == "triage" and not args.output))

    try:
        if args.command == "triage":
            return _handle_triage(args, console)
        if args.command == "list-rules":
            return _handle_list_rules(args, Console())
    except (FileNotFoundError, ValueError) as exc:
        Console(stderr=True).print(f"[bold red]Error:[/bold red] {exc}")
        return 1

    return 0


if __name__ == "__main__":
    sys.exit(main())
