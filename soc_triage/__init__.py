"""SOC Log Triage & Detection Engine."""

from soc_triage.correlator import Alert, Correlator, Incident, TimelineEntry, correlate_alerts, deduplicate_alerts, evaluate_rules
from soc_triage.parsers import LogEvent, LogParseError, ParseStats, parse_file, parse_files, parse_line, parse_lines
from soc_triage.reporter import build_report_payload, export_report, render_json, render_markdown
from soc_triage.rules import DetectionRule, MitreMetadata, RuleLoadError, get_default_rules_path, load_rules

__version__ = "1.0.0"

__all__ = [
    "__version__",
    "Alert",
    "Correlator",
    "DetectionRule",
    "Incident",
    "LogEvent",
    "LogParseError",
    "MitreMetadata",
    "ParseStats",
    "RuleLoadError",
    "TimelineEntry",
    "build_report_payload",
    "correlate_alerts",
    "deduplicate_alerts",
    "evaluate_rules",
    "export_report",
    "get_default_rules_path",
    "load_rules",
    "parse_file",
    "parse_files",
    "parse_line",
    "parse_lines",
    "render_json",
    "render_markdown",
]
