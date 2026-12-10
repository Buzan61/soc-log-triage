"""YAML detection rule loader, validator, and event matching primitives."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from soc_triage.parsers import LogEvent

VALID_SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW")


class RuleLoadError(ValueError):
    """Raised when a YAML detection rule file cannot be parsed or validated."""


@dataclass(frozen=True)
class MitreMetadata:
    """MITRE ATT&CK tactic and technique mapping for a detection rule."""

    tactic: str
    technique_id: str
    technique_name: str

    def to_dict(self) -> dict[str, str]:
        return {
            "tactic": self.tactic,
            "technique_id": self.technique_id,
            "technique_name": self.technique_name,
        }


@dataclass(frozen=True)
class PatternClause:
    """Compiled regular expression matching one or more event fields."""

    fields: tuple[str, ...]
    pattern: re.Pattern[str]
    negate: bool = False

    def matches(self, event: LogEvent) -> bool:
        matched = False
        for field_name in self.fields:
            value = event.get_field(field_name)
            if value is not None and self.pattern.search(str(value)):
                matched = True
                break
        return (not matched) if self.negate else matched


@dataclass(frozen=True)
class OffHoursCondition:
    """UTC hour window defining off-hours activity (e.g., 20:00 to 06:00 UTC)."""

    start_hour: int
    end_hour: int

    def matches(self, event: LogEvent) -> bool:
        hour = event.timestamp.hour
        if self.start_hour == self.end_hour:
            return True
        if self.start_hour > self.end_hour:
            return hour >= self.start_hour or hour < self.end_hour
        return self.start_hour <= hour < self.end_hour


@dataclass(frozen=True)
class ThresholdCondition:
    """Sliding time-window threshold / burst detection criteria."""

    count: int
    window_seconds: int
    group_by: tuple[str, ...] = ("source_ip",)
    distinct_field: str | None = None


@dataclass(frozen=True)
class MatchCondition:
    """Composite event filter combining field checks, regexes, and time windows."""

    source_formats: tuple[str, ...] = ()
    event_types: tuple[str, ...] = ()
    actions: tuple[str, ...] = ()
    field_equals: dict[str, tuple[Any, ...]] = field(default_factory=dict)
    all_patterns: tuple[PatternClause, ...] = ()
    any_patterns: tuple[PatternClause, ...] = ()
    off_hours: OffHoursCondition | None = None

    def matches(self, event: LogEvent) -> bool:
        if self.source_formats and event.source_format not in self.source_formats:
            return False
        if self.event_types and event.event_type not in self.event_types:
            return False
        if self.actions and event.action not in self.actions:
            return False

        for field_name, allowed_values in self.field_equals.items():
            actual = event.get_field(field_name)
            if actual not in allowed_values:
                return False

        for clause in self.all_patterns:
            if not clause.matches(event):
                return False

        if self.any_patterns and not any(clause.matches(event) for clause in self.any_patterns):
            return False

        if self.off_hours is not None and not self.off_hours.matches(event):
            return False

        return True


@dataclass(frozen=True)
class DetectionRule:
    """Validated SOC detection rule loaded from YAML."""

    id: str
    name: str
    description: str
    severity: str
    mitre: MitreMetadata
    match: MatchCondition
    threshold: ThresholdCondition | None = None
    enabled: bool = True
    containment_steps: tuple[str, ...] = ()

    @property
    def rule_type(self) -> str:
        return "threshold" if self.threshold is not None else "pattern"

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "name": self.name,
            "description": self.description,
            "severity": self.severity,
            "enabled": self.enabled,
            "rule_type": self.rule_type,
            "mitre": self.mitre.to_dict(),
            "threshold": (
                {
                    "count": self.threshold.count,
                    "window_seconds": self.threshold.window_seconds,
                    "group_by": list(self.threshold.group_by),
                    "distinct_field": self.threshold.distinct_field,
                }
                if self.threshold is not None
                else None
            ),
            "containment_steps": list(self.containment_steps),
        }


def get_default_rules_path() -> Path:
    """Return the path to the bundled default YAML detection rules."""
    return Path(__file__).resolve().parent.parent / "rules" / "default_rules.yaml"


def _as_tuple(val: Any) -> tuple[str, ...]:
    if val is None:
        return ()
    if isinstance(val, str):
        return (val,)
    if isinstance(val, list):
        return tuple(str(item) for item in val)
    raise RuleLoadError(f"Expected string or list, got {type(val).__name__}")


def _parse_pattern_clauses(raw_clauses: Any, rule_id: str) -> tuple[PatternClause, ...]:
    if raw_clauses is None:
        return ()
    if not isinstance(raw_clauses, list):
        raise RuleLoadError(f"Rule {rule_id}: pattern list must be a YAML list")

    clauses: list[PatternClause] = []
    for idx, entry in enumerate(raw_clauses):
        if not isinstance(entry, dict):
            raise RuleLoadError(f"Rule {rule_id}: pattern #{idx} must be a mapping")
        raw_fields = entry.get("fields") or entry.get("field")
        if not raw_fields:
            raise RuleLoadError(f"Rule {rule_id}: pattern #{idx} requires 'field' or 'fields'")
        fields = _as_tuple(raw_fields)
        regex_str = entry.get("regex")
        if not isinstance(regex_str, str) or not regex_str:
            raise RuleLoadError(f"Rule {rule_id}: pattern #{idx} requires non-empty 'regex'")
        flags = re.IGNORECASE if entry.get("case_insensitive", True) else 0
        try:
            compiled = re.compile(regex_str, flags)
        except re.error as exc:
            raise RuleLoadError(f"Rule {rule_id}: invalid regex {regex_str!r}: {exc}") from exc
        clauses.append(
            PatternClause(
                fields=fields,
                pattern=compiled,
                negate=bool(entry.get("negate", False)),
            )
        )
    return tuple(clauses)


def _parse_match(raw_match: Any, rule_id: str) -> MatchCondition:
    if not isinstance(raw_match, dict):
        raise RuleLoadError(f"Rule {rule_id}: 'match' must be a YAML mapping")

    raw_fields = raw_match.get("fields", {})
    if not isinstance(raw_fields, dict):
        raise RuleLoadError(f"Rule {rule_id}: 'match.fields' must be a mapping")

    field_equals: dict[str, tuple[Any, ...]] = {}
    for key, val in raw_fields.items():
        if isinstance(val, list):
            field_equals[str(key)] = tuple(val)
        else:
            field_equals[str(key)] = (val,)

    off_hours_cond: OffHoursCondition | None = None
    if "off_hours" in raw_match and raw_match["off_hours"] is not None:
        oh = raw_match["off_hours"]
        if not isinstance(oh, dict):
            raise RuleLoadError(f"Rule {rule_id}: 'off_hours' must be a mapping")
        start_h = int(oh.get("start_hour", 20))
        end_h = int(oh.get("end_hour", 6))
        if not (0 <= start_h <= 23 and 0 <= end_h <= 23):
            raise RuleLoadError(f"Rule {rule_id}: off_hours values must be in 0..23")
        off_hours_cond = OffHoursCondition(start_hour=start_h, end_hour=end_h)

    return MatchCondition(
        source_formats=_as_tuple(raw_match.get("source_format")),
        event_types=_as_tuple(raw_match.get("event_type")),
        actions=_as_tuple(raw_match.get("action")),
        field_equals=field_equals,
        all_patterns=_parse_pattern_clauses(raw_match.get("patterns"), rule_id),
        any_patterns=_parse_pattern_clauses(raw_match.get("any_patterns"), rule_id),
        off_hours=off_hours_cond,
    )


def _parse_threshold(raw_threshold: Any, rule_id: str) -> ThresholdCondition | None:
    if raw_threshold is None:
        return None
    if not isinstance(raw_threshold, dict):
        raise RuleLoadError(f"Rule {rule_id}: 'threshold' must be a mapping")
    try:
        count = int(raw_threshold["count"])
        window_seconds = int(raw_threshold["window_seconds"])
    except (KeyError, TypeError, ValueError) as exc:
        raise RuleLoadError(
            f"Rule {rule_id}: threshold requires integer 'count' and 'window_seconds'"
        ) from exc

    if count < 1 or window_seconds < 1:
        raise RuleLoadError(f"Rule {rule_id}: threshold count and window_seconds must be >= 1")

    group_by = _as_tuple(raw_threshold.get("group_by") or ["source_ip"])
    if not group_by:
        raise RuleLoadError(f"Rule {rule_id}: threshold 'group_by' cannot be empty")
    distinct_field = raw_threshold.get("distinct_field")
    return ThresholdCondition(
        count=count,
        window_seconds=window_seconds,
        group_by=group_by,
        distinct_field=str(distinct_field) if distinct_field else None,
    )


def load_rules_from_dict(data: dict[str, Any], include_disabled: bool = False) -> list[DetectionRule]:
    """Validate and construct DetectionRule objects from a parsed YAML dictionary."""
    if not isinstance(data, dict) or "rules" not in data:
        raise RuleLoadError("Rule YAML root must be a mapping containing a 'rules' list")

    raw_rules = data["rules"]
    if not isinstance(raw_rules, list):
        raise RuleLoadError("'rules' must be a list of rule definitions")

    rules: list[DetectionRule] = []
    seen_ids: set[str] = set()

    for idx, entry in enumerate(raw_rules):
        if not isinstance(entry, dict):
            raise RuleLoadError(f"Rule entry #{idx} must be a mapping")

        rule_id = str(entry.get("id", "")).strip()
        if not rule_id:
            raise RuleLoadError(f"Rule entry #{idx} missing 'id'")
        if rule_id in seen_ids:
            raise RuleLoadError(f"Duplicate rule id: {rule_id!r}")
        seen_ids.add(rule_id)

        severity = str(entry.get("severity", "")).upper()
        if severity not in VALID_SEVERITIES:
            raise RuleLoadError(
                f"Rule {rule_id}: invalid severity {severity!r}; expected {VALID_SEVERITIES}"
            )

        raw_mitre = entry.get("mitre")
        if not isinstance(raw_mitre, dict):
            raise RuleLoadError(f"Rule {rule_id}: missing 'mitre' mapping")
        for req_key in ("tactic", "technique_id", "technique_name"):
            if not raw_mitre.get(req_key):
                raise RuleLoadError(f"Rule {rule_id}: mitre missing '{req_key}'")

        mitre = MitreMetadata(
            tactic=str(raw_mitre["tactic"]),
            technique_id=str(raw_mitre["technique_id"]),
            technique_name=str(raw_mitre["technique_name"]),
        )

        enabled = bool(entry.get("enabled", True))
        if not enabled and not include_disabled:
            continue

        steps = _as_tuple(entry.get("containment_steps"))
        rule = DetectionRule(
            id=rule_id,
            name=str(entry.get("name") or rule_id),
            description=str(entry.get("description") or "").strip(),
            severity=severity,
            mitre=mitre,
            match=_parse_match(entry.get("match", {}), rule_id),
            threshold=_parse_threshold(entry.get("threshold"), rule_id),
            enabled=enabled,
            containment_steps=steps,
        )
        rules.append(rule)

    return rules


def load_rules(
    path: str | Path | None = None,
    include_disabled: bool = False,
) -> list[DetectionRule]:
    """Load and validate detection rules from a YAML file path."""
    rules_path = Path(path) if path is not None else get_default_rules_path()
    if not rules_path.is_file():
        raise FileNotFoundError(f"Rules file not found: {rules_path}")

    with rules_path.open("r", encoding="utf-8") as handle:
        try:
            data = yaml.safe_load(handle)
        except yaml.YAMLError as exc:
            raise RuleLoadError(f"Failed to parse YAML rules file {rules_path}: {exc}") from exc

    return load_rules_from_dict(data, include_disabled=include_disabled)
