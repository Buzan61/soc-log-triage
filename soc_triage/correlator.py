"""Rule execution, alert deduplication, and multi-signal incident correlation."""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Iterable

from soc_triage.parsers import LogEvent
from soc_triage.rules import DetectionRule, MitreMetadata

SEVERITY_RANK: dict[str, int] = {
    "CRITICAL": 4,
    "HIGH": 3,
    "MEDIUM": 2,
    "LOW": 1,
}

_ESCALATION_MAP: dict[str, str] = {
    "LOW": "MEDIUM",
    "MEDIUM": "HIGH",
    "HIGH": "CRITICAL",
    "CRITICAL": "CRITICAL",
}

CORRELATION_MODES = ("auto", "source_ip", "host", "technique")


@dataclass(frozen=True)
class Alert:
    """Normalized detection alert triggered by a rule against one or more LogEvents."""

    alert_id: str
    rule_id: str
    rule_name: str
    severity: str
    mitre: MitreMetadata
    timestamp: datetime
    end_timestamp: datetime
    source_ip: str | None
    host: str | None
    user: str | None
    matched_events: tuple[LogEvent, ...]
    summary: str
    containment_steps: tuple[str, ...] = ()

    @property
    def event_count(self) -> int:
        return len(self.matched_events)

    @property
    def entity_key(self) -> str:
        return self.source_ip or self.host or self.mitre.technique_id

    def to_dict(self) -> dict[str, object]:
        return {
            "alert_id": self.alert_id,
            "rule_id": self.rule_id,
            "rule_name": self.rule_name,
            "severity": self.severity,
            "mitre": self.mitre.to_dict(),
            "timestamp": self.timestamp.astimezone(timezone.utc).isoformat(),
            "end_timestamp": self.end_timestamp.astimezone(timezone.utc).isoformat(),
            "source_ip": self.source_ip,
            "host": self.host,
            "user": self.user,
            "event_count": self.event_count,
            "summary": self.summary,
            "containment_steps": list(self.containment_steps),
        }


@dataclass(frozen=True)
class TimelineEntry:
    """Chronological incident timeline item summarizing an alert or event milestone."""

    timestamp: datetime
    alert_id: str
    rule_id: str
    rule_name: str
    severity: str
    technique_id: str
    tactic: str
    event_count: int
    summary: str

    def to_dict(self) -> dict[str, object]:
        return {
            "timestamp": self.timestamp.astimezone(timezone.utc).isoformat(),
            "alert_id": self.alert_id,
            "rule_id": self.rule_id,
            "rule_name": self.rule_name,
            "severity": self.severity,
            "technique_id": self.technique_id,
            "tactic": self.tactic,
            "event_count": self.event_count,
            "summary": self.summary,
        }


@dataclass(frozen=True)
class Incident:
    """Prioritized SOC incident correlating one or more deduplicated alerts."""

    incident_id: str
    title: str
    severity: str
    priority_score: int
    entity: str
    first_seen: datetime
    last_seen: datetime
    source_ips: tuple[str, ...]
    hosts: tuple[str, ...]
    users: tuple[str, ...]
    mitre_techniques: tuple[MitreMetadata, ...]
    alerts: tuple[Alert, ...]
    timeline: tuple[TimelineEntry, ...]
    containment_playbook: tuple[str, ...]
    event_count: int

    def to_dict(self) -> dict[str, object]:
        return {
            "incident_id": self.incident_id,
            "title": self.title,
            "severity": self.severity,
            "priority_score": self.priority_score,
            "entity": self.entity,
            "first_seen": self.first_seen.astimezone(timezone.utc).isoformat(),
            "last_seen": self.last_seen.astimezone(timezone.utc).isoformat(),
            "source_ips": list(self.source_ips),
            "hosts": list(self.hosts),
            "users": list(self.users),
            "mitre_techniques": [m.to_dict() for m in self.mitre_techniques],
            "alert_count": len(self.alerts),
            "event_count": self.event_count,
            "alerts": [a.to_dict() for a in self.alerts],
            "timeline": [t.to_dict() for t in self.timeline],
            "containment_playbook": list(self.containment_playbook),
        }


def _first_non_none(events: Iterable[LogEvent], attr: str) -> str | None:
    for ev in events:
        val = getattr(ev, attr, None)
        if val:
            return str(val)
    return None


def _unique_ordered(values: Iterable[str | None]) -> tuple[str, ...]:
    seen: set[str] = set()
    ordered: list[str] = []
    for val in values:
        if val and val not in seen:
            seen.add(val)
            ordered.append(val)
    return tuple(ordered)


def _evaluate_pattern_rule(rule: DetectionRule, sorted_events: list[LogEvent]) -> list[Alert]:
    alerts: list[Alert] = []
    for ev in sorted_events:
        if not rule.match.matches(ev):
            continue
        actor = ev.source_ip or ev.host or "unknown"
        summary = f"{rule.name} observed from {actor}"
        if ev.user:
            summary += f" (user={ev.user})"
        if ev.path:
            summary += f" on {ev.path}"
        alerts.append(
            Alert(
                alert_id="",
                rule_id=rule.id,
                rule_name=rule.name,
                severity=rule.severity,
                mitre=rule.mitre,
                timestamp=ev.timestamp,
                end_timestamp=ev.timestamp,
                source_ip=ev.source_ip,
                host=ev.host,
                user=ev.user,
                matched_events=(ev,),
                summary=summary,
                containment_steps=rule.containment_steps,
            )
        )
    return alerts


def _evaluate_threshold_rule(rule: DetectionRule, sorted_events: list[LogEvent]) -> list[Alert]:
    assert rule.threshold is not None
    thresh = rule.threshold
    window = timedelta(seconds=thresh.window_seconds)

    grouped: dict[tuple[object, ...], list[LogEvent]] = defaultdict(list)
    for ev in sorted_events:
        if not rule.match.matches(ev):
            continue
        key = tuple(ev.get_field(field_name) for field_name in thresh.group_by)
        if all(part is None for part in key):
            continue
        grouped[key].append(ev)

    alerts: list[Alert] = []
    for key, group_events in grouped.items():
        left = 0
        triggered_ranges: list[tuple[int, int]] = []

        for right, ev in enumerate(group_events):
            while ev.timestamp - group_events[left].timestamp > window:
                left += 1
            window_slice = group_events[left : right + 1]
            if thresh.distinct_field:
                metric = len(
                    {
                        item.get_field(thresh.distinct_field)
                        for item in window_slice
                        if item.get_field(thresh.distinct_field) is not None
                    }
                )
            else:
                metric = len(window_slice)

            if metric >= thresh.count:
                if triggered_ranges:
                    prev_l, prev_r = triggered_ranges[-1]
                    if left <= prev_r or group_events[left].timestamp <= group_events[prev_r].timestamp + window:
                        triggered_ranges[-1] = (prev_l, right)
                        continue
                triggered_ranges.append((left, right))

        for start_idx, end_idx in triggered_ranges:
            burst = tuple(group_events[start_idx : end_idx + 1])
            src_ip = _first_non_none(burst, "source_ip")
            host = _first_non_none(burst, "host")
            user = _first_non_none(burst, "user")
            key_label = ", ".join(str(p) for p in key if p is not None) or "unknown"
            if thresh.distinct_field:
                distinct_vals = len(
                    {
                        ev.get_field(thresh.distinct_field)
                        for ev in burst
                        if ev.get_field(thresh.distinct_field) is not None
                    }
                )
                summary = (
                    f"{rule.name}: {distinct_vals} distinct {thresh.distinct_field} values "
                    f"across {len(burst)} events for {key_label} within {thresh.window_seconds}s"
                )
            else:
                summary = (
                    f"{rule.name}: {len(burst)} matching events for {key_label} "
                    f"within {thresh.window_seconds}s"
                )
            alerts.append(
                Alert(
                    alert_id="",
                    rule_id=rule.id,
                    rule_name=rule.name,
                    severity=rule.severity,
                    mitre=rule.mitre,
                    timestamp=burst[0].timestamp,
                    end_timestamp=burst[-1].timestamp,
                    source_ip=src_ip,
                    host=host,
                    user=user,
                    matched_events=burst,
                    summary=summary,
                    containment_steps=rule.containment_steps,
                )
            )
    return alerts


def evaluate_rules(
    events: Iterable[LogEvent],
    rules: Iterable[DetectionRule],
) -> list[Alert]:
    """Evaluate enabled detection rules against normalized events and return raw alerts."""
    sorted_events = sorted(events, key=lambda ev: ev.timestamp)
    raw_alerts: list[Alert] = []

    for rule in rules:
        if not rule.enabled:
            continue
        if rule.threshold is not None:
            raw_alerts.extend(_evaluate_threshold_rule(rule, sorted_events))
        else:
            raw_alerts.extend(_evaluate_pattern_rule(rule, sorted_events))

    raw_alerts.sort(key=lambda a: (a.timestamp, -SEVERITY_RANK[a.severity], a.rule_id))
    return [
        Alert(
            alert_id=f"ALT-{idx:04d}",
            rule_id=a.rule_id,
            rule_name=a.rule_name,
            severity=a.severity,
            mitre=a.mitre,
            timestamp=a.timestamp,
            end_timestamp=a.end_timestamp,
            source_ip=a.source_ip,
            host=a.host,
            user=a.user,
            matched_events=a.matched_events,
            summary=a.summary,
            containment_steps=a.containment_steps,
        )
        for idx, a in enumerate(raw_alerts, start=1)
    ]


def deduplicate_alerts(alerts: Iterable[Alert]) -> list[Alert]:
    """Merge repeated alerts sharing (rule_id, entity_key, technique_id) cleanly."""
    grouped: dict[tuple[str, str, str], list[Alert]] = defaultdict(list)
    for alert in alerts:
        key = (alert.rule_id, alert.entity_key, alert.mitre.technique_id)
        grouped[key].append(alert)

    deduped: list[Alert] = []
    for _, group in grouped.items():
        group.sort(key=lambda a: (a.timestamp, a.end_timestamp))
        if len(group) == 1:
            deduped.append(group[0])
            continue

        seen_events: set[tuple[datetime, str]] = set()
        merged_events: list[LogEvent] = []
        for alert in group:
            for ev in alert.matched_events:
                ev_sig = (ev.timestamp, ev.raw or ev.message)
                if ev_sig not in seen_events:
                    seen_events.add(ev_sig)
                    merged_events.append(ev)
        merged_events.sort(key=lambda ev: ev.timestamp)

        first = group[0]
        last = group[-1]
        summary = (
            f"{first.rule_name} ({len(merged_events)} events across {len(group)} detections) "
            f"for {first.entity_key}"
        )
        deduped.append(
            Alert(
                alert_id=first.alert_id,
                rule_id=first.rule_id,
                rule_name=first.rule_name,
                severity=first.severity,
                mitre=first.mitre,
                timestamp=merged_events[0].timestamp if merged_events else first.timestamp,
                end_timestamp=merged_events[-1].timestamp if merged_events else last.end_timestamp,
                source_ip=_first_non_none(merged_events, "source_ip") or first.source_ip,
                host=_first_non_none(merged_events, "host") or first.host,
                user=_first_non_none(merged_events, "user") or first.user,
                matched_events=tuple(merged_events),
                summary=summary,
                containment_steps=first.containment_steps,
            )
        )

    deduped.sort(key=lambda a: (a.timestamp, -SEVERITY_RANK[a.severity], a.rule_id))
    return [
        Alert(
            alert_id=f"ALT-{idx:04d}",
            rule_id=a.rule_id,
            rule_name=a.rule_name,
            severity=a.severity,
            mitre=a.mitre,
            timestamp=a.timestamp,
            end_timestamp=a.end_timestamp,
            source_ip=a.source_ip,
            host=a.host,
            user=a.user,
            matched_events=a.matched_events,
            summary=a.summary,
            containment_steps=a.containment_steps,
        )
        for idx, a in enumerate(deduped, start=1)
    ]


def _correlation_key(alert: Alert, mode: str) -> str:
    if mode not in CORRELATION_MODES:
        raise ValueError(f"Unsupported correlate_by mode {mode!r}; expected {CORRELATION_MODES}")
    if mode in ("auto", "source_ip"):
        return alert.source_ip or alert.host or alert.mitre.technique_id
    if mode == "host":
        return alert.host or alert.source_ip or alert.mitre.technique_id
    # mode == "technique"
    entity = alert.source_ip or alert.host or "unknown"
    return f"{entity}:{alert.mitre.technique_id}"


def correlate_alerts(
    alerts: Iterable[Alert],
    correlate_by: str = "auto",
    deduplicate: bool = True,
) -> list[Incident]:
    """Correlate alerts by source IP/host/technique into prioritized Incidents."""
    prepared = deduplicate_alerts(alerts) if deduplicate else list(alerts)
    if not prepared:
        return []

    buckets: dict[str, list[Alert]] = defaultdict(list)
    for alert in prepared:
        buckets[_correlation_key(alert, correlate_by)].append(alert)

    incidents: list[Incident] = []
    for entity, group_alerts in buckets.items():
        group_alerts.sort(key=lambda a: (a.timestamp, a.end_timestamp, a.rule_id))

        # Deduplicate MITRE techniques preserving order
        tech_by_id: dict[str, MitreMetadata] = {}
        for a in group_alerts:
            tech_by_id.setdefault(a.mitre.technique_id, a.mitre)
        mitre_list = tuple(tech_by_id.values())

        max_sev = max(group_alerts, key=lambda a: SEVERITY_RANK[a.severity]).severity
        # Multi-technique escalation for correlated activity
        incident_severity = _ESCALATION_MAP[max_sev] if len(mitre_list) >= 2 else max_sev

        unique_events: set[tuple[datetime, str]] = set()
        for a in group_alerts:
            for ev in a.matched_events:
                unique_events.add((ev.timestamp, ev.raw or ev.message))
        total_events = len(unique_events)

        priority_score = (
            SEVERITY_RANK[incident_severity] * 100
            + len(mitre_list) * 20
            + len(group_alerts) * 5
            + min(total_events, 50)
        )

        source_ips = _unique_ordered(a.source_ip for a in group_alerts)
        hosts = _unique_ordered(a.host for a in group_alerts)
        users = _unique_ordered(
            ev.user for a in group_alerts for ev in a.matched_events
        )

        timeline = tuple(
            TimelineEntry(
                timestamp=a.timestamp,
                alert_id=a.alert_id,
                rule_id=a.rule_id,
                rule_name=a.rule_name,
                severity=a.severity,
                technique_id=a.mitre.technique_id,
                tactic=a.mitre.tactic,
                event_count=a.event_count,
                summary=a.summary,
            )
            for a in group_alerts
        )

        # Prioritize containment steps from highest-severity alerts first
        ranked_alerts = sorted(
            group_alerts, key=lambda a: (-SEVERITY_RANK[a.severity], a.timestamp)
        )
        playbook = _unique_ordered(
            step for a in ranked_alerts for step in a.containment_steps
        )

        tech_ids = ", ".join(m.technique_id for m in mitre_list)
        if len(mitre_list) >= 2:
            title = f"Multi-Stage Activity from {entity} ({tech_ids})"
        else:
            title = f"{group_alerts[0].rule_name} - {entity} ({tech_ids})"

        incidents.append(
            Incident(
                incident_id="",
                title=title,
                severity=incident_severity,
                priority_score=priority_score,
                entity=entity,
                first_seen=min(a.timestamp for a in group_alerts),
                last_seen=max(a.end_timestamp for a in group_alerts),
                source_ips=source_ips,
                hosts=hosts,
                users=users,
                mitre_techniques=mitre_list,
                alerts=tuple(group_alerts),
                timeline=timeline,
                containment_playbook=playbook,
                event_count=total_events,
            )
        )

    incidents.sort(
        key=lambda inc: (-SEVERITY_RANK[inc.severity], -inc.priority_score, inc.first_seen, inc.entity)
    )
    return [
        Incident(
            incident_id=f"INC-{idx:04d}",
            title=inc.title,
            severity=inc.severity,
            priority_score=inc.priority_score,
            entity=inc.entity,
            first_seen=inc.first_seen,
            last_seen=inc.last_seen,
            source_ips=inc.source_ips,
            hosts=inc.hosts,
            users=inc.users,
            mitre_techniques=inc.mitre_techniques,
            alerts=inc.alerts,
            timeline=inc.timeline,
            containment_playbook=inc.containment_playbook,
            event_count=inc.event_count,
        )
        for idx, inc in enumerate(incidents, start=1)
    ]


class Correlator:
    """High-level detection and incident correlation orchestrator."""

    def __init__(
        self,
        rules: Iterable[DetectionRule],
        correlate_by: str = "auto",
        deduplicate: bool = True,
    ) -> None:
        if correlate_by not in CORRELATION_MODES:
            raise ValueError(
                f"Unsupported correlate_by mode {correlate_by!r}; expected {CORRELATION_MODES}"
            )
        self.rules = tuple(rules)
        self.correlate_by = correlate_by
        self.deduplicate = deduplicate

    def run(
        self,
        events: Iterable[LogEvent],
        min_severity: str | None = None,
    ) -> tuple[list[Alert], list[Incident]]:
        """Execute rules, deduplicate alerts, and return prioritized incidents."""
        raw_alerts = evaluate_rules(events, self.rules)
        deduped = deduplicate_alerts(raw_alerts) if self.deduplicate else raw_alerts
        incidents = correlate_alerts(
            deduped, correlate_by=self.correlate_by, deduplicate=False
        )

        if min_severity:
            sev_upper = min_severity.upper()
            if sev_upper not in SEVERITY_RANK:
                raise ValueError(f"Invalid severity filter: {min_severity!r}")
            min_rank = SEVERITY_RANK[sev_upper]
            deduped = [a for a in deduped if SEVERITY_RANK[a.severity] >= min_rank]
            incidents = [i for i in incidents if SEVERITY_RANK[i.severity] >= min_rank]

        return deduped, incidents
