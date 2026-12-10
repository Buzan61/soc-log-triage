"""SOC analyst incident triage report generation in JSON and Markdown formats."""

from __future__ import annotations

import json
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

from soc_triage.correlator import SEVERITY_RANK, Alert, Incident
from soc_triage.parsers import LogEvent


def _iso(dt: datetime | None) -> str | None:
    if dt is None:
        return None
    return dt.astimezone(timezone.utc).isoformat()


def _max_severity(severities: Iterable[str]) -> str:
    sev_list = list(severities)
    if not sev_list:
        return "LOW"
    return max(sev_list, key=lambda s: SEVERITY_RANK.get(s, 0))


def build_report_payload(
    events: list[LogEvent],
    alerts: list[Alert],
    incidents: list[Incident],
    top_ip_limit: int = 10,
) -> dict[str, Any]:
    """Build a structured, JSON-serializable SOC triage report dictionary."""
    severity_counts = {sev: 0 for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW")}
    for inc in incidents:
        if inc.severity in severity_counts:
            severity_counts[inc.severity] += 1

    timestamps = [ev.timestamp for ev in events]
    time_start = min(timestamps) if timestamps else None
    time_end = max(timestamps) if timestamps else None

    # MITRE ATT&CK Matrix Summary
    mitre_stats: dict[str, dict[str, Any]] = {}
    for alert in alerts:
        tid = alert.mitre.technique_id
        entry = mitre_stats.setdefault(
            tid,
            {
                "technique_id": tid,
                "technique_name": alert.mitre.technique_name,
                "tactic": alert.mitre.tactic,
                "alert_count": 0,
                "incident_ids": set(),
                "severities": [],
            },
        )
        entry["alert_count"] += 1
        entry["severities"].append(alert.severity)

    for inc in incidents:
        for alert in inc.alerts:
            tid = alert.mitre.technique_id
            if tid in mitre_stats:
                mitre_stats[tid]["incident_ids"].add(inc.incident_id)
                mitre_stats[tid]["severities"].append(inc.severity)

    mitre_matrix = sorted(
        [
            {
                "tactic": item["tactic"],
                "technique_id": item["technique_id"],
                "technique_name": item["technique_name"],
                "incident_count": len(item["incident_ids"]),
                "alert_count": item["alert_count"],
                "max_severity": _max_severity(item["severities"]),
            }
            for item in mitre_stats.values()
        ],
        key=lambda m: (-SEVERITY_RANK[m["max_severity"]], -m["incident_count"], m["technique_id"]),
    )

    # Top Offending IPs
    ip_stats: dict[str, dict[str, Any]] = defaultdict(
        lambda: {
            "incident_ids": set(),
            "alert_count": 0,
            "event_count": 0,
            "techniques": set(),
            "severities": [],
        }
    )
    for inc in incidents:
        for ip in inc.source_ips:
            entry = ip_stats[ip]
            entry["incident_ids"].add(inc.incident_id)
            entry["severities"].append(inc.severity)
            for tech in inc.mitre_techniques:
                entry["techniques"].add(tech.technique_id)

    for alert in alerts:
        if alert.source_ip:
            entry = ip_stats[alert.source_ip]
            entry["alert_count"] += 1
            entry["event_count"] += alert.event_count
            entry["severities"].append(alert.severity)
            entry["techniques"].add(alert.mitre.technique_id)

    top_offending_ips = sorted(
        [
            {
                "source_ip": ip,
                "incident_count": len(data["incident_ids"]),
                "alert_count": data["alert_count"],
                "event_count": data["event_count"],
                "techniques": sorted(data["techniques"]),
                "max_severity": _max_severity(data["severities"]),
            }
            for ip, data in ip_stats.items()
        ],
        key=lambda row: (
            -SEVERITY_RANK[row["max_severity"]],
            -row["incident_count"],
            -row["event_count"],
            row["source_ip"],
        ),
    )[:top_ip_limit]

    # Consolidated Containment Playbook Steps
    consolidated_playbook: list[dict[str, Any]] = []
    seen_steps: set[str] = set()
    for inc in incidents:
        for step in inc.containment_playbook:
            if step not in seen_steps:
                seen_steps.add(step)
                consolidated_playbook.append(
                    {
                        "priority_severity": inc.severity,
                        "incident_id": inc.incident_id,
                        "action": step,
                    }
                )

    return {
        "generated_at": _iso(datetime.now(timezone.utc)),
        "executive_summary": {
            "total_events_analyzed": len(events),
            "total_alerts": len(alerts),
            "total_incidents": len(incidents),
            "severity_breakdown": severity_counts,
            "unique_offending_ips": len(ip_stats),
            "unique_mitre_techniques": len(mitre_matrix),
            "time_window": {
                "start": _iso(time_start),
                "end": _iso(time_end),
            },
        },
        "mitre_attack_matrix": mitre_matrix,
        "top_offending_ips": top_offending_ips,
        "incidents": [inc.to_dict() for inc in incidents],
        "containment_playbook": consolidated_playbook,
    }


def render_json(
    events: list[LogEvent],
    alerts: list[Alert],
    incidents: list[Incident],
    indent: int = 2,
) -> str:
    """Render a SOC triage report as formatted JSON."""
    payload = build_report_payload(events, alerts, incidents)
    return json.dumps(payload, indent=indent)


def render_markdown(
    events: list[LogEvent],
    alerts: list[Alert],
    incidents: list[Incident],
) -> str:
    """Render a SOC analyst incident triage report as structured Markdown."""
    payload = build_report_payload(events, alerts, incidents)
    summary = payload["executive_summary"]
    sev = summary["severity_breakdown"]
    tw = summary["time_window"]

    lines: list[str] = [
        "# SOC Incident Triage Report",
        "",
        f"**Generated:** {payload['generated_at']}",
        f"**Observation Window:** {tw['start'] or 'N/A'} to {tw['end'] or 'N/A'}",
        "",
        "## Executive Summary",
        "",
        f"- **Events Analyzed:** {summary['total_events_analyzed']}",
        f"- **Alerts Triggered:** {summary['total_alerts']}",
        f"- **Correlated Incidents:** {summary['total_incidents']}",
        f"- **Unique Offending IPs:** {summary['unique_offending_ips']}",
        f"- **MITRE ATT&CK Techniques Observed:** {summary['unique_mitre_techniques']}",
        "",
        "| Severity | Incident Count |",
        "| --- | ---: |",
    ]
    for level in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
        lines.append(f"| {level} | {sev[level]} |")

    lines.extend(["", "## MITRE ATT&CK Matrix Summary", ""])
    if payload["mitre_attack_matrix"]:
        lines.extend(
            [
                "| Tactic | Technique ID | Technique Name | Incidents | Alerts | Max Severity |",
                "| --- | --- | --- | ---: | ---: | --- |",
            ]
        )
        for row in payload["mitre_attack_matrix"]:
            lines.append(
                f"| {row['tactic']} | {row['technique_id']} | {row['technique_name']} | "
                f"{row['incident_count']} | {row['alert_count']} | {row['max_severity']} |"
            )
    else:
        lines.append("_No MITRE ATT&CK techniques triggered._")

    lines.extend(["", "## Top Offending IPs", ""])
    if payload["top_offending_ips"]:
        lines.extend(
            [
                "| Source IP | Incidents | Alerts | Events | Techniques | Max Severity |",
                "| --- | ---: | ---: | ---: | --- | --- |",
            ]
        )
        for row in payload["top_offending_ips"]:
            techs = ", ".join(row["techniques"])
            lines.append(
                f"| {row['source_ip']} | {row['incident_count']} | {row['alert_count']} | "
                f"{row['event_count']} | {techs} | {row['max_severity']} |"
            )
    else:
        lines.append("_No offending source IPs observed._")

    lines.extend(["", "## Prioritized Incidents", ""])
    if payload["incidents"]:
        for inc in payload["incidents"]:
            lines.extend(
                [
                    f"### [{inc['severity']}] {inc['incident_id']}: {inc['title']}",
                    "",
                    f"- **Priority Score:** {inc['priority_score']}",
                    f"- **Entity:** {inc['entity']}",
                    f"- **Window:** {inc['first_seen']} -> {inc['last_seen']}",
                    f"- **Source IPs:** {', '.join(inc['source_ips']) or 'N/A'}",
                    f"- **Hosts:** {', '.join(inc['hosts']) or 'N/A'}",
                    f"- **Users:** {', '.join(inc['users']) or 'N/A'}",
                    f"- **Alerts / Events:** {inc['alert_count']} / {inc['event_count']}",
                    "",
                    "**Timeline:**",
                    "",
                ]
            )
            for item in inc["timeline"]:
                lines.append(
                    f"- `{item['timestamp']}` [{item['severity']}] "
                    f"**{item['rule_id']}** ({item['technique_id']}): {item['summary']}"
                )
            if inc["containment_playbook"]:
                lines.extend(["", "**Incident Containment Steps:**", ""])
                for idx, step in enumerate(inc["containment_playbook"], start=1):
                    lines.append(f"{idx}. {step}")
            lines.append("")
    else:
        lines.append("_No security incidents detected._")

    lines.extend(["", "## Containment Playbook Steps", ""])
    if payload["containment_playbook"]:
        for idx, item in enumerate(payload["containment_playbook"], start=1):
            lines.append(
                f"{idx}. **[{item['priority_severity']} / {item['incident_id']}]** {item['action']}"
            )
    else:
        lines.append("_No containment actions required._")

    lines.append("")
    return "\n".join(lines)


def export_report(
    events: list[LogEvent],
    alerts: list[Alert],
    incidents: list[Incident],
    fmt: str = "markdown",
    output_path: str | Path | None = None,
) -> str:
    """Render a report in 'json' or 'markdown' format and optionally write to disk."""
    norm_fmt = fmt.lower()
    if norm_fmt in ("md", "markdown"):
        rendered = render_markdown(events, alerts, incidents)
    elif norm_fmt == "json":
        rendered = render_json(events, alerts, incidents)
    else:
        raise ValueError(f"Unsupported report format {fmt!r}; expected 'json' or 'markdown'")

    if output_path is not None:
        out = Path(output_path)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(rendered, encoding="utf-8")

    return rendered
