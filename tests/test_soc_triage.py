"""Comprehensive pytest suite for the SOC Log Triage & Detection Engine."""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from soc_triage.cli import main as cli_main
from soc_triage.correlator import (
    Correlator,
    correlate_alerts,
    deduplicate_alerts,
    evaluate_rules,
)
from soc_triage.parsers import (
    LogEvent,
    LogParseError,
    parse_auth_log_line,
    parse_files,
    parse_jsonl_line,
    parse_line,
    parse_lines,
    parse_web_access_line,
)
from soc_triage.reporter import build_report_payload, export_report, render_json, render_markdown
from soc_triage.rules import (
    RuleLoadError,
    get_default_rules_path,
    load_rules,
    load_rules_from_dict,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
SAMPLES_DIR = REPO_ROOT / "samples"


# ---------------------------------------------------------------------------
# Parser tests
# ---------------------------------------------------------------------------


def test_parse_auth_log_ssh_and_sudo() -> None:
    failed_line = (
        "Dec 10 02:14:01 prod-web-01 sshd[4101]: "
        "Failed password for invalid user admin from 203.0.113.45 port 54110 ssh2"
    )
    ev_fail = parse_auth_log_line(failed_line, default_year=2026)
    assert ev_fail.source_format == "auth_log"
    assert ev_fail.event_type == "ssh_failed_login"
    assert ev_fail.action == "failed"
    assert ev_fail.user == "admin"
    assert ev_fail.source_ip == "203.0.113.45"
    assert ev_fail.host == "prod-web-01"
    assert ev_fail.timestamp == datetime(2026, 12, 10, 2, 14, 1, tzinfo=timezone.utc)

    accepted_line = (
        "Dec 10 02:18:22 prod-web-01 sshd[4190]: "
        "Accepted password for admin from 198.51.100.77 port 49210 ssh2"
    )
    ev_ok = parse_auth_log_line(accepted_line, default_year=2026)
    assert ev_ok.event_type == "ssh_accepted_login"
    assert ev_ok.action == "accepted"
    assert ev_ok.user == "admin"
    assert ev_ok.source_ip == "198.51.100.77"

    sudo_line = (
        "Dec 10 02:19:05 prod-web-01 sudo:    admin : "
        "TTY=pts/0 ; PWD=/home/admin ; USER=root ; COMMAND=/bin/bash"
    )
    ev_sudo = parse_auth_log_line(sudo_line, default_year=2026)
    assert ev_sudo.event_type == "sudo_exec"
    assert ev_sudo.user == "admin"
    assert ev_sudo.metadata["target_user"] == "root"
    assert ev_sudo.metadata["command"] == "/bin/bash"


def test_parse_web_access_combined_and_url_decoding() -> None:
    line = (
        '192.0.2.88 - - [10/Dec/2026:03:12:04 +0000] '
        '"GET /products?id=1\'%20OR%20\'1\'=\'1 HTTP/1.1" 200 1542 "-" "sqlmap/1.7"'
    )
    ev = parse_web_access_line(line)
    assert ev.source_format == "web_access"
    assert ev.event_type == "http_request"
    assert ev.source_ip == "192.0.2.88"
    assert ev.http_method == "GET"
    assert ev.status_code == 200
    assert ev.user_agent == "sqlmap/1.7"
    assert "OR '1'='1" in ev.metadata["decoded_path"]
    assert ev.timestamp == datetime(2026, 12, 10, 3, 12, 4, tzinfo=timezone.utc)


def test_parse_jsonl_and_auto_detection() -> None:
    raw = json.dumps(
        {
            "timestamp": "2026-12-10T02:10:05Z",
            "source_ip": "203.0.113.45",
            "dest_port": 22,
            "host": "fw-edge-01",
            "event_type": "port_scan_probe",
            "action": "deny",
            "message": "SYN probe blocked",
        }
    )
    ev = parse_line(raw, fmt="auto")
    assert ev is not None
    assert ev.source_format == "jsonl"
    assert ev.dest_port == 22
    assert ev.event_type == "port_scan_probe"

    # Blank/comment lines return None; strict mode rejects malformed input
    assert parse_line("# comment", fmt="auto") is None
    assert parse_line("   ", fmt="auto") is None
    with pytest.raises(LogParseError):
        parse_jsonl_line("{not-json}")

    events, stats = parse_lines(
        ["# header", "", raw, "garbage unparseable line"],
        fmt="auto",
        strict=False,
    )
    assert len(events) == 1
    assert stats.parsed_events == 1
    assert stats.skipped_blank_or_comment == 2
    assert stats.parse_errors == 1


# ---------------------------------------------------------------------------
# Rule loading & validation tests
# ---------------------------------------------------------------------------


def test_load_default_rules_covers_required_mitre_techniques() -> None:
    rules = load_rules(get_default_rules_path())
    assert len(rules) >= 7
    techniques = {r.mitre.technique_id for r in rules}
    assert {"T1110", "T1190", "T1078", "T1548", "T1046"}.issubset(techniques)


def test_rule_validation_errors() -> None:
    base_rule = {
        "id": "TST-001",
        "name": "Test Rule",
        "severity": "HIGH",
        "mitre": {
            "tactic": "Discovery",
            "technique_id": "T1046",
            "technique_name": "Network Service Discovery",
        },
        "match": {"event_type": "port_scan_probe"},
    }

    with pytest.raises(RuleLoadError, match="invalid severity"):
        load_rules_from_dict({"rules": [{**base_rule, "severity": "EXTREME"}]})

    with pytest.raises(RuleLoadError, match="Duplicate rule id"):
        load_rules_from_dict({"rules": [base_rule, base_rule]})

    bad_regex_rule = {
        **base_rule,
        "match": {
            "patterns": [{"field": "path", "regex": "[unclosed"}],
        },
    }
    with pytest.raises(RuleLoadError, match="invalid regex"):
        load_rules_from_dict({"rules": [bad_regex_rule]})


# ---------------------------------------------------------------------------
# Threshold, burst, deduplication & correlation tests
# ---------------------------------------------------------------------------


def test_threshold_sliding_window_boundaries() -> None:
    rules = load_rules_from_dict(
        {
            "rules": [
                {
                    "id": "BRUTE-1",
                    "name": "Brute Force",
                    "severity": "HIGH",
                    "mitre": {
                        "tactic": "Credential Access",
                        "technique_id": "T1110",
                        "technique_name": "Brute Force",
                    },
                    "match": {"event_type": "ssh_failed_login"},
                    "threshold": {
                        "count": 5,
                        "window_seconds": 120,
                        "group_by": ["source_ip"],
                    },
                }
            ]
        }
    )

    t0 = datetime(2026, 12, 10, 10, 0, 0, tzinfo=timezone.utc)
    # 4 events within 120s -> should NOT trigger
    four_events = [
        LogEvent(
            timestamp=t0 + timedelta(seconds=i * 10),
            source_format="auth_log",
            source_ip="203.0.113.10",
            event_type="ssh_failed_login",
        )
        for i in range(4)
    ]
    assert evaluate_rules(four_events, rules) == []

    # 5 events spread >120s (at 0, 10, 20, 30, 150) -> window only has 4 max -> should NOT trigger
    spread_events = four_events + [
        LogEvent(
            timestamp=t0 + timedelta(seconds=150),
            source_format="auth_log",
            source_ip="203.0.113.10",
            event_type="ssh_failed_login",
        )
    ]
    assert evaluate_rules(spread_events, rules) == []

    # 6 events in 50s -> triggers 1 coalesced burst alert containing all 6 events
    burst_events = [
        LogEvent(
            timestamp=t0 + timedelta(seconds=i * 10),
            source_format="auth_log",
            source_ip="203.0.113.10",
            event_type="ssh_failed_login",
        )
        for i in range(6)
    ]
    alerts = evaluate_rules(burst_events, rules)
    assert len(alerts) == 1
    assert alerts[0].event_count == 6
    assert alerts[0].source_ip == "203.0.113.10"


def test_deduplication_and_multi_technique_escalation() -> None:
    rules = load_rules()
    t0 = datetime(2026, 12, 10, 2, 0, 0, tzinfo=timezone.utc)

    # Attacker 203.0.113.55 runs a port scan (T1046, MEDIUM) + SSH brute force (T1110, HIGH)
    events = [
        LogEvent(
            timestamp=t0 + timedelta(seconds=i * 5),
            source_format="jsonl",
            source_ip="203.0.113.55",
            dest_port=port,
            host="fw-edge-01",
            event_type="port_scan_probe",
            raw=f"scan-{port}",
        )
        for i, port in enumerate((22, 80, 443, 3306, 8080))
    ] + [
        LogEvent(
            timestamp=t0 + timedelta(seconds=60 + i * 5),
            source_format="auth_log",
            source_ip="203.0.113.55",
            host="prod-web-01",
            user="root",
            event_type="ssh_failed_login",
            raw=f"fail-{i}",
        )
        for i in range(5)
    ]

    correlator = Correlator(rules, correlate_by="auto")
    alerts, incidents = correlator.run(events)

    assert len(alerts) == 2
    assert len(incidents) == 1
    inc = incidents[0]
    assert inc.entity == "203.0.113.55"
    # Multi-technique escalation: HIGH + 2nd technique -> CRITICAL
    assert inc.severity == "CRITICAL"
    assert [m.technique_id for m in inc.mitre_techniques] == ["T1046", "T1110"]
    assert inc.timeline[0].timestamp <= inc.timeline[1].timestamp
    assert len(inc.containment_playbook) >= 3

    # Technique correlation mode splits into 2 separate incidents
    tech_incidents = correlate_alerts(alerts, correlate_by="technique")
    assert len(tech_incidents) == 2

    # Deduplication merges repeated pattern hits from same IP
    sqli_events = [
        LogEvent(
            timestamp=t0 + timedelta(seconds=i),
            source_format="web_access",
            source_ip="192.0.2.88",
            event_type="http_request",
            http_method="GET",
            path="/items?id=1' OR '1'='1",
            raw=f"sqli-{i}",
            metadata={"decoded_path": "/items?id=1' OR '1'='1"},
        )
        for i in range(3)
    ]
    raw_sqli_alerts = evaluate_rules(sqli_events, rules)
    assert len(raw_sqli_alerts) == 3
    deduped_sqli = deduplicate_alerts(raw_sqli_alerts)
    assert len(deduped_sqli) == 1
    assert deduped_sqli[0].event_count == 3


# ---------------------------------------------------------------------------
# End-to-end sample dataset & reporter tests
# ---------------------------------------------------------------------------


def test_end_to_end_samples_and_reports(tmp_path: Path) -> None:
    sample_files = [
        SAMPLES_DIR / "auth.log",
        SAMPLES_DIR / "web_access.log",
        SAMPLES_DIR / "events.jsonl",
    ]
    events, stats = parse_files(sample_files, default_year=2026)
    assert stats.parse_errors == 0
    assert len(events) == 26

    rules = load_rules()
    correlator = Correlator(rules)
    alerts, incidents = correlator.run(events)

    observed_techniques = {a.mitre.technique_id for a in alerts}
    assert {"T1110", "T1190", "T1078", "T1548", "T1046"}.issubset(observed_techniques)

    # Top incident should be CRITICAL multi-stage actor 203.0.113.45 (port scan + SSH brute force)
    assert incidents[0].severity == "CRITICAL"
    assert incidents[0].entity == "203.0.113.45"

    # Verify JSON & Markdown report structure and disk export
    payload = build_report_payload(events, alerts, incidents)
    assert payload["executive_summary"]["total_events_analyzed"] == 26
    assert payload["executive_summary"]["severity_breakdown"]["CRITICAL"] >= 1
    assert len(payload["mitre_attack_matrix"]) >= 5
    assert payload["top_offending_ips"][0]["source_ip"] == "203.0.113.45"
    assert len(payload["containment_playbook"]) > 0

    json_text = render_json(events, alerts, incidents)
    parsed_json = json.loads(json_text)
    assert parsed_json["executive_summary"]["total_incidents"] == len(incidents)

    md_path = tmp_path / "triage.md"
    md_text = export_report(events, alerts, incidents, fmt="markdown", output_path=md_path)
    assert md_path.is_file()
    assert "# SOC Incident Triage Report" in md_text
    assert "## MITRE ATT&CK Matrix Summary" in md_text
    assert "## Top Offending IPs" in md_text
    assert "## Containment Playbook Steps" in md_text
    assert "203.0.113.45" in md_text


# ---------------------------------------------------------------------------
# CLI tests
# ---------------------------------------------------------------------------


def test_cli_list_rules_and_triage(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    rc_rules = cli_main(["list-rules", "--format", "json"])
    assert rc_rules == 0
    rules_out = json.loads(capsys.readouterr().out)
    assert rules_out["rule_count"] >= 7

    out_json = tmp_path / "report.json"
    rc_triage = cli_main(
        [
            "triage",
            str(SAMPLES_DIR),
            "--format",
            "json",
            "--output",
            str(out_json),
            "--year",
            "2026",
        ]
    )
    assert rc_triage == 0
    assert out_json.is_file()
    report_data = json.loads(out_json.read_text(encoding="utf-8"))
    assert report_data["executive_summary"]["total_incidents"] >= 4

    rc_missing = cli_main(["triage", str(tmp_path / "does_not_exist.log")])
    assert rc_missing == 1
