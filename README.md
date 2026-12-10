# SOC Log Triage & Detection Engine

A modular, defensive Security Operations Center (SOC) log normalization, YAML rule detection, alert correlation, and incident triage reporting engine written in Python 3.11+.

## Features

- **Multi-Format Log Normalization (`soc_triage.parsers`)**: Parses JSONL security events, Linux `auth.log` / syslog (`sshd`, `sudo`), and Nginx/Apache combined web access logs into unified UTC-normalized `LogEvent` records.
- **YAML Detection Rules (`soc_triage.rules`)**: Supports field equality checks, multi-field regex pattern matching (with automatic URL-decoded path inspection), off-hours activity windows, and sliding time-window burst/threshold detection (including `distinct_field` counting for port scans), mapped to MITRE ATT&CK tactics and techniques (`T1110`, `T1190`, `T1078`, `T1548`, `T1046`).
- **Alert Deduplication & Incident Correlation (`soc_triage.correlator`)**: Deduplicates repetitive rule hits, correlates multi-signal alerts by source IP, host, or technique into prioritized `Incident` objects (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`), escalates multi-stage activity, and preserves chronological timelines.
- **Analyst Triage Reporting (`soc_triage.reporter`)**: Exports structured JSON and Markdown reports containing an executive summary, MITRE ATT&CK matrix summary, top offending IPs, incident timelines, and prioritized containment playbook steps.
- **CLI (`soc_triage.cli`)**: Provides `triage` and `list-rules` commands with Rich console output and file export.

## Installation

```bash
pip install -r requirements.txt
```

## Quick Start

List bundled detection rules:

```bash
python -m soc_triage list-rules
```

Run triage across sample logs and export a Markdown report:

```bash
python -m soc_triage triage samples/ --format markdown --output triage_report.md --year 2026
```

Run triage and output JSON to stdout:

```bash
python -m soc_triage triage samples/auth.log samples/web_access.log samples/events.jsonl --format json --year 2026
```

Use custom YAML rules and filter by minimum severity:

```bash
python -m soc_triage triage samples/ --rules rules/default_rules.yaml --min-severity HIGH --format json
```

## Project Layout

```text
soc-log-triage/
├── rules/
│   └── default_rules.yaml
├── samples/
│   ├── auth.log
│   ├── events.jsonl
│   └── web_access.log
├── soc_triage/
│   ├── __init__.py
│   ├── __main__.py
│   ├── cli.py
│   ├── correlator.py
│   ├── parsers.py
│   ├── reporter.py
│   └── rules.py
├── tests/
│   └── test_soc_triage.py
├── LICENSE
├── README.md
└── requirements.txt
```

## Running Tests

```bash
python -m pytest -v
```

## License

MIT License — Copyright (c) 2026 Buzan61
