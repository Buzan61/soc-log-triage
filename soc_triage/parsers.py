"""Multi-format security log parsers normalizing raw records into LogEvent objects."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable
from urllib.parse import unquote

SUPPORTED_FORMATS = ("auto", "jsonl", "auth_log", "web_access")

_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")

_AUTH_BSD_RE = re.compile(
    r"^(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+(?P<proc>[\w./-]+?)(?:\[(?P<pid>\d+)\])?:\s+(?P<msg>.*)$"
)
_AUTH_ISO_RE = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\s+"
    r"(?P<host>\S+)\s+(?P<proc>[\w./-]+?)(?:\[(?P<pid>\d+)\])?:\s+(?P<msg>.*)$"
)

_SSH_FAILED_RE = re.compile(
    r"Failed\s+(?:password|none)\s+for\s+(?:invalid\s+user\s+)?(?P<user>\S+)\s+"
    r"from\s+(?P<ip>\S+)\s+port\s+(?P<port>\d+)"
)
_SSH_INVALID_USER_RE = re.compile(
    r"Invalid\s+user\s+(?P<user>\S+)\s+from\s+(?P<ip>\S+)(?:\s+port\s+(?P<port>\d+))?"
)
_SSH_ACCEPTED_RE = re.compile(
    r"Accepted\s+(?:password|publickey|keyboard-interactive(?:/pam)?)\s+for\s+"
    r"(?P<user>\S+)\s+from\s+(?P<ip>\S+)\s+port\s+(?P<port>\d+)"
)
_SUDO_EXEC_RE = re.compile(
    r"^\s*(?P<user>\S+)\s*:.*?\bUSER=(?P<target_user>\S+)\s*;\s*COMMAND=(?P<command>.+)$"
)
_SUDO_FAIL_RE = re.compile(
    r"^\s*(?P<user>\S+)\s*:.*?(?:incorrect password attempts|authentication failure|user NOT in sudoers)"
)

_WEB_COMBINED_RE = re.compile(
    r'^(?P<ip>\S+)\s+\S+\s+(?P<user>\S+)\s+\[(?P<ts>[^\]]+)\]\s+'
    r'"(?P<method>[A-Z]+)\s+(?P<path>\S+?)(?:\s+HTTP/(?P<http_ver>[\d.]+))?"\s+'
    r'(?P<status>\d{3})\s+(?P<bytes>\d+|-)'
    r'(?:\s+"(?P<referer>[^"]*)"\s+"(?P<ua>[^"]*)")?\s*$'
)


class LogParseError(ValueError):
    """Raised when strict log parsing encounters a malformed record."""


@dataclass(frozen=True)
class LogEvent:
    """Normalized security event extracted from heterogeneous log sources."""

    timestamp: datetime
    source_format: str
    source_ip: str | None = None
    dest_ip: str | None = None
    dest_port: int | None = None
    host: str | None = None
    user: str | None = None
    process: str | None = None
    event_type: str = "unknown"
    action: str | None = None
    status_code: int | None = None
    http_method: str | None = None
    path: str | None = None
    user_agent: str | None = None
    message: str = ""
    raw: str = ""
    metadata: dict[str, Any] = field(default_factory=dict)

    def get_field(self, name: str) -> Any:
        """Retrieve a top-level attribute or fallback metadata value by field name."""
        if hasattr(self, name) and name != "metadata":
            return getattr(self, name)
        return self.metadata.get(name)

    def to_dict(self) -> dict[str, Any]:
        """Serialize the event into a JSON-compatible dictionary."""
        return {
            "timestamp": self.timestamp.astimezone(timezone.utc).isoformat(),
            "source_format": self.source_format,
            "source_ip": self.source_ip,
            "dest_ip": self.dest_ip,
            "dest_port": self.dest_port,
            "host": self.host,
            "user": self.user,
            "process": self.process,
            "event_type": self.event_type,
            "action": self.action,
            "status_code": self.status_code,
            "http_method": self.http_method,
            "path": self.path,
            "user_agent": self.user_agent,
            "message": self.message,
            "metadata": dict(self.metadata),
        }


@dataclass
class ParseStats:
    """Summary counters collected during log file ingestion."""

    total_lines: int = 0
    parsed_events: int = 0
    skipped_blank_or_comment: int = 0
    parse_errors: int = 0


def parse_timestamp(value: str | int | float, default_year: int | None = None) -> datetime:
    """Normalize ISO-8601, epoch, BSD syslog, or HTTP access timestamps to UTC."""
    if isinstance(value, (int, float)):
        return datetime.fromtimestamp(float(value), tz=timezone.utc)

    raw = value.strip()
    if not raw:
        raise LogParseError("Empty timestamp value")

    # Epoch string
    if re.fullmatch(r"\d+(?:\.\d+)?", raw):
        return datetime.fromtimestamp(float(raw), tz=timezone.utc)

    # ISO-8601 (handling trailing Z)
    iso_candidate = raw[:-1] + "+00:00" if raw.endswith("Z") else raw
    try:
        dt = datetime.fromisoformat(iso_candidate)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except ValueError:
        pass

    # Nginx / Apache CLF timestamp: 10/Dec/2026:03:12:04 +0000
    for fmt in ("%d/%b/%Y:%H:%M:%S %z", "%d/%b/%Y:%H:%M:%S"):
        try:
            dt = datetime.strptime(raw, fmt)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return dt.astimezone(timezone.utc)
        except ValueError:
            continue

    # BSD syslog timestamp: Dec 10 02:14:01
    collapsed = re.sub(r"\s+", " ", raw)
    year = default_year if default_year is not None else datetime.now(timezone.utc).year
    try:
        dt = datetime.strptime(f"{year} {collapsed}", "%Y %b %d %H:%M:%S")
        return dt.replace(tzinfo=timezone.utc)
    except ValueError as exc:
        raise LogParseError(f"Unrecognized timestamp format: {raw!r}") from exc


def _coerce_int(val: Any) -> int | None:
    if val is None or val == "" or val == "-":
        return None
    try:
        return int(val)
    except (TypeError, ValueError):
        return None


def _first_present(mapping: dict[str, Any], *keys: str) -> Any:
    for key in keys:
        if key in mapping and mapping[key] is not None:
            return mapping[key]
    return None


def detect_line_format(line: str) -> str | None:
    """Heuristically detect the format of a single non-empty log line."""
    stripped = line.strip()
    if not stripped:
        return None
    if stripped.startswith("{") and stripped.endswith("}"):
        return "jsonl"
    if _WEB_COMBINED_RE.match(stripped):
        return "web_access"
    if _AUTH_BSD_RE.match(stripped) or _AUTH_ISO_RE.match(stripped):
        return "auth_log"
    return None


def parse_jsonl_line(line: str, default_year: int | None = None) -> LogEvent:
    """Parse a single JSONL security event line into a normalized LogEvent."""
    try:
        payload = json.loads(line)
    except json.JSONDecodeError as exc:
        raise LogParseError(f"Invalid JSONL line: {exc}") from exc

    if not isinstance(payload, dict):
        raise LogParseError("JSONL line must decode to a JSON object")

    ts_raw = _first_present(payload, "timestamp", "ts", "time", "@timestamp")
    if ts_raw is None:
        raise LogParseError("JSONL event missing timestamp field")
    timestamp = parse_timestamp(ts_raw, default_year=default_year)

    known_keys = {
        "timestamp", "ts", "time", "@timestamp",
        "source_ip", "src_ip", "client_ip", "ip",
        "dest_ip", "dst_ip", "destination_ip",
        "dest_port", "dst_port", "port",
        "host", "hostname", "device",
        "user", "username", "account",
        "process", "program", "app",
        "event_type", "event", "type",
        "action", "outcome",
        "status_code", "status",
        "http_method", "method",
        "path", "uri", "url",
        "user_agent", "ua",
        "message", "msg", "detail",
    }

    metadata = dict(payload.get("metadata", {})) if isinstance(payload.get("metadata"), dict) else {}
    for k, v in payload.items():
        if k not in known_keys and k != "metadata":
            metadata[k] = v

    path_val = _first_present(payload, "path", "uri", "url")
    if isinstance(path_val, str) and "decoded_path" not in metadata:
        metadata["decoded_path"] = unquote(path_val)

    return LogEvent(
        timestamp=timestamp,
        source_format="jsonl",
        source_ip=_first_present(payload, "source_ip", "src_ip", "client_ip", "ip"),
        dest_ip=_first_present(payload, "dest_ip", "dst_ip", "destination_ip"),
        dest_port=_coerce_int(_first_present(payload, "dest_port", "dst_port", "port")),
        host=_first_present(payload, "host", "hostname", "device"),
        user=_first_present(payload, "user", "username", "account"),
        process=_first_present(payload, "process", "program", "app"),
        event_type=str(_first_present(payload, "event_type", "event", "type") or "security_event"),
        action=_first_present(payload, "action", "outcome"),
        status_code=_coerce_int(_first_present(payload, "status_code", "status")),
        http_method=_first_present(payload, "http_method", "method"),
        path=path_val,
        user_agent=_first_present(payload, "user_agent", "ua"),
        message=str(_first_present(payload, "message", "msg", "detail") or ""),
        raw=line.rstrip("\r\n"),
        metadata=metadata,
    )


def parse_auth_log_line(line: str, default_year: int | None = None) -> LogEvent:
    """Parse a Linux auth.log / syslog SSH or sudo line into a normalized LogEvent."""
    stripped = line.rstrip("\r\n")
    match = _AUTH_ISO_RE.match(stripped) or _AUTH_BSD_RE.match(stripped)
    if not match:
        raise LogParseError(f"Unrecognized auth.log line: {stripped!r}")

    timestamp = parse_timestamp(match.group("ts"), default_year=default_year)
    host = match.group("host")
    process = match.group("proc")
    pid = _coerce_int(match.group("pid"))
    msg = match.group("msg")

    source_ip: str | None = None
    dest_port: int | None = None
    user: str | None = None
    event_type = "syslog_auth"
    action: str | None = None
    metadata: dict[str, Any] = {}
    if pid is not None:
        metadata["pid"] = pid

    proc_lower = process.lower()
    if "sshd" in proc_lower:
        if m := _SSH_FAILED_RE.search(msg):
            event_type = "ssh_failed_login"
            action = "failed"
            user = m.group("user")
            source_ip = m.group("ip")
            metadata["source_port"] = _coerce_int(m.group("port"))
            dest_port = 22
        elif m := _SSH_INVALID_USER_RE.search(msg):
            event_type = "ssh_failed_login"
            action = "failed"
            user = m.group("user")
            source_ip = m.group("ip")
            metadata["invalid_user"] = True
            if m.group("port"):
                metadata["source_port"] = _coerce_int(m.group("port"))
            dest_port = 22
        elif m := _SSH_ACCEPTED_RE.search(msg):
            event_type = "ssh_accepted_login"
            action = "accepted"
            user = m.group("user")
            source_ip = m.group("ip")
            metadata["source_port"] = _coerce_int(m.group("port"))
            dest_port = 22
    elif "sudo" in proc_lower:
        if m := _SUDO_EXEC_RE.search(msg):
            event_type = "sudo_exec"
            action = "exec"
            user = m.group("user")
            metadata["target_user"] = m.group("target_user")
            metadata["command"] = m.group("command").strip()
        elif m := _SUDO_FAIL_RE.search(msg):
            event_type = "sudo_failed"
            action = "failed"
            user = m.group("user")

    if source_ip is None:
        if ip_match := _IPV4_RE.search(msg):
            source_ip = ip_match.group(0)

    return LogEvent(
        timestamp=timestamp,
        source_format="auth_log",
        source_ip=source_ip,
        dest_port=dest_port,
        host=host,
        user=user,
        process=process,
        event_type=event_type,
        action=action,
        message=msg,
        raw=stripped,
        metadata=metadata,
    )


def parse_web_access_line(line: str, default_year: int | None = None) -> LogEvent:
    """Parse an Nginx or Apache combined/common access log line into a LogEvent."""
    stripped = line.rstrip("\r\n")
    match = _WEB_COMBINED_RE.match(stripped)
    if not match:
        raise LogParseError(f"Unrecognized web access log line: {stripped!r}")

    timestamp = parse_timestamp(match.group("ts"), default_year=default_year)
    user_raw = match.group("user")
    user = None if user_raw in ("-", "") else user_raw
    method = match.group("method")
    path = match.group("path")
    status_code = int(match.group("status"))
    bytes_sent = _coerce_int(match.group("bytes"))
    referer = match.group("referer")
    ua = match.group("ua")
    if ua == "-":
        ua = None

    metadata: dict[str, Any] = {
        "decoded_path": unquote(path),
    }
    if bytes_sent is not None:
        metadata["bytes_sent"] = bytes_sent
    if referer and referer != "-":
        metadata["referer"] = referer
    if match.group("http_ver"):
        metadata["http_version"] = match.group("http_ver")

    return LogEvent(
        timestamp=timestamp,
        source_format="web_access",
        source_ip=match.group("ip"),
        user=user,
        process="httpd",
        event_type="http_request",
        action=method,
        status_code=status_code,
        http_method=method,
        path=path,
        user_agent=ua,
        message=f"{method} {path} -> {status_code}",
        raw=stripped,
        metadata=metadata,
    )


def parse_line(
    line: str,
    fmt: str = "auto",
    default_year: int | None = None,
) -> LogEvent | None:
    """Parse a single log line using an explicit or auto-detected format."""
    if fmt not in SUPPORTED_FORMATS:
        raise ValueError(f"Unsupported log format {fmt!r}; expected one of {SUPPORTED_FORMATS}")

    stripped = line.strip()
    if not stripped or stripped.startswith("#"):
        return None

    target_fmt = detect_line_format(stripped) if fmt == "auto" else fmt
    if target_fmt == "jsonl":
        return parse_jsonl_line(stripped, default_year=default_year)
    if target_fmt == "auth_log":
        return parse_auth_log_line(stripped, default_year=default_year)
    if target_fmt == "web_access":
        return parse_web_access_line(stripped, default_year=default_year)

    raise LogParseError(f"Unable to detect format for line: {stripped!r}")


def parse_lines(
    lines: Iterable[str],
    fmt: str = "auto",
    default_year: int | None = None,
    strict: bool = False,
) -> tuple[list[LogEvent], ParseStats]:
    """Parse an iterable of log lines, returning normalized events and statistics."""
    events: list[LogEvent] = []
    stats = ParseStats()

    for line in lines:
        stats.total_lines += 1
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            stats.skipped_blank_or_comment += 1
            continue
        try:
            event = parse_line(line, fmt=fmt, default_year=default_year)
        except LogParseError:
            if strict:
                raise
            stats.parse_errors += 1
            continue
        if event is not None:
            events.append(event)
            stats.parsed_events += 1

    return events, stats


def _infer_format_from_path(path: Path) -> str:
    name = path.name.lower()
    if name.endswith((".jsonl", ".ndjson")):
        return "jsonl"
    if "auth" in name or "syslog" in name or "secure" in name:
        return "auth_log"
    if "access" in name or "nginx" in name or "apache" in name:
        return "web_access"
    return "auto"


def parse_file(
    path: str | Path,
    fmt: str = "auto",
    default_year: int | None = None,
    strict: bool = False,
) -> list[LogEvent]:
    """Read and normalize all log events from a file path."""
    file_path = Path(path)
    if not file_path.is_file():
        raise FileNotFoundError(f"Log file not found: {file_path}")

    resolved_fmt = _infer_format_from_path(file_path) if fmt == "auto" else fmt
    with file_path.open("r", encoding="utf-8", errors="replace") as handle:
        events, _ = parse_lines(handle, fmt=resolved_fmt, default_year=default_year, strict=strict)
    return events


def parse_files(
    paths: Iterable[str | Path],
    fmt: str = "auto",
    default_year: int | None = None,
    strict: bool = False,
) -> tuple[list[LogEvent], ParseStats]:
    """Read and normalize events across multiple log files, sorted chronologically."""
    all_events: list[LogEvent] = []
    aggregate = ParseStats()

    for item in paths:
        file_path = Path(item)
        if not file_path.is_file():
            raise FileNotFoundError(f"Log file not found: {file_path}")
        resolved_fmt = _infer_format_from_path(file_path) if fmt == "auto" else fmt
        with file_path.open("r", encoding="utf-8", errors="replace") as handle:
            events, stats = parse_lines(
                handle, fmt=resolved_fmt, default_year=default_year, strict=strict
            )
        all_events.extend(events)
        aggregate.total_lines += stats.total_lines
        aggregate.parsed_events += stats.parsed_events
        aggregate.skipped_blank_or_comment += stats.skipped_blank_or_comment
        aggregate.parse_errors += stats.parse_errors

    all_events.sort(key=lambda ev: ev.timestamp)
    return all_events, aggregate
