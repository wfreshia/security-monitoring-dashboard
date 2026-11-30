"""
Log parser: converts raw authentication log lines into structured Events.

Two formats are supported; the format is detected per file from its first line.

1) sshd-style text lines (one event per line):
    2026-03-14 09:12:03 sshd[1234]: Failed password for admin from 203.0.113.45 port 52114 ssh2
    2026-03-14 09:15:40 sshd[1301]: Accepted password for jsmith from 198.51.100.7 port 40022 ssh2
    2026-03-14 09:16:02 sshd[1302]: Failed password for invalid user test from 203.0.113.45 port 5000 ssh2

2) Structured CSV with a header row (column order is free, names are case-insensitive):
    timestamp,ip_address,username,event_type
    2026-03-14 09:12:03,203.0.113.45,admin,LOGIN_FAILED
    2026-03-14 09:15:40,198.51.100.7,jsmith,LOGIN_SUCCESS
  Timestamps: "YYYY-MM-DD HH:MM:SS" or ISO "YYYY-MM-DDTHH:MM:SS" (no time zone).
  Column aliases: ip_address = source_ip = ip; username = user; event_type = event.
  A file with NO header row is also accepted if its rows are in exactly this order:
  timestamp, ip_address, username, event_type.
"""
import csv
import ipaddress
import re
from dataclasses import asdict, dataclass, field
from datetime import datetime

import pandas as pd

TIMESTAMP_FORMAT = "%Y-%m-%d %H:%M:%S"
MAX_LINE_LENGTH = 1000    # bound the work done per line
MAX_RAW_STORED = 500      # bound what we store per line
MAX_ERROR_SAMPLES = 20    # don't flood the UI if a whole file is bad

EVENT_COLUMNS = ["timestamp", "source_ip", "username", "event_type", "status", "raw_line"]

# --- CSV format -------------------------------------------------------------
# Header name (lower-case) -> canonical field. Only these names are recognised.
CSV_COLUMN_ALIASES = {
    "timestamp": "timestamp",
    "ip_address": "ip", "source_ip": "ip", "ip": "ip",
    "username": "username", "user": "username",
    "event_type": "event_type", "event": "event_type",
}
CSV_REQUIRED_FIELDS = ("timestamp", "ip", "username", "event_type")
CSV_FIELD_LABELS = {"timestamp": "timestamp", "ip": "ip_address",
                    "username": "username", "event_type": "event_type"}
# Allow-list of event types -> (internal event_type, status). Anything else is rejected.
CSV_EVENT_TYPES = {
    "LOGIN_SUCCESS": ("login_success", "success"),
    "LOGIN_FAILED": ("login_failed", "failure"),
    "LOGIN_FAILED_INVALID_USER": ("login_failed_invalid_user", "failure"),
}
CSV_TIMESTAMP_FORMATS = (TIMESTAMP_FORMAT, "%Y-%m-%dT%H:%M:%S")
USERNAME_PATTERN = re.compile(r"[\w.\-]{1,64}")   # same rule as the sshd format
MAX_VALUE_SHOWN = 40                                # cap attacker text echoed in error messages

# re.VERBOSE lets us spread the pattern over lines and add comments.
# In VERBOSE mode literal spaces are ignored, so we write [ ] or \s explicitly.
LOG_PATTERN = re.compile(
    r"""
    ^(?P<timestamp>\d{4}-\d{2}-\d{2}[ ]\d{2}:\d{2}:\d{2})\s+
    (?P<process>[A-Za-z_][\w-]*)\[(?P<pid>\d+)\]:\s+
    (?P<result>Failed|Accepted)\s+
    (?P<method>password|publickey)\s+for\s+
    (?:(?P<invalid>invalid\s+user)\s+)?
    (?P<username>[\w.\-]{1,64})\s+
    from\s+(?P<ip>[0-9a-fA-F:.]{2,45})\s+
    port\s+(?P<port>\d{1,5})
    """,
    re.VERBOSE,
)


class LogParseError(ValueError):
    """Raised when a single line cannot be turned into an Event."""


@dataclass(frozen=True)
class Event:
    """One normalized security event."""
    timestamp: datetime
    source_ip: str
    username: str
    event_type: str   # login_success | login_failed | login_failed_invalid_user
    status: str       # success | failure
    raw_line: str


@dataclass
class ParseResult:
    """Outcome of parsing a whole file: good events plus a report on the bad lines."""
    events: list[Event] = field(default_factory=list)
    total_lines: int = 0
    malformed_count: int = 0
    errors: list[tuple[int, str]] = field(default_factory=list)  # (line number, reason)
    format: str = "sshd"                                          # "sshd" | "csv"

    @property
    def parsed_count(self) -> int:
        return len(self.events)

    def to_dataframe(self) -> pd.DataFrame:
        """Convert events to a Pandas DataFrame (empty but well-formed if no events)."""
        return pd.DataFrame([asdict(e) for e in self.events], columns=EVENT_COLUMNS)


def parse_line(line: str) -> Event:
    """Parse one log line. Raises LogParseError if it is not a valid event."""
    line = line.strip()

    if len(line) > MAX_LINE_LENGTH:
        raise LogParseError("Line exceeds maximum length")

    match = LOG_PATTERN.match(line)
    if match is None:
        raise LogParseError(f"Line does not match the expected authentication log format: {_shown(line)}")

    # The regex checks the *shape* of the data; these checks verify it is *valid*.
    try:
        timestamp = datetime.strptime(match["timestamp"], TIMESTAMP_FORMAT)
    except ValueError as exc:
        raise LogParseError(f"Invalid timestamp: {match['timestamp']!r}") from exc

    try:
        source_ip = str(ipaddress.ip_address(match["ip"]))
    except ValueError as exc:
        raise LogParseError(f"Invalid IP address: {match['ip']!r}") from exc

    if not 1 <= int(match["port"]) <= 65535:
        raise LogParseError(f"Invalid port: {match['port']}")

    is_accepted = match["result"] == "Accepted"
    is_invalid_user = match["invalid"] is not None
    if is_accepted and is_invalid_user:
        raise LogParseError("An accepted login cannot be for an invalid user")

    if is_accepted:
        event_type, status = "login_success", "success"
    elif is_invalid_user:
        event_type, status = "login_failed_invalid_user", "failure"
    else:
        event_type, status = "login_failed", "failure"

    return Event(
        timestamp=timestamp,
        source_ip=source_ip,
        username=match["username"],
        event_type=event_type,
        status=status,
        raw_line=line[:MAX_RAW_STORED],
    )


def _shown(value: str) -> str:
    """repr() a value for an error message, truncated (log content is attacker-controlled)."""
    text = repr(value)
    return text if len(text) <= MAX_VALUE_SHOWN else text[: MAX_VALUE_SHOWN - 3] + "..."


def _csv_fields(line: str) -> list[str]:
    """Split ONE physical line into CSV fields (quotes honoured). Raises LogParseError if malformed."""
    try:
        rows = list(csv.reader([line], strict=True))
    except csv.Error as exc:
        raise LogParseError(f"Malformed CSV row: {exc}") from exc
    return [f.strip() for f in rows[0]] if rows else []


def _csv_header(line: str) -> dict[str, int] | None:
    """
    Decide whether `line` is a CSV header. Returns {canonical field: column index},
    or None if the line does not look like a header at all (-> treat the file as sshd text).
    Raises LogParseError if it looks like a header but is unusable (missing/duplicate columns).
    """
    if "," not in line:
        return None
    try:
        names = [n.lower() for n in _csv_fields(line)]
    except LogParseError:
        return None
    recognised = [CSV_COLUMN_ALIASES[n] for n in names if n in CSV_COLUMN_ALIASES]
    if len(recognised) < 2:
        return None
    duplicates = sorted({f for f in recognised if recognised.count(f) > 1})
    if duplicates:
        raise LogParseError("Duplicate CSV column(s): " + ", ".join(CSV_FIELD_LABELS[f] for f in duplicates))
    columns = {CSV_COLUMN_ALIASES[n]: i for i, n in enumerate(names) if n in CSV_COLUMN_ALIASES}
    missing = [CSV_FIELD_LABELS[f] for f in CSV_REQUIRED_FIELDS if f not in columns]
    if missing:
        raise LogParseError(
            "CSV header is missing required column(s): " + ", ".join(missing)
            + ". Expected: timestamp, ip_address, username, event_type"
        )
    return columns


HEADER_HINT = "timestamp,ip_address,username,event_type"


def _structure_problem(line: str) -> tuple[str, bool] | None:
    """
    Spot CSV-like files that would otherwise fail with a vague message.
    Returns (explanation, has_header_row) or None if the line does not look like CSV.
    """
    for delimiter, name in ((";", "semicolons"), ("\t", "tabs"), ("|", "pipes")):
        names = [n.strip().lower() for n in line.split(delimiter)]
        if sum(n in CSV_COLUMN_ALIASES for n in names) >= 2:
            return (f"File uses {name} as the separator; use commas. Expected header: {HEADER_HINT}", True)
    fields = _csv_fields(line) if "," in line else []
    has_ip = any(_is_ip(f) for f in fields)
    has_type = any(f.upper() in CSV_EVENT_TYPES for f in fields)
    if len(fields) >= 3 and has_ip and has_type:
        return (f"No header row found. The first line must be the header: {HEADER_HINT}", False)
    return None


DEFAULT_COLUMNS = {"timestamp": 0, "ip": 1, "username": 2, "event_type": 3}


def _looks_like_headerless_row(line: str) -> bool:
    """True if `line` is a 4-field row in the default order: timestamp, ip, username, event_type.
    Only the shape is checked here (valid IP in field 2, known event type in field 4);
    the full validation still happens per row in parse_csv_row()."""
    try:
        fields = _csv_fields(line)
    except LogParseError:
        return False
    return len(fields) == 4 and _is_ip(fields[1]) and fields[3].upper() in CSV_EVENT_TYPES


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def _parse_csv_timestamp(value: str) -> datetime:
    for fmt in CSV_TIMESTAMP_FORMATS:
        try:
            return datetime.strptime(value, fmt)
        except ValueError:
            continue
    raise LogParseError(
        f"Invalid timestamp {_shown(value)} (expected YYYY-MM-DD HH:MM:SS, no time zone)"
    )


def parse_csv_row(line: str, columns: dict[str, int], width: int) -> Event:
    """Parse one CSV data row. `width` is the header's column count. Raises LogParseError."""
    line = line.strip()
    if len(line) > MAX_LINE_LENGTH:
        raise LogParseError("Line exceeds maximum length")
    fields = _csv_fields(line)
    if len(fields) != width:
        raise LogParseError(f"Expected {width} fields but found {len(fields)}")

    raw_ts, raw_ip, raw_user, raw_type = (fields[columns[f]] for f in CSV_REQUIRED_FIELDS)
    timestamp = _parse_csv_timestamp(raw_ts)

    try:
        source_ip = str(ipaddress.ip_address(raw_ip))
    except ValueError as exc:
        raise LogParseError(f"Invalid IP address {_shown(raw_ip)}") from exc

    if not USERNAME_PATTERN.fullmatch(raw_user):
        raise LogParseError(
            f"Invalid username {_shown(raw_user)} (1-64 letters, digits, '.', '_' or '-')"
        )

    mapped = CSV_EVENT_TYPES.get(raw_type.upper())
    if mapped is None:
        raise LogParseError(
            f"Unknown event_type {_shown(raw_type)} (allowed: LOGIN_SUCCESS, LOGIN_FAILED)"
        )
    event_type, status = mapped
    return Event(timestamp, source_ip, raw_user, event_type, status, line[:MAX_RAW_STORED])


def _record_error(result: ParseResult, line_number: int, reason: str) -> None:
    result.malformed_count += 1
    if len(result.errors) < MAX_ERROR_SAMPLES:
        result.errors.append((line_number, reason))


def _parse_sshd(lines: list[tuple[int, str]], result: ParseResult) -> None:
    for line_number, line in lines:
        try:
            result.events.append(parse_line(line))
        except LogParseError as exc:
            _record_error(result, line_number, str(exc))


def _parse_csv(lines: list[tuple[int, str]], header: dict[str, int], width: int, result: ParseResult) -> None:
    for line_number, line in lines:
        try:
            result.events.append(parse_csv_row(line, header, width))
        except LogParseError as exc:
            _record_error(result, line_number, str(exc))


def parse_text(text: str) -> ParseResult:
    """
    Parse a whole log. Bad lines are counted and reported, never fatal.

    The format is chosen once per file from its first non-blank line: a CSV header
    selects the CSV parser, anything else the sshd parser. The header row is not an
    event, so it is not counted in total_lines.
    """
    result = ParseResult()
    numbered = [(n, line) for n, line in enumerate(text.splitlines(), start=1) if line.strip()]
    if not numbered:
        return result

    first_number, first_line = numbered[0]
    try:
        header = _csv_header(first_line.strip().lstrip("\ufeff"))
    except LogParseError as exc:
        # Looks like CSV but cannot be used: reject the whole file with ONE clear reason.
        result.format = "csv"
        result.total_lines = len(numbered) - 1
        result.malformed_count = result.total_lines
        result.errors.append((first_number, str(exc)))
        return result

    if header is None and _looks_like_headerless_row(first_line.strip().lstrip("\ufeff")):
        # No header row, but every row is in the documented order: parse ALL lines as data.
        result.format = "csv"
        result.total_lines = len(numbered)
        _parse_csv(numbered, DEFAULT_COLUMNS, 4, result)
        return result

    if header is None:
        try:
            problem = _structure_problem(first_line.strip().lstrip("\ufeff"))
        except LogParseError:
            problem = None
        if problem is not None:            # CSV-like but unusable: ONE clear reason for the whole file
            reason, has_header = problem
            result.format = "csv"
            result.total_lines = len(numbered) - (1 if has_header else 0)
            result.malformed_count = result.total_lines
            result.errors.append((first_number, reason))
            return result
        result.total_lines = len(numbered)
        _parse_sshd(numbered, result)
        return result

    result.format = "csv"
    width = len(_csv_fields(first_line.strip().lstrip("\ufeff")))
    data_lines = numbered[1:]
    result.total_lines = len(data_lines)
    _parse_csv(data_lines, header, width, result)
    return result
