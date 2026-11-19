"""
Log parser: converts raw authentication log lines into structured Events.

Supported format (sshd-style, with a full timestamp):
    2026-03-14 09:12:03 sshd[1234]: Failed password for admin from 203.0.113.45 port 52114 ssh2
    2026-03-14 09:15:40 sshd[1301]: Accepted password for jsmith from 198.51.100.7 port 40022 ssh2
    2026-03-14 09:16:02 sshd[1302]: Failed password for invalid user test from 203.0.113.45 port 5000 ssh2
"""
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
        raise LogParseError("Line does not match the expected authentication log format")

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


def parse_text(text: str) -> ParseResult:
    """Parse a whole log. Bad lines are counted and reported, never fatal."""
    result = ParseResult()
    for line_number, line in enumerate(text.splitlines(), start=1):
        if not line.strip():
            continue  # ignore blank lines
        result.total_lines += 1
        try:
            result.events.append(parse_line(line))
        except LogParseError as exc:
            result.malformed_count += 1
            if len(result.errors) < MAX_ERROR_SAMPLES:
                result.errors.append((line_number, str(exc)))
    return result
