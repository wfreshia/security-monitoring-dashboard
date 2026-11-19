"""
Alert data model: what the detection engine produces.
"""
import hashlib
from dataclasses import asdict, dataclass
from datetime import datetime
from enum import Enum

from config.settings import SEVERITY_ORDER

TIMESTAMP_FORMAT = "%Y-%m-%d %H:%M:%S"


class Severity(str, Enum):
    """
    Alert severity. Inheriting from `str` means Severity.HIGH == "High",
    so values drop straight into DataFrames, SQL, and the UI.
    """
    CRITICAL = "Critical"
    HIGH = "High"
    MEDIUM = "Medium"
    LOW = "Low"

    @property
    def rank(self) -> int:
        """0 = most severe. Used to sort alerts most-urgent-first."""
        return SEVERITY_ORDER.index(self.value)


class Category:
    """Detection categories (one per rule)."""
    BRUTE_FORCE_IP = "Brute Force (Single IP)"
    ACCOUNT_ATTACK = "Account Targeting"
    SUCCESS_AFTER_FAILURES = "Successful Login After Failures"
    PASSWORD_SPRAYING = "Multi-Account Access (Password Spraying)"
    OFF_HOURS = "Off-Hours Login"


@dataclass
class Alert:
    alert_id: str
    category: str
    source_ip: str
    username: str
    timestamp: datetime
    severity: Severity
    description: str
    recommended_action: str
    event_count: int = 0
    # Analyst workflow fields (used by the alert-management page later)
    status: str = "New"
    analyst_notes: str = ""

    def to_dict(self) -> dict:
        """Plain-dict form (strings only) for DataFrames, SQLite, and exports."""
        data = asdict(self)
        data["severity"] = self.severity.value
        data["timestamp"] = self.timestamp.strftime(TIMESTAMP_FORMAT)
        return data


def make_alert_id(category: str, source_ip: str, username: str, timestamp: datetime) -> str:
    """
    Build a DETERMINISTIC alert ID from the alert's defining facts.

    Why not a random ID? If the analyst re-runs detection on the same data,
    the same alert gets the same ID, so the database can recognise it and
    avoid creating duplicates (while keeping any notes already added).
    """
    key = f"{category}|{source_ip}|{username}|{timestamp.strftime(TIMESTAMP_FORMAT)}"
    digest = hashlib.sha256(key.encode("utf-8")).hexdigest()
    return f"ALT-{digest[:10].upper()}"


def create_alert(
    category: str,
    source_ip: str,
    username: str,
    timestamp: datetime,
    severity: Severity,
    description: str,
    recommended_action: str,
    event_count: int = 0,
) -> Alert:
    """Factory that fills in the deterministic alert ID."""
    return Alert(
        alert_id=make_alert_id(category, source_ip, username, timestamp),
        category=category,
        source_ip=source_ip,
        username=username,
        timestamp=timestamp,
        severity=severity,
        description=description,
        recommended_action=recommended_action,
        event_count=event_count,
    )
