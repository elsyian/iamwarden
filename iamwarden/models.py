"""Core result types shared by checks and output formats."""

from __future__ import annotations

import enum
import hashlib
from dataclasses import dataclass


class Severity(enum.Enum):
    """Finding severity, ordered from most to least serious."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    @property
    def rank(self) -> int:
        return _RANK[self]

    @classmethod
    def parse(cls, value: str) -> Severity:
        try:
            return cls(value.strip().lower())
        except ValueError:
            names = ", ".join(s.value for s in cls)
            raise ValueError(f"unknown severity {value!r} (expected one of: {names})") from None

    def lowered(self) -> Severity:
        """One step less severe - used when a finding depends on an IAM condition."""
        order = list(Severity)
        index = order.index(self)
        return order[min(index + 1, len(order) - 1)]


_RANK = {
    Severity.CRITICAL: 4,
    Severity.HIGH: 3,
    Severity.MEDIUM: 2,
    Severity.LOW: 1,
    Severity.INFO: 0,
}


@dataclass(frozen=True)
class Finding:
    """One concrete problem on one resource."""

    check_id: str
    title: str
    severity: Severity
    category: str
    resource: str
    """ARN (or bucket name) of the affected resource."""
    label: str
    """Short human label, e.g. ``user/bob.dev`` or ``bucket/acme-logs``."""
    message: str
    details: tuple[str, ...] = ()
    source_file: str | None = None
    """Export file the evidence came from, relative to the export directory (POSIX style)."""
    locator: str | None = None
    """Text used to find the line in ``source_file``; a leading ``^`` means line prefix."""

    @property
    def fingerprint(self) -> str:
        raw = f"{self.check_id}|{self.resource}|{self.message}".encode()
        return hashlib.sha256(raw).hexdigest()[:16]

    def sort_key(self) -> tuple[int, str, str, str]:
        return (-self.severity.rank, self.check_id, self.label, self.message)
