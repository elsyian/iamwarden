"""Baseline file: findings someone has looked at and accepted, each with a reason."""

from __future__ import annotations

import json
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import date
from pathlib import Path
from typing import Any

from iamwarden.models import Finding, Severity
from iamwarden.scanner import ScanResult

FORMAT_VERSION = 1


@dataclass(frozen=True)
class Acceptance:
    """One accepted finding. ``label`` and ``message`` are only there for human readers."""

    fingerprint: str
    check_id: str
    severity: Severity
    label: str
    message: str
    reason: str
    expires: date | None = None

    def problem(self, finding: Finding, today: date) -> str | None:
        """Why this entry no longer covers ``finding``, or ``None`` if it still does."""
        if self.expires is not None and today > self.expires:
            return f"acceptance expired on {self.expires.isoformat()}"
        if finding.severity.rank > self.severity.rank:
            return f"accepted as {self.severity.value}, now {finding.severity.value}"
        return None


@dataclass
class BaselineOutcome:
    """Entries that did not suppress anything, for the CLI to warn about."""

    lapsed: list[tuple[Finding, str]] = field(default_factory=list)
    stale: list[Acceptance] = field(default_factory=list)


def _text(entry: dict[str, Any], key: str, where: str) -> str:
    value = entry.get(key)
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{where}: {key!r} must be a non-empty string")
    return value.strip()


def _parse_date(value: object, where: str) -> date | None:
    if value is None:
        return None
    try:
        return date.fromisoformat(value)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        raise ValueError(f"{where}: 'expires' must be a date such as 2027-06-30") from None


def load_baseline(path: Path) -> dict[str, Acceptance]:
    """Read and validate a baseline file, keyed by fingerprint."""
    try:
        data = json.loads(path.read_text(encoding="utf-8-sig"))
    except OSError as exc:
        raise ValueError(f"cannot read baseline {path}: {exc.strerror or exc}") from exc
    except ValueError as exc:
        raise ValueError(f"baseline {path} is not valid JSON: {exc}") from exc
    if not isinstance(data, dict) or data.get("version") != FORMAT_VERSION:
        raise ValueError(f'baseline {path}: expected an object with "version": {FORMAT_VERSION}')
    entries = data.get("accepted")
    if not isinstance(entries, list):
        raise ValueError(f"baseline {path}: 'accepted' must be a list")
    accepted: dict[str, Acceptance] = {}
    for index, entry in enumerate(entries):
        where = f"baseline {path}: accepted[{index}]"
        if not isinstance(entry, dict):
            raise ValueError(f"{where} must be an object")
        fingerprint = _text(entry, "fingerprint", where)
        if fingerprint in accepted:
            raise ValueError(f"{where}: fingerprint {fingerprint} is listed twice")
        accepted[fingerprint] = Acceptance(
            fingerprint=fingerprint,
            check_id=_text(entry, "check", where).upper(),
            severity=Severity.parse(_text(entry, "severity", where)),
            label=str(entry.get("label", "")),
            message=str(entry.get("message", "")),
            reason=_text(entry, "reason", where),
            expires=_parse_date(entry.get("expires"), where),
        )
    return accepted


def apply_baseline(result: ScanResult, baseline: dict[str, Acceptance]) -> BaselineOutcome:
    """Move accepted findings from ``result.findings`` to ``result.accepted``.

    Expiry is judged against the export's reference date, like every other age in a scan,
    so the same export and baseline always give the same answer.
    """
    outcome = BaselineOutcome()
    today = result.account.as_of.date()
    remaining = []
    for finding in result.findings:
        entry = baseline.get(finding.fingerprint)
        problem = entry.problem(finding, today) if entry else None
        if entry is None or problem:
            remaining.append(finding)
            if problem:
                outcome.lapsed.append((finding, problem))
        else:
            result.accepted.append((finding, entry.reason))
    found = {f.fingerprint for f in result.findings}
    ran = {c.id for c in result.checks}
    # With --checks, entries for checks that did not run are not stale, just out of scope.
    outcome.stale = [
        a for a in baseline.values() if a.fingerprint not in found and a.check_id in ran
    ]
    result.findings = remaining
    return outcome


def write_baseline(
    path: Path,
    findings: Iterable[Finding],
    reason: str,
    expires: date | None,
    existing: dict[str, Acceptance],
) -> int:
    """Add ``findings`` to the baseline and return how many were added.

    Entries already in the file are kept, so earlier reasons are not overwritten. Callers
    pass findings that are still open, which means a lapsed entry is replaced.
    """
    merged = dict(existing)
    added = 0
    for finding in findings:
        merged[finding.fingerprint] = Acceptance(
            fingerprint=finding.fingerprint,
            check_id=finding.check_id,
            severity=finding.severity,
            label=finding.label,
            message=finding.message,
            reason=reason.strip(),
            expires=expires,
        )
        added += 1
    payload = {
        "version": FORMAT_VERSION,
        "accepted": [
            {
                "fingerprint": a.fingerprint,
                "check": a.check_id,
                "severity": a.severity.value,
                "label": a.label,
                "message": a.message,
                "reason": a.reason,
                **({"expires": a.expires.isoformat()} if a.expires else {}),
            }
            for a in sorted(merged.values(), key=lambda a: (a.check_id, a.label, a.fingerprint))
        ],
    }
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8", newline="\n")
    return added
