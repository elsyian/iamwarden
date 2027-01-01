"""Run checks against a loaded account."""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, field

from iamwarden.account import Account
from iamwarden.checks import Check, ScanContext, all_checks
from iamwarden.escalation import Analysis
from iamwarden.models import Finding, Severity


@dataclass
class ScanResult:
    account: Account
    analysis: Analysis
    checks: list[Check]
    findings: list[Finding]
    accepted: list[tuple[Finding, str]] = field(default_factory=list)
    """Findings suppressed by a baseline, with the recorded reason."""

    def counts(self) -> dict[Severity, int]:
        counts = dict.fromkeys(Severity, 0)
        for finding in self.findings:
            counts[finding.severity] += 1
        return counts

    def at_or_above(self, threshold: Severity) -> list[Finding]:
        return [f for f in self.findings if f.severity.rank >= threshold.rank]


def scan(account: Account, only: Iterable[str] | None = None) -> ScanResult:
    """Run every registered check (or just ``only``) and return sorted findings."""
    wanted = {c.strip().upper() for c in only} if only else None
    checks = [c for c in all_checks() if wanted is None or c.id in wanted]
    if wanted is not None:
        unknown = wanted - {c.id for c in checks}
        if unknown:
            raise ValueError(f"unknown check id(s): {', '.join(sorted(unknown))}")
    ctx = ScanContext.build(account)
    findings: list[Finding] = []
    for check in checks:
        findings.extend(check.run(ctx))
    findings.sort(key=Finding.sort_key)
    return ScanResult(account, ctx.analysis, checks, findings)
