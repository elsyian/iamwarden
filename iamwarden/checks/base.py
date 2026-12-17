"""Check base class, registry and scan context."""

from __future__ import annotations

from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from typing import ClassVar, TypeVar

from iamwarden.account import AUTH_DETAILS, Account, Principal
from iamwarden.escalation import Analysis
from iamwarden.models import Finding, Severity
from iamwarden.policy import Statement

MITRE_URL = "https://attack.mitre.org/techniques/{}/"


@dataclass
class ScanContext:
    account: Account
    analysis: Analysis

    @classmethod
    def build(cls, account: Account) -> ScanContext:
        return cls(account, Analysis(account))


class Check:
    """One audit check. Subclasses set the class attributes and implement :meth:`run`."""

    id: ClassVar[str] = ""
    title: ClassVar[str] = ""
    severity: ClassVar[Severity] = Severity.MEDIUM
    category: ClassVar[str] = ""
    description: ClassVar[str] = ""
    remediation: ClassVar[str] = ""
    references: ClassVar[tuple[str, ...]] = ()
    cis: ClassVar[tuple[str, ...]] = ()
    """CIS AWS Foundations Benchmark controls (number given only where certain)."""
    mitre: ClassVar[tuple[str, ...]] = ()
    """Related MITRE ATT&CK technique IDs."""

    def run(self, ctx: ScanContext) -> Iterator[Finding]:
        raise NotImplementedError

    def finding(
        self,
        resource: str,
        label: str,
        message: str,
        *,
        severity: Severity | None = None,
        details: Iterable[str] = (),
        source_file: str | None = None,
        locator: str | None = None,
    ) -> Finding:
        return Finding(
            check_id=self.id,
            title=self.title,
            severity=severity or self.severity,
            category=self.category,
            resource=resource,
            label=label,
            message=message,
            details=tuple(details),
            source_file=source_file,
            locator=locator,
        )

    def principal_finding(
        self,
        principal: Principal,
        message: str,
        *,
        severity: Severity | None = None,
        details: Iterable[str] = (),
    ) -> Finding:
        notes = list(details)
        if principal.permissions_boundary:
            notes.append(
                f"permissions boundary {principal.permissions_boundary} is attached and is not "
                "modelled - the effective access may be narrower"
            )
        return self.finding(
            principal.arn,
            principal.label,
            message,
            severity=severity,
            details=notes,
            source_file=AUTH_DETAILS,
            locator=principal.locator,
        )

    @classmethod
    def mitre_links(cls) -> list[str]:
        return [MITRE_URL.format(t.replace(".", "/")) for t in cls.mitre]


C = TypeVar("C", bound=type[Check])

REGISTRY: dict[str, type[Check]] = {}


def register(cls: C) -> C:
    if cls.id in REGISTRY:
        raise ValueError(f"duplicate check id {cls.id}")
    REGISTRY[cls.id] = cls
    return cls


def describe_statement(statement: Statement) -> str:
    """Compact one-line rendering used as evidence in finding details."""
    if statement.not_actions is not None:
        actions = "NotAction " + ", ".join(statement.not_actions)
    else:
        actions = ", ".join(statement.actions)
    if statement.principal is not None or statement.not_principal is not None:
        mapping = statement.principal or statement.not_principal or ()
        who = "; ".join(f"{kind} {', '.join(values)}" for kind, values in mapping)
        prefix = "NotPrincipal" if statement.principal is None else "Principal"
        target = f"{prefix} {who}"
    elif statement.not_resources is not None:
        target = "NotResource " + ", ".join(statement.not_resources)
    else:
        target = ", ".join(statement.resources) or "-"
    joiner = (
        "for" if statement.principal is not None or statement.not_principal is not None else "on"
    )
    text = f"{statement.effect} {actions} {joiner} {target}"
    if statement.principal is not None and statement.resources:
        text += f" on {', '.join(statement.resources)}"
    if statement.has_conditions:
        keys = sorted({key for _, key, _ in statement.conditions})
        text += f" (conditional on {', '.join(keys)})"
    if statement.source:
        text += f" [{statement.source}]"
    return text
