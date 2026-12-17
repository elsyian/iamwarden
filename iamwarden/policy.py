"""IAM policy normalisation and evaluation.

This is a deliberately small model of AWS's policy evaluation logic, good enough to answer
"could this principal perform this action?" from identity-based policies:

* ``Statement`` may be an object or a list; ``Action``/``NotAction``/``Resource``/``NotResource``
  may be a string or a list.
* Action matching is case-insensitive and supports ``*`` and ``?`` wildcards (``iam:*``,
  ``iam:Create*``, ``*``). Resource matching is case-sensitive, as ARNs are; policy variables such
  as ``${aws:username}`` are treated as wildcards.
* An explicit ``Deny`` always wins over any ``Allow``.
* Statements with a ``Condition`` cannot be resolved offline, so a match that depends on one is
  reported as :attr:`Decision.CONDITIONAL` rather than allowed or denied.

Not modelled: service control policies, resource control policies, permissions boundaries,
session policies, resource-based policies other than role trust and S3 bucket policies, and the
semantics of individual condition keys.
"""

from __future__ import annotations

import enum
import json
import re
import urllib.parse
from collections.abc import Iterable
from dataclasses import dataclass
from functools import lru_cache
from typing import Any

Condition = tuple[str, str, tuple[str, ...]]
"""``(operator, key, values)`` - e.g. ``("StringEquals", "aws:SourceVpc", ("vpc-1",))``."""

PrincipalMap = tuple[tuple[str, tuple[str, ...]], ...]
"""Normalised ``Principal`` element: ``(("AWS", ("arn:...",)), ("Service", (...)))``."""


class PolicyError(ValueError):
    """Raised when a policy document cannot be parsed."""


class Decision(enum.Enum):
    """Outcome of evaluating an action against a set of statements."""

    ALLOWED = "allowed"
    CONDITIONAL = "conditional"
    DENIED = "denied"
    """Explicitly denied by an unconditional ``Deny`` statement."""
    IMPLICIT_DENY = "implicit-deny"

    @property
    def permits(self) -> bool:
        """True when the action is, or may be (subject to conditions), allowed."""
        return self in (Decision.ALLOWED, Decision.CONDITIONAL)


_POLICY_VARIABLE = re.compile(r"\$\{[^}]*\}")


@lru_cache(maxsize=8192)
def _compile(pattern: str, ignore_case: bool) -> re.Pattern[str]:
    parts = []
    for char in pattern:
        if char == "*":
            parts.append(".*")
        elif char == "?":
            parts.append(".")
        else:
            parts.append(re.escape(char))
    flags = re.DOTALL | re.IGNORECASE if ignore_case else re.DOTALL
    return re.compile("".join(parts), flags)


def action_matches(pattern: str, action: str) -> bool:
    """Case-insensitive IAM action match with ``*``/``?`` wildcards."""
    return _compile(pattern.strip(), True).fullmatch(action.strip()) is not None


def resource_matches(pattern: str, resource: str) -> bool:
    """Case-sensitive ARN match; ``${...}`` policy variables match anything."""
    pattern = _POLICY_VARIABLE.sub("*", pattern.strip())
    return _compile(pattern, False).fullmatch(resource.strip()) is not None


@dataclass(frozen=True)
class Statement:
    """One normalised policy statement."""

    effect: str
    actions: tuple[str, ...] = ()
    not_actions: tuple[str, ...] | None = None
    resources: tuple[str, ...] = ()
    not_resources: tuple[str, ...] | None = None
    principal: PrincipalMap | None = None
    not_principal: PrincipalMap | None = None
    conditions: tuple[Condition, ...] = ()
    sid: str = ""
    source: str = ""
    """Where the statement came from, e.g. ``DevelopersPolicy`` or ``dev-tools (inline)``."""

    @property
    def is_allow(self) -> bool:
        return self.effect == "Allow"

    @property
    def is_deny(self) -> bool:
        return self.effect == "Deny"

    @property
    def has_conditions(self) -> bool:
        return bool(self.conditions)

    @property
    def condition_keys(self) -> frozenset[str]:
        return frozenset(key.lower() for _, key, _ in self.conditions)

    def condition_values(self, key: str) -> tuple[str, ...]:
        """All values given for a condition key, across every operator."""
        wanted = key.lower()
        values: list[str] = []
        for _, cond_key, cond_values in self.conditions:
            if cond_key.lower() == wanted:
                values.extend(cond_values)
        return tuple(values)

    @property
    def covers_all_resources(self) -> bool:
        return self.not_resources is None and any(r.strip() == "*" for r in self.resources)

    def matches_action(self, action: str) -> bool:
        if self.not_actions is not None:
            return not any(action_matches(p, action) for p in self.not_actions)
        return any(action_matches(p, action) for p in self.actions)

    def matches_resource(self, resource: str | None) -> bool:
        """Does the statement apply to ``resource``?

        ``None`` means "some resource": an Allow on any specific ARN counts.
        """
        if resource is None:
            if self.not_resources is not None:
                return not any(p.strip() == "*" for p in self.not_resources)
            return bool(self.resources)
        if self.not_resources is not None:
            return not any(resource_matches(p, resource) for p in self.not_resources)
        return any(resource_matches(p, resource) for p in self.resources)

    def principal_values(self, kind: str) -> tuple[str, ...]:
        """Values of one principal type (``AWS``, ``Service``, ``Federated``...)."""
        if self.principal is None:
            return ()
        for key, values in self.principal:
            if key.lower() == kind.lower():
                return values
        return ()

    @property
    def is_public_principal(self) -> bool:
        """Principal ``*`` / ``{"AWS": "*"}``, or any use of ``NotPrincipal`` with Allow."""
        if self.is_allow and self.not_principal is not None:
            return True
        return "*" in (v.strip() for v in self.principal_values("AWS"))


@dataclass(frozen=True)
class Evaluation:
    """Result of :func:`evaluate`, with the statements responsible."""

    decision: Decision
    allowed_by: tuple[Statement, ...] = ()
    denied_by: tuple[Statement, ...] = ()


def _as_tuple(value: Any, field: str) -> tuple[str, ...]:
    if value is None:
        return ()
    if isinstance(value, str):
        return (value,)
    if isinstance(value, (list, tuple)):
        items: list[str] = []
        for item in value:
            if not isinstance(item, str):
                raise PolicyError(f"{field} entries must be strings, got {item!r}")
            items.append(item)
        return tuple(items)
    raise PolicyError(f"{field} must be a string or a list of strings, got {value!r}")


def _principals(value: Any) -> PrincipalMap | None:
    if value is None:
        return None
    if value == "*":
        return (("AWS", ("*",)),)
    if isinstance(value, dict):
        return tuple(sorted((str(k), _as_tuple(v, "Principal")) for k, v in value.items()))
    raise PolicyError(f"Principal must be '*' or an object, got {value!r}")


def _scalar(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    return str(value)


def _conditions(value: Any) -> tuple[Condition, ...]:
    if not value:
        return ()
    if not isinstance(value, dict):
        raise PolicyError(f"Condition must be an object, got {value!r}")
    out: list[Condition] = []
    for operator, block in value.items():
        if not isinstance(block, dict):
            raise PolicyError(f"Condition operator {operator!r} must map to an object")
        for key, raw in block.items():
            values = raw if isinstance(raw, list) else [raw]
            out.append((str(operator), str(key), tuple(_scalar(v) for v in values)))
    return tuple(out)


def load_document(document: Any) -> dict[str, Any]:
    """Accept a policy as a dict, a JSON string or a URL-encoded JSON string."""
    if document is None:
        return {}
    if isinstance(document, dict):
        return document
    if isinstance(document, str):
        text = document.strip()
        if not text.startswith("{"):
            text = urllib.parse.unquote(text)
        try:
            parsed = json.loads(text)
        except json.JSONDecodeError as exc:
            raise PolicyError(f"policy document is not valid JSON: {exc}") from exc
        if not isinstance(parsed, dict):
            raise PolicyError("policy document must be a JSON object")
        return parsed
    raise PolicyError(f"unsupported policy document type {type(document).__name__}")


def parse_policy(document: Any, source: str = "") -> tuple[Statement, ...]:
    """Normalise a policy document into :class:`Statement` objects."""
    doc = load_document(document)
    raw = doc.get("Statement", [])
    items = [raw] if isinstance(raw, dict) else raw
    if not isinstance(items, list):
        raise PolicyError(f"Statement in {source or 'policy'} must be an object or a list")
    statements: list[Statement] = []
    for index, item in enumerate(items):
        if not isinstance(item, dict):
            raise PolicyError(f"statement {index} in {source or 'policy'} is not an object")
        effect = item.get("Effect")
        if effect not in ("Allow", "Deny"):
            raise PolicyError(
                f"statement {index} in {source or 'policy'} has invalid Effect {effect!r}"
            )
        statements.append(
            Statement(
                effect=effect,
                actions=_as_tuple(item.get("Action"), "Action"),
                not_actions=_as_tuple(item["NotAction"], "NotAction")
                if "NotAction" in item
                else None,
                resources=_as_tuple(item.get("Resource"), "Resource"),
                not_resources=_as_tuple(item["NotResource"], "NotResource")
                if "NotResource" in item
                else None,
                principal=_principals(item.get("Principal")),
                not_principal=_principals(item.get("NotPrincipal")),
                conditions=_conditions(item.get("Condition")),
                sid=str(item.get("Sid", "")),
                source=source,
            )
        )
    return tuple(statements)


def evaluate(
    statements: Iterable[Statement], action: str, resource: str | None = None
) -> Evaluation:
    """Evaluate ``action`` on ``resource`` (``None`` = any resource) against identity policies.

    An unconditional matching Deny gives :attr:`Decision.DENIED`. When ``resource`` is ``None``
    a Deny only counts if it covers every resource (``Resource: "*"``), because an Allow on some
    other resource would still let the action through.
    """
    allows: list[Statement] = []
    conditional_allows: list[Statement] = []
    denies: list[Statement] = []
    conditional_denies: list[Statement] = []
    for statement in statements:
        if not statement.matches_action(action):
            continue
        if statement.is_deny:
            applies = (
                statement.covers_all_resources
                if resource is None
                else statement.matches_resource(resource)
            )
            if applies:
                (conditional_denies if statement.has_conditions else denies).append(statement)
        elif statement.matches_resource(resource):
            (conditional_allows if statement.has_conditions else allows).append(statement)
    if denies:
        return Evaluation(Decision.DENIED, denied_by=tuple(denies))
    allowed_by = tuple(allows + conditional_allows)
    if allows and not conditional_denies:
        return Evaluation(Decision.ALLOWED, allowed_by=allowed_by)
    if allowed_by:
        return Evaluation(
            Decision.CONDITIONAL, allowed_by=allowed_by, denied_by=tuple(conditional_denies)
        )
    return Evaluation(Decision.IMPLICIT_DENY)


ADMIN_SENTINELS = (
    "iam:PutUserPolicy",
    "iam:AttachRolePolicy",
    "iam:CreateAccessKey",
    "sts:AssumeRole",
    "s3:GetObject",
    "ec2:RunInstances",
    "kms:Decrypt",
    "organizations:LeaveOrganization",
)


def grants_full_admin(statement: Statement) -> bool:
    """An unconditional ``Allow`` of ``*`` (or ``*:*``) on ``Resource: "*"``."""
    return (
        statement.is_allow
        and not statement.has_conditions
        and statement.not_actions is None
        and any(a.strip() in ("*", "*:*") for a in statement.actions)
        and statement.covers_all_resources
    )


def is_admin_equivalent(statements: Iterable[Statement]) -> bool:
    """Full ``*:*`` access that is not cut back by an unconditional Deny on key actions."""
    stmts = tuple(statements)
    if not any(grants_full_admin(s) for s in stmts):
        return False
    return all(evaluate(stmts, a).decision is Decision.ALLOWED for a in ADMIN_SENTINELS)
