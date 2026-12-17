"""Built-in checks. Importing this package registers every check."""

from __future__ import annotations

from iamwarden.checks import credentials, iam, s3, trust
from iamwarden.checks.base import REGISTRY, Check, ScanContext

__all__ = ["REGISTRY", "Check", "ScanContext", "all_checks", "get_check"]

_MODULES = (iam, credentials, trust, s3)


def all_checks() -> list[Check]:
    return [REGISTRY[key]() for key in sorted(REGISTRY)]


def get_check(check_id: str) -> type[Check] | None:
    return REGISTRY.get(check_id.strip().upper())
