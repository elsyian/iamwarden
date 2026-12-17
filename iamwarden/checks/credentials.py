"""Checks on the IAM credential report."""

from __future__ import annotations

from collections.abc import Iterator
from datetime import datetime

from iamwarden.account import CREDENTIAL_REPORT, Account, CredentialEntry
from iamwarden.checks.base import Check, ScanContext, register
from iamwarden.models import Finding, Severity

KEY_MAX_AGE_DAYS = 90
STALE_DAYS = 90

MFA_DOCS = "https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_mfa.html"
KEYS_DOCS = "https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_access-keys.html"
ROOT_DOCS = "https://docs.aws.amazon.com/IAM/latest/UserGuide/id_root-user.html"
REPORT_DOCS = "https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_getting-report.html"


def days_since(when: datetime | None, now: datetime) -> int | None:
    return None if when is None else (now - when).days


class CredentialCheck(Check):
    category = "credentials"

    def entries(self, ctx: ScanContext) -> list[CredentialEntry]:
        return list(ctx.account.credentials or [])

    def entry_finding(
        self,
        account: Account,
        entry: CredentialEntry,
        message: str,
        *,
        severity: Severity | None = None,
        details: tuple[str, ...] = (),
    ) -> Finding:
        label = "root account" if entry.is_root else f"user/{entry.user}"
        return self.finding(
            entry.arn,
            label,
            message,
            severity=severity,
            details=details,
            source_file=CREDENTIAL_REPORT,
            locator=entry.locator,
        )


@register
class ConsoleWithoutMfa(CredentialCheck):
    id = "CRD001"
    title = "Console password without MFA"
    severity = Severity.HIGH
    description = (
        "The user can sign in to the AWS console with a password alone. Phished or reused "
        "passwords are one of the most common ways cloud accounts are taken over."
    )
    remediation = (
        "Enforce MFA for every console user (ideally phishing-resistant FIDO2 keys), or move "
        "human access to IAM Identity Center and remove IAM user passwords entirely."
    )
    references = (MFA_DOCS,)
    cis = ("CIS AWS Foundations v1.5.0 1.10 (MFA for all IAM users with a console password)",)
    mitre = ("T1078.004",)

    def run(self, ctx: ScanContext) -> Iterator[Finding]:
        for entry in self.entries(ctx):
            if not entry.is_root and entry.password_enabled and not entry.mfa_active:
                yield self.entry_finding(
                    ctx.account, entry, f"user/{entry.user} has a console password and no MFA"
                )


@register
class RootWithoutMfa(CredentialCheck):
    id = "CRD002"
    title = "Root account without MFA"
    severity = Severity.CRITICAL
    description = (
        "The root user has unrestricted access that no IAM policy can limit. Without MFA, the "
        "account's security rests on one password and the root email inbox."
    )
    remediation = (
        "Enable MFA on the root user (a hardware or passkey FIDO2 authenticator is best), store "
        "it securely, and stop using root for everyday tasks."
    )
    references = (ROOT_DOCS, MFA_DOCS)
    cis = ("CIS AWS Foundations v1.5.0 1.5 (MFA enabled for the root user)",)
    mitre = ("T1078.004",)

    def run(self, ctx: ScanContext) -> Iterator[Finding]:
        for entry in self.entries(ctx):
            if entry.is_root and not entry.mfa_active:
                yield self.entry_finding(ctx.account, entry, "root account does not have MFA")


@register
class RootAccessKeys(CredentialCheck):
    id = "CRD003"
    title = "Root account has active access keys"
    severity = Severity.CRITICAL
    description = (
        "Access keys for the root user give programmatic, unrestricted, MFA-free access to the "
        "whole account. There is almost never a legitimate reason for them to exist."
    )
    remediation = "Delete the root access keys and use IAM roles for automation instead."
    references = (ROOT_DOCS,)
    cis = ("CIS AWS Foundations v1.5.0 1.4 (no root user access key exists)",)
    mitre = ("T1078.004",)

    def run(self, ctx: ScanContext) -> Iterator[Finding]:
        for entry in self.entries(ctx):
            if entry.is_root and entry.active_keys:
                numbers = ", ".join(str(k.number) for k in entry.active_keys)
                yield self.entry_finding(
                    ctx.account, entry, f"root account has active access key(s): {numbers}"
                )


@register
class OldAccessKey(CredentialCheck):
    id = "CRD004"
    title = f"Access key older than {KEY_MAX_AGE_DAYS} days"
    severity = Severity.MEDIUM
    description = (
        "Long-lived access keys accumulate in CI systems, laptops and old repositories. The older "
        "a key is, the more places it has probably been copied to."
    )
    remediation = (
        "Rotate the key (create a new one, deploy it, deactivate then delete the old one), and "
        "prefer short-lived credentials from IAM roles, OIDC federation or IAM Identity Center."
    )
    references = (KEYS_DOCS,)
    cis = ("CIS AWS Foundations v1.5.0 1.14 (access keys rotated every 90 days or less)",)
    mitre = ("T1078.004",)

    def run(self, ctx: ScanContext) -> Iterator[Finding]:
        now = ctx.account.as_of
        for entry in self.entries(ctx):
            if entry.is_root:
                continue
            for key in entry.active_keys:
                age = days_since(key.last_rotated, now)
                if age is not None and age > KEY_MAX_AGE_DAYS:
                    yield self.entry_finding(
                        ctx.account,
                        entry,
                        f"user/{entry.user} access key {key.number} is {age} days old",
                    )


@register
class UnusedAccessKey(CredentialCheck):
    id = "CRD005"
    title = "Active access key unused"
    severity = Severity.LOW
    description = (
        f"An active access key has never been used, or not for more than {STALE_DAYS} days. "
        "Unused credentials are pure risk: nothing breaks if they are removed, but they still "
        "work for whoever finds them."
    )
    remediation = "Deactivate the key, wait to confirm nothing breaks, then delete it."
    references = (KEYS_DOCS, REPORT_DOCS)
    cis = (
        "CIS AWS Foundations v1.5.0 1.12 (credentials unused for 45 days or more disabled; "
        f"iamwarden uses {STALE_DAYS} days)",
    )
    mitre = ("T1078.004",)

    def run(self, ctx: ScanContext) -> Iterator[Finding]:
        now = ctx.account.as_of
        for entry in self.entries(ctx):
            if entry.is_root:
                continue
            for key in entry.active_keys:
                idle = days_since(key.last_used, now)
                if key.last_used is None:
                    yield self.entry_finding(
                        ctx.account,
                        entry,
                        f"user/{entry.user} access key {key.number} has never been used",
                    )
                elif idle is not None and idle > STALE_DAYS:
                    yield self.entry_finding(
                        ctx.account,
                        entry,
                        f"user/{entry.user} access key {key.number} last used {idle} days ago",
                        severity=Severity.MEDIUM,
                    )


@register
class InactiveUserWithKeys(CredentialCheck):
    id = "CRD006"
    title = "Inactive user still has active access keys"
    severity = Severity.MEDIUM
    description = (
        f"The user has not signed in or used any access key for over {STALE_DAYS} days (or ever), "
        "yet still holds active keys - typically a leaver, a retired integration or a forgotten "
        "test account."
    )
    remediation = (
        "Confirm with the owner, then deactivate the keys and delete or disable the user. Review "
        "inactive identities on a schedule."
    )
    references = (REPORT_DOCS, KEYS_DOCS)
    mitre = ("T1078.004",)

    def run(self, ctx: ScanContext) -> Iterator[Finding]:
        now = ctx.account.as_of
        for entry in self.entries(ctx):
            if entry.is_root or not entry.active_keys:
                continue
            age = days_since(entry.created, now)
            if age is not None and age <= STALE_DAYS:
                continue
            activity = [entry.password_last_used, *(k.last_used for k in entry.keys)]
            recent = [d for d in activity if d is not None]
            last = max(recent) if recent else None
            idle = days_since(last, now)
            if last is None or (idle is not None and idle > STALE_DAYS):
                when = "never active" if last is None else f"last active {idle} days ago"
                yield self.entry_finding(
                    ctx.account,
                    entry,
                    f"user/{entry.user} was {when} but has {len(entry.active_keys)} active key(s)",
                )
