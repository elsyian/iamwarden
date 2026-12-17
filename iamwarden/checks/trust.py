"""Checks on role trust policies (who may assume a role)."""

from __future__ import annotations

import re
from collections.abc import Iterator

from iamwarden.account import Principal
from iamwarden.checks.base import Check, ScanContext, describe_statement, register
from iamwarden.models import Finding, Severity
from iamwarden.policy import Statement

RESTRICTIVE_TRUST_KEYS = frozenset(
    {
        "aws:principalorgid",
        "aws:principalorgpaths",
        "aws:principalaccount",
        "aws:principalarn",
        "aws:sourceaccount",
        "aws:sourcearn",
        "sts:externalid",
    }
)

GITHUB_OIDC = "token.actions.githubusercontent.com"
GITHUB_DOCS = (
    "https://docs.github.com/en/actions/deployment/security-hardening-your-deployments/"
    "configuring-openid-connect-in-amazon-web-services"
)
TRUST_DOCS = "https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_terms-and-concepts.html"
EXTERNAL_ID_DOCS = (
    "https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_create_for-user_externalid.html"
)
OIDC_DOCS = "https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_providers_create_oidc.html"

_ACCOUNT_IN_ARN = re.compile(r"^arn:aws[a-z-]*:(?:iam|sts)::(\d{12}):")


def principal_account(value: str) -> str | None:
    value = value.strip()
    if re.fullmatch(r"\d{12}", value):
        return value
    match = _ACCOUNT_IN_ARN.match(value)
    return match.group(1) if match else None


def _assume_actions(actions: tuple[str, ...]) -> bool:
    return any(a.strip().lower().startswith(("sts:assumerole", "sts:*", "*")) for a in actions)


@register
class PublicRoleTrust(Check):
    id = "TRU001"
    title = "Role can be assumed by any AWS principal"
    severity = Severity.CRITICAL
    category = "trust"
    description = (
        "The role's trust policy allows Principal '*' (any AWS account in the world) without a "
        "condition that pins it to your organisation or account. Anyone with an AWS account can "
        "call sts:AssumeRole on it."
    )
    remediation = (
        "Name the specific account or role ARNs that need access, or add a condition such as "
        "aws:PrincipalOrgID / aws:PrincipalAccount. Never rely on the role name being secret."
    )
    references = (TRUST_DOCS,)
    mitre = ("T1078.004", "T1199")

    def run(self, ctx: ScanContext) -> Iterator[Finding]:
        for role in ctx.account.roles.values():
            if role.service_linked:
                continue
            for statement in role.trust:
                if not statement.is_allow or not statement.is_public_principal:
                    continue
                if not _assume_actions(statement.actions) and statement.not_actions is None:
                    continue
                if statement.condition_keys & RESTRICTIVE_TRUST_KEYS:
                    continue
                conditional = statement.has_conditions
                message = f"{role.label} trusts any AWS principal ('*')"
                if conditional:
                    message += " with only non-identity conditions"
                yield self.principal_finding(
                    role,
                    message,
                    severity=Severity.HIGH if conditional else Severity.CRITICAL,
                    details=[describe_statement(statement)],
                )


@register
class CrossAccountWithoutExternalId(Check):
    id = "TRU002"
    title = "Cross-account trust without sts:ExternalId"
    severity = Severity.MEDIUM
    category = "trust"
    description = (
        "The role trusts another AWS account without an sts:ExternalId (or organisation) "
        "condition. For third-party integrations this exposes you to the 'confused deputy' "
        "problem: another customer of the same vendor could trick it into accessing your role. "
        "Trusting an account root also delegates the decision to every admin in that account."
    )
    remediation = (
        "For vendors, require the unique sts:ExternalId they issue you. For your own accounts, "
        "trust specific role ARNs and/or add aws:PrincipalOrgID."
    )
    references = (EXTERNAL_ID_DOCS,)
    mitre = ("T1199",)

    def run(self, ctx: ScanContext) -> Iterator[Finding]:
        own = ctx.account.account_id
        for role in ctx.account.roles.values():
            if role.service_linked:
                continue
            for statement in role.trust:
                if not statement.is_allow:
                    continue
                if statement.condition_keys & {"sts:externalid", "aws:principalorgid"}:
                    continue
                foreign = sorted(
                    {
                        acct
                        for value in statement.principal_values("AWS")
                        if (acct := principal_account(value)) and acct != own
                    }
                )
                if foreign:
                    yield self.principal_finding(
                        role,
                        f"{role.label} trusts account {', '.join(foreign)} without sts:ExternalId",
                        details=[describe_statement(statement)],
                    )


@register
class BroadFederatedTrust(Check):
    id = "TRU003"
    title = "Over-broad federated (OIDC/SAML) trust"
    severity = Severity.CRITICAL
    category = "trust"
    description = (
        "The role trusts a web identity or SAML provider without pinning which identities may "
        "assume it. The classic case is GitHub Actions OIDC without a "
        "token.actions.githubusercontent.com:sub condition: any workflow in any repository on "
        "GitHub can then obtain credentials for the role."
    )
    remediation = (
        "For GitHub, add StringEquals/StringLike on token.actions.githubusercontent.com:sub "
        "naming your repository and branch or environment (for example "
        "'repo:my-org/my-repo:ref:refs/heads/main') and on ...:aud = 'sts.amazonaws.com'. "
        "For other providers, condition on the provider's audience and subject claims."
    )
    references = (GITHUB_DOCS, OIDC_DOCS)
    mitre = ("T1078.004", "T1199")

    def run(self, ctx: ScanContext) -> Iterator[Finding]:
        for role in ctx.account.roles.values():
            for statement in role.trust:
                if not statement.is_allow:
                    continue
                for provider in statement.principal_values("Federated"):
                    finding = self._check(role, statement, provider)
                    if finding:
                        yield finding

    def _check(self, role: Principal, statement: Statement, provider: str) -> Finding | None:
        evidence = [describe_statement(statement)]
        if GITHUB_OIDC in provider:
            subjects = statement.condition_values(f"{GITHUB_OIDC}:sub")
            if not statement.condition_values(f"{GITHUB_OIDC}:aud"):
                evidence.append("no token.actions.githubusercontent.com:aud condition either")
            if not subjects:
                return self.principal_finding(
                    role,
                    f"{role.label} trusts GitHub Actions OIDC with no 'sub' condition - "
                    "any GitHub repository can assume it",
                    details=evidence,
                )
            wide = [s for s in subjects if s.strip() in ("*", "repo:*") or s.startswith("repo:*")]
            if wide:
                return self.principal_finding(
                    role,
                    f"{role.label} trusts GitHub Actions OIDC for any repository "
                    f"(sub: {', '.join(wide)})",
                    details=evidence,
                )
            org_wide = [s for s in subjects if re.fullmatch(r"repo:[^/*]+/\*.*", s.strip())]
            if org_wide:
                return self.principal_finding(
                    role,
                    f"{role.label} trusts every repository in a GitHub organisation "
                    f"(sub: {', '.join(org_wide)})",
                    severity=Severity.MEDIUM,
                    details=evidence,
                )
            return None
        if not statement.has_conditions:
            return self.principal_finding(
                role,
                f"{role.label} trusts federated provider {provider} with no conditions",
                severity=Severity.HIGH,
                details=evidence,
            )
        return None
