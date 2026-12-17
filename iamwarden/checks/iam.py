"""Checks on identity-based policies."""

from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass

from iamwarden.account import AUTH_DETAILS, Account
from iamwarden.checks.base import Check, ScanContext, describe_statement, register
from iamwarden.escalation import RHINO_URL, granting_statements
from iamwarden.models import Finding, Severity
from iamwarden.policy import Statement, grants_full_admin

IAM_BEST_PRACTICES = "https://docs.aws.amazon.com/IAM/latest/UserGuide/best-practices.html"
EVALUATION_LOGIC = (
    "https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic.html"
)

SENSITIVE_ACTIONS = (
    "iam:PassRole",
    "iam:CreateAccessKey",
    "iam:CreatePolicyVersion",
    "iam:AttachUserPolicy",
    "iam:PutRolePolicy",
    "iam:UpdateAssumeRolePolicy",
    "sts:AssumeRole",
    "kms:Decrypt",
    "secretsmanager:GetSecretValue",
    "ssm:GetParameter",
    "s3:GetObject",
    "s3:PutBucketPolicy",
    "lambda:UpdateFunctionCode",
)


@dataclass(frozen=True)
class CustomerPolicy:
    """A policy the account owner wrote: customer-managed or inline."""

    label: str
    resource: str
    statements: tuple[Statement, ...]
    locator: str


def customer_policies(account: Account) -> Iterator[CustomerPolicy]:
    for policy in sorted(account.policies.values(), key=lambda p: p.name):
        if not policy.aws_managed:
            yield CustomerPolicy(
                f"policy/{policy.name}", policy.arn, policy.statements, f'"Arn": "{policy.arn}"'
            )
    for principal in [*account.users.values(), *account.groups.values(), *account.roles.values()]:
        if principal.service_linked:
            continue
        for ref in principal.inline:
            yield CustomerPolicy(
                f"{principal.label} inline policy {ref.name}",
                principal.arn,
                ref.statements,
                principal.locator,
            )


@register
class AdminEquivalentPrincipal(Check):
    id = "IAM001"
    title = "Administrator-equivalent principal"
    severity = Severity.HIGH
    category = "iam"
    description = (
        "The principal is allowed every action on every resource (Allow * on *) with no condition, "
        "so compromising its credentials means compromising the whole account. Long-lived users "
        "with admin rights are the most common route from a leaked key to a full breach."
    )
    remediation = (
        "Grant least-privilege policies for day-to-day work. Keep admin access on a small number "
        "of roles that require MFA (or SSO) to assume, and remove AdministratorAccess from IAM "
        "users. IAM Access Analyzer policy generation can build a scoped policy from CloudTrail."
    )
    references = (IAM_BEST_PRACTICES,)
    cis = ("CIS AWS Foundations v1.5.0 1.16 (no full '*:*' administrative policies attached)",)
    mitre = ("T1078.004",)

    def run(self, ctx: ScanContext) -> Iterator[Finding]:
        for principal in ctx.account.principals():
            if principal.service_linked or principal.arn not in ctx.analysis.admins:
                continue
            evidence = [describe_statement(s) for s in principal.effective if grants_full_admin(s)]
            yield self.principal_finding(
                principal,
                f"{principal.label} has full administrator access (Allow * on *)",
                severity=Severity.HIGH if principal.kind == "user" else Severity.MEDIUM,
                details=evidence,
            )


@register
class AllowNotAction(Check):
    id = "IAM002"
    title = "Allow statement uses NotAction"
    severity = Severity.MEDIUM
    category = "iam"
    description = (
        "An Allow with NotAction grants every action except the ones listed - including every "
        "action in services AWS launches in future. It is almost always broader than intended."
    )
    remediation = (
        "Replace NotAction with an explicit Action list. If the intent is 'everything except IAM', "
        "pair an explicit Allow with an explicit Deny instead."
    )
    references = (
        "https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_notaction.html",
    )
    mitre = ("T1078.004",)

    def run(self, ctx: ScanContext) -> Iterator[Finding]:
        for policy in customer_policies(ctx.account):
            for statement in policy.statements:
                if not statement.is_allow or statement.not_actions is None:
                    continue
                broad = statement.covers_all_resources and not statement.has_conditions
                yield self.finding(
                    policy.resource,
                    policy.label,
                    f"{policy.label} allows everything except {', '.join(statement.not_actions)}",
                    severity=Severity.HIGH if broad else Severity.MEDIUM,
                    details=[describe_statement(statement)],
                    source_file=AUTH_DETAILS,
                    locator=policy.locator,
                )


@register
class WildcardSensitiveResource(Check):
    id = "IAM003"
    title = "Sensitive action allowed on Resource '*'"
    severity = Severity.MEDIUM
    category = "iam"
    description = (
        "Actions such as iam:PassRole, sts:AssumeRole, kms:Decrypt or "
        "secretsmanager:GetSecretValue are granted on every resource. Scoping these to "
        "specific ARNs is the difference between "
        "'can pass the app role' and 'can pass the admin role'."
    )
    remediation = (
        "Replace Resource '*' with the specific role, key, secret or bucket ARNs required, or add "
        "conditions such as iam:PassedToService or aws:ResourceTag."
    )
    references = (IAM_BEST_PRACTICES, RHINO_URL)
    mitre = ("T1548.005",)

    def run(self, ctx: ScanContext) -> Iterator[Finding]:
        for policy in customer_policies(ctx.account):
            matched: list[str] = []
            evidence: list[str] = []
            for statement in policy.statements:
                if (
                    not statement.is_allow
                    or not statement.covers_all_resources
                    or statement.not_actions is not None
                    or grants_full_admin(statement)
                ):
                    continue
                hits = [a for a in SENSITIVE_ACTIONS if statement.matches_action(a)]
                if hits:
                    matched.extend(a for a in hits if a not in matched)
                    evidence.append(describe_statement(statement))
            if matched:
                yield self.finding(
                    policy.resource,
                    policy.label,
                    f"{policy.label} allows {', '.join(matched)} on every resource",
                    details=evidence,
                    source_file=AUTH_DETAILS,
                    locator=policy.locator,
                )


@register
class InlinePolicies(Check):
    id = "IAM004"
    title = "Inline policies in use"
    severity = Severity.LOW
    category = "iam"
    description = (
        "Inline policies are embedded in a single user, group or role. They are not reusable, "
        "are easy to miss in reviews, and attaching permissions directly to users bypasses "
        "group-based access management."
    )
    remediation = (
        "Move the permissions into customer-managed policies and attach them to groups (for "
        "users) or roles, so they are versioned and visible in one place."
    )
    references = (IAM_BEST_PRACTICES,)
    cis = ("CIS AWS Foundations v1.5.0 1.15 (users receive permissions only through groups)",)

    def run(self, ctx: ScanContext) -> Iterator[Finding]:
        account = ctx.account
        for principal in [
            *account.users.values(),
            *account.groups.values(),
            *account.roles.values(),
        ]:
            if principal.service_linked or not principal.inline:
                continue
            names = ", ".join(ref.name for ref in principal.inline)
            yield self.principal_finding(
                principal, f"{principal.label} has inline policies: {names}"
            )


@register
class PrivilegeEscalation(Check):
    id = "IAM005"
    title = "Privilege escalation path"
    severity = Severity.CRITICAL
    category = "iam"
    description = (
        "The principal holds a combination of permissions that lets it grant itself more access "
        "or act as a more privileged identity - for example creating a new version of a policy "
        "attached to itself, or passing an admin role to a Lambda function it can invoke. "
        "Critical when the end result is administrator access, high for lateral movement."
    )
    remediation = (
        "Remove the permission, or scope its Resource to ARNs that cannot lead to more access "
        "(e.g. iam:PassRole only on the specific application roles). Use permissions boundaries "
        "for anyone who must manage IAM. Run `iamwarden paths <export> <principal>` for detail."
    )
    references = (RHINO_URL, EVALUATION_LOGIC)
    mitre = ("T1098", "T1098.001", "T1098.003", "T1548.005")

    def run(self, ctx: ScanContext) -> Iterator[Finding]:
        for path in ctx.analysis.paths:
            method = path.method
            shown = ", ".join(
                t.label + (" (admin-equivalent)" if t.arn in ctx.analysis.admins else "")
                for t in path.targets[:6]
            )
            if len(path.targets) > 6:
                shown += f" and {len(path.targets) - 6} more"
            details = [
                f"{method.id} ({method.requirement}): {method.summary}",
                f"targets: {shown}",
                "impact: "
                + ("administrator access" if path.impact == "admin" else "lateral movement"),
            ]
            if path.conditional:
                details.append("at least one required permission depends on an IAM condition")
            details += [
                f"granted by: {describe_statement(s)}"
                for s in granting_statements(path.principal, method)
            ]
            yield self.principal_finding(
                path.principal,
                f"{path.principal.label} can escalate via {method.name} ({method.id})",
                severity=path.severity,
                details=details,
            )


@register
class ChainedEscalation(Check):
    id = "IAM006"
    title = "Indirect path to admin through role assumption"
    severity = Severity.CRITICAL
    category = "iam"
    description = (
        "The principal has no direct escalation method of its own, but it can assume a role (or "
        "take over another identity) that can. Each hop looks harmless in isolation, which is "
        "exactly why chained paths survive reviews."
    )
    remediation = (
        "Break the chain at its weakest link: restrict who can assume the intermediate role "
        "(trust policy and identity-side sts:AssumeRole), or remove the escalation permission "
        "from the role itself."
    )
    references = (RHINO_URL, EVALUATION_LOGIC)
    mitre = ("T1548.005", "T1078.004")

    def run(self, ctx: ScanContext) -> Iterator[Finding]:
        for path in ctx.analysis.attack_paths:
            if len(path.hops) < 2:
                continue
            details = [f"{hop.source} --[{hop.via}]--> {hop.destination}" for hop in path.hops]
            yield self.principal_finding(
                path.start,
                f"{path.start.label} can reach administrator access in {len(path.hops)} steps",
                details=details,
            )
