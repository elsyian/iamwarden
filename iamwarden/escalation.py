"""IAM privilege-escalation paths and the attack-path graph.

The methods follow the well-known catalogue published by Rhino Security Labs ("AWS IAM
Privilege Escalation - Methods and Mitigation"). For each principal iamwarden checks that every
required action is permitted, then works out concrete *targets* - which policies, users, groups
or roles the principal could abuse - using resource ARNs and role trust policies from the export.
"""

from __future__ import annotations

from collections import deque
from collections.abc import Iterable
from dataclasses import dataclass, field

from iamwarden.account import Account, Principal
from iamwarden.models import Severity
from iamwarden.policy import Decision, Statement, evaluate

RHINO_URL = "https://rhinosecuritylabs.com/aws/aws-privilege-escalation-methods-mitigation/"


@dataclass(frozen=True)
class Method:
    id: str
    name: str
    actions: tuple[str, ...]
    target: str
    summary: str
    rhino: int
    mitre: tuple[str, ...]
    service: str | None = None

    @property
    def requirement(self) -> str:
        return " + ".join(self.actions)


METHODS: tuple[Method, ...] = (
    Method(
        "PE-01",
        "CreatePolicyVersion",
        ("iam:CreatePolicyVersion",),
        "managed_policy",
        "Publish a new default version of a customer-managed policy attached to yourself "
        "that allows *:*.",
        1,
        ("T1098.003",),
    ),
    Method(
        "PE-02",
        "SetDefaultPolicyVersion",
        ("iam:SetDefaultPolicyVersion",),
        "policy_versions",
        "Roll a customer-managed policy back to an older, more permissive version.",
        2,
        ("T1098.003",),
    ),
    Method(
        "PE-03",
        "PassRole to EC2",
        ("iam:PassRole", "ec2:RunInstances"),
        "service_role",
        "Launch an instance with a privileged instance profile and take its credentials "
        "from the instance metadata service.",
        3,
        ("T1548.005",),
        "ec2.amazonaws.com",
    ),
    Method(
        "PE-04",
        "CreateAccessKey",
        ("iam:CreateAccessKey",),
        "other_users",
        "Create a new access key for another user and act as them.",
        4,
        ("T1098.001",),
    ),
    Method(
        "PE-05",
        "CreateLoginProfile",
        ("iam:CreateLoginProfile",),
        "users_without_password",
        "Set a console password for a user that has none and sign in as them.",
        5,
        ("T1098.001",),
    ),
    Method(
        "PE-06",
        "UpdateLoginProfile",
        ("iam:UpdateLoginProfile",),
        "users_with_password",
        "Reset another user's console password and sign in as them.",
        6,
        ("T1098.001",),
    ),
    Method(
        "PE-07",
        "AttachUserPolicy",
        ("iam:AttachUserPolicy",),
        "self_user",
        "Attach AdministratorAccess (or any policy) to yourself.",
        7,
        ("T1098.003",),
    ),
    Method(
        "PE-08",
        "AttachGroupPolicy",
        ("iam:AttachGroupPolicy",),
        "member_groups",
        "Attach AdministratorAccess to a group you are a member of.",
        8,
        ("T1098.003",),
    ),
    Method(
        "PE-09",
        "AttachRolePolicy",
        ("iam:AttachRolePolicy",),
        "self_or_assumable_roles",
        "Attach AdministratorAccess to a role you are, or can assume (sts:AssumeRole).",
        9,
        ("T1098.003",),
    ),
    Method(
        "PE-10",
        "PutUserPolicy",
        ("iam:PutUserPolicy",),
        "self_user",
        "Write an inline policy granting *:* onto yourself.",
        10,
        ("T1098.003",),
    ),
    Method(
        "PE-11",
        "PutGroupPolicy",
        ("iam:PutGroupPolicy",),
        "member_groups",
        "Write an inline *:* policy onto a group you are a member of.",
        11,
        ("T1098.003",),
    ),
    Method(
        "PE-12",
        "PutRolePolicy",
        ("iam:PutRolePolicy",),
        "self_or_assumable_roles",
        "Write an inline *:* policy onto a role you are, or can assume.",
        12,
        ("T1098.003",),
    ),
    Method(
        "PE-13",
        "AddUserToGroup",
        ("iam:AddUserToGroup",),
        "other_groups",
        "Add yourself to a more privileged group.",
        13,
        ("T1098",),
    ),
    Method(
        "PE-14",
        "UpdateAssumeRolePolicy",
        ("iam:UpdateAssumeRolePolicy", "sts:AssumeRole"),
        "trust_rewrite_roles",
        "Rewrite a role's trust policy to trust yourself, then assume it.",
        14,
        ("T1098", "T1548.005"),
    ),
    Method(
        "PE-15",
        "PassRole to Lambda (invoke)",
        ("iam:PassRole", "lambda:CreateFunction", "lambda:InvokeFunction"),
        "service_role",
        "Create a Lambda function running as a privileged role and invoke it.",
        15,
        ("T1548.005",),
        "lambda.amazonaws.com",
    ),
    Method(
        "PE-16",
        "PassRole to Lambda (event source)",
        ("iam:PassRole", "lambda:CreateFunction", "lambda:CreateEventSourceMapping"),
        "service_role",
        "Create a Lambda function running as a privileged role and trigger it from an event "
        "source such as a DynamoDB stream.",
        16,
        ("T1548.005",),
        "lambda.amazonaws.com",
    ),
    Method(
        "PE-17",
        "UpdateFunctionCode",
        ("lambda:UpdateFunctionCode",),
        "existing_service_role",
        "Replace the code of an existing Lambda function that runs as a privileged role.",
        17,
        ("T1548.005",),
        "lambda.amazonaws.com",
    ),
    Method(
        "PE-18",
        "PassRole to Glue dev endpoint",
        ("iam:PassRole", "glue:CreateDevEndpoint"),
        "service_role",
        "Create a Glue development endpoint with a privileged role and SSH into it.",
        18,
        ("T1548.005",),
        "glue.amazonaws.com",
    ),
    Method(
        "PE-19",
        "UpdateDevEndpoint",
        ("glue:UpdateDevEndpoint",),
        "existing_service_role",
        "Add your SSH key to an existing Glue development endpoint running as a privileged role.",
        19,
        ("T1548.005",),
        "glue.amazonaws.com",
    ),
    Method(
        "PE-20",
        "PassRole to CloudFormation",
        ("iam:PassRole", "cloudformation:CreateStack"),
        "service_role",
        "Create a CloudFormation stack that runs as a privileged role and provisions "
        "whatever you like.",
        20,
        ("T1548.005",),
        "cloudformation.amazonaws.com",
    ),
    Method(
        "PE-21",
        "PassRole to Data Pipeline",
        ("iam:PassRole", "datapipeline:CreatePipeline", "datapipeline:PutPipelineDefinition"),
        "service_role",
        "Create a Data Pipeline that runs arbitrary commands as a privileged role.",
        21,
        ("T1548.005",),
        "datapipeline.amazonaws.com",
    ),
)

METHODS_BY_ID = {m.id: m for m in METHODS}

TAKEOVER_TARGETS = frozenset(
    {
        "other_users",
        "users_without_password",
        "users_with_password",
        "trust_rewrite_roles",
        "service_role",
        "existing_service_role",
    }
)
"""Methods that let the attacker act *as* the target; the rest modify the target's permissions."""


@dataclass(frozen=True)
class Target:
    label: str
    arn: str
    admin: bool = False


@dataclass(frozen=True)
class EscalationPath:
    principal: Principal
    method: Method
    targets: tuple[Target, ...]
    impact: str
    """``admin`` (full account control) or ``lateral`` (becomes another identity)."""
    conditional: bool = False

    @property
    def severity(self) -> Severity:
        base = Severity.CRITICAL if self.impact == "admin" else Severity.HIGH
        return base.lowered() if self.conditional else base


@dataclass(frozen=True)
class AssumeEdge:
    role: Principal
    conditional: bool = False


@dataclass(frozen=True)
class Hop:
    source: str
    via: str
    destination: str


@dataclass(frozen=True)
class AttackPath:
    start: Principal
    hops: tuple[Hop, ...]

    def render(self) -> str:
        parts = [self.start.label]
        for hop in self.hops:
            parts.append(f"--[{hop.via}]-->")
            parts.append(hop.destination)
        return " ".join(parts)


ADMIN_NODE = "admin-equivalent"


def _service_trusted(role: Principal, service: str) -> bool:
    for statement in role.trust:
        if not statement.is_allow or not statement.matches_action("sts:AssumeRole"):
            continue
        if any(v.strip().lower() == service for v in statement.principal_values("Service")):
            return True
    return False


@dataclass
class Analysis:
    """Admin-equivalence, role assumption and escalation paths for a whole account."""

    account: Account
    admins: set[str] = field(default_factory=set)
    assume: dict[str, list[AssumeEdge]] = field(default_factory=dict)
    paths: list[EscalationPath] = field(default_factory=list)
    attack_paths: list[AttackPath] = field(default_factory=list)

    def __post_init__(self) -> None:
        account = self.account
        for principal in [*account.principals(), *account.groups.values()]:
            if principal.is_admin:
                self.admins.add(principal.arn)
        for principal in account.principals():
            self.assume[principal.arn] = [
                edge
                for role in account.roles.values()
                if (edge := self._can_assume(principal, role))
            ]
        for principal in account.principals():
            if principal.arn in self.admins or principal.service_linked:
                continue
            self.paths.extend(self._paths_for(principal))
        self.attack_paths = self._attack_paths()

    # -- role assumption -------------------------------------------------------------------
    def _can_assume(self, principal: Principal, role: Principal) -> AssumeEdge | None:
        if principal.arn == role.arn or role.service_linked:
            return None
        root = f"arn:aws:iam::{principal.arn.split(':')[4]}:root"
        account_id = principal.arn.split(":")[4]
        trusted, needs_identity, conditional = False, True, False
        for statement in role.trust:
            if not statement.matches_action("sts:AssumeRole"):
                continue
            values = {v.strip() for v in statement.principal_values("AWS")}
            direct = principal.arn in values
            via_account = bool(values & {"*", root, account_id})
            if statement.is_deny and (direct or via_account) and not statement.has_conditions:
                return None
            if statement.is_allow and (direct or via_account):
                trusted = True
                conditional = conditional or statement.has_conditions
                if direct:
                    # Same-account trust naming the exact principal ARN: AWS does not require a
                    # matching identity-policy Allow. iamwarden errs on the side of reporting it.
                    needs_identity = False
        if not trusted:
            return None
        decision = evaluate(principal.effective, "sts:AssumeRole", role.arn).decision
        if decision is Decision.DENIED or (needs_identity and not decision.permits):
            return None
        return AssumeEdge(role, conditional or decision is Decision.CONDITIONAL)

    # -- escalation methods ----------------------------------------------------------------
    def _target(self, principal: Principal) -> Target:
        return Target(principal.label, principal.arn, principal.arn in self.admins)

    def _allowed(self, principal: Principal, action: str, resource: str) -> bool:
        return evaluate(principal.effective, action, resource).decision.permits

    def _targets(self, principal: Principal, method: Method) -> tuple[list[Target], str]:
        account = self.account
        action = method.actions[0]
        kind = method.target
        if kind in ("managed_policy", "policy_versions"):
            mine = account.policies_attached_to(principal)
            policies = [
                p
                for p in account.policies.values()
                if not p.aws_managed
                and self._allowed(principal, action, p.arn)
                and (kind == "managed_policy" or p.version_count > 1)
            ]
            targets = [
                Target(
                    f"policy/{p.name}",
                    p.arn,
                    p.arn in mine and (kind == "managed_policy" or bool(p.admin_versions)),
                )
                for p in policies
            ]
            return targets, "admin" if any(t.admin for t in targets) else "lateral"
        if kind in ("other_users", "users_without_password", "users_with_password"):
            users = [
                u
                for u in account.users.values()
                if u.arn != principal.arn and self._allowed(principal, action, u.arn)
            ]
            if kind != "other_users" and account.credentials is not None:
                want = kind == "users_with_password"
                users = [
                    u
                    for u in users
                    if (c := account.credential(u.name)) is None or c.password_enabled == want
                ]
            targets = [self._target(u) for u in users]
            return targets, "admin" if any(t.admin for t in targets) else "lateral"
        if kind == "self_user":
            if principal.kind == "user" and self._allowed(principal, action, principal.arn):
                return [Target(principal.label, principal.arn, True)], "admin"
            return [], "admin"
        if kind in ("member_groups", "other_groups"):
            groups = [
                g
                for g in account.groups.values()
                if (g.name in principal.groups) == (kind == "member_groups")
                and self._allowed(principal, action, g.arn)
            ]
            if principal.kind != "user":
                return [], "admin"
            if kind == "member_groups":
                return [Target(g.label, g.arn, True) for g in groups], "admin"
            return [self._target(g) for g in groups if g.arn in self.admins], "admin"
        if kind == "self_or_assumable_roles":
            roles = [principal] if principal.kind == "role" else []
            roles += [e.role for e in self.assume.get(principal.arn, [])]
            return [
                Target(r.label, r.arn, True)
                for r in roles
                if self._allowed(principal, action, r.arn)
            ], "admin"
        if kind == "trust_rewrite_roles":
            roles = [
                r
                for r in account.roles.values()
                if not r.service_linked
                and r.arn != principal.arn
                and self._allowed(principal, action, r.arn)
                and self._allowed(principal, "sts:AssumeRole", r.arn)
            ]
            targets = [self._target(r) for r in roles]
            return targets, "admin" if any(t.admin for t in targets) else "lateral"
        # service_role / existing_service_role
        service = method.service or ""
        roles = [
            r
            for r in account.roles.values()
            if not r.service_linked
            and _service_trusted(r, service)
            and (kind == "existing_service_role" or self._allowed(principal, "iam:PassRole", r.arn))
        ]
        targets = [self._target(r) for r in roles]
        return targets, "admin" if any(t.admin for t in targets) else "lateral"

    def _paths_for(self, principal: Principal) -> Iterable[EscalationPath]:
        for method in METHODS:
            decisions = [evaluate(principal.effective, a).decision for a in method.actions]
            if not all(d.permits for d in decisions):
                continue
            targets, impact = self._targets(principal, method)
            if not targets:
                continue
            yield EscalationPath(
                principal=principal,
                method=method,
                targets=tuple(sorted(targets, key=lambda t: (not t.admin, t.label))),
                impact=impact,
                conditional=Decision.CONDITIONAL in decisions,
            )

    def paths_for(self, principal: Principal) -> list[EscalationPath]:
        return [p for p in self.paths if p.principal.arn == principal.arn]

    # -- attack paths ----------------------------------------------------------------------
    def _edges(self, principal: Principal) -> list[tuple[str, str]]:
        """(via, destination ARN or ADMIN_NODE) for one principal."""
        edges = [("sts:AssumeRole", edge.role.arn) for edge in self.assume.get(principal.arn, [])]
        for path in self.paths_for(principal):
            via = f"{path.method.id} {path.method.name}"
            takeover = path.method.target in TAKEOVER_TARGETS
            for target in path.targets:
                if takeover and target.arn in self._principal_arns:
                    edges.append((via, target.arn))
                elif not takeover and target.admin:
                    edges.append((via, ADMIN_NODE))
        return edges

    @property
    def _principal_arns(self) -> dict[str, Principal]:
        return {p.arn: p for p in self.account.principals()}

    def _attack_paths(self) -> list[AttackPath]:
        principals = self._principal_arns
        results = []
        for start in self.account.principals():
            if start.arn in self.admins or start.service_linked:
                continue
            queue: deque[tuple[str, tuple[Hop, ...]]] = deque([(start.arn, ())])
            seen = {start.arn}
            found: tuple[Hop, ...] | None = None
            while queue and found is None:
                node, hops = queue.popleft()
                if len(hops) >= 5:
                    continue
                for via, dest in self._edges(principals[node]):
                    label = ADMIN_NODE if dest == ADMIN_NODE else principals[dest].label
                    if dest in self.admins:
                        label += " (admin-equivalent)"
                    new = (*hops, Hop(principals[node].label, via, label))
                    if dest == ADMIN_NODE or dest in self.admins:
                        found = new
                        break
                    if dest not in seen:
                        seen.add(dest)
                        queue.append((dest, new))
            if found:
                results.append(AttackPath(start, found))
        return sorted(results, key=lambda p: (len(p.hops), p.start.label))

    def attack_path_for(self, principal: Principal) -> AttackPath | None:
        return next((p for p in self.attack_paths if p.start.arn == principal.arn), None)


def granting_statements(principal: Principal, method: Method) -> list[Statement]:
    """Statements that allow the method's actions - used as evidence in findings."""
    out: list[Statement] = []
    for action in method.actions:
        for statement in evaluate(principal.effective, action).allowed_by:
            if statement not in out:
                out.append(statement)
    return out
