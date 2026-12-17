"""Load an export directory produced by ``collect/collect.sh`` or ``collect/collect.ps1``.

Layout (every part is optional, but at least one of ``iam/`` or ``s3/`` must exist)::

    metadata.json                          account id + collection time
    iam/account-authorization-details.json aws iam get-account-authorization-details
    iam/credential-report.csv              aws iam get-credential-report (base64-decoded)
    s3/account-public-access-block.json    aws s3control get-public-access-block
    s3/buckets/<name>/policy.json          aws s3api get-bucket-policy
    s3/buckets/<name>/acl.json             aws s3api get-bucket-acl
    s3/buckets/<name>/public-access-block.json
    s3/buckets/<name>/encryption.json
    s3/buckets/<name>/versioning.json
    s3/buckets/<name>/logging.json

When an AWS CLI call fails the collectors write ``{"Error": {"Code": "..."}}``. "Not found"
codes (for example ``NoSuchBucketPolicy``) mean "not configured"; anything else (such as
``AccessDenied``) means the setting is unknown and the related checks are skipped.
"""

from __future__ import annotations

import csv
import io
import json
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from iamwarden.policy import PolicyError, Statement, is_admin_equivalent, parse_policy

AUTH_DETAILS = "iam/account-authorization-details.json"
CREDENTIAL_REPORT = "iam/credential-report.csv"
ACCOUNT_PAB = "s3/account-public-access-block.json"
BUCKETS_DIR = "s3/buckets"
METADATA = "metadata.json"

BUCKET_FILES = {
    "policy": "policy.json",
    "acl": "acl.json",
    "public_access_block": "public-access-block.json",
    "encryption": "encryption.json",
    "versioning": "versioning.json",
    "logging": "logging.json",
}

NOT_FOUND_CODES = frozenset(
    {
        "NoSuchBucketPolicy",
        "NoSuchPublicAccessBlockConfiguration",
        "ServerSideEncryptionConfigurationNotFoundError",
    }
)

PAB_FLAGS = ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets")

ROOT_USER = "<root_account>"

# AWS managed policies are usually included in get-account-authorization-details, but older or
# filtered exports may omit them. These well-known ones are resolved from a built-in summary.
BUILTIN_AWS_MANAGED: dict[str, dict[str, Any]] = {
    "arn:aws:iam::aws:policy/AdministratorAccess": {
        "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]
    },
    "arn:aws:iam::aws:policy/IAMFullAccess": {
        "Statement": [
            {
                "Effect": "Allow",
                "Action": ["iam:*", "organizations:DescribeAccount"],
                "Resource": "*",
            }
        ]
    },
    "arn:aws:iam::aws:policy/PowerUserAccess": {
        "Statement": [
            {
                "Effect": "Allow",
                "NotAction": ["iam:*", "organizations:*", "account:*"],
                "Resource": "*",
            },
            {
                "Effect": "Allow",
                "Action": [
                    "iam:CreateServiceLinkedRole",
                    "iam:DeleteServiceLinkedRole",
                    "iam:ListRoles",
                    "organizations:DescribeOrganization",
                    "account:ListRegions",
                    "account:GetAccountInformation",
                ],
                "Resource": "*",
            },
        ]
    },
    "arn:aws:iam::aws:policy/AmazonS3FullAccess": {
        "Statement": [
            {"Effect": "Allow", "Action": ["s3:*", "s3-object-lambda:*"], "Resource": "*"}
        ]
    },
}


class ExportError(Exception):
    """The export directory is missing or malformed."""


@dataclass(frozen=True)
class PolicyRef:
    """A policy as attached to (or embedded in) one principal."""

    name: str
    kind: str
    """``inline`` or ``managed``."""
    statements: tuple[Statement, ...]
    arn: str | None = None
    aws_managed: bool = False
    resolved: bool = True

    @property
    def label(self) -> str:
        return f"{self.name} (inline)" if self.kind == "inline" else self.name


@dataclass
class ManagedPolicy:
    arn: str
    name: str
    default_version: str
    statements: tuple[Statement, ...]
    version_count: int = 1
    aws_managed: bool = False
    admin_versions: tuple[str, ...] = ()
    """Non-default versions that would grant full admin if made the default."""

    def ref(self) -> PolicyRef:
        return PolicyRef(
            name=self.name,
            kind="managed",
            statements=self.statements,
            arn=self.arn,
            aws_managed=self.aws_managed,
        )


@dataclass
class Principal:
    """An IAM user, group or role together with its policies."""

    kind: str
    name: str
    arn: str
    path: str = "/"
    inline: list[PolicyRef] = field(default_factory=list)
    attached: list[PolicyRef] = field(default_factory=list)
    groups: list[str] = field(default_factory=list)
    trust: tuple[Statement, ...] = ()
    permissions_boundary: str | None = None
    effective: tuple[Statement, ...] = ()

    @property
    def label(self) -> str:
        return f"{self.kind}/{self.name}"

    @property
    def locator(self) -> str:
        key = {"user": "UserName", "group": "GroupName", "role": "RoleName"}[self.kind]
        return f'"{key}": "{self.name}"'

    @property
    def service_linked(self) -> bool:
        return self.path.startswith("/aws-service-role/")

    @property
    def is_admin(self) -> bool:
        return is_admin_equivalent(self.effective)


@dataclass(frozen=True)
class AccessKey:
    number: int
    active: bool
    last_rotated: datetime | None
    last_used: datetime | None


@dataclass(frozen=True)
class CredentialEntry:
    user: str
    arn: str
    created: datetime | None
    password_enabled: bool
    password_last_used: datetime | None
    mfa_active: bool
    keys: tuple[AccessKey, ...]

    @property
    def is_root(self) -> bool:
        return self.user == ROOT_USER

    @property
    def active_keys(self) -> tuple[AccessKey, ...]:
        return tuple(k for k in self.keys if k.active)

    @property
    def locator(self) -> str:
        return f"^{self.user},"


@dataclass
class Bucket:
    name: str
    policy: tuple[Statement, ...] | None = None
    acl_grants: tuple[dict[str, Any], ...] = ()
    public_access_block: dict[str, bool] | None = None
    encryption: tuple[str, ...] = ()
    versioning: str | None = None
    logging_target: str | None = None
    known: set[str] = field(default_factory=set)
    errors: dict[str, str] = field(default_factory=dict)

    @property
    def arn(self) -> str:
        return f"arn:aws:s3:::{self.name}"

    @property
    def label(self) -> str:
        return f"bucket/{self.name}"

    def file(self, setting: str) -> str:
        return f"{BUCKETS_DIR}/{self.name}/{BUCKET_FILES[setting]}"


@dataclass
class Account:
    export_dir: Path
    account_id: str
    as_of: datetime
    users: dict[str, Principal] = field(default_factory=dict)
    groups: dict[str, Principal] = field(default_factory=dict)
    roles: dict[str, Principal] = field(default_factory=dict)
    policies: dict[str, ManagedPolicy] = field(default_factory=dict)
    has_iam: bool = False
    credentials: list[CredentialEntry] | None = None
    buckets: list[Bucket] = field(default_factory=list)
    account_pab: dict[str, bool] | None = None
    account_pab_known: bool = False
    warnings: list[str] = field(default_factory=list)

    def principals(self) -> list[Principal]:
        """Users then roles (groups are not principals in their own right)."""
        return [*self.users.values(), *self.roles.values()]

    def find_principal(self, ident: str) -> Principal | None:
        wanted = ident.strip().lower()
        for principal in [*self.principals(), *self.groups.values()]:
            if wanted in (principal.name.lower(), principal.arn.lower(), principal.label.lower()):
                return principal
        return None

    def credential(self, user: str) -> CredentialEntry | None:
        for entry in self.credentials or ():
            if entry.user == user:
                return entry
        return None

    def policies_attached_to(self, principal: Principal) -> set[str]:
        """ARNs of managed policies that apply to ``principal`` (directly or via groups)."""
        arns = {ref.arn for ref in principal.attached if ref.arn}
        for group_name in principal.groups:
            group = self.groups.get(group_name)
            if group:
                arns.update(ref.arn for ref in group.attached if ref.arn)
        return arns


def _read_text(path: Path) -> str:
    data = path.read_bytes()
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        return data.decode("utf-16")
    return data.decode("utf-8-sig")


def _read_json(path: Path) -> Any:
    try:
        text = _read_text(path).strip()
        return json.loads(text) if text else {}
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ExportError(f"{path}: cannot read JSON ({exc})") from exc


def _read_aws_json(path: Path) -> tuple[dict[str, Any], str | None]:
    data = _read_json(path)
    if not isinstance(data, dict):
        raise ExportError(f"{path}: expected a JSON object")
    error = data.get("Error")
    if isinstance(error, dict):
        return {}, str(error.get("Code", "Unknown"))
    return data, None


def parse_time(value: str | None) -> datetime | None:
    """Parse AWS timestamps; ``N/A``-style placeholders become ``None``."""
    if value is None:
        return None
    text = value.strip()
    if text in ("", "N/A", "no_information", "not_supported"):
        return None
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def _policy(document: Any, source: str, origin: str) -> tuple[Statement, ...]:
    try:
        return parse_policy(document, source=source)
    except PolicyError as exc:
        raise ExportError(f"{origin}: {source}: {exc}") from exc


def _inline(entries: Any, owner: str) -> list[PolicyRef]:
    refs = []
    for entry in entries or []:
        name = str(entry.get("PolicyName", "unnamed"))
        statements = _policy(entry.get("PolicyDocument"), f"{name} (inline)", owner)
        refs.append(PolicyRef(name=name, kind="inline", statements=statements))
    return refs


def _attached(account: Account, entries: Any) -> list[PolicyRef]:
    refs = []
    for entry in entries or []:
        arn = str(entry.get("PolicyArn", ""))
        name = str(entry.get("PolicyName", arn.rsplit("/", 1)[-1]))
        policy = account.policies.get(arn)
        if policy is not None:
            refs.append(policy.ref())
        elif arn in BUILTIN_AWS_MANAGED:
            statements = parse_policy(BUILTIN_AWS_MANAGED[arn], source=name)
            refs.append(PolicyRef(name, "managed", statements, arn=arn, aws_managed=True))
        else:
            message = f"managed policy {arn} is attached but not in the export; treated as empty"
            if message not in account.warnings:
                account.warnings.append(message)
            refs.append(PolicyRef(name, "managed", (), arn=arn, resolved=False))
    return refs


def _with_source(refs: list[PolicyRef], suffix: str = "") -> list[Statement]:
    out: list[Statement] = []
    for ref in refs:
        label = ref.label + suffix
        out.extend(replace(s, source=label) for s in ref.statements)
    return out


def _load_iam(account: Account, data: Any) -> None:
    if not isinstance(data, dict):
        raise ExportError(f"{AUTH_DETAILS}: expected a JSON object")
    for item in data.get("Policies", []):
        arn = str(item["Arn"])
        name = str(item.get("PolicyName", arn.rsplit("/", 1)[-1]))
        default = str(item.get("DefaultVersionId", ""))
        versions = item.get("PolicyVersionList", [])
        statements: tuple[Statement, ...] = ()
        admin_versions = []
        for version in versions:
            vid = str(version.get("VersionId", ""))
            parsed = _policy(version.get("Document"), name, AUTH_DETAILS)
            if version.get("IsDefaultVersion") or vid == default:
                statements = parsed
            elif is_admin_equivalent(parsed):
                admin_versions.append(vid)
        account.policies[arn] = ManagedPolicy(
            arn=arn,
            name=name,
            default_version=default,
            statements=statements,
            version_count=max(len(versions), 1),
            aws_managed=":iam::aws:policy/" in arn,
            admin_versions=tuple(admin_versions),
        )

    for item in data.get("GroupDetailList", []):
        group = Principal(
            kind="group",
            name=str(item["GroupName"]),
            arn=str(item["Arn"]),
            path=str(item.get("Path", "/")),
        )
        group.inline = _inline(item.get("GroupPolicyList"), group.label)
        group.attached = _attached(account, item.get("AttachedManagedPolicies"))
        group.effective = tuple(_with_source(group.inline + group.attached))
        account.groups[group.name] = group

    for item in data.get("UserDetailList", []):
        user = Principal(
            kind="user",
            name=str(item["UserName"]),
            arn=str(item["Arn"]),
            path=str(item.get("Path", "/")),
            groups=[str(g) for g in item.get("GroupList", [])],
            permissions_boundary=(item.get("PermissionsBoundary") or {}).get(
                "PermissionsBoundaryArn"
            ),
        )
        user.inline = _inline(item.get("UserPolicyList"), user.label)
        user.attached = _attached(account, item.get("AttachedManagedPolicies"))
        user_statements = _with_source(user.inline + user.attached)
        for group_name in user.groups:
            member = account.groups.get(group_name)
            if member is None:
                account.warnings.append(f"{user.label} is in unknown group {group_name}")
                continue
            user_statements.extend(
                _with_source(member.inline + member.attached, f" via group {member.name}")
            )
        user.effective = tuple(user_statements)
        account.users[user.name] = user

    for item in data.get("RoleDetailList", []):
        name = str(item["RoleName"])
        role = Principal(
            kind="role",
            name=name,
            arn=str(item["Arn"]),
            path=str(item.get("Path", "/")),
            trust=_policy(
                item.get("AssumeRolePolicyDocument"), f"{name} trust policy", AUTH_DETAILS
            ),
            permissions_boundary=(item.get("PermissionsBoundary") or {}).get(
                "PermissionsBoundaryArn"
            ),
        )
        role.inline = _inline(item.get("RolePolicyList"), role.label)
        role.attached = _attached(account, item.get("AttachedManagedPolicies"))
        role.effective = tuple(_with_source(role.inline + role.attached))
        account.roles[role.name] = role
    account.has_iam = True


def _flag(value: str | None) -> bool:
    return (value or "").strip().lower() == "true"


def parse_credential_report(text: str) -> list[CredentialEntry]:
    reader = csv.DictReader(io.StringIO(text))
    required = {"user", "arn", "password_enabled", "mfa_active", "access_key_1_active"}
    missing = required - set(reader.fieldnames or [])
    if missing:
        raise ExportError(f"{CREDENTIAL_REPORT}: missing columns {', '.join(sorted(missing))}")
    entries = []
    for row in reader:
        keys = tuple(
            AccessKey(
                number=n,
                active=_flag(row.get(f"access_key_{n}_active")),
                last_rotated=parse_time(row.get(f"access_key_{n}_last_rotated")),
                last_used=parse_time(row.get(f"access_key_{n}_last_used_date")),
            )
            for n in (1, 2)
        )
        entries.append(
            CredentialEntry(
                user=row["user"],
                arn=row["arn"],
                created=parse_time(row.get("user_creation_time")),
                password_enabled=_flag(row.get("password_enabled")),
                password_last_used=parse_time(row.get("password_last_used")),
                mfa_active=_flag(row.get("mfa_active")),
                keys=keys,
            )
        )
    return entries


def _pab(data: dict[str, Any]) -> dict[str, bool]:
    config = data.get("PublicAccessBlockConfiguration", {})
    return {flag: bool(config.get(flag, False)) for flag in PAB_FLAGS}


def _load_bucket(account: Account, directory: Path) -> Bucket:
    bucket = Bucket(name=directory.name)
    for setting, filename in BUCKET_FILES.items():
        path = directory / filename
        if not path.is_file():
            continue
        data, error = _read_aws_json(path)
        if error and error not in NOT_FOUND_CODES:
            bucket.errors[setting] = error
            continue
        bucket.known.add(setting)
        if error:
            continue
        if setting == "policy":
            bucket.policy = _policy(data.get("Policy"), f"{bucket.name} bucket policy", str(path))
        elif setting == "acl":
            bucket.acl_grants = tuple(g for g in data.get("Grants", []) if isinstance(g, dict))
        elif setting == "public_access_block":
            bucket.public_access_block = _pab(data)
        elif setting == "encryption":
            rules = data.get("ServerSideEncryptionConfiguration", {}).get("Rules", [])
            bucket.encryption = tuple(
                str(r.get("ApplyServerSideEncryptionByDefault", {}).get("SSEAlgorithm"))
                for r in rules
                if r.get("ApplyServerSideEncryptionByDefault")
            )
        elif setting == "versioning":
            bucket.versioning = data.get("Status")
        elif setting == "logging":
            bucket.logging_target = (data.get("LoggingEnabled") or {}).get("TargetBucket")
    unknown = sorted(set(BUCKET_FILES) - bucket.known)
    if unknown:
        detail = ", ".join(f"{s} ({bucket.errors.get(s, 'not collected')})" for s in unknown)
        account.warnings.append(f"bucket {bucket.name}: unknown settings skipped: {detail}")
    return bucket


def _account_id(account: Account, metadata: dict[str, Any]) -> str:
    if metadata.get("account_id"):
        return str(metadata["account_id"])
    for principal in [*account.users.values(), *account.roles.values()]:
        parts = principal.arn.split(":")
        if len(parts) > 4 and parts[4]:
            return parts[4]
    return "unknown"


def load_account(export_dir: str | Path, as_of: datetime | None = None) -> Account:
    """Load and normalise everything in an export directory."""
    root = Path(export_dir)
    if not root.is_dir():
        raise ExportError(f"{root}: not a directory")
    if not (root / "iam").is_dir() and not (root / "s3").is_dir():
        raise ExportError(f"{root}: no iam/ or s3/ folder - is this an iamwarden export?")

    metadata: dict[str, Any] = {}
    if (root / METADATA).is_file():
        loaded = _read_json(root / METADATA)
        if isinstance(loaded, dict):
            metadata = loaded
    reference = as_of or parse_time(metadata.get("collected_at")) or datetime.now(timezone.utc)

    account = Account(export_dir=root, account_id="unknown", as_of=reference)
    if (root / AUTH_DETAILS).is_file():
        try:
            _load_iam(account, _read_json(root / AUTH_DETAILS))
        except (KeyError, TypeError, AttributeError) as exc:
            raise ExportError(f"{AUTH_DETAILS}: unexpected structure ({exc!r})") from exc
    else:
        account.warnings.append(f"{AUTH_DETAILS} not found - IAM checks skipped")

    if (root / CREDENTIAL_REPORT).is_file():
        account.credentials = parse_credential_report(_read_text(root / CREDENTIAL_REPORT))
    else:
        account.warnings.append(f"{CREDENTIAL_REPORT} not found - credential checks skipped")

    if (root / ACCOUNT_PAB).is_file():
        data, error = _read_aws_json(root / ACCOUNT_PAB)
        if error is None:
            account.account_pab, account.account_pab_known = _pab(data), True
        elif error in NOT_FOUND_CODES:
            account.account_pab_known = True
        else:
            account.warnings.append(f"{ACCOUNT_PAB}: {error} - account-level check skipped")

    buckets_dir = root / BUCKETS_DIR
    if buckets_dir.is_dir():
        for directory in sorted(p for p in buckets_dir.iterdir() if p.is_dir()):
            account.buckets.append(_load_bucket(account, directory))

    account.account_id = _account_id(account, metadata)
    return account
