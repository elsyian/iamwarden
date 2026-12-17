"""Build small fictional export directories for tests."""

from __future__ import annotations

import json
import shutil
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from iamwarden.account import Account, load_account

ACCOUNT = "111122223333"
AS_OF = datetime(2026, 12, 15, 9, 0, tzinfo=timezone.utc)
ADMIN_ARN = "arn:aws:iam::aws:policy/AdministratorAccess"

CRED_COLUMNS = [
    "user",
    "arn",
    "user_creation_time",
    "password_enabled",
    "password_last_used",
    "password_last_changed",
    "password_next_rotation",
    "mfa_active",
    "access_key_1_active",
    "access_key_1_last_rotated",
    "access_key_1_last_used_date",
    "access_key_1_last_used_region",
    "access_key_1_last_used_service",
    "access_key_2_active",
    "access_key_2_last_rotated",
    "access_key_2_last_used_date",
    "access_key_2_last_used_region",
    "access_key_2_last_used_service",
    "cert_1_active",
    "cert_1_last_rotated",
    "cert_2_active",
    "cert_2_last_rotated",
]


def doc(*statements: dict[str, Any]) -> dict[str, Any]:
    return {"Version": "2012-10-17", "Statement": list(statements)}


def allow(action: Any, resource: Any = "*", **extra: Any) -> dict[str, Any]:
    return {"Effect": "Allow", "Action": action, "Resource": resource, **extra}


def arn(kind: str, name: str, account: str = ACCOUNT) -> str:
    return f"arn:aws:iam::{account}:{kind}/{name}"


def service_trust(service: str) -> dict[str, Any]:
    return doc({"Effect": "Allow", "Principal": {"Service": service}, "Action": "sts:AssumeRole"})


def account_trust(account: str = ACCOUNT, **extra: Any) -> dict[str, Any]:
    return doc(
        {
            "Effect": "Allow",
            "Principal": {"AWS": f"arn:aws:iam::{account}:root"},
            "Action": "sts:AssumeRole",
            **extra,
        }
    )


class ExportBuilder:
    def __init__(self) -> None:
        self.users: list[dict[str, Any]] = []
        self.groups: list[dict[str, Any]] = []
        self.roles: list[dict[str, Any]] = []
        self.policies: list[dict[str, Any]] = []
        self.creds: list[dict[str, str]] | None = None
        self.buckets: dict[str, dict[str, Any]] = {}
        self.account_pab: dict[str, Any] | None = None
        self.include_iam = True

    @staticmethod
    def _attached(attached: list[str]) -> list[dict[str, str]]:
        return [{"PolicyName": a.rsplit("/", 1)[-1], "PolicyArn": a} for a in attached]

    @staticmethod
    def _inline(inline: dict[str, Any] | None) -> list[dict[str, Any]]:
        return [{"PolicyName": k, "PolicyDocument": v} for k, v in (inline or {}).items()]

    def user(
        self,
        name: str,
        inline: dict[str, Any] | None = None,
        attached: list[str] | None = None,
        groups: list[str] | None = None,
        boundary: str | None = None,
    ) -> ExportBuilder:
        item: dict[str, Any] = {
            "Path": "/",
            "UserName": name,
            "Arn": arn("user", name),
            "UserPolicyList": self._inline(inline),
            "GroupList": groups or [],
            "AttachedManagedPolicies": self._attached(attached or []),
        }
        if boundary:
            item["PermissionsBoundary"] = {"PermissionsBoundaryArn": boundary}
        self.users.append(item)
        return self

    def group(
        self, name: str, inline: dict[str, Any] | None = None, attached: list[str] | None = None
    ) -> ExportBuilder:
        self.groups.append(
            {
                "Path": "/",
                "GroupName": name,
                "Arn": arn("group", name),
                "GroupPolicyList": self._inline(inline),
                "AttachedManagedPolicies": self._attached(attached or []),
            }
        )
        return self

    def role(
        self,
        name: str,
        trust: dict[str, Any],
        inline: dict[str, Any] | None = None,
        attached: list[str] | None = None,
        path: str = "/",
    ) -> ExportBuilder:
        self.roles.append(
            {
                "Path": path,
                "RoleName": name,
                "Arn": arn("role", name),
                "AssumeRolePolicyDocument": trust,
                "RolePolicyList": self._inline(inline),
                "AttachedManagedPolicies": self._attached(attached or []),
            }
        )
        return self

    def policy(self, name: str, *versions: dict[str, Any], default: int = 1) -> str:
        policy_arn = arn("policy", name)
        self.policies.append(
            {
                "PolicyName": name,
                "Arn": policy_arn,
                "DefaultVersionId": f"v{default}",
                "PolicyVersionList": [
                    {"Document": d, "VersionId": f"v{i}", "IsDefaultVersion": i == default}
                    for i, d in enumerate(versions, start=1)
                ],
            }
        )
        return policy_arn

    def admin_policy(self) -> str:
        self.policies.append(
            {
                "PolicyName": "AdministratorAccess",
                "Arn": ADMIN_ARN,
                "DefaultVersionId": "v1",
                "PolicyVersionList": [
                    {"Document": doc(allow("*")), "VersionId": "v1", "IsDefaultVersion": True}
                ],
            }
        )
        return ADMIN_ARN

    def cred(self, user: str, **values: str) -> ExportBuilder:
        if self.creds is None:
            self.creds = []
        row = dict.fromkeys(CRED_COLUMNS, "N/A")
        row.update(
            {
                "user": user,
                "arn": f"arn:aws:iam::{ACCOUNT}:root"
                if user == "<root_account>"
                else arn("user", user),
                "user_creation_time": "2025-01-10T09:00:00+00:00",
                "password_enabled": "false",
                "mfa_active": "false",
                "access_key_1_active": "false",
                "access_key_2_active": "false",
                "cert_1_active": "false",
                "cert_2_active": "false",
            }
        )
        row.update(values)
        self.creds.append(row)
        return self

    def bucket(self, name: str, **files: Any) -> ExportBuilder:
        """Files: policy=<doc or Error>, acl=..., public_access_block=..., etc."""
        self.buckets[name] = files
        return self

    def write(self, root: Path) -> Path:
        if root.exists():
            shutil.rmtree(root)
        (root / "s3").mkdir(parents=True, exist_ok=True)
        (root / "metadata.json").write_text(
            json.dumps({"account_id": ACCOUNT, "collected_at": AS_OF.isoformat()}), "utf-8"
        )
        if self.include_iam:
            (root / "iam").mkdir(exist_ok=True)
            details = {
                "UserDetailList": self.users,
                "GroupDetailList": self.groups,
                "RoleDetailList": self.roles,
                "Policies": self.policies,
            }
            (root / "iam" / "account-authorization-details.json").write_text(
                json.dumps(details, indent=4), "utf-8"
            )
            if self.creds is not None:
                lines = [",".join(CRED_COLUMNS)]
                lines += [",".join(row[c] for c in CRED_COLUMNS) for row in self.creds]
                (root / "iam" / "credential-report.csv").write_text(
                    "\n".join(lines) + "\n", "utf-8"
                )
        if self.account_pab is not None:
            (root / "s3" / "account-public-access-block.json").write_text(
                json.dumps(self.account_pab), "utf-8"
            )
        for name, files in self.buckets.items():
            directory = root / "s3" / "buckets" / name
            directory.mkdir(parents=True)
            for setting, content in files.items():
                filename = setting.replace("_", "-") + ".json"
                text = content if isinstance(content, str) else json.dumps(content, indent=4)
                (directory / filename).write_text(text, "utf-8")
        return root


def error(code: str) -> dict[str, Any]:
    return {"Error": {"Code": code}}


def bucket_policy(*statements: dict[str, Any]) -> dict[str, Any]:
    return {"Policy": json.dumps(doc(*statements))}


FULL_PAB = {
    "PublicAccessBlockConfiguration": {
        "BlockPublicAcls": True,
        "IgnorePublicAcls": True,
        "BlockPublicPolicy": True,
        "RestrictPublicBuckets": True,
    }
}


class ExportTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name) / "export"

    def load(self, builder: ExportBuilder) -> Account:
        return load_account(builder.write(self.root))
