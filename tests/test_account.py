import json
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

from iamwarden.account import ExportError, load_account, parse_time
from tests.helpers import (
    ACCOUNT,
    AS_OF,
    ExportBuilder,
    ExportTestCase,
    allow,
    arn,
    bucket_policy,
    doc,
    error,
    service_trust,
)


class LoaderTests(ExportTestCase):
    def test_effective_permissions_include_groups_and_attached(self) -> None:
        b = ExportBuilder()
        team = b.policy("TeamPolicy", doc(allow("s3:GetObject")))
        b.group("devs", inline={"g": doc(allow("ec2:Describe*"))}, attached=[team])
        b.user("bob", inline={"own": doc(allow("iam:ListUsers"))}, groups=["devs"])
        account = self.load(b)
        bob = account.users["bob"]
        sources = {s.source for s in bob.effective}
        self.assertEqual(
            sources, {"own (inline)", "g (inline) via group devs", "TeamPolicy via group devs"}
        )
        self.assertEqual(account.account_id, ACCOUNT)
        self.assertEqual(account.as_of, AS_OF)
        self.assertEqual(account.policies_attached_to(bob), {team})

    def test_role_trust_and_builtin_aws_managed_fallback(self) -> None:
        b = ExportBuilder()
        b.role(
            "app",
            service_trust("lambda.amazonaws.com"),
            attached=["arn:aws:iam::aws:policy/AdministratorAccess"],
        )
        account = self.load(b)
        role = account.roles["app"]
        self.assertEqual(role.trust[0].principal_values("Service"), ("lambda.amazonaws.com",))
        self.assertTrue(role.is_admin)
        self.assertEqual(
            account.warnings, ["iam/credential-report.csv not found - credential checks skipped"]
        )

    def test_unknown_managed_policy_warns(self) -> None:
        b = ExportBuilder().user("x", attached=["arn:aws:iam::aws:policy/SecurityAudit"])
        account = self.load(b)
        self.assertTrue(any("SecurityAudit" in w for w in account.warnings))
        self.assertFalse(account.users["x"].attached[0].resolved)

    def test_non_default_admin_versions_are_recorded(self) -> None:
        b = ExportBuilder()
        b.policy("P", doc(allow("*")), doc(allow("s3:GetObject")), default=2)
        account = self.load(b)
        policy = account.policies[arn("policy", "P")]
        self.assertEqual(policy.admin_versions, ("v1",))
        self.assertEqual(policy.version_count, 2)
        self.assertEqual(policy.statements[0].actions, ("s3:GetObject",))

    def test_find_principal(self) -> None:
        account = self.load(ExportBuilder().user("Bob").group("g"))
        assert account.users["Bob"] is account.find_principal("bob")
        self.assertIsNotNone(account.find_principal(arn("user", "Bob")))
        self.assertIsNotNone(account.find_principal("group/g"))
        self.assertIsNone(account.find_principal("nobody"))

    def test_credential_report(self) -> None:
        b = ExportBuilder().cred(
            "<root_account>", mfa_active="true", password_enabled="not_supported"
        )
        b.cred(
            "bob",
            password_enabled="true",
            access_key_1_active="true",
            access_key_1_last_rotated="2025-01-01T00:00:00Z",
        )
        account = self.load(b)
        assert account.credentials is not None
        root, bob = account.credentials
        self.assertTrue(root.is_root)
        self.assertTrue(root.mfa_active)
        self.assertFalse(root.password_enabled)
        self.assertEqual(len(bob.active_keys), 1)
        self.assertEqual(bob.active_keys[0].last_rotated, datetime(2025, 1, 1, tzinfo=timezone.utc))
        self.assertIs(account.credential("bob"), bob)
        self.assertIsNone(account.credential("nobody"))

    def test_buckets(self) -> None:
        b = ExportBuilder()
        b.bucket(
            "data",
            policy=bucket_policy(allow("s3:GetObject", "arn:aws:s3:::data/*", Principal="*")),
            acl={"Grants": [{"Grantee": {"Type": "CanonicalUser"}, "Permission": "FULL_CONTROL"}]},
            public_access_block=error("NoSuchPublicAccessBlockConfiguration"),
            encryption={
                "ServerSideEncryptionConfiguration": {
                    "Rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "aws:kms"}}]
                }
            },
            versioning="",
            logging=error("AccessDenied"),
        )
        b.account_pab = error("NoSuchPublicAccessBlockConfiguration")
        account = self.load(b)
        bucket = account.buckets[0]
        self.assertIsNotNone(bucket.policy)
        self.assertIsNone(bucket.public_access_block)
        self.assertIn("public_access_block", bucket.known)
        self.assertEqual(bucket.encryption, ("aws:kms",))
        self.assertIsNone(bucket.versioning)
        self.assertNotIn("logging", bucket.known)
        self.assertEqual(bucket.errors, {"logging": "AccessDenied"})
        self.assertTrue(account.account_pab_known)
        self.assertIsNone(account.account_pab)
        self.assertTrue(any("AccessDenied" in w for w in account.warnings))

    def test_utf16_and_bom_files(self) -> None:
        b = ExportBuilder()
        b.include_iam = False
        root = b.write(self.root)
        directory = root / "s3" / "buckets" / "x"
        directory.mkdir(parents=True)
        (directory / "versioning.json").write_text('{"Status": "Enabled"}', encoding="utf-16")
        (directory / "logging.json").write_text("{}", encoding="utf-8-sig")
        account = load_account(root)
        self.assertEqual(account.buckets[0].versioning, "Enabled")
        self.assertFalse(account.has_iam)


class LoaderErrorTests(unittest.TestCase):
    def test_bad_directories(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(ExportError):
                load_account(Path(tmp) / "missing")
            with self.assertRaises(ExportError):
                load_account(tmp)

    def test_bad_json_and_policy(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "iam").mkdir()
            path = root / "iam" / "account-authorization-details.json"
            path.write_text("{not json", "utf-8")
            with self.assertRaises(ExportError):
                load_account(root)
            path.write_text("[]", "utf-8")
            with self.assertRaises(ExportError):
                load_account(root)
            path.write_text(json.dumps({"UserDetailList": [{"Arn": "x"}]}), "utf-8")
            with self.assertRaises(ExportError):
                load_account(root)
            bad = {
                "RoleDetailList": [
                    {"RoleName": "r", "Arn": "a", "AssumeRolePolicyDocument": "nope"}
                ]
            }
            path.write_text(json.dumps(bad), "utf-8")
            with self.assertRaises(ExportError):
                load_account(root)

    def test_credential_report_columns(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "iam").mkdir()
            (root / "iam" / "credential-report.csv").write_text("user,arn\n", "utf-8")
            with self.assertRaises(ExportError):
                load_account(root)

    def test_parse_time(self) -> None:
        self.assertIsNone(parse_time("N/A"))
        self.assertIsNone(parse_time(None))
        self.assertIsNone(parse_time("garbage"))
        self.assertEqual(
            parse_time("2025-01-01T00:00:00"), datetime(2025, 1, 1, tzinfo=timezone.utc)
        )


if __name__ == "__main__":
    unittest.main()
