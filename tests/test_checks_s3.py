import unittest

from iamwarden.models import Finding, Severity
from iamwarden.scanner import scan
from tests.helpers import FULL_PAB, ExportBuilder, ExportTestCase, bucket_policy, error

PUBLIC_READ = {
    "Effect": "Allow",
    "Principal": "*",
    "Action": "s3:GetObject",
    "Resource": "arn:aws:s3:::b/*",
}
TLS_DENY = {
    "Effect": "Deny",
    "Principal": "*",
    "Action": "s3:*",
    "Resource": ["arn:aws:s3:::b", "arn:aws:s3:::b/*"],
    "Condition": {"Bool": {"aws:SecureTransport": "false"}},
}
ALL_USERS = "http://acs.amazonaws.com/groups/global/AllUsers"
AUTH_USERS = "http://acs.amazonaws.com/groups/global/AuthenticatedUsers"


def acl(*grants: tuple[str, str]) -> dict[str, object]:
    return {
        "Grants": [{"Grantee": {"Type": "Group", "URI": u}, "Permission": p} for u, p in grants]
    }


class S3CheckTests(ExportTestCase):
    def run_check(self, builder: ExportBuilder, check_id: str) -> list[Finding]:
        return scan(self.load(builder), only=[check_id]).findings

    def test_s3001_public_policy(self) -> None:
        b = ExportBuilder()
        b.bucket("read", policy=bucket_policy(PUBLIC_READ))
        b.bucket(
            "write",
            policy=bucket_policy({**PUBLIC_READ, "Action": ["s3:GetObject", "s3:PutObject"]}),
        )
        b.bucket(
            "vpce",
            policy=bucket_policy(
                {**PUBLIC_READ, "Condition": {"StringEquals": {"aws:SourceVpce": "vpce-1"}}}
            ),
        )
        b.bucket(
            "account",
            policy=bucket_policy(
                {**PUBLIC_READ, "Principal": {"AWS": "arn:aws:iam::111122223333:root"}}
            ),
        )
        b.bucket("none", policy=error("NoSuchBucketPolicy"))
        findings = self.run_check(b, "S3001")
        self.assertEqual(
            [(f.label, f.severity) for f in findings],
            [("bucket/write", Severity.CRITICAL), ("bucket/read", Severity.HIGH)],
        )
        self.assertEqual(findings[0].source_file, "s3/buckets/write/policy.json")

    def test_s3001_neutralised_by_restrict_public_buckets(self) -> None:
        b = ExportBuilder()
        b.account_pab = FULL_PAB
        b.bucket("read", policy=bucket_policy(PUBLIC_READ))
        findings = self.run_check(b, "S3001")
        self.assertIs(findings[0].severity, Severity.LOW)
        self.assertIn("neutralised", findings[0].details[-1])

    def test_s3002_acl(self) -> None:
        b = ExportBuilder()
        b.bucket("pub", acl=acl((ALL_USERS, "READ"), (AUTH_USERS, "WRITE")))
        b.bucket(
            "private",
            acl={
                "Grants": [
                    {
                        "Grantee": {"Type": "CanonicalUser", "ID": "abc"},
                        "Permission": "FULL_CONTROL",
                    }
                ]
            },
        )
        b.bucket("ignored", acl=acl((ALL_USERS, "READ")), public_access_block=FULL_PAB)
        findings = self.run_check(b, "S3002")
        self.assertEqual(
            [(f.label, f.severity) for f in findings],
            [
                ("bucket/pub", Severity.CRITICAL),
                ("bucket/pub", Severity.HIGH),
                ("bucket/ignored", Severity.LOW),
            ],
        )
        self.assertEqual(findings[1].locator, ALL_USERS)

    def test_s3003_bucket_pab(self) -> None:
        partial = {
            "PublicAccessBlockConfiguration": {
                "BlockPublicAcls": True,
                "IgnorePublicAcls": False,
                "BlockPublicPolicy": True,
                "RestrictPublicBuckets": False,
            }
        }
        b = ExportBuilder()
        b.bucket("missing", public_access_block=error("NoSuchPublicAccessBlockConfiguration"))
        b.bucket("partial", public_access_block=partial)
        b.bucket("full", public_access_block=FULL_PAB)
        b.bucket("unknown", public_access_block=error("AccessDenied"))
        findings = self.run_check(b, "S3003")
        self.assertEqual([f.label for f in findings], ["bucket/missing", "bucket/partial"])
        self.assertIn("IgnorePublicAcls, RestrictPublicBuckets disabled", findings[1].message)

    def test_s3003_covered_by_account_level(self) -> None:
        b = ExportBuilder()
        b.account_pab = FULL_PAB
        b.bucket("missing", public_access_block=error("NoSuchPublicAccessBlockConfiguration"))
        self.assertEqual(self.run_check(b, "S3003"), [])

    def test_s3004_account_pab(self) -> None:
        b = ExportBuilder()
        b.account_pab = error("NoSuchPublicAccessBlockConfiguration")
        findings = self.run_check(b, "S3004")
        self.assertEqual(findings[0].label, "account/111122223333")
        b.account_pab = {"PublicAccessBlockConfiguration": {"BlockPublicAcls": True}}
        self.assertIn("IgnorePublicAcls", self.run_check(b, "S3004")[0].message)
        b.account_pab = FULL_PAB
        self.assertEqual(self.run_check(b, "S3004"), [])
        b.account_pab = error("AccessDenied")
        self.assertEqual(self.run_check(b, "S3004"), [])
        b.account_pab = None
        self.assertEqual(self.run_check(b, "S3004"), [])

    def test_s3005_to_s3007(self) -> None:
        enc = {
            "ServerSideEncryptionConfiguration": {
                "Rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"}}]
            }
        }
        b = ExportBuilder()
        b.bucket(
            "bad",
            encryption=error("ServerSideEncryptionConfigurationNotFoundError"),
            versioning={"Status": "Suspended"},
            logging="",
        )
        b.bucket("never", versioning={})
        b.bucket(
            "good",
            encryption=enc,
            versioning={"Status": "Enabled"},
            logging={"LoggingEnabled": {"TargetBucket": "logs", "TargetPrefix": "good/"}},
        )
        self.assertEqual([f.label for f in self.run_check(b, "S3005")], ["bucket/bad"])
        versioning = self.run_check(b, "S3006")
        self.assertEqual(
            [f.message for f in versioning],
            ["bucket/bad versioning is suspended", "bucket/never versioning is never enabled"],
        )
        self.assertEqual([f.label for f in self.run_check(b, "S3007")], ["bucket/bad"])

    def test_s3008_secure_transport(self) -> None:
        b = ExportBuilder()
        b.bucket("nopolicy", policy=error("NoSuchBucketPolicy"))
        b.bucket("public", policy=bucket_policy(PUBLIC_READ))
        b.bucket("tls", policy=bucket_policy(TLS_DENY))
        b.bucket(
            "bool",
            policy=bucket_policy(
                {**TLS_DENY, "Condition": {"Bool": {"aws:SecureTransport": False}}}
            ),
        )
        b.bucket("uncollected")
        findings = self.run_check(b, "S3008")
        self.assertEqual([f.label for f in findings], ["bucket/nopolicy", "bucket/public"])
        self.assertIn("no bucket policy", findings[0].message)


if __name__ == "__main__":
    unittest.main()
