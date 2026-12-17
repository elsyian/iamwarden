import unittest
from typing import Any

from iamwarden.checks.trust import principal_account
from iamwarden.models import Finding, Severity
from iamwarden.scanner import scan
from tests.helpers import ExportBuilder, ExportTestCase, account_trust, doc, service_trust

SUB = "token.actions.githubusercontent.com:sub"
AUD = "token.actions.githubusercontent.com:aud"
GITHUB = "arn:aws:iam::111122223333:oidc-provider/token.actions.githubusercontent.com"


def oidc(conditions: dict[str, Any] | None, provider: str = GITHUB) -> dict[str, Any]:
    statement: dict[str, Any] = {
        "Effect": "Allow",
        "Principal": {"Federated": provider},
        "Action": "sts:AssumeRoleWithWebIdentity",
    }
    if conditions:
        statement["Condition"] = conditions
    return doc(statement)


class TrustCheckTests(ExportTestCase):
    def run_check(self, builder: ExportBuilder, check_id: str) -> list[Finding]:
        return scan(self.load(builder), only=[check_id]).findings

    def test_principal_account(self) -> None:
        self.assertEqual(principal_account("444455556666"), "444455556666")
        self.assertEqual(principal_account("arn:aws:iam::444455556666:root"), "444455556666")
        self.assertEqual(
            principal_account("arn:aws:sts::444455556666:assumed-role/x/y"), "444455556666"
        )
        self.assertIsNone(principal_account("*"))

    def test_tru001_public_trust(self) -> None:
        b = ExportBuilder()
        b.role("open", doc({"Effect": "Allow", "Principal": "*", "Action": "sts:AssumeRole"}))
        b.role(
            "weak",
            doc(
                {
                    "Effect": "Allow",
                    "Principal": {"AWS": "*"},
                    "Action": "sts:AssumeRole",
                    "Condition": {"Bool": {"aws:SecureTransport": "true"}},
                }
            ),
        )
        b.role(
            "org",
            doc(
                {
                    "Effect": "Allow",
                    "Principal": {"AWS": "*"},
                    "Action": "sts:AssumeRole",
                    "Condition": {"StringEquals": {"aws:PrincipalOrgID": "o-abc123"}},
                }
            ),
        )
        b.role("svc", service_trust("ec2.amazonaws.com"))
        findings = self.run_check(b, "TRU001")
        self.assertEqual(
            [(f.label, f.severity) for f in findings],
            [("role/open", Severity.CRITICAL), ("role/weak", Severity.HIGH)],
        )

    def test_tru002_cross_account(self) -> None:
        b = ExportBuilder()
        b.role("vendor", account_trust("444455556666"))
        b.role(
            "vendor-ok",
            account_trust("444455556666", Condition={"StringEquals": {"sts:ExternalId": "x"}}),
        )
        b.role(
            "org-ok",
            account_trust(
                "444455556666", Condition={"StringEquals": {"aws:PrincipalOrgID": "o-1"}}
            ),
        )
        b.role("same", account_trust())
        b.role(
            "bare-id",
            doc(
                {
                    "Effect": "Allow",
                    "Principal": {"AWS": ["777788889999"]},
                    "Action": "sts:AssumeRole",
                }
            ),
        )
        findings = self.run_check(b, "TRU002")
        self.assertEqual([f.label for f in findings], ["role/bare-id", "role/vendor"])
        self.assertIn("444455556666", findings[1].message)

    def test_tru003_github_without_sub(self) -> None:
        b = ExportBuilder()
        b.role(
            "gh-none",
            oidc({"StringEquals": {AUD: "sts.amazonaws.com"}}),
        )
        b.role("gh-any", oidc({"StringLike": {SUB: "repo:*"}}))
        b.role(
            "gh-org",
            oidc({"StringLike": {SUB: "repo:acme/*"}}),
        )
        b.role(
            "gh-ok",
            oidc(
                {
                    "StringEquals": {
                        AUD: "sts.amazonaws.com",
                        SUB: "repo:acme/web:ref:refs/heads/main",
                    }
                }
            ),
        )
        b.role("saml-open", oidc(None, "arn:aws:iam::111122223333:saml-provider/Okta"))
        b.role(
            "saml-ok",
            oidc(
                {"StringEquals": {"SAML:aud": "https://signin.aws.amazon.com/saml"}},
                "arn:aws:iam::111122223333:saml-provider/Okta",
            ),
        )
        findings = {f.label: f for f in self.run_check(b, "TRU003")}
        self.assertEqual(
            set(findings), {"role/gh-none", "role/gh-any", "role/gh-org", "role/saml-open"}
        )
        self.assertIs(findings["role/gh-none"].severity, Severity.CRITICAL)
        self.assertIn("any GitHub repository", findings["role/gh-none"].message)
        self.assertIs(findings["role/gh-any"].severity, Severity.CRITICAL)
        self.assertIs(findings["role/gh-org"].severity, Severity.MEDIUM)
        self.assertTrue(any("aud" in d for d in findings["role/gh-org"].details))
        self.assertIs(findings["role/saml-open"].severity, Severity.HIGH)


if __name__ == "__main__":
    unittest.main()
