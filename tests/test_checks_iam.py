import unittest

from iamwarden.models import Finding, Severity
from iamwarden.scanner import scan
from tests.helpers import ADMIN_ARN, ExportBuilder, ExportTestCase, allow, arn, doc


class IamCheckTests(ExportTestCase):
    def run_check(self, builder: ExportBuilder, check_id: str) -> list[Finding]:
        return scan(self.load(builder), only=[check_id]).findings

    def test_iam001_admin_user_and_role(self) -> None:
        b = ExportBuilder()
        b.admin_policy()
        b.group("Admins", attached=[ADMIN_ARN])
        b.user("alice", groups=["Admins"]).user("bob")
        b.role("admin-role", doc(), attached=[ADMIN_ARN])
        findings = self.run_check(b, "IAM001")
        self.assertEqual(
            [(f.label, f.severity) for f in findings],
            [
                ("user/alice", Severity.HIGH),
                ("role/admin-role", Severity.MEDIUM),
            ],
        )
        self.assertIn("via group Admins", findings[0].details[0])

    def test_iam001_negative_when_denied(self) -> None:
        b = ExportBuilder().user(
            "x",
            inline={"p": doc(allow("*"), {"Effect": "Deny", "Action": "iam:*", "Resource": "*"})},
        )
        self.assertEqual(self.run_check(b, "IAM001"), [])

    def test_iam002_not_action(self) -> None:
        b = ExportBuilder()
        b.policy("Broad", doc({"Effect": "Allow", "NotAction": "iam:*", "Resource": "*"}))
        b.user(
            "x",
            inline={
                "scoped": doc(
                    {"Effect": "Allow", "NotAction": "s3:Delete*", "Resource": "arn:aws:s3:::b/*"}
                )
            },
        )
        findings = self.run_check(b, "IAM002")
        self.assertEqual(
            [(f.label, f.severity) for f in findings],
            [
                ("policy/Broad", Severity.HIGH),
                ("user/x inline policy scoped", Severity.MEDIUM),
            ],
        )

    def test_iam002_ignores_aws_managed_and_deny(self) -> None:
        b = ExportBuilder()
        b.user(
            "x",
            attached=["arn:aws:iam::aws:policy/PowerUserAccess"],
            inline={"d": doc({"Effect": "Deny", "NotAction": "s3:*", "Resource": "*"})},
        )
        self.assertEqual(self.run_check(b, "IAM002"), [])

    def test_iam003_wildcard_sensitive(self) -> None:
        b = ExportBuilder()
        b.policy(
            "Deploy",
            doc(allow(["iam:PassRole", "lambda:*"]), allow("s3:GetObject", "arn:aws:s3:::b/*")),
        )
        findings = self.run_check(b, "IAM003")
        self.assertEqual(len(findings), 1)
        self.assertIn("iam:PassRole, lambda:UpdateFunctionCode", findings[0].message)

    def test_iam003_negative(self) -> None:
        b = ExportBuilder()
        b.policy("Scoped", doc(allow("iam:PassRole", arn("role", "app")), allow("ec2:Describe*")))
        b.policy("Admin", doc(allow("*")))
        self.assertEqual(self.run_check(b, "IAM003"), [])

    def test_iam004_inline(self) -> None:
        b = ExportBuilder().user("x", inline={"a": doc(), "b": doc()}).user("y")
        findings = self.run_check(b, "IAM004")
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].message, "user/x has inline policies: a, b")
        self.assertEqual(findings[0].locator, '"UserName": "x"')

    def test_iam005_escalation_with_boundary_note(self) -> None:
        b = ExportBuilder().user(
            "x",
            inline={"p": doc(allow("iam:PutUserPolicy", arn("user", "x")))},
            boundary=arn("policy", "Boundary"),
        )
        findings = self.run_check(b, "IAM005")
        self.assertEqual(len(findings), 1)
        finding = findings[0]
        self.assertIs(finding.severity, Severity.CRITICAL)
        self.assertIn("PE-10", finding.message)
        self.assertTrue(any("permissions boundary" in d for d in finding.details))
        self.assertTrue(
            any(d.startswith("granted by: Allow iam:PutUserPolicy") for d in finding.details)
        )

    def test_iam005_negative(self) -> None:
        b = ExportBuilder().user("x", inline={"p": doc(allow(["iam:Get*", "iam:List*"]))})
        self.assertEqual(self.run_check(b, "IAM005"), [])

    def test_unknown_check_id(self) -> None:
        with self.assertRaises(ValueError):
            scan(self.load(ExportBuilder()), only=["NOPE1"])


if __name__ == "__main__":
    unittest.main()


class ChainedEscalationTests(ExportTestCase):
    def test_iam006_chain(self) -> None:
        from tests.helpers import account_trust

        b = ExportBuilder().user("x", inline={"p": doc(allow("sts:AssumeRole"))})
        b.role(
            "r", account_trust(), inline={"q": doc(allow("iam:PutRolePolicy", arn("role", "r")))}
        )
        findings = scan(self.load(b), only=["IAM006"]).findings
        self.assertEqual([f.label for f in findings], ["user/x"])
        self.assertEqual(len(findings[0].details), 2)
        lone = ExportBuilder().user("x", inline={"p": doc(allow("iam:PutUserPolicy"))})
        self.assertEqual(scan(self.load(lone), only=["IAM006"]).findings, [])
