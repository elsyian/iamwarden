import unittest
from typing import Any

from iamwarden.escalation import METHODS, Analysis, EscalationPath, granting_statements
from iamwarden.models import Severity
from tests.helpers import (
    ExportBuilder,
    ExportTestCase,
    account_trust,
    allow,
    arn,
    doc,
    service_trust,
)


class EscalationTests(ExportTestCase):
    def analyse(self, builder: ExportBuilder) -> Analysis:
        return Analysis(self.load(builder))

    def paths(self, builder: ExportBuilder, who: str = "user/mallory") -> dict[str, EscalationPath]:
        analysis = self.analyse(builder)
        principal = analysis.account.find_principal(who)
        assert principal is not None
        return {p.method.id: p for p in analysis.paths_for(principal)}

    def attacker(self, *statements: dict[str, Any], **kw: Any) -> ExportBuilder:
        b = ExportBuilder()
        b.user("mallory", inline={"p": doc(*statements)}, **kw)
        return b

    def test_methods_catalogue(self) -> None:
        self.assertEqual(len(METHODS), 21)
        self.assertEqual(len({m.id for m in METHODS}), 21)
        self.assertEqual([m.rhino for m in METHODS], list(range(1, 22)))

    def test_create_policy_version_on_own_policy(self) -> None:
        b = ExportBuilder()
        mine = b.policy("MalloryPolicy", doc(allow("iam:CreatePolicyVersion", arn("policy", "*"))))
        b.user("mallory", attached=[mine])
        path = self.paths(b)["PE-01"]
        self.assertEqual(path.impact, "admin")
        self.assertIs(path.severity, Severity.CRITICAL)

    def test_create_policy_version_on_unattached_policy_is_lateral(self) -> None:
        b = self.attacker(allow("iam:CreatePolicyVersion", arn("policy", "Other")))
        b.policy("Other", doc(allow("s3:GetObject")))
        path = self.paths(b)["PE-01"]
        self.assertEqual(path.impact, "lateral")
        self.assertIs(path.severity, Severity.HIGH)

    def test_set_default_version_needs_admin_old_version(self) -> None:
        b = ExportBuilder()
        p = b.policy(
            "Ops",
            doc(allow("*")),
            doc(allow(["iam:SetDefaultPolicyVersion"], arn("policy", "Ops"))),
            default=2,
        )
        b.user("mallory", attached=[p])
        self.assertEqual(self.paths(b)["PE-02"].impact, "admin")
        b2 = ExportBuilder()
        p2 = b2.policy("Single", doc(allow("iam:SetDefaultPolicyVersion")))
        b2.user("mallory", attached=[p2])
        self.assertNotIn("PE-02", self.paths(b2))

    def test_create_access_key_targets_admin_user(self) -> None:
        b = self.attacker(allow("iam:CreateAccessKey", arn("user", "*")))
        b.admin_policy()
        b.user("alice", attached=["arn:aws:iam::aws:policy/AdministratorAccess"])
        b.user("bob")
        path = self.paths(b)["PE-04"]
        self.assertEqual([t.label for t in path.targets], ["user/alice", "user/bob"])
        self.assertTrue(path.targets[0].admin)
        self.assertEqual(path.impact, "admin")

    def test_create_access_key_scoped_to_self_is_not_a_path(self) -> None:
        b = self.attacker(allow("iam:CreateAccessKey", arn("user", "${aws:username}")))
        # the policy variable is treated as a wildcard, so other users count - conservative
        b.user("bob")
        self.assertIn("PE-04", self.paths(b))
        b2 = self.attacker(allow("iam:CreateAccessKey", arn("user", "mallory")))
        b2.user("bob")
        self.assertNotIn("PE-04", self.paths(b2))

    def test_login_profiles_use_credential_report(self) -> None:
        b = self.attacker(allow(["iam:CreateLoginProfile", "iam:UpdateLoginProfile"]))
        b.user("withpw").user("nopw")
        b.cred("withpw", password_enabled="true").cred("nopw")
        paths = self.paths(b)
        self.assertEqual([t.label for t in paths["PE-05"].targets], ["user/nopw"])
        self.assertEqual([t.label for t in paths["PE-06"].targets], ["user/withpw"])

    def test_self_modification(self) -> None:
        paths = self.paths(self.attacker(allow(["iam:AttachUserPolicy", "iam:PutUserPolicy"])))
        self.assertEqual(set(paths), {"PE-07", "PE-10"})
        self.assertEqual(paths["PE-07"].targets[0].label, "user/mallory")

    def test_group_methods(self) -> None:
        b = self.attacker(
            allow(["iam:AttachGroupPolicy", "iam:PutGroupPolicy", "iam:AddUserToGroup"]),
            groups=["devs"],
        )
        b.admin_policy()
        b.group("devs").group("admins", attached=["arn:aws:iam::aws:policy/AdministratorAccess"])
        b.group("readers")
        paths = self.paths(b)
        self.assertEqual([t.label for t in paths["PE-08"].targets], ["group/devs"])
        self.assertEqual([t.label for t in paths["PE-11"].targets], ["group/devs"])
        self.assertEqual([t.label for t in paths["PE-13"].targets], ["group/admins"])

    def test_add_user_to_unprivileged_group_is_not_reported(self) -> None:
        b = self.attacker(allow("iam:AddUserToGroup"))
        b.group("readers")
        self.assertNotIn("PE-13", self.paths(b))

    def test_role_policy_on_assumable_role_chains_to_admin(self) -> None:
        b = self.attacker(allow("sts:AssumeRole", arn("role", "ops-*")))
        b.role(
            "ops-deploy",
            account_trust(),
            inline={"self": doc(allow("iam:PutRolePolicy", arn("role", "ops-deploy")))},
        )
        analysis = self.analyse(b)
        role = analysis.account.roles["ops-deploy"]
        self.assertEqual({p.method.id for p in analysis.paths_for(role)}, {"PE-12"})
        mallory = analysis.account.users["mallory"]
        attack = analysis.attack_path_for(mallory)
        assert attack is not None
        self.assertEqual(
            attack.render(),
            "user/mallory --[sts:AssumeRole]--> role/ops-deploy "
            "--[PE-12 PutRolePolicy]--> admin-equivalent",
        )

    def test_attach_role_policy_on_assumable_role(self) -> None:
        b = self.attacker(allow(["sts:AssumeRole", "iam:AttachRolePolicy"]))
        b.role("target", account_trust())
        path = self.paths(b)["PE-09"]
        self.assertEqual([t.label for t in path.targets], ["role/target"])

    def test_assume_role_requires_trust(self) -> None:
        b = self.attacker(allow("sts:AssumeRole"))
        b.role("other-account", account_trust("444455556666"))
        b.role("service", service_trust("ec2.amazonaws.com"))
        b.role(
            "direct",
            doc(
                {
                    "Effect": "Allow",
                    "Principal": {"AWS": arn("user", "mallory")},
                    "Action": "sts:AssumeRole",
                }
            ),
        )
        analysis = self.analyse(b)
        edges = analysis.assume[arn("user", "mallory")]
        self.assertEqual([e.role.name for e in edges], ["direct"])

    def test_direct_trust_without_identity_permission(self) -> None:
        b = ExportBuilder().user("mallory")
        b.role(
            "direct",
            doc(
                {
                    "Effect": "Allow",
                    "Principal": {"AWS": arn("user", "mallory")},
                    "Action": "sts:AssumeRole",
                }
            ),
        )
        b.role("viaroot", account_trust())
        analysis = self.analyse(b)
        self.assertEqual([e.role.name for e in analysis.assume[arn("user", "mallory")]], ["direct"])

    def test_trust_deny_blocks_assumption(self) -> None:
        b = self.attacker(allow("sts:AssumeRole"))
        trust = account_trust()
        trust["Statement"].append(
            {
                "Effect": "Deny",
                "Principal": {"AWS": arn("user", "mallory")},
                "Action": "sts:AssumeRole",
            }
        )
        b.role("r", trust)
        self.assertEqual(self.analyse(b).assume[arn("user", "mallory")], [])

    def test_update_assume_role_policy(self) -> None:
        b = self.attacker(allow(["iam:UpdateAssumeRolePolicy", "sts:AssumeRole"], arn("role", "*")))
        b.admin_policy()
        b.role(
            "admin",
            service_trust("ec2.amazonaws.com"),
            attached=["arn:aws:iam::aws:policy/AdministratorAccess"],
        )
        path = self.paths(b)["PE-14"]
        self.assertEqual(path.impact, "admin")

    def test_pass_role_methods(self) -> None:
        b = self.attacker(
            allow("iam:PassRole", arn("role", "*")),
            allow(
                [
                    "ec2:RunInstances",
                    "lambda:CreateFunction",
                    "lambda:InvokeFunction",
                    "lambda:CreateEventSourceMapping",
                    "glue:CreateDevEndpoint",
                    "cloudformation:CreateStack",
                    "datapipeline:CreatePipeline",
                    "datapipeline:PutPipelineDefinition",
                ]
            ),
        )
        b.admin_policy()
        for name, service in [
            ("ec2-role", "ec2.amazonaws.com"),
            ("lambda-role", "lambda.amazonaws.com"),
            ("glue-role", "glue.amazonaws.com"),
            ("cfn-role", "cloudformation.amazonaws.com"),
            ("pipe-role", "datapipeline.amazonaws.com"),
        ]:
            b.role(
                name,
                service_trust(service),
                attached=["arn:aws:iam::aws:policy/AdministratorAccess"],
            )
        paths = self.paths(b)
        for method_id in ("PE-03", "PE-15", "PE-16", "PE-18", "PE-20", "PE-21"):
            with self.subTest(method_id):
                self.assertEqual(paths[method_id].impact, "admin")
                self.assertEqual(len(paths[method_id].targets), 1)

    def test_pass_role_scoped_away_from_privileged_role(self) -> None:
        b = self.attacker(
            allow("iam:PassRole", arn("role", "app-*")),
            allow(["lambda:CreateFunction", "lambda:InvokeFunction"]),
        )
        b.admin_policy()
        b.role(
            "admin-fn",
            service_trust("lambda.amazonaws.com"),
            attached=["arn:aws:iam::aws:policy/AdministratorAccess"],
        )
        b.role("app-fn", service_trust("lambda.amazonaws.com"))
        path = self.paths(b)["PE-15"]
        self.assertEqual([t.label for t in path.targets], ["role/app-fn"])
        self.assertEqual(path.impact, "lateral")

    def test_existing_function_and_endpoint_methods(self) -> None:
        b = self.attacker(allow(["lambda:UpdateFunctionCode", "glue:UpdateDevEndpoint"]))
        b.role("fn", service_trust("lambda.amazonaws.com"))
        b.role("glue", service_trust("glue.amazonaws.com"))
        self.assertTrue({"PE-17", "PE-19"} <= set(self.paths(b)))

    def test_explicit_deny_removes_path(self) -> None:
        b = self.attacker(
            allow("iam:PutUserPolicy"), {"Effect": "Deny", "Action": "iam:Put*", "Resource": "*"}
        )
        self.assertEqual(self.paths(b), {})

    def test_conditional_path_is_downgraded(self) -> None:
        b = self.attacker(
            allow("iam:PutUserPolicy", Condition={"Bool": {"aws:MultiFactorAuthPresent": "true"}})
        )
        path = self.paths(b)["PE-10"]
        self.assertTrue(path.conditional)
        self.assertIs(path.severity, Severity.HIGH)

    def test_admins_and_service_linked_roles_skipped(self) -> None:
        b = ExportBuilder()
        b.admin_policy()
        b.user("root-ish", attached=["arn:aws:iam::aws:policy/AdministratorAccess"])
        b.role(
            "AWSServiceRoleForSupport",
            service_trust("support.amazonaws.com"),
            inline={"p": doc(allow("iam:PutRolePolicy"))},
            path="/aws-service-role/support.amazonaws.com/",
        )
        analysis = self.analyse(b)
        self.assertEqual(analysis.paths, [])
        self.assertEqual(analysis.attack_paths, [])

    def test_granting_statements(self) -> None:
        b = self.attacker(allow("iam:PutUserPolicy"))
        analysis = self.analyse(b)
        path = analysis.paths[0]
        self.assertEqual(len(granting_statements(path.principal, path.method)), 1)


if __name__ == "__main__":
    unittest.main()
