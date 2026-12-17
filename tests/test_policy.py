import unittest

from iamwarden.policy import (
    Decision,
    PolicyError,
    action_matches,
    evaluate,
    is_admin_equivalent,
    load_document,
    parse_policy,
    resource_matches,
)


def policy(*statements: dict[str, object]) -> dict[str, object]:
    return {"Version": "2012-10-17", "Statement": list(statements)}


class MatchingTests(unittest.TestCase):
    def test_action_wildcards(self) -> None:
        self.assertTrue(action_matches("*", "iam:CreateUser"))
        self.assertTrue(action_matches("iam:*", "iam:CreateUser"))
        self.assertTrue(action_matches("iam:Create*", "iam:CreateUser"))
        self.assertTrue(action_matches("iam:?reateUser", "iam:CreateUser"))
        self.assertFalse(action_matches("iam:Create*", "iam:DeleteUser"))
        self.assertFalse(action_matches("iam:*", "sts:AssumeRole"))
        self.assertFalse(action_matches("iam:CreateUser", "iam:CreateUserX"))

    def test_action_matching_is_case_insensitive(self) -> None:
        self.assertTrue(action_matches("IAM:createuser", "iam:CreateUser"))
        self.assertTrue(action_matches("iam:passrole", "IAM:PassRole"))

    def test_regex_metacharacters_are_literal(self) -> None:
        self.assertFalse(action_matches("iam:Create.ser", "iam:CreateUser"))
        self.assertTrue(resource_matches("arn:aws:s3:::a.b/*", "arn:aws:s3:::a.b/key"))
        self.assertFalse(resource_matches("arn:aws:s3:::a.b/*", "arn:aws:s3:::aXb/key"))

    def test_resource_matching_is_case_sensitive(self) -> None:
        arn = "arn:aws:iam::111122223333:user/Bob"
        self.assertTrue(resource_matches("arn:aws:iam::111122223333:user/Bob", arn))
        self.assertFalse(resource_matches("arn:aws:iam::111122223333:user/bob", arn))

    def test_policy_variables_act_as_wildcards(self) -> None:
        self.assertTrue(
            resource_matches(
                "arn:aws:iam::111122223333:user/${aws:username}",
                "arn:aws:iam::111122223333:user/erin",
            )
        )


class ParsingTests(unittest.TestCase):
    def test_single_statement_object_and_string_fields(self) -> None:
        stmts = parse_policy(
            {"Statement": {"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*"}}
        )
        self.assertEqual(len(stmts), 1)
        self.assertEqual(stmts[0].actions, ("s3:GetObject",))
        self.assertEqual(stmts[0].resources, ("*",))

    def test_list_fields(self) -> None:
        stmts = parse_policy(
            policy({"Effect": "Allow", "Action": ["a:B", "c:D"], "Resource": ["x", "y"]})
        )
        self.assertEqual(stmts[0].actions, ("a:B", "c:D"))
        self.assertEqual(stmts[0].resources, ("x", "y"))

    def test_json_and_url_encoded_strings(self) -> None:
        raw = '{"Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]}'
        self.assertEqual(load_document(raw)["Statement"][0]["Action"], "*")
        encoded = "%7B%22Statement%22%3A%5B%7B%22Effect%22%3A%22Allow%22%7D%5D%7D"
        self.assertEqual(load_document(encoded)["Statement"][0]["Effect"], "Allow")
        self.assertEqual(load_document(None), {})

    def test_principal_and_conditions(self) -> None:
        stmts = parse_policy(
            policy(
                {
                    "Effect": "Allow",
                    "Principal": "*",
                    "Action": "s3:GetObject",
                    "Resource": "*",
                    "Condition": {"Bool": {"aws:SecureTransport": False}},
                }
            )
        )
        self.assertTrue(stmts[0].is_public_principal)
        self.assertEqual(stmts[0].condition_values("AWS:SecureTransport"), ("false",))
        self.assertIn("aws:securetransport", stmts[0].condition_keys)

    def test_invalid_documents(self) -> None:
        bad = [
            "not json",
            "[1, 2]",
            42,
            {"Statement": "nope"},
            {"Statement": ["nope"]},
            policy({"Effect": "allow", "Action": "*", "Resource": "*"}),
            policy({"Effect": "Allow", "Action": 5, "Resource": "*"}),
            policy({"Effect": "Allow", "Action": [5], "Resource": "*"}),
            policy({"Effect": "Allow", "Principal": 5, "Action": "*"}),
            policy({"Effect": "Allow", "Action": "*", "Resource": "*", "Condition": "x"}),
            policy({"Effect": "Allow", "Action": "*", "Resource": "*", "Condition": {"A": 1}}),
        ]
        for document in bad:
            with self.subTest(document=document), self.assertRaises(PolicyError):
                parse_policy(document)


class EvaluationTests(unittest.TestCase):
    def test_implicit_deny(self) -> None:
        stmts = parse_policy(policy({"Effect": "Allow", "Action": "s3:*", "Resource": "*"}))
        self.assertIs(evaluate(stmts, "iam:CreateUser").decision, Decision.IMPLICIT_DENY)
        self.assertFalse(Decision.IMPLICIT_DENY.permits)

    def test_explicit_deny_wins(self) -> None:
        stmts = parse_policy(
            policy(
                {"Effect": "Allow", "Action": "*", "Resource": "*"},
                {"Effect": "Deny", "Action": "iam:*", "Resource": "*"},
            )
        )
        result = evaluate(stmts, "iam:CreateUser")
        self.assertIs(result.decision, Decision.DENIED)
        self.assertEqual(len(result.denied_by), 1)
        self.assertIs(evaluate(stmts, "s3:GetObject").decision, Decision.ALLOWED)

    def test_deny_order_does_not_matter(self) -> None:
        stmts = parse_policy(
            policy(
                {"Effect": "Deny", "Action": "iam:PassRole", "Resource": "*"},
                {"Effect": "Allow", "Action": "iam:PassRole", "Resource": "*"},
            )
        )
        self.assertIs(evaluate(stmts, "iam:PassRole").decision, Decision.DENIED)

    def test_not_action(self) -> None:
        stmts = parse_policy(
            policy({"Effect": "Allow", "NotAction": ["iam:*", "organizations:*"], "Resource": "*"})
        )
        self.assertIs(evaluate(stmts, "ec2:RunInstances").decision, Decision.ALLOWED)
        self.assertIs(evaluate(stmts, "iam:CreateUser").decision, Decision.IMPLICIT_DENY)
        self.assertIs(evaluate(stmts, "IAM:CreateUser").decision, Decision.IMPLICIT_DENY)

    def test_deny_with_not_action(self) -> None:
        stmts = parse_policy(
            policy(
                {"Effect": "Allow", "Action": "*", "Resource": "*"},
                {"Effect": "Deny", "NotAction": "s3:*", "Resource": "*"},
            )
        )
        self.assertIs(evaluate(stmts, "s3:GetObject").decision, Decision.ALLOWED)
        self.assertIs(evaluate(stmts, "iam:PassRole").decision, Decision.DENIED)

    def test_resource_scoping(self) -> None:
        arn = "arn:aws:iam::111122223333:role/app"
        stmts = parse_policy(policy({"Effect": "Allow", "Action": "iam:PassRole", "Resource": arn}))
        self.assertIs(evaluate(stmts, "iam:PassRole", arn).decision, Decision.ALLOWED)
        other = "arn:aws:iam::111122223333:role/admin"
        self.assertIs(evaluate(stmts, "iam:PassRole", other).decision, Decision.IMPLICIT_DENY)
        # "any resource" query: an Allow on a specific ARN counts
        self.assertIs(evaluate(stmts, "iam:PassRole").decision, Decision.ALLOWED)

    def test_not_resource(self) -> None:
        admin = "arn:aws:iam::111122223333:role/admin"
        stmts = parse_policy(
            policy({"Effect": "Allow", "Action": "iam:PassRole", "NotResource": admin})
        )
        self.assertIs(evaluate(stmts, "iam:PassRole", admin).decision, Decision.IMPLICIT_DENY)
        app = "arn:aws:iam::111122223333:role/app"
        self.assertIs(evaluate(stmts, "iam:PassRole", app).decision, Decision.ALLOWED)
        self.assertIs(evaluate(stmts, "iam:PassRole").decision, Decision.ALLOWED)
        everything = parse_policy(
            policy({"Effect": "Allow", "Action": "iam:PassRole", "NotResource": "*"})
        )
        self.assertIs(evaluate(everything, "iam:PassRole").decision, Decision.IMPLICIT_DENY)

    def test_scoped_deny_does_not_block_any_resource_query(self) -> None:
        stmts = parse_policy(
            policy(
                {"Effect": "Allow", "Action": "iam:PassRole", "Resource": "*"},
                {"Effect": "Deny", "Action": "iam:PassRole", "Resource": "arn:x:role/admin"},
            )
        )
        self.assertIs(evaluate(stmts, "iam:PassRole").decision, Decision.ALLOWED)
        self.assertIs(evaluate(stmts, "iam:PassRole", "arn:x:role/admin").decision, Decision.DENIED)

    def test_conditions_are_conservative(self) -> None:
        conditional_allow = parse_policy(
            policy(
                {
                    "Effect": "Allow",
                    "Action": "iam:PassRole",
                    "Resource": "*",
                    "Condition": {"StringEquals": {"iam:PassedToService": "ec2.amazonaws.com"}},
                }
            )
        )
        result = evaluate(conditional_allow, "iam:PassRole")
        self.assertIs(result.decision, Decision.CONDITIONAL)
        self.assertTrue(result.decision.permits)

        conditional_deny = parse_policy(
            policy(
                {"Effect": "Allow", "Action": "*", "Resource": "*"},
                {
                    "Effect": "Deny",
                    "Action": "*",
                    "Resource": "*",
                    "Condition": {"Bool": {"aws:MultiFactorAuthPresent": "false"}},
                },
            )
        )
        self.assertIs(evaluate(conditional_deny, "s3:GetObject").decision, Decision.CONDITIONAL)

    def test_admin_equivalence(self) -> None:
        admin = parse_policy(policy({"Effect": "Allow", "Action": "*", "Resource": "*"}))
        self.assertTrue(is_admin_equivalent(admin))
        star_star = parse_policy(policy({"Effect": "Allow", "Action": "*:*", "Resource": ["*"]}))
        self.assertTrue(is_admin_equivalent(star_star))
        denied = admin + parse_policy(
            policy({"Effect": "Deny", "Action": "iam:*", "Resource": "*"})
        )
        self.assertFalse(is_admin_equivalent(denied))
        conditional = parse_policy(
            policy(
                {
                    "Effect": "Allow",
                    "Action": "*",
                    "Resource": "*",
                    "Condition": {"IpAddress": {"aws:SourceIp": "10.0.0.0/8"}},
                }
            )
        )
        self.assertFalse(is_admin_equivalent(conditional))
        self.assertFalse(
            is_admin_equivalent(
                parse_policy(policy({"Effect": "Allow", "Action": "s3:*", "Resource": "*"}))
            )
        )


if __name__ == "__main__":
    unittest.main()
