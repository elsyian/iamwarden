import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

from iamwarden import __version__
from iamwarden.cli import main, use_colour

ROOT = Path(__file__).resolve().parent.parent
VULNERABLE = str(ROOT / "examples" / "vulnerable-account")
HARDENED = str(ROOT / "examples" / "hardened-account")


def run(*argv: str) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        try:
            code = main(list(argv))
        except SystemExit as exc:
            code = int(exc.code or 0)
    return code, out.getvalue(), err.getvalue()


class CliTests(unittest.TestCase):
    def test_version(self) -> None:
        code, out, _ = run("--version")
        self.assertEqual(code, 0)
        self.assertIn(__version__, out)

    def test_scan_terminal_and_fail_on(self) -> None:
        code, out, _ = run("scan", VULNERABLE, "--color", "never")
        self.assertEqual(code, 0)
        self.assertIn("ATTACK PATHS TO ADMIN", out)
        self.assertEqual(run("scan", VULNERABLE, "--fail-on", "high")[0], 1)
        self.assertEqual(run("scan", HARDENED, "--fail-on", "low")[0], 0)

    def test_scan_formats_and_output_file(self) -> None:
        code, out, _ = run("scan", VULNERABLE, "--format", "json", "--checks", "CRD002,crd003")
        self.assertEqual(code, 0)
        data = json.loads(out)
        self.assertEqual({f["id"] for f in data["findings"]}, {"CRD002", "CRD003"})
        self.assertIn("# iamwarden report", run("scan", HARDENED, "-f", "markdown")[1])
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "out" / "report.sarif"
            code, out, err = run("scan", VULNERABLE, "-f", "sarif", "-o", str(target))
            self.assertEqual(code, 0)
            self.assertEqual(out, "")
            self.assertIn("critical", err)
            self.assertEqual(json.loads(target.read_text("utf-8"))["version"], "2.1.0")
            code, _, err = run("scan", HARDENED, "-o", str(Path(tmp) / "clean.txt"))
            self.assertIn("0 findings: none", err)

    def test_scan_errors(self) -> None:
        code, _, err = run("scan", "does-not-exist")
        self.assertEqual(code, 2)
        self.assertIn("not a directory", err)
        self.assertEqual(run("scan", VULNERABLE, "--checks", "BOGUS9")[0], 2)
        self.assertEqual(run("scan", VULNERABLE, "--as-of", "yesterday")[0], 2)
        self.assertEqual(run("scan", VULNERABLE, "--format", "xml")[0], 2)

    def test_as_of_changes_key_ages(self) -> None:
        _, out, _ = run(
            "scan", VULNERABLE, "-f", "json", "--checks", "CRD004", "--as-of", "2025-03-01"
        )
        self.assertEqual(json.loads(out)["findings"], [])

    def test_paths(self) -> None:
        code, out, _ = run("paths", VULNERABLE, "grace.ops")
        self.assertEqual(code, 0)
        self.assertIn("can assume: role/ops-deploy", out)
        self.assertIn("--[PE-12 PutRolePolicy]--> admin-equivalent", out)
        _, out, _ = run("paths", VULNERABLE, "arn:aws:iam::111122223333:user/carol.ci")
        self.assertIn("PE-15", out)
        self.assertIn("role/lambda-admin-exec (admin-equivalent)", out)
        _, out, _ = run("paths", VULNERABLE, "alice.admin")
        self.assertIn("already administrator-equivalent", out)
        _, out, _ = run("paths", VULNERABLE)
        self.assertIn("user/bob.dev", out)
        self.assertIn("user/grace.ops  (arn", out)
        self.assertNotIn("user/alice.admin  (arn", out)
        _, out, _ = run("paths", HARDENED)
        self.assertIn("No principal has a privilege-escalation path", out)
        _, out, _ = run("paths", HARDENED, "ana.lopez")
        self.assertIn("escalation paths: none found", out)
        self.assertEqual(run("paths", VULNERABLE, "nobody")[0], 2)
        self.assertEqual(run("paths", VULNERABLE, "Admins")[0], 2)

    def test_checks_listing(self) -> None:
        _, out, _ = run("checks")
        self.assertIn("IAM005", out)
        self.assertIn("23 checks, 21 escalation methods", out)
        _, out, _ = run("checks", "--format", "markdown")
        self.assertIn("## S3008", out)
        self.assertIn("| PE-21 |", out)
        _, out, _ = run("checks", "--format", "json")
        self.assertEqual(len(json.loads(out)), 23)

    def test_explain(self) -> None:
        code, out, _ = run("explain", "iam005")
        self.assertEqual(code, 0)
        self.assertIn("Remediation:", out)
        self.assertIn("T1098", out)
        _, out, _ = run("explain", "PE-15")
        self.assertIn("Rhino Security Labs method #15", out)
        _, out, _ = run("explain", "S3002")
        self.assertIn("References:", out)
        code, _, err = run("explain", "XYZ")
        self.assertEqual(code, 2)
        self.assertIn("unknown id", err)

    def test_use_colour(self) -> None:
        stream = io.StringIO()
        self.assertTrue(use_colour("always", stream))
        self.assertFalse(use_colour("never", stream))
        with mock.patch.dict(os.environ, {"NO_COLOR": "1"}):
            self.assertFalse(use_colour("auto", stream))
        with mock.patch.dict(os.environ, {"FORCE_COLOR": "1", "NO_COLOR": ""}):
            self.assertTrue(use_colour("auto", stream))
        with mock.patch.dict(os.environ, {"FORCE_COLOR": "", "NO_COLOR": ""}):
            self.assertFalse(use_colour("auto", stream))


if __name__ == "__main__":
    unittest.main()
