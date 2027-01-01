import json
import tempfile
import unittest
from dataclasses import replace
from datetime import date
from pathlib import Path
from typing import Any

from iamwarden.account import load_account
from iamwarden.baseline import apply_baseline, load_baseline, write_baseline
from iamwarden.models import Finding, Severity
from iamwarden.scanner import ScanResult, scan
from tests.test_cli import VULNERABLE, run


def finding(message: str = "user/bob access key 1 is 100 days old") -> Finding:
    return Finding(
        "CRD004", "Old key", Severity.MEDIUM, "credentials", "arn:bob", "user/bob", message
    )


class FingerprintTests(unittest.TestCase):
    def test_age_does_not_change_the_fingerprint(self) -> None:
        later = finding("user/bob access key 1 is 101 days old")
        self.assertEqual(finding().fingerprint, later.fingerprint)

    def test_other_differences_do(self) -> None:
        other_key = finding("user/bob access key 2 is 100 days old")
        self.assertNotEqual(finding().fingerprint, other_key.fingerprint)


class BaselineTests(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / "baseline.json"

    def scan(self, *checks: str) -> ScanResult:
        return scan(load_account(Path(VULNERABLE)), only=checks or None)

    def accept(self, result: ScanResult, expires: date | None = None) -> None:
        write_baseline(self.path, result.findings, "known", expires, {})

    def test_accepted_findings_move_out_of_the_results(self) -> None:
        self.accept(self.scan("CRD004"))
        result = self.scan()
        total = len(result.findings)
        outcome = apply_baseline(result, load_baseline(self.path))
        self.assertEqual(len(result.accepted), 4)
        self.assertEqual(len(result.findings), total - 4)
        self.assertEqual((outcome.lapsed, outcome.stale), ([], []))

    def test_expiry_is_inclusive(self) -> None:
        today = self.scan("CRD002").account.as_of.date()
        for expires, accepted in ((today, 1), (date.fromordinal(today.toordinal() - 1), 0)):
            self.accept(self.scan("CRD002"), expires)
            result = self.scan("CRD002")
            outcome = apply_baseline(result, load_baseline(self.path))
            self.assertEqual(len(result.accepted), accepted)
            self.assertEqual(len(outcome.lapsed), 1 - accepted)

    def test_raised_severity_lapses(self) -> None:
        result = self.scan("CRD004")
        self.accept(result)
        result.findings = [replace(f, severity=Severity.HIGH) for f in result.findings]
        outcome = apply_baseline(result, load_baseline(self.path))
        self.assertEqual(result.accepted, [])
        self.assertIn("accepted as medium, now high", outcome.lapsed[0][1])

    def test_stale_only_for_checks_that_ran(self) -> None:
        result = self.scan("CRD002")
        result.findings = [replace(f, resource="arn:gone") for f in result.findings]
        self.accept(result)
        baseline = load_baseline(self.path)
        self.assertEqual(len(apply_baseline(self.scan("CRD002"), baseline).stale), 1)
        self.assertEqual(apply_baseline(self.scan("CRD003"), baseline).stale, [])

    def test_invalid_files(self) -> None:
        entry: dict[str, Any] = {
            "fingerprint": "a",
            "check": "CRD002",
            "severity": "low",
            "reason": "x",
        }
        bad: list[tuple[Any, str]] = [
            ([], "version"),
            ({"version": 2, "accepted": []}, "version"),
            ({"version": 1}, "must be a list"),
            ({"version": 1, "accepted": ["x"]}, "must be an object"),
            ({"version": 1, "accepted": [{**entry, "reason": " "}]}, "'reason'"),
            ({"version": 1, "accepted": [{**entry, "severity": "bad"}]}, "unknown severity"),
            ({"version": 1, "accepted": [{**entry, "expires": "soon"}]}, "'expires'"),
            ({"version": 1, "accepted": [{**entry, "expires": 5}]}, "'expires'"),
            ({"version": 1, "accepted": [entry, entry]}, "listed twice"),
        ]
        for data, message in bad:
            with self.subTest(message=message):
                self.path.write_text(json.dumps(data), encoding="utf-8")
                with self.assertRaisesRegex(ValueError, message):
                    load_baseline(self.path)
        self.path.write_text("{", encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "not valid JSON"):
            load_baseline(self.path)


class BaselineCliTests(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = str(Path(tmp.name) / "baseline.json")

    def write(self, *extra: str, reason: str = "tracked in SEC-1") -> tuple[int, str, str]:
        return run("scan", VULNERABLE, "--write-baseline", self.path, "--reason", reason, *extra)

    def test_round_trip_in_every_format(self) -> None:
        self.assertEqual(self.write()[0], 0)
        code, out, err = run("scan", VULNERABLE, "--baseline", self.path, "--fail-on", "low")
        self.assertEqual((code, err), (0, ""))
        self.assertIn("No open findings", out)
        self.assertIn("54 accepted", out)
        self.assertIn("ATTACK PATHS TO ADMIN", out)  # accepting a finding does not remove the path
        out = run("scan", VULNERABLE, "--baseline", self.path, "-f", "markdown")[1]
        self.assertIn("## Accepted findings", out)
        self.assertIn("tracked in SEC-1", out)
        data = json.loads(run("scan", VULNERABLE, "--baseline", self.path, "-f", "json")[1])
        self.assertEqual((data["summary"]["total"], len(data["accepted"])), (0, 54))
        sarif = json.loads(run("scan", VULNERABLE, "--baseline", self.path, "-f", "sarif")[1])
        self.assertEqual(sarif["runs"][0]["results"], [])

    def test_second_write_keeps_earlier_reasons(self) -> None:
        self.write("--checks", "CRD002", reason="first")
        _, _, err = self.write(
            "--checks", "CRD002,CRD003", "--expires", "2099-01-01", reason="second"
        )
        self.assertIn("added 1", err)
        entries = {
            e["check"]: e for e in json.loads(Path(self.path).read_text("utf-8"))["accepted"]
        }
        self.assertEqual(entries["CRD002"]["reason"], "first")
        self.assertEqual(entries["CRD003"]["reason"], "second")
        self.assertEqual(entries["CRD003"]["expires"], "2099-01-01")

    def test_warnings(self) -> None:
        self.write("--checks", "CRD002", "--expires", "2001-01-01")
        code, _, err = run("scan", VULNERABLE, "--baseline", self.path, "--fail-on", "critical")
        self.assertEqual(code, 1)
        self.assertIn("expired on 2001-01-01", err)
        data = json.loads(Path(self.path).read_text("utf-8"))
        data["accepted"][0]["fingerprint"] = "gone"
        Path(self.path).write_text(json.dumps(data), encoding="utf-8")
        self.assertIn("no longer matches", run("scan", VULNERABLE, "--baseline", self.path)[2])

    def test_usage_errors(self) -> None:
        for argv in (
            ("--write-baseline", self.path),
            ("--write-baseline", self.path, "--reason", " "),
            ("--write-baseline", self.path, "--reason", "x", "--expires", "soon"),
            ("--reason", "x"),
            ("--baseline", self.path),
        ):
            with self.subTest(argv=argv):
                code, _, err = run("scan", VULNERABLE, *argv)
                self.assertEqual(code, 2)
                self.assertIn("iamwarden: error", err)


if __name__ == "__main__":
    unittest.main()
