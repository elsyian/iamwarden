import json
import os
import unittest
from pathlib import Path
from typing import Any

from iamwarden.account import load_account
from iamwarden.checks import REGISTRY
from iamwarden.report import render_terminal, to_json, to_markdown
from iamwarden.sarif import artifact_uri, find_line, to_sarif
from iamwarden.scanner import ScanResult, scan

ROOT = Path(__file__).resolve().parent.parent
VULNERABLE = ROOT / "examples" / "vulnerable-account"
HARDENED = ROOT / "examples" / "hardened-account"


def run(path: Path) -> ScanResult:
    return scan(load_account(path))


class OutputTests(unittest.TestCase):
    vulnerable: ScanResult
    hardened: ScanResult

    @classmethod
    def setUpClass(cls) -> None:
        cls.vulnerable = run(VULNERABLE)
        cls.hardened = run(HARDENED)

    def test_every_check_fires_on_vulnerable_example(self) -> None:
        fired = {f.check_id for f in self.vulnerable.findings}
        self.assertEqual(fired, set(REGISTRY))

    def test_hardened_example_is_clean(self) -> None:
        self.assertEqual(self.hardened.findings, [])
        self.assertEqual(self.hardened.analysis.attack_paths, [])
        self.assertEqual(self.hardened.account.warnings, [])

    def test_terminal(self) -> None:
        plain = render_terminal(self.vulnerable)
        self.assertIn("CRITICAL (", plain)
        self.assertIn("ATTACK PATHS TO ADMIN", plain)
        self.assertIn("(--verbose)", plain)
        self.assertNotIn("\x1b[", plain)
        coloured = render_terminal(self.vulnerable, colour=True, verbose=True)
        self.assertIn("\x1b[1;91m", coloured)
        self.assertNotIn("(--verbose)", coloured)
        self.assertIn("No findings", render_terminal(self.hardened))

    def test_json(self) -> None:
        data = json.loads(to_json(self.vulnerable))
        self.assertEqual(data["account_id"], "111122223333")
        self.assertEqual(data["summary"]["total"], len(data["findings"]))
        first = data["findings"][0]
        self.assertEqual(first["severity"], "critical")
        for key in ("fingerprint", "remediation", "references", "mitre_attack", "cis"):
            self.assertIn(key, first)
        self.assertTrue(data["attack_paths"])
        self.assertEqual(json.loads(to_json(self.hardened))["summary"]["total"], 0)

    def test_markdown(self) -> None:
        text = to_markdown(self.vulnerable)
        self.assertTrue(text.startswith("# iamwarden report: account 111122223333"))
        self.assertIn("## Attack paths to admin", text)
        self.assertIn("## Check reference", text)
        self.assertIn("### IAM005: Privilege escalation path", text)
        clean = to_markdown(self.hardened)
        self.assertIn("No findings", clean)
        self.assertIn("No principal can reach administrator access", clean)


class SarifTests(unittest.TestCase):
    result: ScanResult
    sarif: dict[str, Any]

    @classmethod
    def setUpClass(cls) -> None:
        cwd = os.getcwd()
        os.chdir(ROOT)
        try:
            cls.result = run(Path("examples/vulnerable-account"))
            cls.sarif = json.loads(to_sarif(cls.result))
        finally:
            os.chdir(cwd)

    def test_structure(self) -> None:
        self.assertEqual(self.sarif["version"], "2.1.0")
        self.assertIn("sarif-2.1.0", self.sarif["$schema"])
        run_ = self.sarif["runs"][0]
        driver = run_["tool"]["driver"]
        self.assertEqual(driver["name"], "iamwarden")
        rule_ids = [r["id"] for r in driver["rules"]]
        self.assertEqual(rule_ids, sorted(REGISTRY))
        for rule in driver["rules"]:
            self.assertRegex(rule["name"], r"^[A-Z][A-Za-z0-9]+$")
            self.assertIn("security-severity", rule["properties"])
            self.assertIn(rule["defaultConfiguration"]["level"], {"error", "warning", "note"})
        self.assertEqual(len(run_["results"]), len(self.result.findings))
        for result in run_["results"]:
            self.assertEqual(driver["rules"][result["ruleIndex"]]["id"], result["ruleId"])
            location = result["locations"][0]["physicalLocation"]
            self.assertTrue(
                location["artifactLocation"]["uri"].startswith("examples/vulnerable-account/")
            )
            self.assertTrue((ROOT / location["artifactLocation"]["uri"]).is_file())
            self.assertGreaterEqual(location["region"]["startLine"], 1)
            self.assertEqual(len(result["partialFingerprints"]["iamwardenFinding/v1"]), 16)

    def test_line_numbers_point_at_evidence(self) -> None:
        results = self.sarif["runs"][0]["results"]
        crd = next(r for r in results if r["ruleId"] == "CRD002")
        line = crd["locations"][0]["physicalLocation"]["region"]["startLine"]
        csv_lines = (VULNERABLE / "iam" / "credential-report.csv").read_text("utf-8").splitlines()
        self.assertTrue(csv_lines[line - 1].startswith("<root_account>,"))
        iam = next(
            r for r in results if r["ruleId"] == "IAM004" and "grace.ops" in r["message"]["text"]
        )
        line = iam["locations"][0]["physicalLocation"]["region"]["startLine"]
        details = (
            (VULNERABLE / "iam" / "account-authorization-details.json")
            .read_text("utf-8")
            .splitlines()
        )
        self.assertIn('"UserName": "grace.ops"', details[line - 1])

    def test_helpers(self) -> None:
        self.assertEqual(find_line(Path("missing.json"), "x"), 1)
        self.assertEqual(find_line(VULNERABLE / "metadata.json", None), 1)
        self.assertEqual(find_line(VULNERABLE / "metadata.json", "not there"), 1)
        outside = Path(os.path.abspath(os.sep)) / "elsewhere" / "export"
        self.assertEqual(artifact_uri(outside, "iam/x.json"), "export/iam/x.json")


if __name__ == "__main__":
    unittest.main()
