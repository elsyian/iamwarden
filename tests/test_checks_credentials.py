import unittest

from iamwarden.models import Finding, Severity
from iamwarden.scanner import scan
from tests.helpers import ExportBuilder, ExportTestCase

ROOT = "<root_account>"
RECENT = "2026-12-01T10:00:00+00:00"
OLD = "2025-03-01T10:00:00+00:00"


class CredentialCheckTests(ExportTestCase):
    def run_check(self, builder: ExportBuilder, check_id: str) -> list[Finding]:
        return scan(self.load(builder), only=[check_id]).findings

    def test_no_credential_report_means_no_findings(self) -> None:
        for check_id in ("CRD001", "CRD002", "CRD003", "CRD004", "CRD005", "CRD006"):
            self.assertEqual(self.run_check(ExportBuilder(), check_id), [])

    def test_crd001_console_without_mfa(self) -> None:
        b = ExportBuilder()
        b.cred("bob", password_enabled="true")
        b.cred("carol", password_enabled="true", mfa_active="true")
        b.cred("svc")
        b.cred(ROOT, password_enabled="not_supported")
        findings = self.run_check(b, "CRD001")
        self.assertEqual([f.label for f in findings], ["user/bob"])
        self.assertEqual(findings[0].locator, "^bob,")

    def test_crd002_and_crd003_root(self) -> None:
        bad = ExportBuilder().cred(ROOT, access_key_1_active="true")
        self.assertEqual(len(self.run_check(bad, "CRD002")), 1)
        crd003 = self.run_check(bad, "CRD003")
        self.assertEqual(crd003[0].label, "root account")
        self.assertIs(crd003[0].severity, Severity.CRITICAL)
        good = ExportBuilder().cred(ROOT, mfa_active="true")
        self.assertEqual(self.run_check(good, "CRD002"), [])
        self.assertEqual(self.run_check(good, "CRD003"), [])

    def test_crd004_old_keys(self) -> None:
        b = ExportBuilder()
        b.cred("old", access_key_1_active="true", access_key_1_last_rotated=OLD)
        b.cred("new", access_key_1_active="true", access_key_1_last_rotated=RECENT)
        b.cred("inactive", access_key_1_active="false", access_key_1_last_rotated=OLD)
        findings = self.run_check(b, "CRD004")
        self.assertEqual([f.label for f in findings], ["user/old"])
        self.assertIn("access key 1 is 653 days old", findings[0].message)

    def test_crd005_unused_keys(self) -> None:
        b = ExportBuilder()
        b.cred("never", access_key_2_active="true", access_key_2_last_rotated=RECENT)
        b.cred("stale", access_key_1_active="true", access_key_1_last_used_date=OLD)
        b.cred("busy", access_key_1_active="true", access_key_1_last_used_date=RECENT)
        findings = self.run_check(b, "CRD005")
        self.assertEqual(
            [(f.label, f.severity) for f in findings],
            [("user/stale", Severity.MEDIUM), ("user/never", Severity.LOW)],
        )

    def test_crd006_inactive_user(self) -> None:
        b = ExportBuilder()
        b.cred("ghost", access_key_1_active="true", password_last_used=OLD)
        b.cred("never", access_key_1_active="true")
        b.cred("active", access_key_1_active="true", access_key_1_last_used_date=RECENT)
        b.cred("brandnew", access_key_1_active="true", user_creation_time=RECENT)
        b.cred("nokeys", password_last_used=OLD)
        findings = self.run_check(b, "CRD006")
        self.assertEqual([f.label for f in findings], ["user/ghost", "user/never"])
        self.assertIn("last active 653 days ago", findings[0].message)


if __name__ == "__main__":
    unittest.main()
