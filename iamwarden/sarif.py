"""SARIF 2.1.0 output for GitHub code scanning and other SARIF consumers."""

from __future__ import annotations

import json
import os
import re
from pathlib import Path
from typing import Any

from iamwarden import __version__
from iamwarden.checks import Check
from iamwarden.models import Finding, Severity
from iamwarden.scanner import ScanResult

SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
INFO_URI = "https://github.com/elsyian/iamwarden"
CHECKS_DOC = "https://github.com/elsyian/iamwarden/blob/main/docs/checks.md"

LEVELS = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
    Severity.INFO: "note",
}
# GitHub maps security-severity >= 9.0 to critical, >= 7.0 high, >= 4.0 medium, else low.
SECURITY_SEVERITY = {
    Severity.CRITICAL: "9.5",
    Severity.HIGH: "8.0",
    Severity.MEDIUM: "5.5",
    Severity.LOW: "3.0",
    Severity.INFO: "1.0",
}


def find_line(path: Path, locator: str | None) -> int:
    """1-based line of ``locator`` in ``path`` (``^`` prefix = line starts with); default 1."""
    if not locator or not path.is_file():
        return 1
    prefix = locator.startswith("^")
    needle = locator[1:] if prefix else locator
    try:
        text = path.read_text(encoding="utf-8-sig", errors="replace")
    except OSError:
        return 1
    for number, line in enumerate(text.splitlines(), start=1):
        if (prefix and line.startswith(needle)) or (not prefix and needle in line):
            return number
    return 1


def artifact_uri(export_dir: Path, source_file: str) -> str:
    """Path of the evidence file relative to the working directory when possible.

    GitHub resolves SARIF locations against the repository root, so scanning
    ``examples/vulnerable-account`` from the root yields clickable locations.
    """
    full = (export_dir / source_file).resolve()
    try:
        return full.relative_to(Path.cwd().resolve()).as_posix()
    except ValueError:
        return Path(os.path.normpath(export_dir.name + "/" + source_file)).as_posix()


def _rule_name(check: type[Check]) -> str:
    words = re.sub(r"[^A-Za-z0-9]+", " ", check.title).split()
    return "".join(word[0].upper() + word[1:] for word in words)


def rule(check: type[Check]) -> dict[str, Any]:
    tags = ["security", "aws", check.category, *check.mitre]
    help_lines = [check.remediation, "", *(f"- {r}" for r in check.references)]
    return {
        "id": check.id,
        "name": _rule_name(check),
        "shortDescription": {"text": check.title},
        "fullDescription": {"text": check.description},
        "help": {
            "text": "\n".join(help_lines),
            "markdown": f"**Remediation:** {check.remediation}\n\n"
            + "\n".join(f"- <{r}>" for r in check.references),
        },
        "helpUri": f"{CHECKS_DOC}#{check.id.lower()}",
        "defaultConfiguration": {"level": LEVELS[check.severity]},
        "properties": {
            "tags": tags,
            "precision": "high",
            "problem.severity": "error" if LEVELS[check.severity] == "error" else "warning",
            "security-severity": SECURITY_SEVERITY[check.severity],
            "cis": list(check.cis),
        },
    }


def result_entry(finding: Finding, export_dir: Path, rule_index: int) -> dict[str, Any]:
    source = finding.source_file or "metadata.json"
    message = finding.message
    if finding.details:
        message += "\n" + "\n".join(f"- {d}" for d in finding.details)
    return {
        "ruleId": finding.check_id,
        "ruleIndex": rule_index,
        "level": LEVELS[finding.severity],
        "message": {"text": message},
        "locations": [
            {
                "physicalLocation": {
                    "artifactLocation": {"uri": artifact_uri(export_dir, source)},
                    "region": {"startLine": find_line(export_dir / source, finding.locator)},
                },
                "logicalLocations": [
                    {
                        "name": finding.label,
                        "fullyQualifiedName": finding.resource,
                        "kind": "resource",
                    }
                ],
            }
        ],
        "partialFingerprints": {"iamwardenFinding/v1": finding.fingerprint},
        "properties": {
            "security-severity": SECURITY_SEVERITY[finding.severity],
            "severity": finding.severity.value,
            "resource": finding.resource,
        },
    }


def to_sarif(result: ScanResult) -> str:
    checks = sorted({type(c) for c in result.checks}, key=lambda c: c.id)
    index = {c.id: i for i, c in enumerate(checks)}
    export_dir = result.account.export_dir
    payload = {
        "$schema": SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "iamwarden",
                        "version": __version__,
                        "semanticVersion": __version__,
                        "informationUri": INFO_URI,
                        "rules": [rule(c) for c in checks],
                    }
                },
                "results": [
                    result_entry(f, export_dir, index[f.check_id]) for f in result.findings
                ],
                "columnKind": "utf16CodeUnits",
            }
        ],
    }
    return json.dumps(payload, indent=2) + "\n"
