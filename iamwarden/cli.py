"""Command-line interface: ``iamwarden scan|paths|checks|explain``."""

from __future__ import annotations

import argparse
import json
import os
import sys
from collections.abc import Sequence
from datetime import date, datetime, timezone
from pathlib import Path
from typing import TextIO

from iamwarden import __version__
from iamwarden.account import Account, ExportError, load_account
from iamwarden.baseline import apply_baseline, load_baseline, write_baseline
from iamwarden.checks import REGISTRY, all_checks, get_check
from iamwarden.escalation import METHODS_BY_ID, RHINO_URL, Analysis
from iamwarden.models import Severity
from iamwarden.report import md, render_terminal, to_json, to_markdown
from iamwarden.sarif import to_sarif
from iamwarden.scanner import ScanResult, scan

EXIT_OK, EXIT_FINDINGS, EXIT_ERROR = 0, 1, 2


def use_colour(mode: str, stream: TextIO) -> bool:
    if mode == "always":
        return True
    if mode == "never" or os.environ.get("NO_COLOR"):
        return False
    if os.environ.get("FORCE_COLOR"):
        return True
    return stream.isatty()


def _as_of(value: str | None) -> datetime | None:
    if value is None:
        return None
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        raise argparse.ArgumentTypeError(f"invalid date {value!r} (use YYYY-MM-DD)") from None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="iamwarden",
        description="Offline AWS IAM and S3 misconfiguration auditor for AWS CLI exports.",
    )
    parser.add_argument("--version", action="version", version=f"iamwarden {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p_scan = sub.add_parser("scan", help="run every check against an export directory")
    p_scan.add_argument("export_dir", type=Path, help="directory produced by collect.sh/.ps1")
    p_scan.add_argument(
        "-f", "--format", choices=["terminal", "json", "markdown", "sarif"], default="terminal"
    )
    p_scan.add_argument("-o", "--output", type=Path, help="write the report to a file")
    p_scan.add_argument(
        "--fail-on",
        choices=["critical", "high", "medium", "low", "none"],
        default="none",
        help="exit 1 if any finding is at or above this severity (default: none)",
    )
    p_scan.add_argument("--checks", help="comma-separated check IDs to run (default: all)")
    p_scan.add_argument("--baseline", type=Path, help="JSON file of accepted findings to leave out")
    p_scan.add_argument(
        "--write-baseline",
        type=Path,
        metavar="FILE",
        help="accept every finding in this scan by adding it to FILE (needs --reason)",
    )
    p_scan.add_argument("--reason", help="why the findings are accepted")
    p_scan.add_argument("--expires", help="accept only until this date (YYYY-MM-DD)")
    p_scan.add_argument("--as-of", help="reference date for credential ages (YYYY-MM-DD)")
    p_scan.add_argument("--color", choices=["auto", "always", "never"], default="auto")
    p_scan.add_argument("-v", "--verbose", action="store_true", help="show every detail line")

    p_paths = sub.add_parser("paths", help="show privilege-escalation paths for a principal")
    p_paths.add_argument("export_dir", type=Path)
    p_paths.add_argument("principal", nargs="?", help="user/role name or ARN (default: all)")
    p_paths.add_argument("--as-of", help=argparse.SUPPRESS)

    p_checks = sub.add_parser("checks", help="list the built-in checks")
    p_checks.add_argument("-f", "--format", choices=["text", "markdown", "json"], default="text")

    p_explain = sub.add_parser("explain", help="explain a check (e.g. IAM005) or method (PE-15)")
    p_explain.add_argument("id")
    return parser


def _load(export_dir: Path, as_of: str | None) -> Account:
    return load_account(export_dir, as_of=_as_of(as_of))


def _write_baseline(args: argparse.Namespace, result: ScanResult) -> int:
    if not args.reason or not args.reason.strip():
        raise ValueError("--write-baseline needs --reason saying why the findings are accepted")
    try:
        expires = date.fromisoformat(args.expires) if args.expires else None
    except ValueError:
        raise ValueError(f"invalid --expires date {args.expires!r} (use YYYY-MM-DD)") from None
    path: Path = args.write_baseline
    existing = load_baseline(path) if path.exists() else {}
    apply_baseline(result, existing)
    added = write_baseline(path, result.findings, args.reason, expires, existing)
    print(f"added {added} accepted finding(s) to {path}", file=sys.stderr)
    return EXIT_OK


def _apply_baseline(path: Path, result: ScanResult) -> None:
    outcome = apply_baseline(result, load_baseline(path))
    for finding, problem in outcome.lapsed:
        print(f"iamwarden: {finding.check_id} {finding.label}: {problem}", file=sys.stderr)
    for entry in outcome.stale:
        print(
            f"iamwarden: baseline entry {entry.check_id} {entry.label} ({entry.fingerprint}) "
            "no longer matches a finding; remove it",
            file=sys.stderr,
        )


def cmd_scan(args: argparse.Namespace) -> int:
    account = _load(args.export_dir, args.as_of)
    only = [c for c in args.checks.split(",") if c.strip()] if args.checks else None
    result = scan(account, only=only)
    if args.write_baseline:
        return _write_baseline(args, result)
    if args.reason or args.expires:
        raise ValueError("--reason and --expires only apply to --write-baseline")
    if args.baseline:
        _apply_baseline(args.baseline, result)
    if args.format == "json":
        text = to_json(result)
    elif args.format == "markdown":
        text = to_markdown(result)
    elif args.format == "sarif":
        text = to_sarif(result)
    else:
        colour = args.output is None and use_colour(args.color, sys.stdout)
        text = render_terminal(result, colour=colour, verbose=args.verbose)
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(text, encoding="utf-8", newline="\n")
        counts = result.counts()
        summary = ", ".join(f"{counts[s]} {s.value}" for s in Severity if counts[s]) or "none"
        print(f"wrote {args.output} ({len(result.findings)} findings: {summary})", file=sys.stderr)
    else:
        sys.stdout.write(text)
    if args.fail_on != "none" and result.at_or_above(Severity.parse(args.fail_on)):
        return EXIT_FINDINGS
    return EXIT_OK


def cmd_paths(args: argparse.Namespace) -> int:
    account = _load(args.export_dir, args.as_of)
    analysis = Analysis(account)
    if args.principal:
        principal = account.find_principal(args.principal)
        if principal is None or principal.kind == "group":
            print(f"iamwarden: no user or role named {args.principal!r}", file=sys.stderr)
            return EXIT_ERROR
        targets = [principal]
    else:
        targets = [
            p for p in account.principals() if analysis.paths_for(p) or analysis.attack_path_for(p)
        ]
    out: list[str] = []
    for principal in targets:
        out.append(f"{principal.label}  ({principal.arn})")
        if principal.arn in analysis.admins:
            out += ["  already administrator-equivalent", ""]
            continue
        roles = [
            e.role.label + (" (conditional)" if e.conditional else "")
            for e in analysis.assume.get(principal.arn, [])
        ]
        out.append(f"  can assume: {', '.join(roles) if roles else 'no roles'}")
        paths = analysis.paths_for(principal)
        if not paths:
            out.append("  escalation paths: none found")
        for path in paths:
            out.append(
                f"  [{path.severity.value}] {path.method.id} {path.method.name} "
                f"({path.method.requirement})"
            )
            labels = [
                t.label + (" (admin-equivalent)" if t.arn in analysis.admins else "")
                for t in path.targets
            ]
            out.append(f"      targets: {', '.join(labels)}")
        attack = analysis.attack_path_for(principal)
        out.append(f"  shortest path to admin: {attack.render() if attack else 'none'}")
        out.append("")
    if not targets:
        out.append("No principal has a privilege-escalation path.")
    sys.stdout.write("\n".join(out).rstrip() + "\n")
    return EXIT_OK


def checks_markdown() -> str:
    lines = [
        "# iamwarden checks",
        "",
        "Generated with `iamwarden checks --format markdown`.",
        "",
        "| ID | Severity | Category | Title |",
        "| --- | --- | --- | --- |",
    ]
    checks = all_checks()
    lines += [
        f"| [{c.id}](#{c.id.lower()}) | {c.severity.value} | {c.category} | {md(c.title)} |"
        for c in checks
    ]
    lines.append("")
    for check in checks:
        lines += [f"## {check.id}", "", f"**{md(check.title)}** ({check.severity.value})", ""]
        lines += [md(check.description), "", f"**Remediation:** {md(check.remediation)}", ""]
        if check.cis:
            lines += [f"**CIS:** {'; '.join(check.cis)}", ""]
        if check.mitre:
            links = ", ".join(
                f"[{t}]({u})" for t, u in zip(check.mitre, check.mitre_links(), strict=True)
            )
            lines += [f"**MITRE ATT&CK:** {links}", ""]
        if check.references:
            lines += ["**References:**", "", *(f"- <{r}>" for r in check.references), ""]
    lines += ["## Escalation methods", "", "| ID | Method | Requires |", "| --- | --- | --- |"]
    lines += [f"| {m.id} | {m.name} | `{m.requirement}` |" for m in METHODS_BY_ID.values()]
    return "\n".join(lines) + "\n"


def cmd_checks(args: argparse.Namespace) -> int:
    checks = all_checks()
    if args.format == "markdown":
        sys.stdout.write(checks_markdown())
    elif args.format == "json":
        payload = [
            {
                "id": c.id,
                "title": c.title,
                "severity": c.severity.value,
                "category": c.category,
                "description": c.description,
                "remediation": c.remediation,
                "cis": list(c.cis),
                "mitre_attack": list(c.mitre),
                "references": list(c.references),
            }
            for c in checks
        ]
        sys.stdout.write(json.dumps(payload, indent=2) + "\n")
    else:
        sys.stdout.write(f"{'ID':<8}{'SEVERITY':<10}{'CATEGORY':<13}TITLE\n")
        for c in checks:
            sys.stdout.write(f"{c.id:<8}{c.severity.value:<10}{c.category:<13}{c.title}\n")
        sys.stdout.write(
            f"\n{len(checks)} checks, {len(METHODS_BY_ID)} escalation methods "
            "(see `iamwarden explain PE-01`)\n"
        )
    return EXIT_OK


def cmd_explain(args: argparse.Namespace) -> int:
    ident = args.id.strip().upper()
    method = METHODS_BY_ID.get(ident)
    if method:
        lines = [
            f"{method.id}  {method.name}",
            f"requires:  {method.requirement}",
            "",
            method.summary,
            "",
            f"Rhino Security Labs method #{method.rhino}: {RHINO_URL}",
            "MITRE ATT&CK: " + ", ".join(method.mitre),
            "Reported by check IAM005 (iamwarden explain IAM005).",
        ]
        sys.stdout.write("\n".join(lines) + "\n")
        return EXIT_OK
    check = get_check(ident.split(":")[0])
    if check is None:
        known = ", ".join(sorted(REGISTRY))
        print(
            f"iamwarden: unknown id {args.id!r}. Checks: {known}; methods: PE-01..PE-21",
            file=sys.stderr,
        )
        return EXIT_ERROR
    lines = [
        f"{check.id}  {check.title}",
        f"severity: {check.severity.value}   category: {check.category}",
        "",
        check.description,
        "",
        f"Remediation: {check.remediation}",
    ]
    if check.cis:
        lines += ["", "CIS: " + "; ".join(check.cis)]
    if check.mitre:
        lines += ["MITRE ATT&CK: " + ", ".join(check.mitre)]
    if check.references:
        lines += ["", "References:", *(f"  {r}" for r in check.references)]
    sys.stdout.write("\n".join(lines) + "\n")
    return EXIT_OK


COMMANDS = {"scan": cmd_scan, "paths": cmd_paths, "checks": cmd_checks, "explain": cmd_explain}


def main(argv: Sequence[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is not None:
            reconfigure(errors="replace")
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return COMMANDS[args.command](args)
    except (ExportError, ValueError, argparse.ArgumentTypeError) as exc:
        print(f"iamwarden: error: {exc}", file=sys.stderr)
        return EXIT_ERROR
