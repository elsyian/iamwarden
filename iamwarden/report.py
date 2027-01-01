"""Terminal, JSON and Markdown renderings of a scan."""

from __future__ import annotations

import json
import shutil
import textwrap
from typing import Any

from iamwarden import __version__
from iamwarden.checks import REGISTRY
from iamwarden.escalation import AttackPath
from iamwarden.models import Finding, Severity
from iamwarden.scanner import ScanResult

COLOURS = {
    Severity.CRITICAL: "\x1b[1;91m",
    Severity.HIGH: "\x1b[31m",
    Severity.MEDIUM: "\x1b[33m",
    Severity.LOW: "\x1b[36m",
    Severity.INFO: "\x1b[90m",
}
RESET = "\x1b[0m"
BOLD = "\x1b[1m"
DIM = "\x1b[90m"
TERMINAL_DETAIL_LIMIT = 4


class Style:
    def __init__(self, enabled: bool) -> None:
        self.enabled = enabled

    def __call__(self, text: str, code: str) -> str:
        return f"{code}{text}{RESET}" if self.enabled else text


def scope(result: ScanResult) -> dict[str, int]:
    account = result.account
    return {
        "users": len(account.users),
        "groups": len(account.groups),
        "roles": len(account.roles),
        "customer_managed_policies": sum(1 for p in account.policies.values() if not p.aws_managed),
        "buckets": len(account.buckets),
        "checks": len(result.checks),
    }


def summary_line(result: ScanResult) -> str:
    counts = result.counts()
    parts = [f"{counts[s]} {s.value}" for s in Severity if counts[s]]
    total = len(result.findings)
    return f"{total} finding{'s' if total != 1 else ''}" + (
        f" ({', '.join(parts)})" if parts else ""
    )


def plural(count: int, noun: str) -> str:
    return f"{count} {noun}{'' if count == 1 else 's'}"


def scope_text(result: ScanResult) -> str:
    s = scope(result)
    return ", ".join(
        [
            plural(s["users"], "user"),
            plural(s["groups"], "group"),
            plural(s["roles"], "role"),
            plural(s["customer_managed_policies"], "customer-managed policy").replace(
                "policys", "policies"
            ),
            plural(s["buckets"], "bucket"),
        ]
    )


def _scope_line(result: ScanResult) -> str:
    return f"scope: {scope_text(result)} | {plural(len(result.checks), 'check')}"


def _nothing_open(result: ScanResult) -> str:
    # "every check passed" would be untrue when a baseline hides findings.
    return "No open findings." if result.accepted else "No findings - every check passed."


# -- terminal ------------------------------------------------------------------------------
def _wrap(text: str, indent: int, width: int, hanging: int = 2) -> list[str]:
    return textwrap.wrap(
        text,
        width=width,
        initial_indent=" " * indent,
        subsequent_indent=" " * (indent + hanging),
        break_long_words=False,
        break_on_hyphens=False,
    )


def render_terminal(
    result: ScanResult, colour: bool = False, verbose: bool = False, width: int | None = None
) -> str:
    style = Style(colour)
    width = width or max(80, min(shutil.get_terminal_size((110, 24)).columns, 160))
    account = result.account
    lines = [
        style(f"iamwarden {__version__}", BOLD)
        + f"  account {account.account_id}  data as of {account.as_of:%Y-%m-%d}",
        style(_scope_line(result), DIM),
        "",
    ]
    for severity in Severity:
        group = [f for f in result.findings if f.severity is severity]
        if not group:
            continue
        lines.append(style(f"{severity.value.upper()} ({len(group)})", COLOURS[severity]))
        for finding in group:
            head = _wrap(f"{finding.check_id:<6}  {finding.message}", 2, width, hanging=8)
            first = head[0].replace(finding.check_id, style(finding.check_id, COLOURS[severity]), 1)
            lines.extend([first, *head[1:]])
            details = list(finding.details)
            if not verbose and len(details) > TERMINAL_DETAIL_LIMIT:
                hidden = len(details) - TERMINAL_DETAIL_LIMIT + 1
                details = [*details[: TERMINAL_DETAIL_LIMIT - 1], f"... {hidden} more (--verbose)"]
            for detail in details:
                lines.extend(style(line, DIM) for line in _wrap(detail, 10, width))
        lines.append("")
    if result.analysis.attack_paths:
        lines.append(style(f"ATTACK PATHS TO ADMIN ({len(result.analysis.attack_paths)})", BOLD))
        for index, path in enumerate(result.analysis.attack_paths, start=1):
            lines.extend(_wrap(f"{index}. {path.render()}", 2, width, hanging=3))
        lines.append("")
    for warning in account.warnings:
        lines.append(style(f"note: {warning}", DIM))
    if account.warnings:
        lines.append("")
    if result.findings:
        lines.append(style(summary_line(result), BOLD))
    else:
        lines.append(style(_nothing_open(result), BOLD))
    if result.accepted:
        lines.append(style(f"{len(result.accepted)} accepted in the baseline, not shown", DIM))
    return "\n".join(lines) + "\n"


# -- JSON ----------------------------------------------------------------------------------
def finding_dict(finding: Finding) -> dict[str, Any]:
    check = REGISTRY[finding.check_id]
    return {
        "id": finding.check_id,
        "fingerprint": finding.fingerprint,
        "title": finding.title,
        "severity": finding.severity.value,
        "category": finding.category,
        "resource": finding.resource,
        "label": finding.label,
        "message": finding.message,
        "details": list(finding.details),
        "source_file": finding.source_file,
        "remediation": check.remediation,
        "references": list(check.references),
        "cis": list(check.cis),
        "mitre_attack": list(check.mitre),
    }


def attack_path_dict(path: AttackPath) -> dict[str, Any]:
    return {
        "start": path.start.label,
        "start_arn": path.start.arn,
        "hops": [{"from": h.source, "via": h.via, "to": h.destination} for h in path.hops],
        "summary": path.render(),
    }


def to_json(result: ScanResult) -> str:
    account = result.account
    counts = result.counts()
    payload = {
        "tool": {"name": "iamwarden", "version": __version__},
        "account_id": account.account_id,
        "as_of": account.as_of.isoformat(),
        "export_dir": account.export_dir.as_posix(),
        "scope": scope(result),
        "summary": {**{s.value: counts[s] for s in Severity}, "total": len(result.findings)},
        "findings": [finding_dict(f) for f in result.findings],
        "accepted": [{**finding_dict(f), "reason": reason} for f, reason in result.accepted],
        "attack_paths": [attack_path_dict(p) for p in result.analysis.attack_paths],
        "warnings": list(account.warnings),
    }
    return json.dumps(payload, indent=2) + "\n"


# -- Markdown ------------------------------------------------------------------------------
def md(text: str) -> str:
    """Escape characters that Markdown would otherwise treat as emphasis or HTML."""
    return text.replace("*", "\\*").replace("<", "&lt;").replace(">", "&gt;")


def to_markdown(result: ScanResult) -> str:
    account = result.account
    counts = result.counts()
    s = scope(result)
    out = [
        f"# iamwarden report: account {account.account_id}",
        "",
        f"Generated by iamwarden {__version__} from `{account.export_dir.as_posix()}` "
        f"(data as of {account.as_of:%Y-%m-%d}).",
        "",
        "## Summary",
        "",
        "| Severity | Findings |",
        "| --- | ---: |",
        *(f"| {sev.value.capitalize()} | {counts[sev]} |" for sev in Severity),
        f"| **Total** | **{len(result.findings)}** |",
        "",
        f"Scope: {scope_text(result)}; {plural(s['checks'], 'check')} run.",
        "",
    ]
    out += ["## Attack paths to admin", ""]
    if result.analysis.attack_paths:
        out.append(
            "Shortest chain from each non-admin principal to administrator-equivalent access."
        )
        out.append("")
        for index, path in enumerate(result.analysis.attack_paths, start=1):
            chain = " ".join(
                [f"`{path.start.label}`"] + [f"→ *{h.via}* → `{h.destination}`" for h in path.hops]
            )
            out.append(f"{index}. {chain}")
    else:
        out.append("No principal can reach administrator access through the modelled methods.")
    out.append("")

    out += ["## Findings", ""]
    if not result.findings:
        out += [_nothing_open(result), ""]
    for severity in Severity:
        group = [f for f in result.findings if f.severity is severity]
        if not group:
            continue
        out += [f"### {severity.value.capitalize()} ({len(group)})", ""]
        for finding in group:
            out.append(f"- **{finding.check_id}** `{finding.label}`: {md(finding.message)}")
            out.extend(f"  - {md(d)}" for d in finding.details)
        out.append("")

    if result.accepted:
        out += [f"## Accepted findings ({len(result.accepted)})", ""]
        for finding, reason in result.accepted:
            out.append(
                f"- **{finding.check_id}** ({finding.severity.value}) `{finding.label}`: "
                f"{md(finding.message)}. Accepted: {md(' '.join(reason.split()))}"
            )
        out.append("")

    triggered = sorted({f.check_id for f in result.findings})
    if triggered:
        out += ["## Check reference", ""]
        for check_id in triggered:
            check = REGISTRY[check_id]
            out += [f"### {check.id}: {md(check.title)}", "", md(check.description), ""]
            out += [f"**Remediation:** {md(check.remediation)}", ""]
            mappings = list(check.cis) + [f"MITRE ATT&CK {t}" for t in check.mitre]
            if mappings:
                out += [f"**Mappings:** {'; '.join(mappings)}", ""]
            if check.references:
                out += ["**References:** " + ", ".join(f"<{r}>" for r in check.references), ""]

    if account.warnings:
        out += ["## Notes", ""]
        out.extend(f"- {md(w)}" for w in account.warnings)
        out.append("")
    return "\n".join(out).rstrip() + "\n"
