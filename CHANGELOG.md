# Changelog

All notable changes to this project are documented here. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project follows
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added

- Baseline file for accepted findings: `scan --write-baseline FILE --reason TEXT [--expires DATE]`
  records them and `scan --baseline FILE` leaves them out of the results and `--fail-on`. Entries
  lapse when they expire or the severity rises, and entries that match nothing are reported.
- JSON output has an `accepted` list (empty without a baseline).

### Fixed

- Fingerprints of age-based findings (CRD004, CRD005, CRD006) no longer change every day. The
  message, which includes the age in days, was part of the fingerprint, so anything tracking findings
  by fingerprint saw a new one on each export. Stored fingerprints for these checks change once.

## [0.1.0] - 2026-12-17

### Added

- Offline IAM policy evaluation engine: statement normalisation, case-insensitive action
  wildcards, `NotAction`/`NotResource`, explicit-deny precedence and conservative handling of
  conditions.
- Loader for `get-account-authorization-details`, the IAM credential report and per-bucket S3
  configuration, distinguishing "not configured" from "could not be read".
- All 21 Rhino Security Labs privilege-escalation methods with concrete targets, role-assumption
  analysis and a shortest-path search to administrator access.
- 23 checks across IAM policies (IAM001-IAM006), the credential report (CRD001-CRD006), role trust
  (TRU001-TRU003) and S3 (S3001-S3008), mapped to CIS AWS Foundations v1.5.0 and MITRE ATT&CK
  where accurate.
- Terminal, JSON, Markdown and SARIF 2.1.0 output; `--fail-on` for CI.
- `iamwarden scan`, `paths`, `checks` and `explain` commands.
- Read-only collection scripts for bash and PowerShell, plus a minimal IAM policy for them.
- Fictional vulnerable and hardened example accounts with generated reports.

[Unreleased]: https://github.com/elsyian/iamwarden/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/elsyian/iamwarden/releases/tag/v0.1.0
