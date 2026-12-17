# Security policy

## Reporting a vulnerability

Please report security problems **privately** using GitHub's
[private vulnerability reporting](https://github.com/elsyian/iamwarden/security/advisories/new)
(Security tab -> "Report a vulnerability"). Do not open a public issue.

Include the iamwarden version, what you found, and a minimal reproduction using fictional data.
**Never send real AWS exports, account IDs, ARNs or credential reports.** I aim to acknowledge
reports within a week and will credit reporters in the release notes unless you prefer otherwise.

## Supported versions

| Version | Supported |
| --- | --- |
| 0.1.x | Yes |

## Scope

In scope:

- Code execution, path traversal or resource exhaustion triggered by a crafted export directory.
- iamwarden reporting an account as safe when a documented check should have fired (a security-
  relevant false negative), or misleading output in SARIF/JSON/Markdown reports.
- The collection scripts doing anything other than the documented read-only AWS calls, or writing
  data outside the chosen output directory.

Out of scope:

- The limitations documented in the README (for example SCPs, permissions boundaries and condition
  keys are not modelled).
- Findings in the deliberately vulnerable example data in `examples/`.
- Vulnerabilities in AWS itself - report those to [AWS](https://aws.amazon.com/security/vulnerability-reporting/).

## Safe use

- Only collect from and audit AWS accounts **you own or are explicitly authorised to assess**.
- Collect with a dedicated read-only identity (`SecurityAudit` or `collect/minimal-policy.json`),
  preferably short-lived role credentials rather than access keys.
- Treat export directories and reports as sensitive: they describe exactly where an account is
  weak. Keep them out of public repositories (the default `.gitignore` excludes `exports/`) and
  delete them when you are done.
- iamwarden never contacts AWS or any other network service while analysing; only the collection
  scripts call the AWS CLI.
