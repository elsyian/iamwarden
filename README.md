# iamwarden

**Find the IAM privilege-escalation paths, risky role trust and public S3 buckets in an AWS account, offline, from read-only AWS CLI exports.**

[![CI](https://github.com/elsyian/iamwarden/actions/workflows/ci.yml/badge.svg)](https://github.com/elsyian/iamwarden/actions/workflows/ci.yml)
![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)
[![Ruff](https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/astral-sh/ruff/main/assets/badge/v2.json)](https://github.com/astral-sh/ruff)
![type checked: mypy](https://img.shields.io/badge/type%20checked-mypy-blue)
![coverage ≥ 95%](https://img.shields.io/badge/coverage-%E2%89%A5%2095%25-brightgreen)

![iamwarden scan output on the example vulnerable account](docs/img/scan.svg)

## Why I built this

Most IAM problems I care about don't show up when you read one policy at a time. A user with
`iam:PassRole` looks harmless. So does a user with `lambda:CreateFunction`. Together, with a Lambda
execution role that has `AdministratorAccess`, they add up to "this user is an admin". I wanted a
tool that reads an account the way an attacker would: work out every principal's *effective*
permissions, follow role trust relationships, and say which identities can become admin and how.

I also wanted it to be boring to run. No agent, no SaaS, no credentials handed to a third party,
and nothing that needs network access during analysis. You collect a handful of JSON files with
read-only AWS CLI calls, then analyse them anywhere: on a laptop, in CI, or in an air-gapped
review environment. The policy evaluation is a small, readable model with its gaps written down
(see [Limitations](#limitations)), so you can check its reasoning rather than trust a black box.

## Features

- **Policy evaluation engine**: normalises `Statement`/`Action`/`NotAction`/`Resource`/`NotResource`,
  case-insensitive action wildcards, explicit-deny precedence, and per-principal effective
  permissions (user = inline + attached + every group's policies; role = inline + attached).
  Statements with a `Condition` are reported as *conditional* rather than guessed.
- **Privilege-escalation paths**: all 21 methods from
  [Rhino Security Labs' research](https://rhinosecuritylabs.com/aws/aws-privilege-escalation-methods-mitigation/),
  with concrete targets resolved from resource ARNs and trust policies (for example *which* admin
  role `iam:PassRole` can hand to Lambda).
- **Attack-path summary**: a breadth-first search over role assumption and escalation edges, so
  two-step chains such as `user -> sts:AssumeRole -> role that can rewrite itself -> admin` are
  reported.
- **23 checks** across IAM policies, the credential report, role trust policies and S3, each with
  severity, description, remediation, references, and CIS AWS Foundations Benchmark and MITRE
  ATT&CK mappings where they genuinely fit.
- **Four output formats**: coloured terminal, JSON, Markdown, and **SARIF 2.1.0** with
  line-accurate locations for GitHub code scanning.
- **CI-friendly**: `--fail-on high` exits 1, standard library only at runtime, Python 3.10+.

## Install

iamwarden has no runtime dependencies. Install it from GitHub:

```bash
python -m pip install "git+https://github.com/elsyian/iamwarden.git"
```

The package is **not on PyPI yet** (the name `iamwarden` is currently free); once the first
release is published, `pip install iamwarden` will work too. You can also run it from a clone with
`python -m iamwarden ...`.

## Collecting data

The collectors only run read-only AWS CLI calls (plus `iam:GenerateCredentialReport`, which asks
IAM to build the report and changes no configuration). Run them with credentials for an
identity that has the AWS managed **`SecurityAudit`** policy, or the narrower
[`collect/minimal-policy.json`](collect/minimal-policy.json):

```bash
# Linux / macOS (bash + AWS CLI v2)
collect/collect.sh acme-export --profile audit
```

```powershell
# Windows PowerShell 5.1 or PowerShell 7
.\collect\collect.ps1 -OutputDir acme-export -AwsProfile audit
```

The export directory looks like this (the examples in [`examples/`](examples) use the same layout):

```text
acme-export/
  metadata.json                              account id, collection time
  iam/account-authorization-details.json     aws iam get-account-authorization-details
  iam/credential-report.csv                  aws iam get-credential-report (base64-decoded)
  s3/account-public-access-block.json        aws s3control get-public-access-block
  s3/buckets/<bucket>/policy.json            get-bucket-policy
  s3/buckets/<bucket>/acl.json               get-bucket-acl
  s3/buckets/<bucket>/public-access-block.json, encryption.json, versioning.json, logging.json
```

When a call fails the collectors write `{"Error": {"Code": "..."}}`. "Not found" codes such as
`NoSuchBucketPolicy` mean *not configured*; anything else (such as `AccessDenied`) means
*unknown*, and the related checks are skipped with a note rather than reporting a false positive.

> The export describes your account's security posture in detail. Treat it as sensitive, and only
> collect from accounts you are authorised to audit.

## Quick start

```bash
iamwarden scan examples/vulnerable-account                      # coloured terminal report
iamwarden scan examples/vulnerable-account -f markdown -o report.md
iamwarden scan examples/vulnerable-account -f sarif -o iamwarden.sarif
iamwarden scan acme-export --fail-on high                       # exit 1 on high or critical
iamwarden paths examples/vulnerable-account grace.ops           # one principal's escalation paths
iamwarden checks                                                # list checks
iamwarden explain IAM005                                        # or a method: iamwarden explain PE-15
```

`iamwarden paths` explains how one principal gets to admin:

```text
$ iamwarden paths examples/vulnerable-account grace.ops
user/grace.ops  (arn:aws:iam::111122223333:user/grace.ops)
  can assume: role/ops-deploy
  escalation paths: none found
  shortest path to admin: user/grace.ops --[sts:AssumeRole]--> role/ops-deploy --[PE-12 PutRolePolicy]--> admin-equivalent
```

![iamwarden paths output for carol.ci](docs/img/paths.svg)

The fictional [vulnerable example account](examples) produces 54 findings (17 critical, 6 high, 17
medium, 14 low) and 9 attack paths; see the generated
[Markdown report](examples/vulnerable-account.report.md), [JSON](examples/vulnerable-account.report.json)
and [SARIF](examples/vulnerable-account.report.sarif). The
[hardened example](examples/hardened-account.report.md) scans clean:

![iamwarden scan output on the hardened example account](docs/img/hardened.svg)

### Accepting known findings

A baseline file records findings you have looked at and decided to live with, so `--fail-on` only
fails on the rest. Every entry needs a reason, and can have an end date:

```bash
iamwarden scan acme-export --checks CRD004 --write-baseline baseline.json \
    --reason "key rotation tracked in SEC-101" --expires 2027-03-31
iamwarden scan acme-export --baseline baseline.json --fail-on high
```

`--write-baseline` accepts *every* finding in that scan, so narrow it with `--checks`, or edit the
file by hand afterwards. Running it again adds new findings and keeps the earlier reasons.

An accepted finding comes back if its end date has passed or its severity has gone up. Entries that
no longer match anything are reported, so they can't hide the same problem later. Accepted findings
are counted in the terminal report and listed with their reasons in Markdown and JSON. They are left
out of SARIF, so code scanning closes the alert. Attack paths are always shown in full.

### In CI and GitHub code scanning

```yaml
- run: iamwarden scan exports/prod --format sarif --output iamwarden.sarif --fail-on high
- uses: github/codeql-action/upload-sarif@v4
  if: always()
  with:
    sarif_file: iamwarden.sarif
    category: iamwarden
```

Each SARIF result points at the line in the export file that holds the evidence (for example the
`"UserName": "bob.dev"` line), carries a `security-severity` so GitHub ranks it correctly, and has
a stable fingerprint so alerts are tracked across runs. This repository's
[self-scan workflow](.github/workflows/self-scan.yml) uploads the vulnerable example's results to
show what that looks like.

## Checks

| ID | Severity | Title | Mappings |
| --- | --- | --- | --- |
| IAM001 | high (users) / medium (roles) | Administrator-equivalent principal | CIS 1.16, T1078.004 |
| IAM002 | medium / high | Allow statement uses `NotAction` | T1078.004 |
| IAM003 | medium | Sensitive action allowed on `Resource: "*"` | T1548.005 |
| IAM004 | low | Inline policies in use | CIS 1.15 |
| IAM005 | critical / high | Privilege escalation path (PE-01 to PE-21) | T1098, T1098.001, T1098.003, T1548.005 |
| IAM006 | critical | Indirect path to admin through role assumption | T1548.005, T1078.004 |
| CRD001 | high | Console password without MFA | CIS 1.10, T1078.004 |
| CRD002 | critical | Root account without MFA | CIS 1.5, T1078.004 |
| CRD003 | critical | Root account has active access keys | CIS 1.4, T1078.004 |
| CRD004 | medium | Access key older than 90 days | CIS 1.14, T1078.004 |
| CRD005 | low / medium | Active access key unused (never, or for 90+ days) | CIS 1.12, T1078.004 |
| CRD006 | medium | Inactive user still has active access keys | T1078.004 |
| TRU001 | critical / high | Role can be assumed by any AWS principal | T1078.004, T1199 |
| TRU002 | medium | Cross-account trust without `sts:ExternalId` | T1199 |
| TRU003 | critical / high / medium | Over-broad OIDC/SAML trust, e.g. GitHub Actions without a `sub` condition | T1078.004, T1199 |
| S3001 | critical / high | Bucket policy grants public access | Block Public Access controls, T1530 |
| S3002 | critical / high | Bucket ACL grants access to AllUsers/AuthenticatedUsers | Block Public Access controls, T1530 |
| S3003 | medium | Bucket Block Public Access missing or partly disabled | Block Public Access controls, T1530 |
| S3004 | medium | Account-level Block Public Access missing or partly disabled | Block Public Access controls, T1530 |
| S3005 | low | No default bucket encryption | encryption-at-rest control area |
| S3006 | low | Versioning not enabled | T1485, T1486 |
| S3007 | low | Server access logging disabled | logging control area |
| S3008 | medium | Bucket policy does not deny `aws:SecureTransport=false` | "deny HTTP requests" control |

CIS numbers refer to **CIS AWS Foundations Benchmark v1.5.0** and are only given where the control
number is certain; S3 controls were renumbered between benchmark versions, so those are named by
control area instead. Public-access findings are downgraded to *low* when Block Public Access is
currently neutralising them. Full descriptions, remediation and references are in
[docs/checks.md](docs/checks.md) (generated with `iamwarden checks --format markdown`).

## How the policy engine works

```mermaid
flowchart LR
    A[collect.sh / collect.ps1<br/>read-only AWS CLI] --> B[(export directory)]
    B --> C[Loader<br/>users, groups, roles,<br/>managed + inline policies,<br/>credential report, S3]
    C --> D[Policy engine<br/>normalise statements,<br/>wildcards, explicit deny,<br/>conditions = conditional]
    D --> E[Effective permissions<br/>per user and role]
    E --> F[Escalation analysis<br/>21 methods + targets]
    E --> G[Role assumption edges<br/>trust policy + sts:AssumeRole]
    F --> H[Attack-path search<br/>shortest chain to admin]
    G --> H
    E --> I[Checks<br/>IAM, credentials,<br/>trust, S3]
    F --> I
    H --> I
    I --> J{{terminal / JSON /<br/>Markdown / SARIF}}
```

1. **Normalise.** Every policy (default version of each managed policy, plus inline policies) is
   turned into statements with tuple fields, so a string and a one-item list behave identically.
   URL-encoded policy documents are decoded.
2. **Effective permissions.** For a user: its inline and attached policies plus those of every group
   it belongs to. For a role: its inline and attached policies. Each statement remembers where it
   came from (`DevelopersPolicy via group Developers`) so findings can cite evidence.
3. **Evaluate.** `evaluate(statements, action, resource)` applies IAM's core rules: action patterns
   match case-insensitively with `*`/`?`; resource ARNs match case-sensitively; `NotAction` and
   `NotResource` invert the match; any matching unconditional `Deny` wins. If an `Allow` (or a
   competing `Deny`) depends on a `Condition`, the answer is **conditional**, never silently yes
   or no. A query for "any resource" counts an `Allow` on a specific ARN, but only lets a `Deny`
   win if it covers `Resource: "*"`.
4. **Escalate.** For each non-admin principal and each method, all required actions must be
   permitted; then iamwarden resolves *targets*: policies it could rewrite, users whose keys or
   passwords it could create, groups it could join, roles it could pass to a service (the role must
   trust that service, and `iam:PassRole` must allow that role's ARN), or roles it can assume.
   Impact is **admin** when the result is full control, otherwise **lateral**.
5. **Chain.** Role assumption edges (trust policy allows the principal, and the principal's own
   policy allows `sts:AssumeRole` on the role) and takeover edges feed a breadth-first search for
   the shortest route to an admin-equivalent identity.

## Write-up

[Privilege escalation in AWS IAM: reading policies like an attacker](docs/WRITEUP.md) walks
through the escalation families, why they are easy to miss in review, and how the engine decides
whether a path is real.

## Limitations

iamwarden is a static, offline model. It is deliberately conservative where it cannot know the
answer, and it does **not** model:

- **Service control policies, resource control policies, permissions boundaries and session
  policies.** A boundary on a principal is noted in its findings, but not applied, so findings may
  overstate access.
- **Resource-based policies other than role trust and S3 bucket policies** (KMS key policies,
  Lambda function policies, SQS/SNS policies and so on).
- **Condition key semantics.** Any `Condition` makes a result *conditional*; iamwarden does not
  check whether `aws:SourceIp` or `aws:MultiFactorAuthPresent` would actually be satisfied.
- **Changes inside an accepted finding.** A baseline entry matches on check, resource and message.
  If an accepted escalation method gains a new target role, the finding stays accepted because only
  its detail lines changed.
- **Live inventory.** Lambda functions, Glue endpoints and EC2 instance profiles are not exported,
  so PE-17 and PE-19 assume a function or endpoint *could* exist for any role that trusts the
  service.
- **Policy variables** such as `${aws:username}` are treated as wildcards, which can over-report
  (for example `iam:CreateAccessKey` on `user/${aws:username}` is reported as affecting other
  users).
- **Same-account trust naming an exact principal ARN** is treated as assumable without an
  identity-policy `Allow`, erring towards reporting the path.
- **Organisation-wide and multi-account analysis**: one export is one account.

It complements, rather than replaces, AWS IAM Access Analyzer, CloudTrail-based least-privilege
work and a human review.

## Roadmap

- Apply permissions boundaries and SCPs from an AWS Organizations export.
- KMS key policies and Lambda resource policies.
- More escalation methods (SageMaker notebooks, SSM `SendCommand`, CodeBuild, ECS task roles).
- Optional Lambda/Glue inventory in the collectors to make PE-17/PE-19 exact.

## Contributing

Issues and pull requests are welcome. Please **never** include real account data: reproduce
problems with a minimal fictional policy (the test helpers in `tests/helpers.py` build export
directories from Python dictionaries). Before opening a PR:

```bash
python -m pip install -e . ruff mypy coverage
ruff check . && ruff format --check . && mypy
coverage run -m unittest discover -s tests -t . && coverage report
```

New checks are a small class in `iamwarden/checks/` registered with `@register`; each needs a
positive and a negative test.

## Security

See [SECURITY.md](SECURITY.md) for how to report a vulnerability privately, and the safe-use rules
(only audit accounts you are authorised to).

## Releasing

Releases are cut by pushing a tag that matches the version in `iamwarden/__init__.py` and
`pyproject.toml`, e.g. `git tag v0.1.0 && git push origin v0.1.0`. The
[release workflow](.github/workflows/release.yml) builds and checks the sdist and wheel, creates a
GitHub Release with them attached, and publishes to PyPI with trusted publishing. Before the first
release the repository owner must configure a **trusted publisher** for `iamwarden` on pypi.org
(repository `elsyian/iamwarden`, workflow `release.yml`, environment `pypi`) and create the `pypi`
environment in the repository settings; until then the PyPI job will fail and nothing is
published there.

## Licence

[MIT](LICENSE) © 2026 Benjamin Norris
