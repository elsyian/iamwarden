# Example accounts

Both directories use the same layout that `collect/collect.sh` and `collect/collect.ps1` produce.
Everything in them is **fictional**: account IDs come from the ranges AWS uses in its own
documentation (111122223333, 444455556666, 777788889999), and the names, keys and buckets are invented.

| Directory | What it is | Result |
| --- | --- | --- |
| [`vulnerable-account/`](vulnerable-account) | A small "Acme" account with deliberate mistakes covering every check | 54 findings, 9 attack paths to admin ([Markdown](vulnerable-account.report.md), [JSON](vulnerable-account.report.json), [SARIF](vulnerable-account.report.sarif)) |
| [`hardened-account/`](hardened-account) | The same kind of workload set up carefully | 0 findings ([Markdown](hardened-account.report.md)) |

Regenerate the reports from the repository root:

```bash
iamwarden scan examples/vulnerable-account -f markdown -o examples/vulnerable-account.report.md
iamwarden scan examples/vulnerable-account -f json     -o examples/vulnerable-account.report.json
iamwarden scan examples/vulnerable-account -f sarif    -o examples/vulnerable-account.report.sarif
iamwarden scan examples/hardened-account   -f markdown -o examples/hardened-account.report.md
```

## What is planted in `vulnerable-account`

| Identity or resource | Mistake | Caught by |
| --- | --- | --- |
| root | No MFA, active access key | CRD002, CRD003 |
| `alice.admin` | Member of `Admins` (AdministratorAccess) as a long-lived IAM user | IAM001 |
| `bob.dev` | `iam:CreatePolicyVersion` on `policy/*`; `DevelopersPolicy` can be rolled back to a v1 that allowed `*`; console with no MFA | IAM005 (PE-01, PE-02), CRD001 |
| `carol.ci` | `iam:PassRole` on `*` plus Lambda create/invoke; 672-day-old key | IAM005 (PE-15, PE-17), IAM003, CRD004 |
| `dave.contractor` | `NotAction: iam:*` policy (so it can still update Lambda code and assume roles); key never used | IAM002, IAM005 (PE-17), CRD005 |
| `erin.analyst` | `iam:AttachUserPolicy` on `user/${aws:username}` - i.e. on herself | IAM005 (PE-07) |
| `frank.legacy` | Last active in 2025, two active keys, no MFA | CRD001, CRD004, CRD005, CRD006 |
| `grace.ops` | May assume `ops-*` roles; `ops-deploy` can `PutRolePolicy` on itself | IAM006 (two-step chain) |
| `heidi.support` | `iam:AddUserToGroup` on `group/*` (via the `Support` group) | IAM005 (PE-13) |
| `ivan.helpdesk` | `iam:CreateAccessKey` on `user/*`, including `alice.admin` | IAM005 (PE-04) |
| `judy.release` | `iam:PassRole` on `role/cfn-*` + `cloudformation:CreateStack`; `cfn-provisioner` has admin | IAM005 (PE-20) |
| `debug-access` role | Trust policy `Principal: {"AWS": "*"}` | TRU001 |
| `vendor-monitoring` role | Trusts account 444455556666 with no `sts:ExternalId` | TRU002 |
| `github-actions-deploy` role | GitHub OIDC trust with an `aud` condition but no `sub` condition | TRU003 |
| `acme-public` | Public-read bucket policy, no Block Public Access, versioning never enabled, no logging | S3001, S3003, S3006, S3007, S3008 |
| `acme-exports` | ACL grants READ to AllUsers and WRITE to AuthenticatedUsers; BPA partly off; no default encryption | S3002, S3003, S3005, S3006, S3007, S3008 |
| `acme-uploads` | `Principal: *` may `PutObject`, conditioned only on TLS | S3001, S3003, S3008 |
| `acme-backups` | `Principal: *` but limited to a VPC endpoint, TLS enforced, BPA on - **no findings** (a negative control) | - |
| account | No account-level Block Public Access | S3004 |

The `AWSServiceRoleForSupport` service-linked role is included to show that roles under
`/aws-service-role/` are skipped: customers cannot change them.
