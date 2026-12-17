# iamwarden checks

Generated with `iamwarden checks --format markdown`.

| ID | Severity | Category | Title |
| --- | --- | --- | --- |
| [CRD001](#crd001) | high | credentials | Console password without MFA |
| [CRD002](#crd002) | critical | credentials | Root account without MFA |
| [CRD003](#crd003) | critical | credentials | Root account has active access keys |
| [CRD004](#crd004) | medium | credentials | Access key older than 90 days |
| [CRD005](#crd005) | low | credentials | Active access key unused |
| [CRD006](#crd006) | medium | credentials | Inactive user still has active access keys |
| [IAM001](#iam001) | high | iam | Administrator-equivalent principal |
| [IAM002](#iam002) | medium | iam | Allow statement uses NotAction |
| [IAM003](#iam003) | medium | iam | Sensitive action allowed on Resource '\*' |
| [IAM004](#iam004) | low | iam | Inline policies in use |
| [IAM005](#iam005) | critical | iam | Privilege escalation path |
| [IAM006](#iam006) | critical | iam | Indirect path to admin through role assumption |
| [S3001](#s3001) | high | s3 | Bucket policy grants public access |
| [S3002](#s3002) | high | s3 | Bucket ACL grants access to everyone |
| [S3003](#s3003) | medium | s3 | Bucket Block Public Access missing or partly disabled |
| [S3004](#s3004) | medium | s3 | Account-level Block Public Access missing or partly disabled |
| [S3005](#s3005) | low | s3 | No default bucket encryption |
| [S3006](#s3006) | low | s3 | Bucket versioning not enabled |
| [S3007](#s3007) | low | s3 | Server access logging disabled |
| [S3008](#s3008) | medium | s3 | Bucket policy does not enforce TLS |
| [TRU001](#tru001) | critical | trust | Role can be assumed by any AWS principal |
| [TRU002](#tru002) | medium | trust | Cross-account trust without sts:ExternalId |
| [TRU003](#tru003) | critical | trust | Over-broad federated (OIDC/SAML) trust |

## CRD001

**Console password without MFA** (high)

The user can sign in to the AWS console with a password alone. Phished or reused passwords are one of the most common ways cloud accounts are taken over.

**Remediation:** Enforce MFA for every console user (ideally phishing-resistant FIDO2 keys), or move human access to IAM Identity Center and remove IAM user passwords entirely.

**CIS:** CIS AWS Foundations v1.5.0 1.10 (MFA for all IAM users with a console password)

**MITRE ATT&CK:** [T1078.004](https://attack.mitre.org/techniques/T1078/004/)

**References:**

- <https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_mfa.html>

## CRD002

**Root account without MFA** (critical)

The root user has unrestricted access that no IAM policy can limit. Without MFA, the account's security rests on one password and the root email inbox.

**Remediation:** Enable MFA on the root user (a hardware or passkey FIDO2 authenticator is best), store it securely, and stop using root for everyday tasks.

**CIS:** CIS AWS Foundations v1.5.0 1.5 (MFA enabled for the root user)

**MITRE ATT&CK:** [T1078.004](https://attack.mitre.org/techniques/T1078/004/)

**References:**

- <https://docs.aws.amazon.com/IAM/latest/UserGuide/id_root-user.html>
- <https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_mfa.html>

## CRD003

**Root account has active access keys** (critical)

Access keys for the root user give programmatic, unrestricted, MFA-free access to the whole account. There is almost never a legitimate reason for them to exist.

**Remediation:** Delete the root access keys and use IAM roles for automation instead.

**CIS:** CIS AWS Foundations v1.5.0 1.4 (no root user access key exists)

**MITRE ATT&CK:** [T1078.004](https://attack.mitre.org/techniques/T1078/004/)

**References:**

- <https://docs.aws.amazon.com/IAM/latest/UserGuide/id_root-user.html>

## CRD004

**Access key older than 90 days** (medium)

Long-lived access keys accumulate in CI systems, laptops and old repositories. The older a key is, the more places it has probably been copied to.

**Remediation:** Rotate the key (create a new one, deploy it, deactivate then delete the old one), and prefer short-lived credentials from IAM roles, OIDC federation or IAM Identity Center.

**CIS:** CIS AWS Foundations v1.5.0 1.14 (access keys rotated every 90 days or less)

**MITRE ATT&CK:** [T1078.004](https://attack.mitre.org/techniques/T1078/004/)

**References:**

- <https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_access-keys.html>

## CRD005

**Active access key unused** (low)

An active access key has never been used, or not for more than 90 days. Unused credentials are pure risk: nothing breaks if they are removed, but they still work for whoever finds them.

**Remediation:** Deactivate the key, wait to confirm nothing breaks, then delete it.

**CIS:** CIS AWS Foundations v1.5.0 1.12 (credentials unused for 45 days or more disabled; iamwarden uses 90 days)

**MITRE ATT&CK:** [T1078.004](https://attack.mitre.org/techniques/T1078/004/)

**References:**

- <https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_access-keys.html>
- <https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_getting-report.html>

## CRD006

**Inactive user still has active access keys** (medium)

The user has not signed in or used any access key for over 90 days (or ever), yet still holds active keys - typically a leaver, a retired integration or a forgotten test account.

**Remediation:** Confirm with the owner, then deactivate the keys and delete or disable the user. Review inactive identities on a schedule.

**MITRE ATT&CK:** [T1078.004](https://attack.mitre.org/techniques/T1078/004/)

**References:**

- <https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_getting-report.html>
- <https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_access-keys.html>

## IAM001

**Administrator-equivalent principal** (high)

The principal is allowed every action on every resource (Allow \* on \*) with no condition, so compromising its credentials means compromising the whole account. Long-lived users with admin rights are the most common route from a leaked key to a full breach.

**Remediation:** Grant least-privilege policies for day-to-day work. Keep admin access on a small number of roles that require MFA (or SSO) to assume, and remove AdministratorAccess from IAM users. IAM Access Analyzer policy generation can build a scoped policy from CloudTrail.

**CIS:** CIS AWS Foundations v1.5.0 1.16 (no full '*:*' administrative policies attached)

**MITRE ATT&CK:** [T1078.004](https://attack.mitre.org/techniques/T1078/004/)

**References:**

- <https://docs.aws.amazon.com/IAM/latest/UserGuide/best-practices.html>

## IAM002

**Allow statement uses NotAction** (medium)

An Allow with NotAction grants every action except the ones listed - including every action in services AWS launches in future. It is almost always broader than intended.

**Remediation:** Replace NotAction with an explicit Action list. If the intent is 'everything except IAM', pair an explicit Allow with an explicit Deny instead.

**MITRE ATT&CK:** [T1078.004](https://attack.mitre.org/techniques/T1078/004/)

**References:**

- <https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_notaction.html>

## IAM003

**Sensitive action allowed on Resource '\*'** (medium)

Actions such as iam:PassRole, sts:AssumeRole, kms:Decrypt or secretsmanager:GetSecretValue are granted on every resource. Scoping these to specific ARNs is the difference between 'can pass the app role' and 'can pass the admin role'.

**Remediation:** Replace Resource '\*' with the specific role, key, secret or bucket ARNs required, or add conditions such as iam:PassedToService or aws:ResourceTag.

**MITRE ATT&CK:** [T1548.005](https://attack.mitre.org/techniques/T1548/005/)

**References:**

- <https://docs.aws.amazon.com/IAM/latest/UserGuide/best-practices.html>
- <https://rhinosecuritylabs.com/aws/aws-privilege-escalation-methods-mitigation/>

## IAM004

**Inline policies in use** (low)

Inline policies are embedded in a single user, group or role. They are not reusable, are easy to miss in reviews, and attaching permissions directly to users bypasses group-based access management.

**Remediation:** Move the permissions into customer-managed policies and attach them to groups (for users) or roles, so they are versioned and visible in one place.

**CIS:** CIS AWS Foundations v1.5.0 1.15 (users receive permissions only through groups)

**References:**

- <https://docs.aws.amazon.com/IAM/latest/UserGuide/best-practices.html>

## IAM005

**Privilege escalation path** (critical)

The principal holds a combination of permissions that lets it grant itself more access or act as a more privileged identity - for example creating a new version of a policy attached to itself, or passing an admin role to a Lambda function it can invoke. Critical when the end result is administrator access, high for lateral movement.

**Remediation:** Remove the permission, or scope its Resource to ARNs that cannot lead to more access (e.g. iam:PassRole only on the specific application roles). Use permissions boundaries for anyone who must manage IAM. Run `iamwarden paths EXPORT_DIR PRINCIPAL` for detail.

**MITRE ATT&CK:** [T1098](https://attack.mitre.org/techniques/T1098/), [T1098.001](https://attack.mitre.org/techniques/T1098/001/), [T1098.003](https://attack.mitre.org/techniques/T1098/003/), [T1548.005](https://attack.mitre.org/techniques/T1548/005/)

**References:**

- <https://rhinosecuritylabs.com/aws/aws-privilege-escalation-methods-mitigation/>
- <https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic.html>

## IAM006

**Indirect path to admin through role assumption** (critical)

The principal has no direct escalation method of its own, but it can assume a role (or take over another identity) that can. Each hop looks harmless in isolation, which is exactly why chained paths survive reviews.

**Remediation:** Break the chain at its weakest link: restrict who can assume the intermediate role (trust policy and identity-side sts:AssumeRole), or remove the escalation permission from the role itself.

**MITRE ATT&CK:** [T1548.005](https://attack.mitre.org/techniques/T1548/005/), [T1078.004](https://attack.mitre.org/techniques/T1078/004/)

**References:**

- <https://rhinosecuritylabs.com/aws/aws-privilege-escalation-methods-mitigation/>
- <https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic.html>

## S3001

**Bucket policy grants public access** (high)

A bucket policy statement allows Principal '\*' without a condition that limits who can use it (source VPC/IP, organisation, account). Anyone on the internet can perform the allowed actions - critical when those include writes or policy changes.

**Remediation:** Remove the public statement or restrict it with aws:SourceVpce, aws:PrincipalOrgID or similar. Serve public content through CloudFront with origin access control instead, and enable Block Public Access (RestrictPublicBuckets) on the account.

**CIS:** CIS AWS Foundations - S3 'Block Public Access' controls

**MITRE ATT&CK:** [T1530](https://attack.mitre.org/techniques/T1530/)

**References:**

- <https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-control-block-public-access.html>
- <https://docs.aws.amazon.com/AmazonS3/latest/userguide/security-best-practices.html>

## S3002

**Bucket ACL grants access to everyone** (high)

The bucket ACL grants permissions to the AllUsers or AuthenticatedUsers group. AuthenticatedUsers means any AWS account anywhere, not just yours.

**Remediation:** Remove the grant and set Object Ownership to 'Bucket owner enforced' so ACLs are disabled entirely; use bucket policies for access control.

**CIS:** CIS AWS Foundations - S3 'Block Public Access' controls

**MITRE ATT&CK:** [T1530](https://attack.mitre.org/techniques/T1530/)

**References:**

- <https://docs.aws.amazon.com/AmazonS3/latest/userguide/about-object-ownership.html>
- <https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-control-block-public-access.html>

## S3003

**Bucket Block Public Access missing or partly disabled** (medium)

S3 Block Public Access is the safety net that stops a mistaken policy or ACL from exposing data. Here it is not configured on the bucket (or some settings are off) and the account-level block does not cover the gap.

**Remediation:** Turn on all four Block Public Access settings at the account level, and on the bucket unless it deliberately serves public content.

**CIS:** CIS AWS Foundations - S3 'Block Public Access' controls

**MITRE ATT&CK:** [T1530](https://attack.mitre.org/techniques/T1530/)

**References:**

- <https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-control-block-public-access.html>

## S3004

**Account-level Block Public Access missing or partly disabled** (medium)

Account-level Block Public Access applies to every bucket, including ones created tomorrow by someone in a hurry. Without it, each bucket relies on its own settings.

**Remediation:** Enable all four settings with `aws s3control put-public-access-block` (or in the S3 console under 'Block Public Access settings for this account').

**CIS:** CIS AWS Foundations - S3 'Block Public Access' controls

**MITRE ATT&CK:** [T1530](https://attack.mitre.org/techniques/T1530/)

**References:**

- <https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-control-block-public-access.html>

## S3005

**No default bucket encryption** (low)

GetBucketEncryption reported no default encryption configuration. Since January 2023 S3 encrypts new objects with SSE-S3 by default, so this mostly appears in older exports or where the configuration was removed; objects written before that may be unencrypted.

**Remediation:** Set default encryption explicitly (SSE-KMS with a customer-managed key where you need key-level access control and CloudTrail visibility of decrypts).

**CIS:** CIS AWS Foundations - S3 encryption-at-rest control area

**References:**

- <https://docs.aws.amazon.com/AmazonS3/latest/userguide/default-bucket-encryption.html>

## S3006

**Bucket versioning not enabled** (low)

Without versioning, an overwritten or deleted object is gone. Versioning (ideally with Object Lock or MFA Delete for critical data) is the main defence against accidental deletion and ransomware-style overwrite of bucket contents.

**Remediation:** Enable versioning and add a lifecycle rule to expire non-current versions so storage costs stay bounded.

**MITRE ATT&CK:** [T1485](https://attack.mitre.org/techniques/T1485/), [T1486](https://attack.mitre.org/techniques/T1486/)

**References:**

- <https://docs.aws.amazon.com/AmazonS3/latest/userguide/Versioning.html>

## S3007

**Server access logging disabled** (low)

Server access logs record every request to the bucket. Without them (or CloudTrail S3 data events) there is no way to tell what was read after a suspected exposure.

**Remediation:** Enable server access logging to a dedicated log bucket, or enable CloudTrail data events for the bucket.

**CIS:** CIS AWS Foundations - logging control area (S3 access logging)

**References:**

- <https://docs.aws.amazon.com/AmazonS3/latest/userguide/ServerLogs.html>

## S3008

**Bucket policy does not enforce TLS** (medium)

The bucket policy has no Deny for requests where aws:SecureTransport is false, so clients can read and write over plain HTTP.

**Remediation:** Add a statement: Effect Deny, Principal "\*", Action "s3:\*", Resource the bucket and bucket/\*, Condition {"Bool": {"aws:SecureTransport": "false"}}.

**CIS:** CIS AWS Foundations - S3 'deny HTTP requests' control

**References:**

- <https://docs.aws.amazon.com/AmazonS3/latest/userguide/security-best-practices.html>

## TRU001

**Role can be assumed by any AWS principal** (critical)

The role's trust policy allows Principal '\*' (any AWS account in the world) without a condition that pins it to your organisation or account. Anyone with an AWS account can call sts:AssumeRole on it.

**Remediation:** Name the specific account or role ARNs that need access, or add a condition such as aws:PrincipalOrgID / aws:PrincipalAccount. Never rely on the role name being secret.

**MITRE ATT&CK:** [T1078.004](https://attack.mitre.org/techniques/T1078/004/), [T1199](https://attack.mitre.org/techniques/T1199/)

**References:**

- <https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_terms-and-concepts.html>

## TRU002

**Cross-account trust without sts:ExternalId** (medium)

The role trusts another AWS account without an sts:ExternalId (or organisation) condition. For third-party integrations this exposes you to the 'confused deputy' problem: another customer of the same vendor could trick it into accessing your role. Trusting an account root also delegates the decision to every admin in that account.

**Remediation:** For vendors, require the unique sts:ExternalId they issue you. For your own accounts, trust specific role ARNs and/or add aws:PrincipalOrgID.

**MITRE ATT&CK:** [T1199](https://attack.mitre.org/techniques/T1199/)

**References:**

- <https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_create_for-user_externalid.html>

## TRU003

**Over-broad federated (OIDC/SAML) trust** (critical)

The role trusts a web identity or SAML provider without pinning which identities may assume it. The classic case is GitHub Actions OIDC without a token.actions.githubusercontent.com:sub condition: any workflow in any repository on GitHub can then obtain credentials for the role.

**Remediation:** For GitHub, add StringEquals/StringLike on token.actions.githubusercontent.com:sub naming your repository and branch or environment (for example 'repo:my-org/my-repo:ref:refs/heads/main') and on ...:aud = 'sts.amazonaws.com'. For other providers, condition on the provider's audience and subject claims.

**MITRE ATT&CK:** [T1078.004](https://attack.mitre.org/techniques/T1078/004/), [T1199](https://attack.mitre.org/techniques/T1199/)

**References:**

- <https://docs.github.com/en/actions/deployment/security-hardening-your-deployments/configuring-openid-connect-in-amazon-web-services>
- <https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_providers_create_oidc.html>

## Escalation methods

| ID | Method | Requires |
| --- | --- | --- |
| PE-01 | CreatePolicyVersion | `iam:CreatePolicyVersion` |
| PE-02 | SetDefaultPolicyVersion | `iam:SetDefaultPolicyVersion` |
| PE-03 | PassRole to EC2 | `iam:PassRole + ec2:RunInstances` |
| PE-04 | CreateAccessKey | `iam:CreateAccessKey` |
| PE-05 | CreateLoginProfile | `iam:CreateLoginProfile` |
| PE-06 | UpdateLoginProfile | `iam:UpdateLoginProfile` |
| PE-07 | AttachUserPolicy | `iam:AttachUserPolicy` |
| PE-08 | AttachGroupPolicy | `iam:AttachGroupPolicy` |
| PE-09 | AttachRolePolicy | `iam:AttachRolePolicy` |
| PE-10 | PutUserPolicy | `iam:PutUserPolicy` |
| PE-11 | PutGroupPolicy | `iam:PutGroupPolicy` |
| PE-12 | PutRolePolicy | `iam:PutRolePolicy` |
| PE-13 | AddUserToGroup | `iam:AddUserToGroup` |
| PE-14 | UpdateAssumeRolePolicy | `iam:UpdateAssumeRolePolicy + sts:AssumeRole` |
| PE-15 | PassRole to Lambda (invoke) | `iam:PassRole + lambda:CreateFunction + lambda:InvokeFunction` |
| PE-16 | PassRole to Lambda (event source) | `iam:PassRole + lambda:CreateFunction + lambda:CreateEventSourceMapping` |
| PE-17 | UpdateFunctionCode | `lambda:UpdateFunctionCode` |
| PE-18 | PassRole to Glue dev endpoint | `iam:PassRole + glue:CreateDevEndpoint` |
| PE-19 | UpdateDevEndpoint | `glue:UpdateDevEndpoint` |
| PE-20 | PassRole to CloudFormation | `iam:PassRole + cloudformation:CreateStack` |
| PE-21 | PassRole to Data Pipeline | `iam:PassRole + datapipeline:CreatePipeline + datapipeline:PutPipelineDefinition` |
