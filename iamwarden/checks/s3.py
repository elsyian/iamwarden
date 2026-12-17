"""Checks on S3 bucket and account configuration."""

from __future__ import annotations

from collections.abc import Iterator

from iamwarden.account import ACCOUNT_PAB, PAB_FLAGS, Account, Bucket
from iamwarden.checks.base import Check, ScanContext, describe_statement, register
from iamwarden.models import Finding, Severity

RESTRICTIVE_S3_KEYS = frozenset(
    {
        "aws:sourceip",
        "aws:sourcevpc",
        "aws:sourcevpce",
        "aws:principalorgid",
        "aws:principalorgpaths",
        "aws:principalaccount",
        "aws:principalarn",
        "aws:sourceaccount",
        "aws:sourcearn",
        "aws:userid",
        "aws:username",
    }
)
WRITE_ACTIONS = ("s3:PutObject", "s3:DeleteObject", "s3:PutBucketPolicy", "s3:PutObjectAcl")
PUBLIC_GROUPS = {
    "http://acs.amazonaws.com/groups/global/AllUsers": "AllUsers (everyone)",
    "http://acs.amazonaws.com/groups/global/AuthenticatedUsers": (
        "AuthenticatedUsers (any AWS account)"
    ),
}
WRITE_PERMISSIONS = frozenset({"WRITE", "WRITE_ACP", "FULL_CONTROL"})

BPA_DOCS = (
    "https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-control-block-public-access.html"
)
OWNERSHIP_DOCS = "https://docs.aws.amazon.com/AmazonS3/latest/userguide/about-object-ownership.html"
S3_PRACTICES = "https://docs.aws.amazon.com/AmazonS3/latest/userguide/security-best-practices.html"
ENCRYPTION_DOCS = (
    "https://docs.aws.amazon.com/AmazonS3/latest/userguide/default-bucket-encryption.html"
)
VERSIONING_DOCS = "https://docs.aws.amazon.com/AmazonS3/latest/userguide/Versioning.html"
LOGGING_DOCS = "https://docs.aws.amazon.com/AmazonS3/latest/userguide/ServerLogs.html"


def effective_pab(account: Account, bucket: Bucket) -> dict[str, bool]:
    """Block Public Access flags in force: account-level OR bucket-level."""
    acct = account.account_pab or {}
    own = bucket.public_access_block or {}
    return {flag: bool(acct.get(flag)) or bool(own.get(flag)) for flag in PAB_FLAGS}


class BucketCheck(Check):
    category = "s3"
    setting = ""

    def buckets(self, ctx: ScanContext) -> Iterator[Bucket]:
        for bucket in ctx.account.buckets:
            if self.setting in bucket.known:
                yield bucket

    def bucket_finding(
        self,
        bucket: Bucket,
        message: str,
        *,
        severity: Severity | None = None,
        details: list[str] | None = None,
        locator: str | None = None,
    ) -> Finding:
        return self.finding(
            bucket.arn,
            bucket.label,
            message,
            severity=severity,
            details=details or (),
            source_file=bucket.file(self.setting),
            locator=locator,
        )


@register
class PublicBucketPolicy(BucketCheck):
    id = "S3001"
    title = "Bucket policy grants public access"
    severity = Severity.HIGH
    category = "s3"
    setting = "policy"
    description = (
        "A bucket policy statement allows Principal '*' without a condition that limits who can "
        "use it (source VPC/IP, organisation, account). Anyone on the internet can perform the "
        "allowed actions - critical when those include writes or policy changes."
    )
    remediation = (
        "Remove the public statement or restrict it with aws:SourceVpce, aws:PrincipalOrgID or "
        "similar. Serve public content through CloudFront with origin access control instead, "
        "and enable Block Public Access (RestrictPublicBuckets) on the account."
    )
    references = (BPA_DOCS, S3_PRACTICES)
    cis = ("CIS AWS Foundations - S3 'Block Public Access' controls",)
    mitre = ("T1530",)

    def run(self, ctx: ScanContext) -> Iterator[Finding]:
        for bucket in self.buckets(ctx):
            restricted = effective_pab(ctx.account, bucket)["RestrictPublicBuckets"]
            for statement in bucket.policy or ():
                if not statement.is_allow or not statement.is_public_principal:
                    continue
                if statement.condition_keys & RESTRICTIVE_S3_KEYS:
                    continue
                writes = [a for a in WRITE_ACTIONS if statement.matches_action(a)]
                details = [describe_statement(statement)]
                severity = Severity.CRITICAL if writes else Severity.HIGH
                if restricted:
                    severity = Severity.LOW
                    details.append(
                        "currently neutralised by Block Public Access (RestrictPublicBuckets) - "
                        "becomes live if that setting is ever turned off"
                    )
                kind = "read and write" if writes else "read"
                yield self.bucket_finding(
                    bucket,
                    f"{bucket.label} policy grants public {kind} access "
                    f"({', '.join(statement.actions or ('NotAction',))})",
                    severity=severity,
                    details=details,
                )


@register
class PublicBucketAcl(BucketCheck):
    id = "S3002"
    title = "Bucket ACL grants access to everyone"
    severity = Severity.HIGH
    category = "s3"
    setting = "acl"
    description = (
        "The bucket ACL grants permissions to the AllUsers or AuthenticatedUsers group. "
        "AuthenticatedUsers means any AWS account anywhere, not just yours."
    )
    remediation = (
        "Remove the grant and set Object Ownership to 'Bucket owner enforced' so ACLs are "
        "disabled entirely; use bucket policies for access control."
    )
    references = (OWNERSHIP_DOCS, BPA_DOCS)
    cis = ("CIS AWS Foundations - S3 'Block Public Access' controls",)
    mitre = ("T1530",)

    def run(self, ctx: ScanContext) -> Iterator[Finding]:
        for bucket in self.buckets(ctx):
            ignored = effective_pab(ctx.account, bucket)["IgnorePublicAcls"]
            for grant in bucket.acl_grants:
                uri = str(grant.get("Grantee", {}).get("URI", ""))
                if uri not in PUBLIC_GROUPS:
                    continue
                permission = str(grant.get("Permission", ""))
                severity = Severity.CRITICAL if permission in WRITE_PERMISSIONS else Severity.HIGH
                details = [f"grantee {uri}"]
                if ignored:
                    severity = Severity.LOW
                    details.append(
                        "currently neutralised by Block Public Access (IgnorePublicAcls)"
                    )
                yield self.bucket_finding(
                    bucket,
                    f"{bucket.label} ACL grants {permission} to {PUBLIC_GROUPS[uri]}",
                    severity=severity,
                    details=details,
                    locator=uri,
                )


def _disabled(flags: dict[str, bool] | None) -> list[str]:
    if flags is None:
        return list(PAB_FLAGS)
    return [flag for flag in PAB_FLAGS if not flags.get(flag)]


@register
class BucketPublicAccessBlock(BucketCheck):
    id = "S3003"
    title = "Bucket Block Public Access missing or partly disabled"
    severity = Severity.MEDIUM
    category = "s3"
    setting = "public_access_block"
    description = (
        "S3 Block Public Access is the safety net that stops a mistaken policy or ACL from "
        "exposing data. Here it is not configured on the bucket (or some settings are off) and "
        "the account-level block does not cover the gap."
    )
    remediation = (
        "Turn on all four Block Public Access settings at the account level, and on the bucket "
        "unless it deliberately serves public content."
    )
    references = (BPA_DOCS,)
    cis = ("CIS AWS Foundations - S3 'Block Public Access' controls",)
    mitre = ("T1530",)

    def run(self, ctx: ScanContext) -> Iterator[Finding]:
        for bucket in self.buckets(ctx):
            if not _disabled(effective_pab(ctx.account, bucket)):
                continue
            off = _disabled(bucket.public_access_block)
            message = (
                f"{bucket.label} has no Block Public Access configuration"
                if bucket.public_access_block is None
                else f"{bucket.label} Block Public Access has {', '.join(off)} disabled"
            )
            yield self.bucket_finding(bucket, message)


@register
class AccountPublicAccessBlock(Check):
    id = "S3004"
    title = "Account-level Block Public Access missing or partly disabled"
    severity = Severity.MEDIUM
    category = "s3"
    description = (
        "Account-level Block Public Access applies to every bucket, including ones created "
        "tomorrow by someone in a hurry. Without it, each bucket relies on its own settings."
    )
    remediation = (
        "Enable all four settings with `aws s3control put-public-access-block` (or in the S3 "
        "console under 'Block Public Access settings for this account')."
    )
    references = (BPA_DOCS,)
    cis = ("CIS AWS Foundations - S3 'Block Public Access' controls",)
    mitre = ("T1530",)

    def run(self, ctx: ScanContext) -> Iterator[Finding]:
        account = ctx.account
        if not account.account_pab_known:
            return
        off = _disabled(account.account_pab)
        if not off:
            return
        message = (
            f"account {account.account_id} has no account-level Block Public Access"
            if account.account_pab is None
            else f"account {account.account_id} Block Public Access has {', '.join(off)} disabled"
        )
        yield self.finding(
            f"arn:aws:s3::{account.account_id}:account",
            f"account/{account.account_id}",
            message,
            source_file=ACCOUNT_PAB,
        )


@register
class NoDefaultEncryption(BucketCheck):
    id = "S3005"
    title = "No default bucket encryption"
    severity = Severity.LOW
    category = "s3"
    setting = "encryption"
    description = (
        "GetBucketEncryption reported no default encryption configuration. Since January 2023 S3 "
        "encrypts new objects with SSE-S3 by default, so this mostly appears in older exports or "
        "where the configuration was removed; objects written before that may be unencrypted."
    )
    remediation = (
        "Set default encryption explicitly (SSE-KMS with a customer-managed key where you need "
        "key-level access control and CloudTrail visibility of decrypts)."
    )
    references = (ENCRYPTION_DOCS,)
    cis = ("CIS AWS Foundations - S3 encryption-at-rest control area",)

    def run(self, ctx: ScanContext) -> Iterator[Finding]:
        for bucket in self.buckets(ctx):
            if not bucket.encryption:
                yield self.bucket_finding(bucket, f"{bucket.label} has no default encryption")


@register
class VersioningDisabled(BucketCheck):
    id = "S3006"
    title = "Bucket versioning not enabled"
    severity = Severity.LOW
    category = "s3"
    setting = "versioning"
    description = (
        "Without versioning, an overwritten or deleted object is gone. Versioning (ideally with "
        "Object Lock or MFA Delete for critical data) is the main defence against accidental "
        "deletion and ransomware-style overwrite of bucket contents."
    )
    remediation = (
        "Enable versioning and add a lifecycle rule to expire non-current versions so storage "
        "costs stay bounded."
    )
    references = (VERSIONING_DOCS,)
    mitre = ("T1485", "T1486")

    def run(self, ctx: ScanContext) -> Iterator[Finding]:
        for bucket in self.buckets(ctx):
            if bucket.versioning != "Enabled":
                state = (bucket.versioning or "never enabled").lower()
                yield self.bucket_finding(bucket, f"{bucket.label} versioning is {state}")


@register
class AccessLoggingDisabled(BucketCheck):
    id = "S3007"
    title = "Server access logging disabled"
    severity = Severity.LOW
    category = "s3"
    setting = "logging"
    description = (
        "Server access logs record every request to the bucket. Without them (or CloudTrail S3 "
        "data events) there is no way to tell what was read after a suspected exposure."
    )
    remediation = (
        "Enable server access logging to a dedicated log bucket, or enable CloudTrail data events "
        "for the bucket."
    )
    references = (LOGGING_DOCS,)
    cis = ("CIS AWS Foundations - logging control area (S3 access logging)",)

    def run(self, ctx: ScanContext) -> Iterator[Finding]:
        for bucket in self.buckets(ctx):
            if not bucket.logging_target:
                yield self.bucket_finding(bucket, f"{bucket.label} has access logging disabled")


@register
class MissingSecureTransport(BucketCheck):
    id = "S3008"
    title = "Bucket policy does not enforce TLS"
    severity = Severity.MEDIUM
    category = "s3"
    setting = "policy"
    description = (
        "The bucket policy has no Deny for requests where aws:SecureTransport is false, so "
        "clients can read and write over plain HTTP."
    )
    remediation = (
        'Add a statement: Effect Deny, Principal "*", Action "s3:*", Resource the bucket and '
        'bucket/*, Condition {"Bool": {"aws:SecureTransport": "false"}}.'
    )
    references = (S3_PRACTICES,)
    cis = ("CIS AWS Foundations - S3 'deny HTTP requests' control",)

    def run(self, ctx: ScanContext) -> Iterator[Finding]:
        for bucket in self.buckets(ctx):
            enforced = any(
                s.is_deny
                and s.matches_action("s3:GetObject")
                and "false" in (v.lower() for v in s.condition_values("aws:SecureTransport"))
                for s in bucket.policy or ()
            )
            if not enforced:
                message = (
                    f"{bucket.label} has no bucket policy, so plain-HTTP requests are not denied"
                    if bucket.policy is None
                    else f"{bucket.label} policy has no Deny for aws:SecureTransport=false"
                )
                yield self.bucket_finding(bucket, message)
