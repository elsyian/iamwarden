#!/usr/bin/env bash
# collect.sh - export read-only AWS IAM and S3 configuration for iamwarden.
#
# Every AWS call below is a read (Get*/List*), apart from
# iam:GenerateCredentialReport, which asks IAM to build the credential report
# and changes no configuration. The SecurityAudit managed policy covers all of
# them; collect/minimal-policy.json lists the exact actions.
#
# Usage: collect/collect.sh [OUTPUT_DIR] [--profile NAME]
# Only run this against accounts you are authorised to audit.
set -euo pipefail

usage() {
  sed -n '2,10p' "$0" | sed 's/^# \{0,1\}//'
}

OUT="iamwarden-export"
PROFILE_ARGS=()
while [ "$#" -gt 0 ]; do
  case "$1" in
    --profile)
      [ "$#" -ge 2 ] || { echo "--profile needs a value" >&2; exit 2; }
      PROFILE_ARGS=(--profile "$2")
      shift 2
      ;;
    -h | --help)
      usage
      exit 0
      ;;
    *)
      OUT="$1"
      shift
      ;;
  esac
done

if ! command -v aws >/dev/null 2>&1; then
  echo "error: the AWS CLI (aws) is not installed or not on PATH" >&2
  exit 1
fi

awsc() {
  aws ${PROFILE_ARGS[@]+"${PROFILE_ARGS[@]}"} "$@"
}

# capture FILE ARGS... - save the JSON output of `aws ARGS...` to FILE. If the
# call fails, write {"Error": {"Code": "<code>"}} so iamwarden can tell "not
# configured" (e.g. NoSuchBucketPolicy) from "could not read" (AccessDenied).
capture() {
  local file="$1"
  shift
  local err code
  err="$(mktemp)"
  if ! awsc "$@" --output json >"$file" 2>"$err"; then
    code="$(sed -n 's/.*An error occurred (\([A-Za-z0-9.]*\)).*/\1/p' "$err" | head -n 1)"
    printf '{"Error": {"Code": "%s"}}\n' "${code:-Unknown}" >"$file"
    echo "  note: aws $1 $2 -> ${code:-error}" >&2
  fi
  rm -f "$err"
}

mkdir -p "$OUT/iam" "$OUT/s3/buckets"

echo "[1/5] identity"
ACCOUNT_ID="$(awsc sts get-caller-identity --query Account --output text)"
CALLER_ARN="$(awsc sts get-caller-identity --query Arn --output text)"

echo "[2/5] IAM authorization details (account $ACCOUNT_ID)"
awsc iam get-account-authorization-details --output json >"$OUT/iam/account-authorization-details.json"

echo "[3/5] credential report"
for _ in 1 2 3 4 5 6 7 8 9 10; do
  STATE="$(awsc iam generate-credential-report --query State --output text)"
  [ "$STATE" = "COMPLETE" ] && break
  sleep 3
done
REPORT_TIME="$(awsc iam get-credential-report --query GeneratedTime --output text)"
awsc iam get-credential-report --query Content --output text | base64 --decode >"$OUT/iam/credential-report.csv"

echo "[4/5] account-level S3 Block Public Access"
capture "$OUT/s3/account-public-access-block.json" s3control get-public-access-block --account-id "$ACCOUNT_ID"

echo "[5/5] S3 buckets"
BUCKETS="$(awsc s3api list-buckets --query 'Buckets[].Name' --output text)"
for BUCKET in $BUCKETS; do
  echo "  $BUCKET"
  DIR="$OUT/s3/buckets/$BUCKET"
  mkdir -p "$DIR"
  REGION="$(awsc s3api get-bucket-location --bucket "$BUCKET" --query LocationConstraint --output text 2>/dev/null || echo None)"
  case "$REGION" in
    None | null | "") REGION="us-east-1" ;;
    EU) REGION="eu-west-1" ;;
  esac
  capture "$DIR/policy.json" s3api get-bucket-policy --bucket "$BUCKET" --region "$REGION"
  capture "$DIR/acl.json" s3api get-bucket-acl --bucket "$BUCKET" --region "$REGION"
  capture "$DIR/public-access-block.json" s3api get-public-access-block --bucket "$BUCKET" --region "$REGION"
  capture "$DIR/encryption.json" s3api get-bucket-encryption --bucket "$BUCKET" --region "$REGION"
  capture "$DIR/versioning.json" s3api get-bucket-versioning --bucket "$BUCKET" --region "$REGION"
  capture "$DIR/logging.json" s3api get-bucket-logging --bucket "$BUCKET" --region "$REGION"
done

cat >"$OUT/metadata.json" <<JSON
{
    "account_id": "$ACCOUNT_ID",
    "collected_at": "$(date -u +%Y-%m-%dT%H:%M:%SZ)",
    "collector": "collect.sh",
    "caller_arn": "$CALLER_ARN",
    "credential_report_generated": "$REPORT_TIME"
}
JSON

echo
echo "Export written to $OUT - it describes your account's security posture, so treat it as sensitive."
echo "Next: iamwarden scan $OUT"
