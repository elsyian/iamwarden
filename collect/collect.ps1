<#
.SYNOPSIS
    Export read-only AWS IAM and S3 configuration for iamwarden.

.DESCRIPTION
    Every AWS call is a read (Get*/List*), apart from iam:GenerateCredentialReport, which asks
    IAM to build the credential report and changes no configuration. The SecurityAudit managed
    policy covers all of them; collect/minimal-policy.json lists the exact actions.
    Works in Windows PowerShell 5.1 and PowerShell 7+. Requires the AWS CLI v2.
    Only run this against accounts you are authorised to audit.

.EXAMPLE
    .\collect\collect.ps1 -OutputDir .\acme-export -AwsProfile audit
#>
[CmdletBinding()]
param(
    [string]$OutputDir = "iamwarden-export",
    [string]$AwsProfile
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

if (-not (Get-Command aws -ErrorAction SilentlyContinue)) {
    throw "The AWS CLI (aws) is not installed or not on PATH."
}

$Utf8NoBom = New-Object System.Text.UTF8Encoding($false)

function Write-ExportFile([string]$Path, [string]$Text) {
    $full = [System.IO.Path]::GetFullPath((Join-Path (Get-Location) $Path))
    [System.IO.File]::WriteAllText($full, $Text, $Utf8NoBom)
}

function Invoke-AwsCli {
    # Runs aws with the optional profile; returns @{ Ok; Output; Error }.
    param([string[]]$Arguments)
    $allArgs = @()
    if ($AwsProfile) { $allArgs += @("--profile", $AwsProfile) }
    $allArgs += $Arguments
    $errFile = [System.IO.Path]::GetTempFileName()
    $previous = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try {
        $output = & aws @allArgs 2> $errFile
        $ok = ($LASTEXITCODE -eq 0)
    } finally {
        $ErrorActionPreference = $previous
    }
    $errText = Get-Content -Raw -Path $errFile -ErrorAction SilentlyContinue
    Remove-Item -Force $errFile
    return @{ Ok = $ok; Output = (@($output) -join "`n"); Error = "$errText" }
}

function Get-AwsText([string[]]$Arguments) {
    $result = Invoke-AwsCli ($Arguments + @("--output", "text"))
    if (-not $result.Ok) { throw "aws $($Arguments -join ' ') failed: $($result.Error)" }
    return $result.Output.Trim()
}

function Save-AwsJson([string]$Path, [string[]]$Arguments) {
    # Saves JSON output; on failure writes {"Error": {"Code": "..."}} so iamwarden can tell
    # "not configured" (e.g. NoSuchBucketPolicy) from "could not read" (AccessDenied).
    $result = Invoke-AwsCli ($Arguments + @("--output", "json"))
    if ($result.Ok) {
        Write-ExportFile $Path $result.Output
    } else {
        $code = "Unknown"
        if ($result.Error -match "An error occurred \(([A-Za-z0-9.]+)\)") { $code = $Matches[1] }
        Write-ExportFile $Path ("{""Error"": {""Code"": ""$code""}}")
        Write-Warning "aws $($Arguments[0]) $($Arguments[1]) -> $code"
    }
}

New-Item -ItemType Directory -Force -Path (Join-Path $OutputDir "iam") | Out-Null
New-Item -ItemType Directory -Force -Path (Join-Path $OutputDir "s3\buckets") | Out-Null

Write-Host "[1/5] identity"
$accountId = Get-AwsText @("sts", "get-caller-identity", "--query", "Account")
$callerArn = Get-AwsText @("sts", "get-caller-identity", "--query", "Arn")

Write-Host "[2/5] IAM authorization details (account $accountId)"
$details = Invoke-AwsCli @("iam", "get-account-authorization-details", "--output", "json")
if (-not $details.Ok) { throw "get-account-authorization-details failed: $($details.Error)" }
Write-ExportFile (Join-Path $OutputDir "iam\account-authorization-details.json") $details.Output

Write-Host "[3/5] credential report"
for ($i = 0; $i -lt 10; $i++) {
    $state = Get-AwsText @("iam", "generate-credential-report", "--query", "State")
    if ($state -eq "COMPLETE") { break }
    Start-Sleep -Seconds 3
}
$reportTime = Get-AwsText @("iam", "get-credential-report", "--query", "GeneratedTime")
$content = Get-AwsText @("iam", "get-credential-report", "--query", "Content")
$csv = [System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String($content))
Write-ExportFile (Join-Path $OutputDir "iam\credential-report.csv") $csv

Write-Host "[4/5] account-level S3 Block Public Access"
Save-AwsJson (Join-Path $OutputDir "s3\account-public-access-block.json") @(
    "s3control", "get-public-access-block", "--account-id", $accountId)

Write-Host "[5/5] S3 buckets"
$bucketText = Get-AwsText @("s3api", "list-buckets", "--query", "Buckets[].Name")
$buckets = @($bucketText -split "\s+" | Where-Object { $_ })
foreach ($bucket in $buckets) {
    Write-Host "  $bucket"
    $dir = Join-Path $OutputDir "s3\buckets\$bucket"
    New-Item -ItemType Directory -Force -Path $dir | Out-Null
    $location = Invoke-AwsCli @("s3api", "get-bucket-location", "--bucket", $bucket,
        "--query", "LocationConstraint", "--output", "text")
    $region = $location.Output.Trim()
    if (-not $location.Ok -or $region -in @("", "None", "null")) { $region = "us-east-1" }
    if ($region -eq "EU") { $region = "eu-west-1" }
    $common = @("--bucket", $bucket, "--region", $region)
    Save-AwsJson (Join-Path $dir "policy.json") (@("s3api", "get-bucket-policy") + $common)
    Save-AwsJson (Join-Path $dir "acl.json") (@("s3api", "get-bucket-acl") + $common)
    Save-AwsJson (Join-Path $dir "public-access-block.json") (@("s3api", "get-public-access-block") + $common)
    Save-AwsJson (Join-Path $dir "encryption.json") (@("s3api", "get-bucket-encryption") + $common)
    Save-AwsJson (Join-Path $dir "versioning.json") (@("s3api", "get-bucket-versioning") + $common)
    Save-AwsJson (Join-Path $dir "logging.json") (@("s3api", "get-bucket-logging") + $common)
}

$metadata = [ordered]@{
    account_id                  = $accountId
    collected_at                = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
    collector                   = "collect.ps1"
    caller_arn                  = $callerArn
    credential_report_generated = $reportTime
}
Write-ExportFile (Join-Path $OutputDir "metadata.json") ($metadata | ConvertTo-Json)

Write-Host ""
Write-Host "Export written to $OutputDir - it describes your account's security posture, so treat it as sensitive."
Write-Host "Next: iamwarden scan $OutputDir"
