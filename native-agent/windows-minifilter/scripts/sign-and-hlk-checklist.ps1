<#
  SentinalX Windows Minifilter EV Code Signing, Driver Verifier & HLK Stress Test Helper
  Run on a dedicated Windows WDK + HLK Test VM (NEVER enable Driver Verifier on a production host!)
#>
param(
  [string]$DriverSys = ".\driver\x64\Release\SentinalXFilter.sys",
  [string]$DriverInf = ".\driver\SentinalXFilter.inf",
  [string]$CertThumbprint = ""
)

Write-Host "=== SentinalX Windows Driver Verification Checklist ===" -ForegroundColor Cyan

if ($CertThumbprint) {
  Write-Host "[1/3] EV Code Signing $DriverSys with RFC 3161 Timestamp..."
  signtool sign /v /sha1 $CertThumbprint /fd SHA256 /tr http://timestamp.digicert.com /td SHA256 $DriverSys
} else {
  Write-Host "[1/3] Pass -CertThumbprint <EV_CERT_SHA1> to sign SentinalXFilter.sys before WHQL submission." -ForegroundColor Yellow
}

Write-Host "[2/3] Recommended Kernel BSOD Fuzzing / Driver Verifier Command (Run in HLK VM):"
Write-Host "      verifier /standard /driver SentinalXFilter.sys"
Write-Host "      (Reboot VM, run 48h I/O stress & ransomware burst fuzzing, verify ZERO BugChecks)"

Write-Host "[3/3] Deployment Gate:"
Write-Host "      1. Package .cab and submit to Microsoft Partner Center -> Hardware -> Attestation Signing (WHQL)."
Write-Host "      2. Upload signed bundle to SentinalX Ring 0 (CANARY - 1% lab hosts) via /api/enterprise/rings."
Write-Host "      3. Require 24h zero-crash soak before promoting to Ring 1 (5%) -> Ring 2 (GA)."
