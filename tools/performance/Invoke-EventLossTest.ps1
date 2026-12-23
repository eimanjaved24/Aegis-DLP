#Requires -RunAsAdministrator
<#
.SYNOPSIS
  Event-loss test for proposal section 6.3 ("audit log event capture rate of
  100% with less than 1% event loss"): drops numbered test emails into the
  agent's email-outbox folder, half while the manager is up and half while it
  is down, so the second half must survive in the agent's encrypted queue and
  upload after the manager returns.
.DESCRIPTION
  Each message carries a card number (4111 1111 1111 1111) and is
  addressed to a TRUSTED test domain, so the agent records a "released"
  email DLP event for it without raising an incident. No word such as
  "test", "sample" or "demo" may stand near the card number: the detector
  ignores card numbers next to those (documentation examples). Add the domain to the
  email_dlp policy's Trusted domains first (default loadtest.example).

  Phase 1: drops -Count/2 messages; the manager must be running.
  Phase 2: asks you to stop the manager, drops the rest, waits, asks you to
           start it again.
  Then run tools/performance/count-event-loss.js to count what arrived.

  Writes run-<id>.json next to this script with the run id and the expected
  message hashes (SHA-256 of "message-id:<id>", as the agent computes them).
.EXAMPLE
  .\Invoke-EventLossTest.ps1 -Count 200
#>
[CmdletBinding()]
param(
    [int]$Count = 200,
    [string]$TrustedDomain = "loadtest.example",
    [string]$Outbox = "$env:ProgramData\EndpointDLP\email-outbox"
)

if (-not (Test-Path $Outbox)) { throw "Outbox folder not found: $Outbox" }
$runId = (Get-Date).ToUniversalTime().ToString("yyyyMMddTHHmmss")
$sha = [System.Security.Cryptography.SHA256]::Create()
$hashes = New-Object System.Collections.Generic.List[string]

function New-TestMessage([int]$n) {
    $id = "loss-$runId-$n@aegis-perf.test"
    $bytes = [System.Text.Encoding]::UTF8.GetBytes("message-id:" + $id.ToLowerInvariant())
    $hashes.Add((($sha.ComputeHash($bytes) | ForEach-Object { $_.ToString("x2") }) -join ""))
    $body = "From: Perf Test <perf@corp.example>`r`nTo: receiver$n@$TrustedDomain`r`nSubject: Quarterly figures $runId #$n`r`n" +
        "Message-ID: <$id>`r`nMIME-Version: 1.0`r`nContent-Type: text/plain; charset=utf-8`r`n`r`n" +
        "Payment card 4111 1111 1111 1111 for order $n.`r`n"
    # Written under a temporary name, then renamed: the agent never reads a half-written file.
    $tmp = Join-Path $Outbox "loss-$runId-$n.tmp"
    [System.IO.File]::WriteAllText($tmp, $body)
    Rename-Item $tmp "loss-$runId-$n.eml"
}

$half = [int][Math]::Floor($Count / 2)
Write-Host "Run $runId : $Count messages to @$TrustedDomain"
Write-Host "Phase 1: manager UP. Dropping $half messages..."
1..$half | ForEach-Object { New-TestMessage $_ }
Write-Host "Waiting 90 s for the agent to scan and upload..."
Start-Sleep -Seconds 90

Read-Host "Phase 2: STOP the manager now (Ctrl+C in its terminal), then press Enter here"
Write-Host "Dropping $($Count - $half) messages while the manager is down..."
($half + 1)..$Count | ForEach-Object { New-TestMessage $_ }
Write-Host "Waiting 60 s (the agent scans them and queues the events; uploads fail)..."
Start-Sleep -Seconds 60
Read-Host "START the manager again, then press Enter here"
Write-Host "Waiting 120 s for the queued events to upload..."
Start-Sleep -Seconds 120

$out = Join-Path $PSScriptRoot "run-$runId.json"
[ordered]@{ run_id = $runId; count = $Count; trusted_domain = $TrustedDomain; phase1 = $half; hashes = $hashes } |
    ConvertTo-Json -Depth 3 | Set-Content -Path $out -Encoding utf8
Write-Host "Done. Expected hashes written to $out"
Write-Host "Count arrivals:  cd manager\server ; node -r dotenv/config ..\..\tools\performance\count-event-loss.js $out"
