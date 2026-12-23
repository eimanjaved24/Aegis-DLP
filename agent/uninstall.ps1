#Requires -RunAsAdministrator
<#
  Stops and removes the EndpointDLP agent Windows Service.

  Requires an uninstall token generated from the admin console (per-
  endpoint, single-use, expires in 1 hour) -- self-protection (spec M):
  this prevents a casual/unauthorized "just delete the DLP agent"
  action. Generate one from the Endpoints page before running this.

  Usage:
    .\uninstall.ps1 -UninstallToken "<token from console>"

  Unblocks USB mass storage first, regardless of whether the service is
  still installed/running: an uninstalled agent must never leave USB
  storage disabled on a machine nothing is managing anymore. This mirrors
  what WindowsUsbStorageEnforcer.Unblock() does, done directly here so it
  still works even if the service itself is unhealthy or already gone.

  Does NOT delete %ProgramData%\EndpointDLP (config/token/policy cache/
  logs) or the installed binaries -- remove those manually if you want a
  clean slate.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$UninstallToken,
    [string]$ManagerUrl = "http://localhost:4000",
    [string]$ServiceName = "EndpointDLPAgent",
    [string]$ConfigPath = "$env:ProgramData\EndpointDLP\config.json"
)

$ErrorActionPreference = "Stop"

# Loaded BEFORE the (single-use) token is verified, so a missing helper
# fails here without spending the token.
. (Join-Path $PSScriptRoot "tools\AgentServiceLifecycle.ps1")

# --- Self-protection: verify the uninstall token before doing anything
#     destructive (spec M) ------------------------------------------
#
# Verified against the manager, not locally -- the same online,
# cloud-verified model CrowdStrike Falcon's maintenance token uses,
# rather than an offline signed secret embedded in this script (which
# would just be a static value to extract and replay). Authenticates as
# THIS endpoint using its own existing agent API token (from
# config.json, the same token every other agent-facing route uses) --
# this is what lets the manager confirm the token was issued for this
# specific machine, not just that it's valid text.
if (-not (Test-Path $ConfigPath)) {
    throw "Could not find agent config at $ConfigPath -- this machine doesn't appear to have a registered agent. Nothing to verify the uninstall token against."
}

$config = Get-Content $ConfigPath -Raw | ConvertFrom-Json

# Single-quoted PowerShell literal, for splicing values into the script
# text below.
function ConvertTo-PsLiteral([string]$value) {
    return "'" + $value.Replace("'", "''") + "'"
}

# The verification call itself -- shared by both paths below so the
# request is identical whichever account ends up sending it.
$verifyScript = @'
$ErrorActionPreference = "Stop"
$headers = @{ Authorization = "Bearer $apiToken" }
$body = @{ token = $uninstallToken } | ConvertTo-Json
Invoke-RestMethod -Method Post -Uri "$managerUrl/api/agents/uninstall-token/verify" `
    -Headers $headers -Body $body -ContentType "application/json" | Out-Null
'@

Write-Host "Verifying uninstall token with the manager..."

if ($config.ApiToken) {
    # Legacy (pre-encryption) config.json: token is still plaintext.
    # The agent migrates this on its next start; until then, use it
    # directly, exactly as before.
    try {
        $apiToken = $config.ApiToken
        $uninstallToken = $UninstallToken
        $managerUrl = $ManagerUrl
        Invoke-Expression $verifyScript
        $verified = $true
    }
    catch {
        $verified = $false
        $reason = $_.ErrorDetails.Message
        if (-not $reason) { $reason = $_.Exception.Message }
    }
}
elseif ($config.ApiTokenEncrypted) {
    # Encrypted config.json (README section 13): the token is DPAPI-
    # protected under the SYSTEM account's own key (CurrentUser scope,
    # run as LocalSystem), which an Administrator's PowerShell session
    # cannot decrypt directly -- by design, so a non-admin can't either.
    # An admin can always run code as SYSTEM, so do exactly that: a
    # one-shot scheduled task running as SYSTEM decrypts the token,
    # makes the same verify call, and reports only ok/failed + reason.
    # The decrypted token never leaves that SYSTEM process: it is not
    # written to disk, not passed back here, and not logged.
    #
    # The script is passed inline via -EncodedCommand, so there is no
    # script file on disk for anyone to swap out before SYSTEM runs it.
    # The result file's name carries a random nonce, so it can't be
    # pre-planted by anyone guessing the path.
    $nonce = [guid]::NewGuid().ToString("N")
    $resultPath = Join-Path (Split-Path -Parent $ConfigPath) "uninstall-verify-$nonce.json"
    $taskName = "EndpointDLP-UninstallVerify-$nonce"

    $systemScript = @"
`$ErrorActionPreference = "Stop"
`$result = @{ ok = `$false; reason = "" }
try {
    Add-Type -AssemblyName System.Security
    `$config = Get-Content -LiteralPath $(ConvertTo-PsLiteral $ConfigPath) -Raw | ConvertFrom-Json
    `$cipher = [Convert]::FromBase64String(`$config.ApiTokenEncrypted)
    `$plain = [System.Security.Cryptography.ProtectedData]::Unprotect(`$cipher, `$null, [System.Security.Cryptography.DataProtectionScope]::CurrentUser)
    `$apiToken = [System.Text.Encoding]::UTF8.GetString(`$plain)
    `$uninstallToken = $(ConvertTo-PsLiteral $UninstallToken)
    `$managerUrl = $(ConvertTo-PsLiteral $ManagerUrl)
    Invoke-Expression $(ConvertTo-PsLiteral $verifyScript)
    `$result.ok = `$true
}
catch {
    `$reason = `$_.ErrorDetails.Message
    if (-not `$reason) { `$reason = `$_.Exception.Message }
    `$result.reason = [string]`$reason
}
`$result | ConvertTo-Json -Compress | Set-Content -LiteralPath $(ConvertTo-PsLiteral $resultPath) -Encoding UTF8
"@
    $encoded = [Convert]::ToBase64String([System.Text.Encoding]::Unicode.GetBytes($systemScript))

    $verified = $false
    $reason = $null
    try {
        $action = New-ScheduledTaskAction -Execute "powershell.exe" `
            -Argument "-NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand $encoded"
        $principal = New-ScheduledTaskPrincipal -UserId "SYSTEM" -LogonType ServiceAccount -RunLevel Highest
        $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
        Register-ScheduledTask -TaskName $taskName -Action $action -Principal $principal -Settings $settings | Out-Null
        Start-ScheduledTask -TaskName $taskName

        $deadline = (Get-Date).AddSeconds(90)
        while ((Get-Date) -lt $deadline) {
            $state = (Get-ScheduledTask -TaskName $taskName).State
            if ((Test-Path -LiteralPath $resultPath) -and $state -ne "Running") { break }
            Start-Sleep -Milliseconds 500
        }

        if (Test-Path -LiteralPath $resultPath) {
            $result = Get-Content -LiteralPath $resultPath -Raw | ConvertFrom-Json
            $verified = [bool]$result.ok
            $reason = $result.reason
        }
        else {
            $reason = "Timed out waiting for the SYSTEM verification task to finish."
        }
    }
    catch {
        $reason = "Could not run the verification as SYSTEM: $($_.Exception.Message)"
    }
    finally {
        Unregister-ScheduledTask -TaskName $taskName -Confirm:$false -ErrorAction SilentlyContinue
        Remove-Item -LiteralPath $resultPath -Force -ErrorAction SilentlyContinue
    }
}
else {
    throw "Agent config at $ConfigPath does not contain an API token -- cannot verify the uninstall token. Check the config file, or contact whoever manages this fleet."
}

if ($verified) {
    Write-Host "  Uninstall token verified."
}
else {
    Write-Error "Uninstall token verification failed: $reason" -ErrorAction Continue
    Write-Error "Generate a fresh uninstall token from the console's Endpoints page for this specific machine and try again. Aborting -- nothing has been changed." -ErrorAction Continue
    exit 1
}

# --- Self-protection: disable failure-action recovery before stopping
#     the service (spec M) ------------------------------------------
#
# install.ps1 configures this service to auto-restart even on an
# intentional stop (failureflag 1), specifically so a plain "sc stop"
# can't casually disable it. An authorized, token-verified uninstall
# needs to actually stop it for good -- so once we've confirmed this is
# a legitimate removal (the token check above), explicitly turn that
# protection off first. Otherwise the SCM would just restart the
# service out from under this script moments after Stop-Service runs.
$existing = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
if ($existing) {
    Write-Host "Disabling service failure-action recovery prior to removal..."
    # Checked (Disable-AgentRecovery throws on any sc.exe failure). If it
    # cannot be turned off, stop here with the agent still running and
    # protected: stopping it anyway would let the SCM restart it.
    try { Disable-AgentRecovery $ServiceName }
    catch {
        $disableError = $_
        Restore-AgentRecovery $ServiceName | Out-Null
        Write-Error "Service Recovery could not be turned off, so the agent was NOT stopped or removed. The uninstall token has been used: generate a fresh one before retrying. $($disableError.Exception.Message)" -ErrorAction Continue
        exit 1
    }

    # Mark this stop as authorized, or Worker.StopAsync's tamper guard
    # will force a crash-exit here and misreport this token-verified
    # removal as an attack (see Worker.cs / RemoteCommandWorker.cs).
    $dataDir = "$env:ProgramData\EndpointDLP"
    if (Test-Path $dataDir) {
        New-Item -ItemType File -Force -Path (Join-Path $dataDir "authorized-stop.marker") | Out-Null
    }
}

function Unblock-UsbStorage {
    Write-Host "Unblocking USB mass storage..."

    # Layer 1 (authoritative): restore the USBSTOR driver's Start value to
    # 3 (demand-start), Windows' own out-of-box default, so it loads
    # normally for any future device arrival.
    try {
        $usbStorKey = "HKLM:\SYSTEM\CurrentControlSet\Services\USBSTOR"
        $current = (Get-ItemProperty -Path $usbStorKey -Name Start -ErrorAction SilentlyContinue).Start
        if ($current -ne 3) {
            Set-ItemProperty -Path $usbStorKey -Name Start -Value 3 -Type DWord
            Write-Host "  USBSTOR driver Start value restored to 3 (demand-start)."
        }
        else {
            Write-Host "  USBSTOR driver Start value is already 3 -- no change needed."
        }
    }
    catch {
        Write-Warning "  Failed to reset the USBSTOR driver Start value: $_"
        Write-Warning "  USB mass storage may still be blocked on this machine -- fix this manually (set HKLM:\SYSTEM\CurrentControlSet\Services\USBSTOR\Start back to 3) before considering it clean."
    }

    # Layer 2 (best-effort): re-enable any USB mass-storage device
    # instance the agent may have live-disabled while a block was active.
    # 'Status -eq Error' is the standard heuristic for "disabled device" in
    # Get-PnpDevice output; worst case here is a harmless no-op enable
    # attempt on a device with some unrelated error.
    try {
        $disabledDevices = Get-PnpDevice -ErrorAction SilentlyContinue |
            Where-Object { $_.InstanceId -like "USBSTOR\*" -and $_.Status -eq "Error" }

        if ($disabledDevices) {
            foreach ($device in $disabledDevices) {
                Enable-PnpDevice -InstanceId $device.InstanceId -Confirm:$false -ErrorAction Stop
                Write-Host "  Re-enabled device instance: $($device.InstanceId)"
            }
        }
        else {
            Write-Host "  No disabled USB mass-storage device instances found."
        }
    }
    catch {
        Write-Warning "  Failed to re-enable one or more USB mass-storage device instances: $_"
        Write-Warning "  Unplugging and replugging the affected device(s) should clear this now that the driver itself is unblocked."
    }
}

Unblock-UsbStorage

if (-not $existing) {
    Write-Host "Service '$ServiceName' is not installed."
    exit 0
}

Stop-Service -Name $ServiceName -Force -ErrorAction SilentlyContinue
sc.exe delete $ServiceName | Out-Null

Write-Host "Removed service '$ServiceName'."

# Browser upload security, Phase 2: remove the native-messaging host
# registration (the extension then reports the agent as unavailable and
# applies its fallback).
foreach ($key in @("HKLM:\SOFTWARE\Google\Chrome\NativeMessagingHosts\com.aegisdlp.browser_host", "HKLM:\SOFTWARE\Microsoft\Edge\NativeMessagingHosts\com.aegisdlp.browser_host")) {
    if (Test-Path $key) { Remove-Item -Path $key -Force }
}
Write-Host "Removed the native-messaging host registration."