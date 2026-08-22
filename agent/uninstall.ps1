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
$apiToken = $config.ApiToken
if (-not $apiToken) {
    throw "Agent config at $ConfigPath does not contain an API token -- cannot verify the uninstall token. Check the config file, or contact whoever manages this fleet."
}

Write-Host "Verifying uninstall token with the manager..."
try {
    $headers = @{ Authorization = "Bearer $apiToken" }
    $body = @{ token = $UninstallToken } | ConvertTo-Json
    Invoke-RestMethod -Method Post -Uri "$ManagerUrl/api/agents/uninstall-token/verify" `
        -Headers $headers -Body $body -ContentType "application/json" | Out-Null
    Write-Host "  Uninstall token verified."
}
catch {
    $reason = $_.ErrorDetails.Message
    if (-not $reason) { $reason = $_.Exception.Message }
    Write-Error "Uninstall token verification failed: $reason"
    Write-Error "Generate a fresh uninstall token from the console's Endpoints page for this specific machine and try again. Aborting -- nothing has been changed."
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
    sc.exe failure $ServiceName reset= 0 actions= | Out-Null
    sc.exe failureflag $ServiceName 0 | Out-Null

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