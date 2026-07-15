#Requires -RunAsAdministrator
<#
  Stops and removes the EndpointDLP agent Windows Service.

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
    [string]$ServiceName = "EndpointDLPAgent"
)

$ErrorActionPreference = "Stop"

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

$existing = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
if (-not $existing) {
    Write-Host "Service '$ServiceName' is not installed."
    exit 0
}

Stop-Service -Name $ServiceName -Force -ErrorAction SilentlyContinue
sc.exe delete $ServiceName | Out-Null

Write-Host "Removed service '$ServiceName'."
