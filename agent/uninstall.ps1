#Requires -RunAsAdministrator
<#
  Stops and removes the EndpointDLP agent Windows Service.
  Does NOT delete %ProgramData%\EndpointDLP (config/token/logs) or the
  installed binaries -- remove those manually if you want a clean slate.
#>
[CmdletBinding()]
param(
    [string]$ServiceName = "EndpointDLPAgent"
)

$ErrorActionPreference = "Stop"

$existing = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
if (-not $existing) {
    Write-Host "Service '$ServiceName' is not installed."
    exit 0
}

Stop-Service -Name $ServiceName -Force -ErrorAction SilentlyContinue
sc.exe delete $ServiceName | Out-Null

Write-Host "Removed service '$ServiceName'."
