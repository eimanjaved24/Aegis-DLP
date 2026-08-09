#Requires -RunAsAdministrator
<#
  Publishes the agent and installs it as a Windows Service.

  Usage:
    .\install.ps1 -EnrollmentCode "ABCD2345" -ManagerUrl "http://manager-host:4000"

  Get an enrollment code from the manager console's "Add computer" button
  first -- it's single-use and expires after 24h, so generate it right
  before you run this.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$EnrollmentCode,
    [string]$ManagerUrl = "http://localhost:4000",
    [string]$InstallDir = "$env:ProgramFiles\EndpointDLP\Agent",
    [string]$ServiceName = "EndpointDLPAgent"
)

$ErrorActionPreference = "Stop"

$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$publishDir = Join-Path $scriptDir "publish"

Write-Host "Publishing agent (framework-dependent; target machine needs the .NET 8 runtime)..."
dotnet publish "$scriptDir" -c Release -o $publishDir
if ($LASTEXITCODE -ne 0) {
    throw "dotnet publish failed."
}

Write-Host "Installing to $InstallDir ..."
New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
Copy-Item "$publishDir\*" $InstallDir -Recurse -Force

$exePath = Join-Path $InstallDir "EndpointDlp.Agent.exe"
$binPath = "`"$exePath`" --Agent:ManagerBaseUrl=$ManagerUrl --Agent:EnrollmentCode=$EnrollmentCode"

$existing = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
if ($existing) {
    Write-Host "Service '$ServiceName' already exists; stopping and removing it first..."
    Stop-Service -Name $ServiceName -Force -ErrorAction SilentlyContinue
    sc.exe delete $ServiceName | Out-Null
    Start-Sleep -Seconds 1
}

Write-Host "Creating service '$ServiceName' -> $ManagerUrl ..."
sc.exe create $ServiceName binPath= $binPath start= auto DisplayName= "Endpoint DLP Agent" | Out-Null
sc.exe description $ServiceName "Endpoint DLP Agent - registers with the Manager and sends periodic heartbeats." | Out-Null

Start-Service -Name $ServiceName

Write-Host ""
Write-Host "Installed and started '$ServiceName'."
Write-Host "Config/token: $env:ProgramData\EndpointDLP\config.json"
Write-Host "Log file:     $env:ProgramData\EndpointDLP\logs\agent.log"
