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
    [string]$ServiceName = "EndpointDLPAgent",
    # Self-protection / secure comms (spec P): required if $ManagerUrl is
    # plain HTTP and not localhost -- see Program.cs's startup check. Only
    # ever set this for lab/testing against a manager you don't control
    # TLS for yet; never in a real deployment.
    [switch]$AllowInsecureHttp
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
if ($AllowInsecureHttp) {
    $binPath += " --Agent:AllowInsecureHttp=true"
    Write-Warning "AllowInsecureHttp is set -- the agent's bearer token will travel in cleartext to $ManagerUrl. Lab/testing use only."
}

$existing = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
if ($existing) {
    Write-Host "Service '$ServiceName' already exists; stopping and removing it first..."
    Stop-Service -Name $ServiceName -Force -ErrorAction SilentlyContinue
    sc.exe delete $ServiceName | Out-Null
    Start-Sleep -Seconds 1
}

Write-Host "Creating service '$ServiceName' -> $ManagerUrl ..."
New-Service -Name $ServiceName -BinaryPathName $binPath -StartupType Automatic -DisplayName "Endpoint DLP Agent" -Description "Endpoint DLP Agent - registers with the Manager and sends periodic heartbeats." | Out-Null

# --- Self-protection: service failure-action config (spec M) ---------
#
# actions= restart/5000 tells the SCM to restart this service 5s after
# it stops, and reset= 86400 resets the failure-count window every 24h
# (standard SCM recovery config -- see `sc.exe failure /?`).
#
# By default (failureflag 0), this recovery action ONLY fires on a
# genuine crash (non-zero exit) -- an intentional "sc stop"/"net stop"
# is treated as a clean, expected stop and does NOT trigger it. Setting
# failureflag 1 broadens recovery to fire on ANY stop, including an
# intentional one -- this is the actual defense against the realistic
# threat here (someone running "sc stop EndpointDLPAgent" to disable
# the DLP agent), not just accidental crashes.
#
# This is a deliberate trade-off, not something to apply blindly: it
# means the two paths that need to stop this service on purpose --
# ExecuteRestartAgent's own detached-helper restart, and an
# admin-authorized uninstall -- have to account for it. restart_agent
# needs no special handling (SCM racing to restart the service right
# after our own helper does the same thing just means one of the two
# is briefly redundant, not broken). uninstall.ps1 explicitly disables
# recovery (see below) before it stops the service, so an authorized
# removal isn't fought by the very protection it's meant to bypass.
Write-Host "Configuring service failure-action recovery (auto-restart, including on intentional stop)..."
sc.exe failure $ServiceName reset= 86400 actions= restart/5000
Write-Host "sc.exe failure exit code: $LASTEXITCODE"
sc.exe failureflag $ServiceName 1
Write-Host "sc.exe failureflag exit code: $LASTEXITCODE"

Start-Service -Name $ServiceName

# --- Self-protection: lock down %ProgramData%\EndpointDLP ACLs -------
#
# Protects the local config/token/policy-cache/log files from casual
# tampering by a non-admin local user (e.g. deleting policy.json to
# force the agent to lose its cached enforcement state, or reading
# config.json to steal the endpoint's API token). Restricted to SYSTEM
# (the account this service runs as) and local Administrators; everyone
# else gets read+execute only -- logs stay inspectable, nothing else is
# writable/deletable by a non-admin account.
#
# Ceiling, stated plainly rather than implied away: a local
# Administrator can always eventually change these ACLs back (icacls
# itself needs no more than local admin rights) -- this raises the bar
# against a non-admin user or a compromised low-privilege process, not
# against someone who already has full local admin rights on the
# machine. Real tamper-proofing against a local admin needs a
# kernel-mode driver, which is explicitly out of scope for this
# milestone -- see the README's self-protection section for the same
# ceiling stated in full.
#
# The agent creates %ProgramData%\EndpointDLP on its own first run, so
# wait briefly for it to appear rather than assuming it exists the
# instant Start-Service returns.
$dataDir = "$env:ProgramData\EndpointDLP"
$waited = 0
while (-not (Test-Path $dataDir) -and $waited -lt 15) {
    Start-Sleep -Seconds 1
    $waited++
}

if (Test-Path $dataDir) {
    Write-Host "Locking down ACLs on $dataDir ..."
    # /inheritance:r strips inherited permissions from the parent
    # (%ProgramData%, normally writable by regular users) so only the
    # explicit grants below apply.
    icacls $dataDir /inheritance:r | Out-Null
    icacls $dataDir /grant:r "SYSTEM:(OI)(CI)F" | Out-Null
    # S-1-5-32-544 is the well-known SID for the local Administrators
    # group -- used instead of the literal group name so this works
    # regardless of Windows display-language/locale.
    icacls $dataDir /grant:r "*S-1-5-32-544:(OI)(CI)F" | Out-Null
    # S-1-1-0 is the well-known SID for Everyone -- read+execute only,
    # so logs stay inspectable without granting write/delete.
    icacls $dataDir /grant:r "*S-1-1-0:(OI)(CI)RX" | Out-Null
    Write-Host "  ACLs applied: SYSTEM and Administrators = full control, everyone else = read-only."
}
else {
    Write-Warning "  $dataDir did not appear within 15s of service start -- ACL lockdown skipped. Re-run icacls manually once the agent has started, or investigate why the directory wasn't created."
}

# --- Browser upload security, Phase 2: native-messaging host -----------
#
# Registers EndpointDlp.Agent.exe as the native-messaging host
# "com.aegisdlp.browser_host" for Chrome and Edge, machine-wide (HKLM), for
# the extension ids in appsettings.json (Agent:BrowserExtensionAllowedIds).
# This only lets the Aegis-DLP extension TALK to the agent; it does not
# install the extension. Installing it is an enterprise-policy decision
# (ExtensionInstallForcelist) -- see docs/browser-upload-security.md.
$hostName = "com.aegisdlp.browser_host"
$settings = Get-Content (Join-Path $InstallDir "appsettings.json") -Raw | ConvertFrom-Json
$extensionIds = @($settings.Agent.BrowserExtensionAllowedIds)
if ($extensionIds.Count -eq 0) { $extensionIds = @("bhkdnhmbcfdkgnibeekknmpkfhkdjgbn") }
$manifestPath = Join-Path $InstallDir "$hostName.json"
[ordered]@{
    name            = $hostName
    description     = "Aegis-DLP browser upload protection"
    path            = $exePath
    type            = "stdio"
    allowed_origins = @($extensionIds | ForEach-Object { "chrome-extension://$_/" })
} | ConvertTo-Json | Set-Content -Path $manifestPath -Encoding utf8
foreach ($key in @("HKLM:\SOFTWARE\Google\Chrome\NativeMessagingHosts\$hostName", "HKLM:\SOFTWARE\Microsoft\Edge\NativeMessagingHosts\$hostName")) {
    New-Item -Path $key -Force | Out-Null
    Set-ItemProperty -Path $key -Name "(default)" -Value $manifestPath
}
Write-Host "Registered native-messaging host $hostName for Chrome and Edge (extension ids: $($extensionIds -join ', '))."

Write-Host ""
Write-Host "Installed and started '$ServiceName'."
Write-Host "Config/token: $env:ProgramData\EndpointDLP\config.json"
Write-Host "Log file:     $env:ProgramData\EndpointDLP\logs\agent.log"