#Requires -RunAsAdministrator
<#
  Publishes the agent and installs it as a Windows Service.

  Usage:
    .\install.ps1 -EnrollmentCode "ABCD2345" -ManagerUrl "http://manager-host:4000"

  Get an enrollment code from the manager console's "Add computer" button
  first -- it's single-use and expires after 24h, so generate it right
  before you run this.

  Upgrade in place (service already installed): run it again with no
  arguments:
    .\install.ps1
  The service keeps its definition (manager URL and flags), device identity,
  policy cache and queues in %ProgramData%\EndpointDLP; only the binaries
  are replaced. Pass -ManagerUrl / -EnrollmentCode / -AllowInsecureHttp only
  to change them.

  Tamper protection: the old service is stopped as an AUTHORIZED stop and
  the new one started as a SANCTIONED restart (tools\AgentServiceLifecycle.ps1),
  so an install or upgrade raises no tamper_attempt alert, and Service
  Recovery cannot restart the old binary while it is being replaced.
#>
[CmdletBinding()]
param(
    # Required for a first install; not needed to upgrade an installed agent.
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
. (Join-Path $scriptDir "tools\AgentServiceLifecycle.ps1")

$existing = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
if (-not $existing -and -not $EnrollmentCode) {
    throw "-EnrollmentCode is required for a first install (service '$ServiceName' is not installed)."
}

Write-Host "Publishing agent (framework-dependent; target machine needs the .NET 8 runtime)..."
dotnet publish "$scriptDir" -c Release -o $publishDir
if ($LASTEXITCODE -ne 0) {
    throw "dotnet publish failed."
}

$exePath = Join-Path $InstallDir "EndpointDlp.Agent.exe"
$reconfigure = -not $existing -or $PSBoundParameters.ContainsKey('ManagerUrl') -or $PSBoundParameters.ContainsKey('EnrollmentCode') -or $AllowInsecureHttp
if ($reconfigure) {
    $binPath = "`"$exePath`" --Agent:ManagerBaseUrl=$ManagerUrl"
    if ($EnrollmentCode) { $binPath += " --Agent:EnrollmentCode=$EnrollmentCode" }
    if ($AllowInsecureHttp) {
        $binPath += " --Agent:AllowInsecureHttp=true"
        Write-Warning "AllowInsecureHttp is set -- the agent's bearer token will travel in cleartext to $ManagerUrl. Lab/testing use only."
    }
}
else {
    # Upgrade: keep the installed arguments, point them at this install directory.
    $current = (Get-CimInstance Win32_Service -Filter "Name='$ServiceName'").PathName
    $arguments = Get-ServiceArguments $current
    $binPath = "`"$exePath`"$arguments"
}

if ($existing) {
    # Authorized stop BEFORE the copy: the running agent holds its binaries
    # open, and a plain Stop-Service would be refused by the tamper guard
    # and reported as a tamper_attempt.
    Write-Host "Upgrading service '$ServiceName': authorized stop of the installed agent..."
    Stop-AgentAuthorized -ServiceName $ServiceName
}

# Copies of the agent that the service does not own still hold its files
# open: the browser's native-messaging host (started by Chrome / Edge for the
# Aegis extension; the extension reconnects on its own) and session helpers
# left behind. Only processes running from this install directory.
$installPrefix = [System.IO.Path]::GetFullPath($InstallDir).TrimEnd('\') + '\'
$leftovers = @(Get-CimInstance Win32_Process | Where-Object { $_.ExecutablePath -and $_.ExecutablePath.StartsWith($installPrefix, [System.StringComparison]::OrdinalIgnoreCase) })
foreach ($p in $leftovers) {
    $role = if ($p.CommandLine -match 'chrome-extension://') { 'browser native-messaging host' } else { 'agent helper' }
    Write-Host "Closing $role (PID $($p.ProcessId)) so its files can be replaced..."
    Stop-Process -Id $p.ProcessId -Force -ErrorAction SilentlyContinue
}
if ($leftovers.Count) { Start-Sleep -Milliseconds 500 }

try {
    Write-Host "Installing to $InstallDir ..."
    New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
    # The SCM reports "Stopped" before the old process has fully exited, and
    # until then its DLLs stay locked. A session helper or a browser's
    # native-messaging host (same exe) holds them too.
    $deadline = (Get-Date).AddSeconds(60)
    while (($holders = @(Get-Process -Name 'EndpointDlp.Agent' -ErrorAction SilentlyContinue | Where-Object { $_.Path -eq $exePath })) -and (Get-Date) -lt $deadline) {
        Start-Sleep -Seconds 1
    }
    if ($holders) {
        throw "Agent process(es) $($holders.Id -join ', ') still running from $InstallDir after 60 s. Close Chrome and Edge, then run install.ps1 again."
    }
    # A virus scanner can hold a file for a moment as well: retry briefly.
    for ($attempt = 1; ; $attempt++) {
        try { Copy-Item "$publishDir\*" $InstallDir -Recurse -Force; break }
        catch [System.IO.IOException] {
            if ($attempt -ge 10) { throw }
            Write-Host "  A file is still in use; retrying ($attempt/10)..."
            Start-Sleep -Seconds 3
        }
    }

    if ($existing) {
        # Win32_Service.Change, not "sc.exe config binPath= ...": Windows
        # PowerShell 5.1 mangles the embedded quotes of the exe path on a
        # native command line (sc.exe then fails with 1639).
        $svcObject = Get-CimInstance Win32_Service -Filter "Name='$ServiceName'"
        $change = Invoke-CimMethod -InputObject $svcObject -MethodName Change -Arguments @{ PathName = $binPath; StartMode = 'Automatic' }
        if ($change.ReturnValue -ne 0) { throw "Win32_Service.Change($ServiceName) failed ($($change.ReturnValue))." }
        Write-Host "Service '$ServiceName' updated in place$(if ($reconfigure) { " -> $ManagerUrl" } else { ' (manager URL and flags kept)' })."
    }
    else {
        Write-Host "Creating service '$ServiceName' -> $ManagerUrl ..."
        New-Service -Name $ServiceName -BinaryPathName $binPath -StartupType Automatic -DisplayName "Endpoint DLP Agent" -Description "Endpoint DLP Agent - registers with the Manager and sends periodic heartbeats." | Out-Null
    }
}
catch {
    # Keep the install error: it is the one reported, even if the restart
    # below fails too (Resume-AgentAfterFailedUpgrade only warns).
    $installError = $_
    if ($existing) {
        Write-Warning "Install failed; starting the agent again with its previous service definition (Service Recovery restored). Binaries already copied stay in place."
        Resume-AgentAfterFailedUpgrade -ServiceName $ServiceName | Out-Null
    }
    throw $installError
}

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
# This is a deliberate trade-off, not something to apply blindly: every
# path that stops this service on purpose has to account for it --
# ExecuteRestartAgent's own detached-helper restart, an admin-authorized
# uninstall (uninstall.ps1), and this script's upgrade / tools\Restart-Agent.ps1
# (tools\AgentServiceLifecycle.ps1: authorized-stop + expected-restart
# markers, recovery off only while the service is meant to be down).
#
# Start-AgentAuthorized turns recovery on (the settings above) and starts
# the service with expected-restart.marker in place, so a first install or
# an upgrade more than 3 minutes after boot is not reported as tampering.
Write-Host "Configuring service failure-action recovery (auto-restart, including on intentional stop) and starting..."
if (-not (Start-AgentAuthorized -ServiceName $ServiceName)) {
    Write-Warning "The agent has not confirmed a sanctioned start yet; check $env:ProgramData\EndpointDLP\logs\agent.log."
}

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
# A missing setting is $null, and @($null) has one (empty) element: drop
# blanks before falling back, or the host would allow "chrome-extension:///".
$extensionIds = @($settings.Agent.BrowserExtensionAllowedIds | Where-Object { $_ -match '^[a-p]{32}$' })
if ($extensionIds.Count -eq 0) { $extensionIds = @("bhkdnhmbcfdkgnibeekknmpkfhkdjgbn") }
$manifestPath = Join-Path $InstallDir "$hostName.json"
[ordered]@{
    name            = $hostName
    description     = "Aegis-DLP browser upload protection"
    path            = $exePath
    type            = "stdio"
    allowed_origins = @($extensionIds | ForEach-Object { "chrome-extension://$_/" })
} | ConvertTo-Json | ForEach-Object {
    # UTF-8 without a byte-order mark (Windows PowerShell's -Encoding utf8 adds one).
    [System.IO.File]::WriteAllText($manifestPath, $_, (New-Object System.Text.UTF8Encoding($false)))
}
foreach ($key in @("HKLM:\SOFTWARE\Google\Chrome\NativeMessagingHosts\$hostName", "HKLM:\SOFTWARE\Microsoft\Edge\NativeMessagingHosts\$hostName")) {
    New-Item -Path $key -Force | Out-Null
    Set-ItemProperty -Path $key -Name "(default)" -Value $manifestPath
}
Write-Host "Registered native-messaging host $hostName for Chrome and Edge (extension ids: $($extensionIds -join ', '))."

Write-Host ""
Write-Host "Installed and started '$ServiceName'."
Write-Host "Config/token: $env:ProgramData\EndpointDLP\config.json"
Write-Host "Log file:     $env:ProgramData\EndpointDLP\logs\agent.log"