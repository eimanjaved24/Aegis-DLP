<#
  Authorized stop / start of the EndpointDLPAgent service, respecting the
  agent's tamper protection (README section 11). Dot-source it:

      . "$PSScriptRoot\AgentServiceLifecycle.ps1"

  Used by install.ps1 (install and in-place upgrade), Restart-Agent.ps1
  and Verify-NetworkMonitoring.ps1. Needs an elevated prompt: the markers
  live in %ProgramData%\EndpointDLP, writable only by SYSTEM and
  Administrators once install.ps1 has locked it down.

  Why this is needed. A plain Stop-Service / Restart-Service / "sc stop" is
  what the tamper protection is built to catch:
    * Worker.StopAsync refuses a clean stop without authorized-stop.marker
      and crash-exits, so Service Recovery (failureflag 1, restart after
      5 s) brings the service back;
    * the next startup without expected-restart.marker, more than 3 minutes
      after boot, reports a critical tamper_attempt alert.
  The sanctioned paths write the same markers the agent writes itself for
  the console's restart_agent command (RemoteCommandWorker), and switch
  Service Recovery off only while the service is meant to be down, so the
  SCM cannot start the old binary in the middle of an upgrade.

  Markers are never left behind: a stale authorized-stop.marker would let a
  later unauthorized stop go through cleanly, and a stale
  expected-restart.marker would hide the alert for it. Every path below
  removes what the agent did not consume, and says so.
#>

$script:AgentDataDir = Join-Path $env:ProgramData 'EndpointDLP'
$script:AuthorizedStopMarker = Join-Path $script:AgentDataDir 'authorized-stop.marker'
$script:ExpectedRestartMarker = Join-Path $script:AgentDataDir 'expected-restart.marker'
$script:AgentLog = Join-Path $script:AgentDataDir 'logs\agent.log'

function Write-AgentMarker([string]$path) {
    New-Item -ItemType Directory -Force -Path $script:AgentDataDir | Out-Null
    Set-Content -Path $path -Value ([DateTime]::UtcNow.ToString('o')) -Encoding ascii
}

function Remove-AgentMarker([string]$path, [string]$why) {
    if (Test-Path $path) {
        Remove-Item -Force $path
        if ($why) { Write-Warning "Removed $(Split-Path -Leaf $path): $why" }
    }
}

# Every sc.exe call goes through here and returns its exit code, so no
# caller can forget to check it (and tests can replace it).
function Invoke-ScExe {
    param([Parameter(Mandatory = $true)][AllowEmptyString()][string[]]$Arguments)
    & sc.exe @Arguments | Out-Null
    $LASTEXITCODE
}

# The empty value sc.exe needs for "actions= """ (clear all failure
# actions). A bare "actions=" with nothing after it is rejected by sc.exe
# as an invalid command line (1639) before it even opens the service.
# Windows PowerShell 5.1 drops an empty native argument, so it must pass
# the two quote characters literally; PowerShell 7.3+ (Standard argument
# passing) quotes an empty string itself.
function Get-ScEmptyValue {
    $mode = Get-Variable -Name PSNativeCommandArgumentPassing -ValueOnly -ErrorAction SilentlyContinue
    if ($mode -and "$mode" -ne 'Legacy') { return '' }
    '""'
}

# Service Recovery exactly as install.ps1 configures it (spec M).
function Enable-AgentRecovery([string]$ServiceName) {
    $code = Invoke-ScExe -Arguments @('failure', $ServiceName, 'reset=', '86400', 'actions=', 'restart/5000')
    if ($code -ne 0) { throw "sc.exe failure $ServiceName (enable recovery) failed ($code)." }
    $code = Invoke-ScExe -Arguments @('failureflag', $ServiceName, '1')
    if ($code -ne 0) { throw "sc.exe failureflag $ServiceName 1 failed ($code)." }
}

# Throws unless BOTH settings were changed: with either one still on, the
# SCM could restart the old binary in the middle of an upgrade.
function Disable-AgentRecovery([string]$ServiceName) {
    $code = Invoke-ScExe -Arguments @('failure', $ServiceName, 'reset=', '0', 'actions=', (Get-ScEmptyValue))
    if ($code -ne 0) { throw "Could not turn Service Recovery off: sc.exe failure $ServiceName failed ($code)." }
    $code = Invoke-ScExe -Arguments @('failureflag', $ServiceName, '0')
    if ($code -ne 0) { throw "Could not turn Service Recovery off: sc.exe failureflag $ServiceName 0 failed ($code)." }
}

# Best effort, for cleanup paths: never throws, so the error that sent us
# here is the one the caller reports.
function Restore-AgentRecovery([string]$ServiceName) {
    try { Enable-AgentRecovery $ServiceName; $true }
    catch { Write-Warning "Could not restore Service Recovery for '$ServiceName': $($_.Exception.Message) Re-run install.ps1 or set it with sc.exe failure / failureflag."; $false }
}

function Wait-AgentServiceStatus([string]$ServiceName, [string]$Status, [int]$TimeoutSec) {
    $svc = Get-Service -Name $ServiceName
    try { $svc.WaitForStatus($Status, [TimeSpan]::FromSeconds($TimeoutSec)); $true } catch { $false }
}

# Stops the service as an authorized stop. Service Recovery stays OFF
# afterwards: the caller starts the service again with Start-AgentAuthorized
# (which turns it back on), or is uninstalling.
function Stop-AgentAuthorized {
    param([Parameter(Mandatory = $true)][string]$ServiceName, [int]$TimeoutSec = 60)
    $svc = Get-Service -Name $ServiceName -ErrorAction Stop
    # Recovery off BEFORE any marker is written or the service is touched.
    # If it cannot be turned off, nothing has changed yet: put back what may
    # have been switched off, and stop here (the service keeps running).
    try { Disable-AgentRecovery $ServiceName }
    catch {
        $disableError = $_
        Restore-AgentRecovery $ServiceName | Out-Null
        throw $disableError
    }
    # expected-restart next: if the stop is refused by an older build and
    # the service comes back anyway, that restart is still ours.
    Write-AgentMarker $script:ExpectedRestartMarker
    if ($svc.Status -eq 'Stopped') {
        Write-Host "Service '$ServiceName' is already stopped."
        return
    }
    Write-AgentMarker $script:AuthorizedStopMarker
    try {
        Stop-Service -Name $ServiceName -Force -ErrorAction Stop
        if (-not (Wait-AgentServiceStatus $ServiceName 'Stopped' $TimeoutSec)) { throw "Service '$ServiceName' did not stop within $TimeoutSec s." }
    }
    catch {
        $stopError = $_
        Remove-AgentMarker $script:AuthorizedStopMarker
        Remove-AgentMarker $script:ExpectedRestartMarker
        Restore-AgentRecovery $ServiceName | Out-Null
        throw $stopError
    }
    # The agent deletes the marker when it honours it. Still there: a build
    # without the stop guard (or it crashed) -- never leave it for later.
    Remove-AgentMarker $script:AuthorizedStopMarker 'the stopped build did not consume it (no stop guard in that build?)'
    Write-Host "Service '$ServiceName' stopped (authorized; Service Recovery off until it is started again)."
}

# Starts the service as a sanctioned restart: Service Recovery back on,
# then waits for the agent to consume expected-restart.marker (its startup
# check ran and found the restart sanctioned: no tamper alert). Returns
# $true when it was consumed.
function Start-AgentAuthorized {
    param([Parameter(Mandatory = $true)][string]$ServiceName, [int]$TimeoutSec = 90)
    Write-AgentMarker $script:ExpectedRestartMarker
    try {
        Enable-AgentRecovery $ServiceName
        Start-Service -Name $ServiceName -ErrorAction Stop
    }
    catch {
        # Never leave the marker behind: it would excuse a later,
        # unauthorized restart.
        $startError = $_
        Remove-AgentMarker $script:ExpectedRestartMarker
        throw $startError
    }
    if (-not (Wait-AgentServiceStatus $ServiceName 'Running' 30)) { Write-Warning "Service '$ServiceName' is not running 30 s after start." }
    $deadline = (Get-Date).AddSeconds($TimeoutSec)
    while ((Get-Date) -lt $deadline -and (Test-Path $script:ExpectedRestartMarker)) { Start-Sleep -Milliseconds 500 }
    if (Test-Path $script:ExpectedRestartMarker) {
        Remove-AgentMarker $script:ExpectedRestartMarker "the agent did not reach its startup check within $TimeoutSec s (first registration still pending?). If it gets there later it may report a tamper_attempt for this start."
        return $false
    }
    Write-Host "Service '$ServiceName' started; the agent recognised the restart as sanctioned."
    return $true
}

function Restart-AgentAuthorized {
    param([Parameter(Mandatory = $true)][string]$ServiceName)
    Stop-AgentAuthorized -ServiceName $ServiceName
    Start-AgentAuthorized -ServiceName $ServiceName
}

# install.ps1's rollback after a failed upgrade: start the agent again with
# its previous service definition. Never throws -- the caller rethrows the
# install error, which must not be replaced by a failure here. Returns
# $true when the agent is running again.
function Resume-AgentAfterFailedUpgrade {
    param([Parameter(Mandatory = $true)][string]$ServiceName)
    try {
        Start-AgentAuthorized -ServiceName $ServiceName | Out-Null
        $true
    }
    catch {
        Write-Warning "Could not start '$ServiceName' again after the failed install: $($_.Exception.Message) The agent is STOPPED. Fix the cause, then run tools\Restart-Agent.ps1 (elevated) or install.ps1 again."
        $false
    }
}

# The arguments of a service command line (everything after the executable),
# with their leading space: '"C:\x\a.exe" --A=1' -> ' --A=1'.
function Get-ServiceArguments([string]$PathName) {
    if ($PathName -match '^\s*"[^"]*"(.*)$') { return $Matches[1] }
    if ($PathName -match '^\s*\S+(.*)$') { return $Matches[1] }
    ''
}

# [TAMPER] lines the agent logged at or after $Since (UTC).
function Get-AgentTamperLines([DateTime]$Since) {
    if (-not (Test-Path $script:AgentLog)) { return @() }
    $sinceUtc = $Since.ToUniversalTime()
    @(Get-Content $script:AgentLog -Tail 5000 | Where-Object {
            $_ -match '\[TAMPER\]' -and $_ -match '^(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}\.\d{3})Z' -and
            [DateTime]::ParseExact($Matches[1], 'yyyy-MM-dd HH:mm:ss.fff', [Globalization.CultureInfo]::InvariantCulture) -ge $sinceUtc
        })
}
