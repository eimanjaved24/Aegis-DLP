#Requires -RunAsAdministrator
<#
  Verifies the session helper on an INSTALLED agent: the LocalSystem
  service in Session 0 launching one helper into the interactive user's
  session and talking to it over the restricted named pipe. Unit tests can't
  cover this -- it needs the real service, a real logon session and a real
  logoff. Use a test machine or VM where you can log off.

  Run from an elevated Windows PowerShell 5.1 prompt in the interactive
  user's session, after install.ps1. Steps, in order:

    -Step Baseline   all clipboard/screen-text policies OFF
                     * service running, as LocalSystem, in Session 0
                     * no helper process and no helper pipe exist
    (enable monitor_clipboard for this endpoint in the manager)
    -Step Connected  * the policy reached the agent and started exactly one helper
                     * helper: not Session 0; in this prompt's session; runs as
                       this user, not SYSTEM; its parent is the service process
                     * exactly one helper pipe, named for that session
                     * no other process can open the live pipe (single
                       instance held by the helper), not even an elevated one
                     * log: "helper connected (pid N)" then the helper's status
                       line; no rejection, protocol or launch errors
    -Step Restart    kills the helper (the only change this script makes)
                     * the service notices and starts a NEW process with a
                       NEW pipe name; everything Connected checks, again
                     * the old pipe no longer exists (ERROR_FILE_NOT_FOUND)
                     * no leftover helper process
    (log off, log back on, open a new elevated prompt)
    -Step Relogon    * the old session's helper and pipe are gone
                     * the helper reported the session ending and the
                       service did NOT relaunch into the closing session
                     * the new session has a healthy helper (as Connected)
    (disable the policy in the manager)
    -Step PolicyOff  * no helper process, no helper pipe; log says why

  Reads the process list, the named-pipe list, the service configuration
  and agent.log. Apart from -Step Restart killing the helper, it changes
  nothing on the machine: its own state and report go to -WorkDir (default
  %TEMP%\AegisDlp-VerifySessionHelper). Safe to rerun any step; -Reset
  clears the saved state first.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidateSet("Baseline", "Connected", "Restart", "Relogon", "PolicyOff")]
    [string]$Step,
    [string]$ServiceName = "EndpointDLPAgent",
    [string]$LogPath = "$env:ProgramData\EndpointDLP\logs\agent.log",
    [string]$WorkDir = (Join-Path $env:TEMP "AegisDlp-VerifySessionHelper"),
    [int]$WaitSeconds = 60,
    [switch]$Reset
)

$ErrorActionPreference = "Stop"
$script:Failures = 0
$PipePrefix = "AegisDlp.SessionHelper."

New-Item -ItemType Directory -Force -Path $WorkDir | Out-Null
$StatePath = Join-Path $WorkDir "state.json"
$ReportPath = Join-Path $WorkDir "report.txt"
if ($Reset -and (Test-Path $StatePath)) { Remove-Item $StatePath }

function Out-Report([string]$line) {
    Write-Host $line
    Add-Content -Path $ReportPath -Value $line -Encoding UTF8
}

function Check([string]$name, [bool]$ok, [string]$detail = "") {
    if (-not $ok) { $script:Failures++ }
    $tag = if ($ok) { "PASS" } else { "FAIL" }
    Out-Report ("  [{0}] {1}{2}" -f $tag, $name, $(if ($detail) { " -- $detail" } else { "" }))
}

function Get-Helpers {
    # Helpers are the service's own executable in helper mode.
    @(Get-CimInstance Win32_Process -Filter "Name = '$($svc.ExeName)'" |
        Where-Object { $_.CommandLine -match '--internal-session-helper' } |
        ForEach-Object {
            $owner = Invoke-CimMethod -InputObject $_ -MethodName GetOwner
            [pscustomobject]@{
                Pid       = [int]$_.ProcessId
                ParentPid = [int]$_.ParentProcessId
                SessionId = [int]$_.SessionId
                User      = "$($owner.Domain)\$($owner.User)"
                Pipe      = if ($_.CommandLine -match '(AegisDlp\.SessionHelper\.\d+\.[0-9a-f]{32})') { $Matches[1] } else { "" }
            }
        })
}

function Get-HelperPipes {
    @([System.IO.Directory]::GetFiles("\\.\pipe\") |
        ForEach-Object { $_.Substring("\\.\pipe\".Length) } |
        Where-Object { $_.StartsWith($PipePrefix) })
}

function Get-Service-Info {
    $svc = Get-CimInstance Win32_Service -Filter "Name = '$ServiceName'"
    if (-not $svc) { throw "Service '$ServiceName' is not installed." }
    $proc = Get-CimInstance Win32_Process -Filter "ProcessId = $($svc.ProcessId)"
    if (-not $proc) { throw "Service '$ServiceName' is not running." }
    [pscustomobject]@{
        State = $svc.State; StartName = $svc.StartName; Pid = [int]$svc.ProcessId; SessionId = [int]$proc.SessionId
        ExeName = $proc.Name
    }
}

function My-Session {
    # The session this prompt runs in == the interactive user's session.
    [int](Get-Process -Id $PID).SessionId
}

function Log-Lines-Since([long]$offset) {
    if (-not (Test-Path $LogPath)) { return @() }
    $fs = [System.IO.File]::Open($LogPath, 'Open', 'Read', 'ReadWrite')
    try {
        if ($offset -gt $fs.Length) { $offset = 0 }   # rolled
        [void]$fs.Seek($offset, 'Begin')
        $text = (New-Object System.IO.StreamReader($fs)).ReadToEnd()
    } finally { $fs.Dispose() }
    @($text -split "`r?`n" | Where-Object { $_ -match '\[HELPER\]|Session helper' })
}

function Log-Length { if (Test-Path $LogPath) { (Get-Item $LogPath).Length } else { 0 } }

function Wait-Until([scriptblock]$cond, [int]$seconds) {
    $deadline = (Get-Date).AddSeconds($seconds)
    while ((Get-Date) -lt $deadline) {
        $r = & $cond
        if ($r) { return $r }
        Start-Sleep -Milliseconds 500
    }
    return $null
}

function Try-Connect([string]$pipe) {
    # One direct CreateFile on the pipe (NamedPipeClientStream.Connect on
    # .NET Framework retries a missing pipe until its timeout, hiding why).
    # "Connected" = opened (must never happen); otherwise the Win32 error:
    # 2 = no such pipe, 231 = its only instance is taken, 5 = ACL refused.
    $rc = [VerifyPipeSd]::Open("\\.\pipe\$pipe")
    switch ($rc) {
        0       { "Connected" }
        2       { "error 2 (ERROR_FILE_NOT_FOUND)" }
        5       { "error 5 (ERROR_ACCESS_DENIED)" }
        231     { "error 231 (ERROR_PIPE_BUSY)" }
        default { "error $rc" }
    }
}

Add-Type -TypeDefinition @'
using System; using System.Runtime.InteropServices;
public static class VerifyPipeSd {
  [DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true)] static extern IntPtr CreateFileW(string n, uint a, uint s, IntPtr sa, uint c, uint f, IntPtr t);
  [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr h);
  // 0 if the pipe opened for read/write (handle closed at once), else the Win32 error.
  public static int Open(string path) {
    IntPtr h = CreateFileW(path, 0xC0000000, 0, IntPtr.Zero, 3, 0, IntPtr.Zero);
    if (h == new IntPtr(-1)) return Marshal.GetLastWin32Error();
    CloseHandle(h); return 0;
  }
  [DllImport("advapi32.dll", CharSet=CharSet.Unicode)] static extern uint GetNamedSecurityInfoW(string name, int type, int info, IntPtr o, IntPtr g, IntPtr d, IntPtr s, out IntPtr sd);
  [DllImport("advapi32.dll", CharSet=CharSet.Unicode)] static extern bool ConvertSecurityDescriptorToStringSecurityDescriptorW(IntPtr sd, int rev, int info, out IntPtr str, out int len);
  [DllImport("kernel32.dll")] static extern IntPtr LocalFree(IntPtr p);
  // DACL as SDDL, or "error N" (231 = ERROR_PIPE_BUSY: the only instance is taken).
  public static string Sddl(string path) {
    IntPtr sd; uint rc = GetNamedSecurityInfoW(path, 1, 4, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, out sd);
    if (rc != 0) return "error " + rc;
    IntPtr s; int l; ConvertSecurityDescriptorToStringSecurityDescriptorW(sd, 1, 4, out s, out l);
    string r = Marshal.PtrToStringUni(s); LocalFree(s); LocalFree(sd); return r;
  }
}
'@

function Save-State($obj) { $obj | ConvertTo-Json -Depth 5 | Set-Content -Path $StatePath -Encoding UTF8 }
function Load-State { if (Test-Path $StatePath) { Get-Content $StatePath -Raw | ConvertFrom-Json } else { $null } }

# Checks 6 + 3: identity, session, parentage, pipe, ACL, and log evidence.
function Check-Helper-Healthy($svc, [int]$session, [long]$logOffset) {
    $helpers = @(Get-Helpers)
    Check "exactly one helper process" ($helpers.Count -eq 1) ("found {0}: {1}" -f $helpers.Count, (($helpers | ForEach-Object { "pid $($_.Pid)/session $($_.SessionId)" }) -join ", "))
    if ($helpers.Count -ne 1) { return $null }
    $h = $helpers[0]
    $expectedUser = "$env:USERDOMAIN\$env:USERNAME"
    Check "helper is NOT in Session 0" ($h.SessionId -ne 0) "session $($h.SessionId)"
    Check "helper is in the interactive user's session" ($h.SessionId -eq $session) "helper $($h.SessionId), this prompt $session"
    Check "helper runs as the interactive user (not SYSTEM)" ($h.User -ieq $expectedUser) "helper '$($h.User)', expected '$expectedUser'"
    Check "helper was launched by the service process" ($h.ParentPid -eq $svc.Pid) "parent $($h.ParentPid), service $($svc.Pid)"
    Check "helper pipe name is session-bound" ($h.Pipe -like "$PipePrefix$session.*") $h.Pipe

    $pipes = @(Get-HelperPipes)
    Check "exactly one helper pipe exists, and it's the helper's" ($pipes.Count -eq 1 -and $pipes[0] -eq $h.Pipe) ($pipes -join ", ")

    # A connected single-instance pipe can't be opened by anyone else, not even
    # to read its DACL (ERROR_PIPE_BUSY) -- that is itself the evidence that
    # no second client can attach. The DACL is covered by the pipe unit tests.
    $sddl = [VerifyPipeSd]::Sddl("\\.\pipe\$($h.Pipe)")
    if ($sddl -eq "error 231") {
        Check "pipe cannot be opened by another process (only instance held by the helper)" $true "ERROR_PIPE_BUSY even for DACL read"
    } elseif ($sddl -like "error *") {
        Out-Report "  [INFO] could not read pipe DACL ($sddl)"
    } else {
        Out-Report "  [INFO] pipe DACL: $sddl"
        $userSid = ([System.Security.Principal.WindowsIdentity]::GetCurrent()).User.Value
        $aceSids = @([regex]::Matches($sddl, '\(A;[^;]*;[^;]*;;;([^)]+)\)') | ForEach-Object { $_.Groups[1].Value })
        $unexpected = @($aceSids | Where-Object { $_ -ne 'SY' -and $_ -ne 'S-1-5-18' -and $_ -ne $userSid })
        Check "pipe DACL allows only SYSTEM + the session user" ($unexpected.Count -eq 0) ($unexpected -join ', ')
        Check "pipe DACL is protected (no inheritance)" ($sddl -match '^D:P')
    }

    # Single-instance pipe already held by the helper: another process (even
    # an elevated admin in the same session) must not get a connection.
    $probe = Try-Connect $h.Pipe
    Check "elevated non-helper process cannot connect to the live pipe" ($probe -match '^error (231|5) ') $probe

    $lines = Log-Lines-Since $logOffset
    $connected = @($lines | Where-Object { $_ -match "\[HELPER\] Session $($h.SessionId): helper connected \(pid $($h.Pid)\)" })
    Check "log: 'Session $($h.SessionId): helper connected (pid $($h.Pid))'" ($connected.Count -ge 1)
    $status = @($lines | Where-Object { $_ -match "\[HELPER\] Session $($h.SessionId): clipboard watching=" })
    Check "log: helper status report follows the connect" ($status.Count -ge 1) ($status | Select-Object -Last 1)
    $bad = @($lines | Where-Object { $_ -match 'rejected a pipe client|protocol violation|launch failed|did not connect|cannot resolve the session user' })
    Check "log: no rejection / protocol / launch errors" ($bad.Count -eq 0) ($bad -join " | ")
    return $h
}

# ---------------------------------------------------------------------------

$svc = Get-Service-Info
$session = My-Session
Out-Report ""
Out-Report ("=== {0}  {1}  (prompt session {2}, user {3}\{4}) ===" -f $Step, (Get-Date -Format s), $session, $env:USERDOMAIN, $env:USERNAME)
Out-Report ("  [INFO] service state={0} account={1} pid={2} session={3}" -f $svc.State, $svc.StartName, $svc.Pid, $svc.SessionId)
Check "service is running" ($svc.State -eq 'Running')
Check "service runs as LocalSystem" ($svc.StartName -eq 'LocalSystem')
Check "service process is in Session 0" ($svc.SessionId -eq 0)
Check "this prompt is in an interactive session (not 0)" ($session -ne 0)

switch ($Step) {
    "Baseline" {
        Check "no helper process while policies are off" (@(Get-Helpers).Count -eq 0)
        Check "no helper pipe while policies are off" (@(Get-HelperPipes).Count -eq 0)
        Save-State @{ LogOffset = (Log-Length) }
        Out-Report "  Next: enable monitor_clipboard for this endpoint, then run -Step Connected."
    }

    "Connected" {
        $state = Load-State
        $offset = if ($state) { [long]$state.LogOffset } else { 0 }
        Out-Report "  waiting up to $WaitSeconds s for the helper to connect..."
        [void](Wait-Until { (@(Get-Helpers).Count -ge 1) -and (@(Log-Lines-Since $offset) -match 'clipboard watching=').Count -ge 1 } $WaitSeconds)
        $h = Check-Helper-Healthy $svc $session $offset
        if ($h) { Save-State @{ LogOffset = (Log-Length); Helper = $h; Session = $session } }
    }

    "Restart" {
        $old = @(Get-Helpers)
        Check "a helper is running before the kill" ($old.Count -eq 1)
        if ($old.Count -ne 1) { break }
        $old = $old[0]
        $offset = Log-Length
        Out-Report "  killing helper pid $($old.Pid) (pipe $($old.Pipe))"
        Stop-Process -Id $old.Pid -Force

        $gone = Wait-Until { -not (Get-Process -Id $old.Pid -ErrorAction SilentlyContinue) } 10
        Check "old helper process exited" ([bool]$gone)
        $ended = Wait-Until { @(Log-Lines-Since $offset | Where-Object { $_ -match "Session $($old.SessionId): (helper ended; restarting|helper pipe closed|helper disconnected)" }).Count -ge 1 } 20
        Check "log: service noticed the helper ended" ([bool]$ended)

        Out-Report "  waiting up to $WaitSeconds s for the replacement (backoff 5 s + poll 5 s)..."
        [void](Wait-Until { $n = @(Get-Helpers); $n.Count -eq 1 -and $n[0].Pid -ne $old.Pid -and (@(Log-Lines-Since $offset) -match "helper connected \(pid $($n[0].Pid)\)").Count -ge 1 } $WaitSeconds)
        $new = Check-Helper-Healthy $svc $session $offset
        if ($new) {
            Check "replacement is a new process" ($new.Pid -ne $old.Pid) "old $($old.Pid), new $($new.Pid)"
            Check "replacement uses a new pipe name" ($new.Pipe -ne $old.Pipe) "old $($old.Pipe)"
        }
        Check "old pipe no longer exists" (-not (@(Get-HelperPipes) -contains $old.Pipe))
        $probe = Try-Connect $old.Pipe
        Check "old pipe cannot be connected to (no such pipe)" ($probe -match '^error 2 ') $probe
        $strays = @(Get-Helpers | Where-Object { $_.Pid -ne $new.Pid })
        Check "no stale helper process remains" ($strays.Count -eq 0) (($strays | ForEach-Object { $_.Pid }) -join ", ")
        if ($new) { Save-State @{ LogOffset = (Log-Length); Helper = $new; Session = $session } }
    }

    "Relogon" {
        $state = Load-State
        if (-not $state -or -not $state.Helper) { Out-Report "  no saved state -- run -Step Connected before logging off"; $script:Failures++; break }
        $prev = $state.Helper
        Out-Report "  previous helper: pid $($prev.Pid), session $($prev.SessionId), pipe $($prev.Pipe)"
        Check "previous helper process is gone" (-not (Get-Process -Id $prev.Pid -ErrorAction SilentlyContinue))
        Check "previous pipe is gone" (-not (@(Get-HelperPipes) -contains $prev.Pipe))
        $lines = Log-Lines-Since ([long]$state.LogOffset)
        $stopped = @($lines | Where-Object { $_ -match "Session $($prev.SessionId): (stopping helper \(session is no longer active\)|helper disconnected|helper pipe closed)" })
        Check "log: old session's helper was stopped/disconnected at logoff" ($stopped.Count -ge 1) ($stopped | Select-Object -First 1)
        $endingSeen = @($lines | Where-Object { $_ -match "Session $($prev.SessionId): helper reports the session is ending" })
        Check "log: helper reported the session ending" ($endingSeen.Count -ge 1)
        $relaunched = @($lines | Where-Object { $_ -match "Session $($prev.SessionId): (starting helper|helper ended; restarting)" })
        Check "log: no relaunch into the closing session" ($relaunched.Count -eq 0) ($relaunched -join " | ")
        [void](Wait-Until { (@(Get-Helpers).Count -ge 1) -and (@(Log-Lines-Since ([long]$state.LogOffset)) -match "Session ${session}: clipboard watching=").Count -ge 1 } $WaitSeconds)
        $h = Check-Helper-Healthy $svc $session ([long]$state.LogOffset)
        Out-Report ("  [INFO] session id after relogon: {0} (before: {1})" -f $session, $prev.SessionId)
        if ($h) { Save-State @{ LogOffset = (Log-Length); Helper = $h; Session = $session } }
    }

    "PolicyOff" {
        $state = Load-State
        $offset = if ($state) { [long]$state.LogOffset } else { 0 }
        Out-Report "  waiting up to $WaitSeconds s for the helper to stop..."
        [void](Wait-Until { @(Get-Helpers).Count -eq 0 -and @(Get-HelperPipes).Count -eq 0 } $WaitSeconds)
        Check "no helper process after disabling the policy" (@(Get-Helpers).Count -eq 0) ((@(Get-Helpers) | ForEach-Object { $_.Pid }) -join ", ")
        Check "no helper pipe after disabling the policy" (@(Get-HelperPipes).Count -eq 0) (@(Get-HelperPipes) -join ", ")
        $stopped = @(Log-Lines-Since $offset | Where-Object { $_ -match 'stopping helper \(no clipboard or screen-text policy is enabled\)' })
        Check "log: helper stopped because no policy is enabled" ($stopped.Count -ge 1)
        if ($state -and $state.Helper) {
            Check "last known helper pid $($state.Helper.Pid) is gone" (-not (Get-Process -Id $state.Helper.Pid -ErrorAction SilentlyContinue))
        }
    }
}

Out-Report ("  RESULT {0}: {1}" -f $Step, $(if ($script:Failures -eq 0) { "PASS" } else { "FAIL ($script:Failures)" }))
Out-Report "  report: $ReportPath"
if ($script:Failures -ne 0) { exit 1 }
