#Requires -RunAsAdministrator
<#
  Verifies network monitoring (monitor_network) on an INSTALLED agent: the
  LocalSystem service's real ETW session (Microsoft-Windows-Kernel-Network
  and Microsoft-Windows-DNS-Client), compared with what the connection
  tables alone capture. Unit tests and non-elevated runs cannot cover this:
  a real-time ETW session needs Administrator / LocalSystem, so a
  development shell only ever sees access_denied.

  Nothing here changes the firewall, adapters or security settings. Network
  activity is local and harmless: TCP between this machine's own LAN
  address and a listener this script opens, one UDP socket, and DNS lookups
  of the IANA example domains.

  Prerequisites
    * This repo's current agent installed with install.ps1. On a machine
      that already has the agent, run ..\install.ps1 with no arguments: an
      in-place upgrade that keeps the service definition, device identity,
      policy cache and queues, and stops / starts the service through the
      tamper-protection markers (no tamper_attempt alert).
      -Step Status checks the installed binary has network monitoring.
    * The manager running with migration 0043, this endpoint enrolled, and an
      enabled monitor_network policy for this endpoint with default settings
      (ETW connections and DNS on, loopback off). Create it in the console.

  Run from an elevated Windows PowerShell 5.1 prompt, in this order:

    -Step Status      service account, installed version, whether the binary
                      contains network monitoring and TraceEvent, the ETW
                      session (exactly one "AegisDlp-Network"), its enabled
                      providers, and the agent.log [NETWORK] lines.
    -Step Generate    opens a listener on the LAN address; one connection
                      held for 40 s (seen by both polling and ETW); 10
                      connections of < 1 s each (shorter than the poll, so
                      expected from ETW only); one UDP socket for 40 s; DNS
                      lookups of example.com / example.org / example.net.
                      Writes run.json to -WorkDir.
    -Step Check       waits for the uploads, then reports per expectation
                      from network_events / network_health (needs
                      -ManagerEnv): ETW source rows for this script's PID,
                      short-lived connections seen by ETW vs the table, ETW
                      ports equal to the real ports (byte order), DNS rows
                      with answers, health status "running" with the port
                      byte order, events lost.
    -Step EtwRecovery stops ONLY the agent's own ETW session (logman stop
                      AegisDlp-Network -ets) and checks it is reported failed
                      and then restarted by the agent within ~2 minutes.
    -Step Restart     restarts the service as a SANCTIONED restart
                      (AgentServiceLifecycle.ps1, same markers as the
                      console's restart_agent; never a bare Restart-Service,
                      which the tamper guard refuses and reports), then
                      checks: the agent consumed both markers, no [TAMPER]
                      log line, Service Recovery is back on, exactly one
                      AegisDlp-Network session, and the queue drains.

    -ManagerEnv  path to the manager's server .env (SUPABASE_URL and
                 SUPABASE_SERVICE_ROLE_KEY), used read-only. Keys are never
                 printed.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidateSet('Status', 'Generate', 'Check', 'EtwRecovery', 'Restart')]
    [string]$Step,
    [string]$WorkDir = "$env:TEMP\AegisDlp-VerifyNetwork",
    [string]$ManagerEnv,
    [string]$ServiceName = 'EndpointDLPAgent'
)

$ErrorActionPreference = 'Stop'
. "$PSScriptRoot\AgentServiceLifecycle.ps1"
$SessionName = 'AegisDlp-Network'
$DataDir = "$env:ProgramData\EndpointDLP"
$Log = Join-Path $DataDir 'logs\agent.log'
New-Item -ItemType Directory -Force -Path $WorkDir | Out-Null
$results = New-Object System.Collections.Generic.List[string]
function Result([string]$name, [bool]$ok, [string]$detail = '') {
    $line = '{0} {1}{2}' -f ($(if ($ok) { 'PASS' } else { 'FAIL' })), $name, $(if ($detail) { " -- $detail" } else { '' })
    $results.Add($line); Write-Host $line
}
function Info([string]$text) { Write-Host "  $text" }

function Get-EtwSessions {
    $out = logman query -ets 2>$null
    @($out | Where-Object { $_ -match "^\s*$SessionName\s" })
}

function Read-ManagerEnv {
    if (-not $ManagerEnv) { throw '-ManagerEnv is required for this step.' }
    $vars = @{}
    foreach ($line in Get-Content $ManagerEnv) {
        if ($line -match '^\s*(SUPABASE_URL|SUPABASE_SERVICE_ROLE_KEY)\s*=\s*(.+?)\s*$') { $vars[$Matches[1]] = $Matches[2].Trim('"') }
    }
    if (-not $vars.SUPABASE_URL -or -not $vars.SUPABASE_SERVICE_ROLE_KEY) { throw 'SUPABASE_URL / SUPABASE_SERVICE_ROLE_KEY not found in -ManagerEnv.' }
    $vars
}

function Invoke-Rest([hashtable]$envVars, [string]$pathAndQuery) {
    $h = @{ apikey = $envVars.SUPABASE_SERVICE_ROLE_KEY; Authorization = "Bearer $($envVars.SUPABASE_SERVICE_ROLE_KEY)" }
    # Not the default "Mozilla/5.0 ... WindowsPowerShell" user agent: Supabase
    # refuses a secret API key from anything that looks like a browser.
    $r = Invoke-RestMethod -Uri "$($envVars.SUPABASE_URL)/rest/v1/$pathAndQuery" -Headers $h -Method Get -UserAgent 'AegisDlp-Verify/1.0'
    # Windows PowerShell 5.1 emits a JSON array as ONE object: unroll it into rows.
    foreach ($row in $r) { $row }
}

function Get-EndpointId { (Get-Content (Join-Path $DataDir 'config.json') -Raw | ConvertFrom-Json).EndpointId }

switch ($Step) {
    'Status' {
        $svc = Get-CimInstance Win32_Service -Filter "Name='$ServiceName'"
        Result 'agent service installed' ($null -ne $svc)
        if (-not $svc) { break }
        Result 'service runs as LocalSystem' ($svc.StartName -eq 'LocalSystem') $svc.StartName
        Result 'service running' ($svc.State -eq 'Running') $svc.State
        $flag = sc.exe qfailureflag $ServiceName | Select-String 'FAILURE_ACTIONS_ON_NONCRASH_FAILURES'
        Result 'tamper protection: Service Recovery on (failureflag TRUE)' ([bool]($flag -match 'TRUE')) "$flag".Trim()
        Result 'no leftover lifecycle markers' (-not (Test-Path $script:AuthorizedStopMarker) -and -not (Test-Path $script:ExpectedRestartMarker))
        $dir = Split-Path ($svc.PathName -replace '^"([^"]+)".*$', '$1')
        $dll = Join-Path $dir 'EndpointDlp.Agent.dll'
        Info "installed version: $((Get-Item $dll).VersionInfo.ProductVersion)"
        Result 'installed binary contains network monitoring' ([bool](Select-String -Path $dll -Pattern 'NetworkMonitor' -SimpleMatch -Quiet)) 'reinstall with install.ps1 if not'
        Result 'TraceEvent library installed' (Test-Path (Join-Path $dir 'Microsoft.Diagnostics.Tracing.TraceEvent.dll'))
        foreach ($p in 'Microsoft-Windows-Kernel-Network', 'Microsoft-Windows-DNS-Client') {
            $q = logman query providers $p 2>$null
            Result "provider registered: $p" ([bool]($q -match '\{[0-9A-Fa-f-]+\}'))
        }
        $sessions = Get-EtwSessions
        Result "exactly one $SessionName ETW session" ($sessions.Count -eq 1) "found $($sessions.Count)"
        if ($sessions.Count -ge 1) { logman query $SessionName -ets | Select-String 'Provider|Name:|Lost|Buffers' | ForEach-Object { Info $_.Line.Trim() } }
        if (Test-Path $Log) { Get-Content $Log -Tail 3000 | Select-String '\[NETWORK\]|monitor_network' | Select-Object -Last 8 | ForEach-Object { Info $_.Line } }
    }

    'Generate' {
        $lan = (Get-NetIPAddress -AddressFamily IPv4 | Where-Object { $_.IPAddress -notmatch '^(127\.|169\.254\.)' -and $_.AddressState -eq 'Preferred' } | Select-Object -First 1).IPAddress
        if (-not $lan) { throw 'No usable IPv4 LAN address found.' }
        $start = (Get-Date).ToUniversalTime()
        $listener = New-Object System.Net.Sockets.TcpListener ([System.Net.IPAddress]::Parse($lan)), 0
        $listener.Start()
        $port = $listener.LocalEndpoint.Port
        $held = New-Object System.Net.Sockets.TcpClient
        $held.Connect($lan, $port)
        $heldServer = $listener.AcceptTcpClient()
        $heldLocalPort = $held.Client.LocalEndPoint.Port
        $short = @()
        for ($i = 0; $i -lt 10; $i++) {
            $c = New-Object System.Net.Sockets.TcpClient
            $c.Connect($lan, $port)
            $s = $listener.AcceptTcpClient()
            $short += $c.Client.LocalEndPoint.Port
            Start-Sleep -Milliseconds 150
            $c.Close(); $s.Close()
        }
        $udp = New-Object System.Net.Sockets.UdpClient (New-Object System.Net.IPEndPoint ([System.Net.IPAddress]::Any), 0)
        $udpPort = $udp.Client.LocalEndPoint.Port
        $domains = 'example.com', 'example.org', 'example.net'
        foreach ($d in $domains) { Clear-DnsClientCache; Resolve-DnsName $d -Type A -ErrorAction SilentlyContinue | Out-Null }
        $run = [ordered]@{ started = $start.ToString('o'); pid = $PID; lan = $lan; listenPort = $port; heldLocalPort = $heldLocalPort; shortLocalPorts = $short; udpPort = $udpPort; domains = $domains }
        $run | ConvertTo-Json | Set-Content (Join-Path $WorkDir 'run.json') -Encoding utf8
        Info "pid $PID; listener $($lan):$port; held from :$heldLocalPort; 10 short-lived from $($short -join ','); udp :$udpPort; DNS $($domains -join ', ')"
        Info 'holding the long connection and the UDP socket for 40 s...'
        Start-Sleep -Seconds 40
        $held.Close(); $heldServer.Close(); $udp.Close(); $listener.Stop()
        Info 'done; run -Step Check in about 2 minutes (poll + upload intervals).'
    }

    'Check' {
        $run = Get-Content (Join-Path $WorkDir 'run.json') -Raw | ConvertFrom-Json
        $envVars = Read-ManagerEnv
        $ep = Get-EndpointId
        $since = [uri]::EscapeDataString($run.started)
        $rows = @(Invoke-Rest $envVars "network_events?select=event_type,source_type,sources,local_port,remote_port,tcp_state,closed_basis,process_id,process_name,dns_query_name,dns_response_addresses,observed_at&endpoint_id=eq.$ep&observed_at=gte.$since&order=observed_at&limit=1000")
        Info "$($rows.Count) network event(s) since $($run.started)"
        $mine = @($rows | Where-Object { $_.process_id -eq $run.pid })
        $etwMine = @($mine | Where-Object { $_.source_type -eq 'etw_kernel_network' -or ($_.sources -contains 'etw_kernel_network') })
        Result 'ETW Kernel-Network events for this script' ($etwMine.Count -gt 0) "$($etwMine.Count) row(s)"
        $held = @($mine | Where-Object { $_.local_port -eq $run.heldLocalPort -and $_.remote_port -eq $run.listenPort })
        Result 'held connection: ETW ports equal the real ports (byte order)' (($held | Where-Object { $_.sources -contains 'etw_kernel_network' }).Count -gt 0) "rows: $(($held | ForEach-Object { "$($_.event_type)/$($_.source_type)" }) -join ', ')"
        Result 'held connection also seen by the connection table' (($held | Where-Object { $_.sources -contains 'connection_table' }).Count -gt 0)
        $shortSeen = @($run.shortLocalPorts | Where-Object { $p = $_; $mine | Where-Object { $_.local_port -eq $p -and $_.remote_port -eq $run.listenPort } })
        $shortEtw = @($run.shortLocalPorts | Where-Object { $p = $_; $mine | Where-Object { $_.local_port -eq $p -and $_.source_type -eq 'etw_kernel_network' } })
        Info "short-lived (< 1 s): $($shortSeen.Count)/10 recorded, $($shortEtw.Count)/10 from ETW"
        Result 'short-lived connections captured by ETW' ($shortEtw.Count -ge 8) "$($shortEtw.Count)/10"
        $closedObserved = @($mine | Where-Object { $_.closed_basis -eq 'observed' })
        Result 'ETW close events observed' ($closedObserved.Count -gt 0) "$($closedObserved.Count) row(s)"
        $udpRow = @($mine | Where-Object { $_.event_type -like 'udp_*' -and $_.local_port -eq $run.udpPort })
        Result 'UDP endpoint recorded without a peer' ($udpRow.Count -gt 0 -and -not ($udpRow | Where-Object { $_.remote_port })) "$($udpRow.Count) row(s)"
        foreach ($d in $run.domains) {
            $dns = @($rows | Where-Object { $_.event_type -eq 'dns_query' -and $_.dns_query_name -eq $d })
            Result "DNS-Client event for $d" ($dns.Count -gt 0) "$(@($dns | Select-Object -First 1).dns_response_addresses -join ', ')"
        }
        $h = @(Invoke-Rest $envVars "network_health?select=reported_at,sources,events_dropped&endpoint_id=eq.$ep")
        if ($h.Count -eq 1) {
            $k = $h[0].sources.etw_kernel_network; $dnsH = $h[0].sources.etw_dns_client
            Result 'health: Kernel-Network running' ($k.status -eq 'running') "$($k.status); $($k.detail); events lost $($k.events_lost)"
            Result 'health: DNS-Client running' ($dnsH.status -eq 'running') "$($dnsH.status); events lost $($dnsH.events_lost)"
            Info "port byte order reported by the agent: $($k.detail)"
        }
        else { Result 'health row present' $false }
    }

    'EtwRecovery' {
        Result "agent ETW session present before the test" ((Get-EtwSessions).Count -eq 1)
        logman stop $SessionName -ets | Out-Null
        Info "stopped $SessionName; waiting up to 150 s for the agent to restart it..."
        $deadline = (Get-Date).AddSeconds(150); $back = $false
        while ((Get-Date) -lt $deadline) { Start-Sleep -Seconds 10; if ((Get-EtwSessions).Count -eq 1) { $back = $true; break } }
        Result 'agent restarted its ETW session' $back
        if (Test-Path $Log) { Get-Content $Log -Tail 2000 | Select-String 'ETW session' | Select-Object -Last 3 | ForEach-Object { Info $_.Line } }
    }

    'Restart' {
        $since = [DateTime]::UtcNow
        $sanctioned = Restart-AgentAuthorized -ServiceName $ServiceName
        Result 'agent recognised the restart as sanctioned (markers consumed)' $sanctioned
        Result 'no leftover lifecycle markers' (-not (Test-Path $script:AuthorizedStopMarker) -and -not (Test-Path $script:ExpectedRestartMarker))
        $flag = sc.exe qfailureflag $ServiceName | Select-String 'FAILURE_ACTIONS_ON_NONCRASH_FAILURES'
        Result 'Service Recovery back on after the restart' ([bool]($flag -match 'TRUE'))
        Start-Sleep -Seconds 20
        $tamper = @(Get-AgentTamperLines $since)
        Result 'no [TAMPER] lines for this restart' ($tamper.Count -eq 0) "$($tamper.Count) line(s)"
        $n = (Get-EtwSessions).Count
        Result "exactly one $SessionName session after a service restart" ($n -eq 1) "found $n"
        $q = Join-Path $DataDir 'network-events-queue.jsonl'
        if (Test-Path $q) { Info "network queue lines now: $((Get-Content $q | Measure-Object -Line).Lines) (should fall to ~0 within a minute)" }
    }
}

if ($results.Count -gt 0) {
    $report = Join-Path $WorkDir "report-$Step-$(Get-Date -Format yyyyMMdd-HHmmss).txt"
    $results | Set-Content $report -Encoding utf8
    Write-Host "Report: $report"
}
