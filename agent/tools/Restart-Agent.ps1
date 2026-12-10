#Requires -RunAsAdministrator
<#
  Restarts the installed agent service locally WITHOUT tripping its tamper
  protection: the same markers the console's restart_agent command uses
  (see AgentServiceLifecycle.ps1). A plain Restart-Service is refused by the
  agent, brought back by Service Recovery and reported as a critical
  tamper_attempt alert -- which is correct for an unauthorized stop.

  Prefer the console's restart_agent command when the manager is reachable:
  it is audited there. Use this from an elevated prompt on the machine.

    .\Restart-Agent.ps1
#>
[CmdletBinding()]
param([string]$ServiceName = 'EndpointDLPAgent')

$ErrorActionPreference = 'Stop'
. "$PSScriptRoot\AgentServiceLifecycle.ps1"

$since = [DateTime]::UtcNow
$sanctioned = Restart-AgentAuthorized -ServiceName $ServiceName
$tamper = @(Get-AgentTamperLines $since)
if ($tamper.Count -gt 0) {
    $tamper | ForEach-Object { Write-Warning $_ }
    throw 'The agent logged [TAMPER] lines during this restart.'
}
if (-not $sanctioned) { exit 1 }
