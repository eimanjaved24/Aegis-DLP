#Requires -RunAsAdministrator
<#
.SYNOPSIS
  Force-installs the Aegis-DLP upload protection extension in Chrome and/or
  Edge through their documented enterprise policies (machine-wide), and
  optionally sets its managed fallback before it first reaches the agent.

.DESCRIPTION
  Writes only these policy values:
    HKLM\SOFTWARE\Policies\Google\Chrome\ExtensionInstallForcelist\<n>   = "<id>;<update url>"
    HKLM\SOFTWARE\Policies\Microsoft\Edge\ExtensionInstallForcelist\<n>  = "<id>;<update url>"
    ...\3rdparty\extensions\<id>\policy\fallback_mode                     (only with -FallbackMode)
  Force-installed extensions are visible to the user (chrome://extensions,
  edge://extensions) and can't be removed or disabled by them -- that is the
  browsers' managed-extension model, nothing hidden. Group Policy / Intune
  should be preferred in a managed fleet; this script is for single machines
  and labs. It is never run by the agent installer or by tests.

  The native-messaging host is registered by agent/install.ps1.

.PARAMETER UpdateUrl
  The extension's update URL: the Chrome Web Store / Edge Add-ons update URL
  after publishing, or your own update manifest for a self-hosted CRX.

.EXAMPLE
  .\Set-AegisExtensionPolicy.ps1 -UpdateUrl https://dlp.example.com/ext/updates.xml -Browser Edge -WhatIf
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter(Mandatory)] [string]$UpdateUrl,
    [string]$ExtensionId = "bhkdnhmbcfdkgnibeekknmpkfhkdjgbn",
    [ValidateSet("Chrome", "Edge", "Both")] [string]$Browser = "Both",
    [ValidateSet("fail_open", "fail_closed")] [string]$FallbackMode,
    [switch]$Remove
)

if ($ExtensionId -notmatch '^[a-p]{32}$') { throw "ExtensionId must be 32 characters a-p." }
if (-not $Remove -and -not ([Uri]::TryCreate($UpdateUrl, 'Absolute', [ref]$null) -and $UpdateUrl -like 'https://*')) {
    throw "UpdateUrl must be an https:// URL."
}

$roots = @()
if ($Browser -in "Chrome", "Both") { $roots += "HKLM:\SOFTWARE\Policies\Google\Chrome" }
if ($Browser -in "Edge", "Both") { $roots += "HKLM:\SOFTWARE\Policies\Microsoft\Edge" }

foreach ($root in $roots) {
    $list = Join-Path $root "ExtensionInstallForcelist"
    $entry = "$ExtensionId;$UpdateUrl"
    $existing = if (Test-Path $list) { Get-ItemProperty $list } else { $null }
    $names = if ($existing) { $existing.PSObject.Properties | Where-Object { $_.Name -match '^\d+$' } } else { @() }
    $ours = $names | Where-Object { $_.Value -like "$ExtensionId;*" }

    if ($Remove) {
        foreach ($p in $ours) {
            if ($PSCmdlet.ShouldProcess("$list\$($p.Name)", "Remove")) { Remove-ItemProperty -Path $list -Name $p.Name }
        }
        $managed = Join-Path $root "3rdparty\extensions\$ExtensionId"
        if ((Test-Path $managed) -and $PSCmdlet.ShouldProcess($managed, "Remove")) { Remove-Item $managed -Recurse -Force }
        continue
    }

    if (-not (Test-Path $list) -and $PSCmdlet.ShouldProcess($list, "Create")) { New-Item -Path $list -Force | Out-Null }
    $slot = if ($ours) { $ours[0].Name } else { [string](1 + (@($names | ForEach-Object { [int]$_.Name }) + 0 | Measure-Object -Maximum).Maximum) }
    if ($PSCmdlet.ShouldProcess("$list\$slot", "Set '$entry'")) {
        Set-ItemProperty -Path $list -Name $slot -Value $entry -Type String
    }
    if ($FallbackMode) {
        $policyKey = Join-Path $root "3rdparty\extensions\$ExtensionId\policy"
        if ($PSCmdlet.ShouldProcess($policyKey, "Set fallback_mode=$FallbackMode")) {
            New-Item -Path $policyKey -Force | Out-Null
            Set-ItemProperty -Path $policyKey -Name "fallback_mode" -Value $FallbackMode -Type String
        }
    }
}
Write-Host "Done. Check chrome://policy or edge://policy, then chrome://extensions / edge://extensions."
