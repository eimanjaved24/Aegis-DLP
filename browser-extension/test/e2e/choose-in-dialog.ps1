<#
  Test helper: waits for a browser's native file-open dialog (#32770) and
  chooses -Path in it the way a user does -- the File name box has keyboard
  focus when the dialog opens, so the path is typed and Enter pressed.
  Used by run-dialog-e2e.mjs. (This Explorer dialog build does not expose
  its File name box reliably through UI Automation, so keystrokes are used.)
#>
param([Parameter(Mandatory)] [string]$Path, [int]$TimeoutSeconds = 20)
Add-Type -AssemblyName UIAutomationClient, UIAutomationTypes, System.Windows.Forms
Add-Type @"
using System; using System.Runtime.InteropServices;
public static class Fg { [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr h); }
"@
$deadline = (Get-Date).AddSeconds($TimeoutSeconds)
$root = [System.Windows.Automation.AutomationElement]::RootElement
$cond = New-Object System.Windows.Automation.PropertyCondition([System.Windows.Automation.AutomationElement]::ClassNameProperty, '#32770')
$dialog = $null
while (-not $dialog -and (Get-Date) -lt $deadline) {
    $browserPids = @(Get-Process chrome, msedge -ErrorAction SilentlyContinue | ForEach-Object Id)
    $dialog = $root.FindAll([System.Windows.Automation.TreeScope]::Descendants, $cond) |
        Where-Object { $browserPids -contains $_.Current.ProcessId -and $_.Current.Name -eq 'Open' } | Select-Object -First 1
    if (-not $dialog) { Start-Sleep -Milliseconds 250 }
}
if (-not $dialog) { Write-Error "no file dialog appeared"; exit 2 }
Start-Sleep -Milliseconds 1500 # let the dialog finish loading its folder view
[void][Fg]::SetForegroundWindow([IntPtr]$dialog.Current.NativeWindowHandle)
Start-Sleep -Milliseconds 300
$escaped = [regex]::Replace($Path, '[+^%~(){}\[\]]', '{$0}')
[System.Windows.Forms.SendKeys]::SendWait($escaped)
Start-Sleep -Milliseconds 300
[System.Windows.Forms.SendKeys]::SendWait('{ENTER}')
# Wait for the dialog to close.
while ((Get-Date) -lt $deadline) {
    try { [void]$dialog.Current.Name; Start-Sleep -Milliseconds 200 } catch { Write-Output "chosen"; exit 0 }
}
Write-Error "dialog did not close"
exit 3
