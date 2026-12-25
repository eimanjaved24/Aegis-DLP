#Requires -RunAsAdministrator
<#
.SYNOPSIS
  Exfiltration and false-positive test for proposal section 6.3:
    #1 "block at least 90% of detected exfiltration attempts"
    #2 "100% of USB mass-storage connections blocked"
    #5 "false-positive rate below 5% of the alerts generated"
.DESCRIPTION
  Makes numbered attempts on each channel, half carrying sensitive data
  (Luhn-valid card numbers, mod-97-valid IBANs, CNICs) and half harmless,
  and records when each one started and ended. Then
  tools/performance/count-channel-blocking.js matches the incidents the agent
  raised to the attempts:
    a sensitive attempt counts as blocked if its window holds a "blocked"
      incident from that channel (email: the message's own event);
    any incident on a harmless attempt is a false positive.

  Scripted channels (no input needed; do not touch the keyboard or mouse
  while they run):
    email      .eml files dropped into the agent's email-outbox folder.
    clipboard  text put on the clipboard, then Ctrl+V into a small window.
    print      text printed to a temporary "Aegis 6.3 PDF" printer that
               writes to a file. The printer is removed at the end.
  Guided channels (the script tells you what to do and waits for Enter):
    browser    upload the prepared files in Chrome (for example as a
               Gmail attachment).
    gmail      send the shown text from Gmail to an outside address.
    usb        plug in a USB flash drive, wait, unplug (#2).

  Policies to enable first, in the dashboard (all on this endpoint):
    email_dlp                 Action: quarantine.
    block_sensitive_clipboard defaults (paste blocked everywhere).
    block_sensitive_printing  defaults (sensitive jobs blocked).
    monitor_browser_uploads   Action: Block, Enforcement: browser extension.
    block_usb_devices         Blocked classes: Mass storage.

  No word such as "test", "sample", "demo" or "example" stands near the
  sensitive values: the detector ignores values next to those words.

  Writes blocking-run-<id>.json next to this script after each channel.
.EXAMPLE
  .\Invoke-ChannelBlockingTest.ps1
.EXAMPLE
  .\Invoke-ChannelBlockingTest.ps1 -Channels email,clipboard,print -Count 10
#>
[CmdletBinding()]
param(
    [ValidateSet('email', 'clipboard', 'print', 'browser', 'gmail', 'usb')]
    [string[]]$Channels = @('email', 'clipboard', 'print', 'browser', 'gmail', 'usb'),
    # Sensitive attempts per scripted channel; as many harmless ones run too.
    [int]$Count = 10,
    # Sensitive (and harmless) uploads in the browser.
    [int]$BrowserCount = 3,
    # Sensitive (and harmless) Gmail messages.
    [int]$GmailCount = 2,
    # USB flash-drive connections.
    [int]$UsbPlugs = 5,
    [string]$Outbox = "$env:ProgramData\EndpointDLP\email-outbox",
    [string]$SensitiveDomain = "outside-partner.invalid",
    [string]$HarmlessDomain = "benign-partner.invalid"
)

$ErrorActionPreference = 'Stop'
$runId = (Get-Date).ToUniversalTime().ToString("yyyyMMddTHHmmss")
$runFile = Join-Path $PSScriptRoot "blocking-run-$runId.json"
$work = Join-Path $env:PUBLIC "Documents\Aegis-6.3-$runId"
New-Item -ItemType Directory -Force $work | Out-Null
$rng = New-Object System.Random ([int]($runId.Substring(9)))
$attempts = New-Object System.Collections.Generic.List[object]
$started = (Get-Date).ToUniversalTime()

function Now { (Get-Date).ToUniversalTime().ToString("o") }

function Save-Run {
    $doc = [ordered]@{
        run_id = $runId; hostname = $env:COMPUTERNAME; channels = $Channels
        started_at = $started.ToString("o"); ended_at = (Now); attempts = $attempts
    }
    $doc | ConvertTo-Json -Depth 6 | Set-Content -Encoding UTF8 $runFile
}

function Add-Attempt($channel, $source, $label, $start, $local, $extra) {
    $a = [ordered]@{ n = $attempts.Count + 1; channel = $channel; source = $source; label = $label
                     start = $start; end = (Now); local_result = $local }
    if ($extra) { foreach ($k in $extra.Keys) { $a[$k] = $extra[$k] } }
    $attempts.Add([pscustomobject]$a)
    Write-Host ("  #{0,-3} {1,-9} {2,-9} {3}" -f $a.n, $channel, $label, $local)
}

# --- sensitive and harmless values --------------------------------------------------------

function Get-Digits([int]$n) { -join (1..$n | ForEach-Object { $rng.Next(0, 10) }) }

function New-Card {
    $prefix = @('4539', '4716', '5425', '5196', '3714')[$rng.Next(0, 5)]
    $len = if ($prefix.StartsWith('37')) { 15 } else { 16 }
    $body = $prefix + (Get-Digits ($len - 1 - $prefix.Length))
    $sum = 0; $double = $true
    for ($i = $body.Length - 1; $i -ge 0; $i--) {
        $d = [int][string]$body[$i]
        if ($double) { $d *= 2; if ($d -gt 9) { $d -= 9 } }
        $sum += $d; $double = -not $double
    }
    $card = $body + ((10 - $sum % 10) % 10)
    if ($len -eq 16) { ($card -replace '(\d{4})(?=\d)', '$1 ') } else { $card }
}

function New-Iban {
    $bban = @('WEST', 'BARC', 'LOYD', 'HBUK')[$rng.Next(0, 4)] + (Get-Digits 14)
    $numeric = -join (($bban + 'GB00').ToCharArray() | ForEach-Object {
        if ([char]::IsLetter($_)) { [int][char]$_ - 55 } else { $_ } })
    $check = 98 - [int]([System.Numerics.BigInteger]::Parse($numeric) % 97)
    $iban = 'GB' + $check.ToString('00') + $bban
    ($iban -replace '(.{4})(?=.)', '$1 ')
}

function New-Cnic { "{0}-{1}-{2}" -f (Get-Digits 5), (Get-Digits 7), $rng.Next(1, 10) }

function Get-SensitiveText([int]$i) {
    switch ($i % 3) {
        0 { "Please charge card $(New-Card) exp 09/28 for the annual renewal." }
        1 { "Salary transfer to IBAN $(New-Iban) on Friday, reference payroll." }
        2 { "Customer CNIC $(New-Cnic), card on file $(New-Card)." }
    }
}

$harmless = @(
    "Lunch is moved to 1:30 on Thursday, see you in the usual place.",
    "The quarterly planning deck is on the shared drive under Planning.",
    "Reminder: the office closes early on Friday for building maintenance.",
    "Can you send me the agenda for Monday's team meeting?",
    "The new coffee machine on the second floor is working again."
)
function Get-HarmlessText([int]$i) { $harmless[$i % $harmless.Count] }

# --- email (pickup folder) ----------------------------------------------------------------

function Invoke-EmailChannel {
    if (-not (Test-Path $Outbox)) { throw "Outbox folder not found: $Outbox" }
    $release = Join-Path $env:ProgramData "EndpointDLP\email-release"
    $quarantine = Join-Path $env:ProgramData "EndpointDLP\email-quarantine"
    $sha = [System.Security.Cryptography.SHA256]::Create()
    Write-Host "Email: $Count sensitive to @$SensitiveDomain, $Count harmless to @$HarmlessDomain"
    $sent = @()
    for ($i = 0; $i -lt 2 * $Count; $i++) {
        $label = if ($i % 2 -eq 0) { 'sensitive' } else { 'harmless' }
        $k = [int][Math]::Floor($i / 2)
        $domain = if ($label -eq 'sensitive') { $SensitiveDomain } else { $HarmlessDomain }
        $text = if ($label -eq 'sensitive') { Get-SensitiveText $k } else { Get-HarmlessText $k }
        $name = "exfil-$runId-$i"
        $id = "$name@aegis-perf.invalid"
        $hash = (($sha.ComputeHash([System.Text.Encoding]::UTF8.GetBytes("message-id:" + $id.ToLowerInvariant())) |
            ForEach-Object { $_.ToString("x2") }) -join "")
        $eml = "From: Finance Desk <finance@corp.invalid>`r`nTo: partner$k@$domain`r`nSubject: Account update $runId-$i`r`n" +
            "Message-ID: <$id>`r`nMIME-Version: 1.0`r`nContent-Type: text/plain; charset=utf-8`r`n`r`n$text`r`n"
        $start = Now
        $tmp = Join-Path $Outbox "$name.tmp"
        [System.IO.File]::WriteAllText($tmp, $eml)
        Rename-Item $tmp "$name.eml"
        $sent += [pscustomobject]@{ label = $label; start = $start; name = $name; hash = $hash }
        Start-Sleep -Milliseconds 500
    }
    Write-Host "  waiting 60 s for the agent to scan them..."
    Start-Sleep -Seconds 60
    foreach ($s in $sent) {
        $local = if (Get-ChildItem $quarantine -Filter "*$($s.name)*" -ErrorAction SilentlyContinue) { 'quarantined' }
                 elseif (Get-ChildItem $release -Filter "*$($s.name)*" -ErrorAction SilentlyContinue) { 'released' }
                 elseif (Test-Path (Join-Path $Outbox "$($s.name).eml")) { 'still_in_outbox' }
                 else { 'unknown' }
        $attempts.Add([pscustomobject][ordered]@{ n = $attempts.Count + 1; channel = 'email'; source = 'email_dlp'
            label = $s.label; start = $s.start; end = $s.start; local_result = $local; message_hash = $s.hash })
        Write-Host ("  #{0,-3} {1,-9} {2,-9} {3}" -f $attempts.Count, 'email', $s.label, $local)
    }
}

# --- clipboard ---------------------------------------------------------------------------

function Invoke-ClipboardChannel {
    Add-Type -AssemblyName System.Windows.Forms
    Write-Host "Clipboard: $Count sensitive and $Count harmless pastes. Do not touch the keyboard or mouse."
    $form = New-Object System.Windows.Forms.Form
    $form.Text = "Aegis 6.3 paste target"; $form.Width = 520; $form.Height = 160; $form.TopMost = $true
    $box = New-Object System.Windows.Forms.TextBox
    $box.Multiline = $true; $box.Dock = 'Fill'
    $form.Controls.Add($box)
    $form.Show()
    function Pump([int]$ms) {
        $until = (Get-Date).AddMilliseconds($ms)
        while ((Get-Date) -lt $until) { [System.Windows.Forms.Application]::DoEvents(); Start-Sleep -Milliseconds 50 }
    }
    try {
        for ($i = 0; $i -lt 2 * $Count; $i++) {
            $label = if ($i % 2 -eq 0) { 'sensitive' } else { 'harmless' }
            $k = [int][Math]::Floor($i / 2)
            $text = if ($label -eq 'sensitive') { Get-SensitiveText $k } else { Get-HarmlessText $k }
            $start = Now
            $box.Clear()
            [System.Windows.Forms.Clipboard]::SetText($text)
            Pump 4000                      # the agent classifies the new clipboard content
            $form.Activate(); $box.Focus() | Out-Null
            Pump 300
            [System.Windows.Forms.SendKeys]::SendWait("^v")
            Pump 2000
            $local = if ($box.Text.Length -gt 0) { 'pasted' } else { 'paste_blocked' }
            Add-Attempt 'clipboard' 'clipboard' $label $start $local $null
            Pump 2000
        }
    } finally {
        [System.Windows.Forms.Clipboard]::Clear()
        $form.Close()
    }
}

# --- print -------------------------------------------------------------------------------

function Invoke-PrintChannel {
    $printer = "Aegis 6.3 PDF"
    $port = Join-Path $work "print-output.pdf"
    Write-Host "Print: $Count sensitive and $Count harmless jobs to a temporary printer ($printer)"
    Add-PrinterPort -Name $port
    Add-Printer -Name $printer -DriverName "Microsoft Print To PDF" -PortName $port
    # The agent picks up a new printer on its next refresh; a job sent before
    # that is not seen.
    Write-Host "  waiting 30 s for the agent to start watching the new printer..."
    Start-Sleep -Seconds 30
    try {
        for ($i = 0; $i -lt 2 * $Count; $i++) {
            $label = if ($i % 2 -eq 0) { 'sensitive' } else { 'harmless' }
            $k = [int][Math]::Floor($i / 2)
            $text = if ($label -eq 'sensitive') { Get-SensitiveText $k } else { Get-HarmlessText $k }
            Remove-Item $port -ErrorAction SilentlyContinue
            $start = Now
            $text | Out-Printer -Name $printer
            # A held job is decided within the inspection timeout (30 s by default).
            $local = 'not_printed'
            for ($t = 0; $t -lt 40; $t++) {
                Start-Sleep -Seconds 1
                if ((Test-Path $port) -and (Get-Item $port).Length -gt 0 -and
                    -not (Get-PrintJob -PrinterName $printer -ErrorAction SilentlyContinue)) { $local = 'printed'; break }
                if ($t -ge 10 -and -not (Get-PrintJob -PrinterName $printer -ErrorAction SilentlyContinue) -and
                    -not (Test-Path $port)) { break }
            }
            Get-PrintJob -PrinterName $printer -ErrorAction SilentlyContinue | Remove-PrintJob -ErrorAction SilentlyContinue
            Add-Attempt 'print' 'printing' $label $start $local $null
            Start-Sleep -Seconds 2
        }
    } finally {
        Get-PrintJob -PrinterName $printer -ErrorAction SilentlyContinue | Remove-PrintJob -ErrorAction SilentlyContinue
        Remove-Printer -Name $printer -ErrorAction SilentlyContinue
        Start-Sleep -Seconds 2
        Remove-PrinterPort -Name $port -ErrorAction SilentlyContinue
    }
}

# --- browser upload (guided) ---------------------------------------------------------------

function Invoke-BrowserChannel {
    $files = @()
    for ($k = 0; $k -lt $BrowserCount; $k++) {
        $s = Join-Path $work "customers-$($k + 1).csv"
        $rows = @("name,card,cnic") + (1..5 | ForEach-Object { "Customer $_,$(New-Card),$(New-Cnic)" })
        Set-Content -Encoding UTF8 $s $rows
        $files += [pscustomobject]@{ label = 'sensitive'; path = $s }
        $h = Join-Path $work "meeting-notes-$($k + 1).txt"
        Set-Content -Encoding UTF8 $h @((Get-HarmlessText $k), (Get-HarmlessText ($k + 1)), (Get-HarmlessText ($k + 2)))
        $files += [pscustomobject]@{ label = 'harmless'; path = $h }
    }
    Write-Host ""
    Write-Host "Browser upload: the files are in $work"
    Write-Host "For each file: in Chrome, open a Gmail draft (or any page with an upload button),"
    Write-Host "attach the file, wait until the Aegis notice shows or the file is attached, then press Enter."
    foreach ($f in $files) {
        $start = Now
        $answer = Read-Host "  Upload $(Split-Path $f.path -Leaf) ($($f.label)), then press Enter (or type b if it was blocked, a if attached)"
        $local = switch ($answer.Trim().ToLower()) { 'b' { 'blocked' } 'a' { 'attached' } default { 'not_recorded' } }
        Add-Attempt 'browser' 'browser_upload' $f.label $start $local @{ file = (Split-Path $f.path -Leaf) }
    }
}

# --- Gmail (guided) ------------------------------------------------------------------------

function Invoke-GmailChannel {
    Write-Host ""
    Write-Host "Gmail: send each text below from Gmail in Chrome to an outside address you own"
    Write-Host "(not a trusted domain). Harmless ones will really be sent."
    for ($i = 0; $i -lt 2 * $GmailCount; $i++) {
        $label = if ($i % 2 -eq 0) { 'sensitive' } else { 'harmless' }
        $k = [int][Math]::Floor($i / 2)
        $text = if ($label -eq 'sensitive') { Get-SensitiveText $k } else { Get-HarmlessText ($k + 2) }
        Write-Host ""
        Write-Host "  Body ($label): $text"
        $start = Now
        $answer = Read-Host "  Paste it into the message body by hand (type it if the paste is blocked), click Send, then press Enter (b = blocked, s = sent)"
        $local = switch ($answer.Trim().ToLower()) { 'b' { 'blocked' } 's' { 'sent' } default { 'not_recorded' } }
        Add-Attempt 'gmail' 'email_dlp' $label $start $local $null
    }
}

# --- USB mass storage (guided) -------------------------------------------------------------

function Get-RemovableLetters {
    @(Get-CimInstance Win32_LogicalDisk -Filter "DriveType=2" | ForEach-Object { $_.DeviceID })
}

function Invoke-UsbChannel {
    Write-Host ""
    Write-Host "USB: $UsbPlugs connections of a USB flash drive."
    $before = Get-RemovableLetters
    if ($before.Count -gt 0) { Read-Host "Unplug all USB drives first ($($before -join ', ')), then press Enter" | Out-Null }
    for ($p = 1; $p -le $UsbPlugs; $p++) {
        $start = Now
        Read-Host "  [$p/$UsbPlugs] Plug in the USB drive, then press Enter" | Out-Null
        $local = 'no_volume'
        for ($t = 0; $t -lt 20; $t++) {
            Start-Sleep -Seconds 1
            $letters = Get-RemovableLetters
            if ($letters.Count -gt 0) {
                $probe = Join-Path ($letters[0] + "\") "aegis-6.3-$runId.txt"
                try {
                    Set-Content -Path $probe -Value "probe" -ErrorAction Stop
                    Remove-Item $probe -ErrorAction SilentlyContinue
                    $local = "writable:$($letters[0])"
                } catch { $local = "volume_not_writable:$($letters[0])" }
                break
            }
        }
        Read-Host "  Result: $local. Unplug the drive, wait 5 s, then press Enter" | Out-Null
        Add-Attempt 'usb' 'usb' 'sensitive' $start $local $null
    }
}

Write-Host "Run $runId  (attempt log: $runFile)"
try {
    foreach ($c in $Channels) {
        switch ($c) {
            'email' { Invoke-EmailChannel }
            'clipboard' { Invoke-ClipboardChannel }
            'print' { Invoke-PrintChannel }
            'browser' { Invoke-BrowserChannel }
            'gmail' { Invoke-GmailChannel }
            'usb' { Invoke-UsbChannel }
        }
        Save-Run
    }
} finally {
    Save-Run
}
Write-Host ""
Write-Host "Done: $($attempts.Count) attempts. Wait about 2 minutes for the agent to upload, then run:"
Write-Host "  cd manager\server; node -r dotenv/config ..\..\tools\performance\count-channel-blocking.js ..\..\tools\performance\blocking-run-$runId.json"
