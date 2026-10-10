#Requires -RunAsAdministrator
<#
  Verifies print content inspection on an INSTALLED agent: the LocalSystem
  service reading real spool files written by the Windows print spooler.
  Unit tests and non-elevated runs can't cover this -- a normal user can't
  read %SystemRoot%\System32\spool\PRINTERS, so every job there reports
  inspection_failed (access denied). Nothing here loosens spool-folder
  permissions; the service's own identity does the reading.

  Prerequisites
    * The agent from this repo's current build installed with install.ps1
      (the script checks the installed binary has print security in it).
    * The manager running with migration 0038 applied, and this endpoint
      enrolled.
    * A block_sensitive_printing policy, enabled for this endpoint, with
      default settings (inspection on, sensitive -> block, everything else
      allowed). Create it in the console, not by a direct database insert.
    * "Microsoft Print to PDF" installed (default on Windows 10/11).

  Run from an elevated Windows PowerShell 5.1 prompt:

    -Step Submit   prints five synthetic jobs to Microsoft Print to PDF,
                   each writing to a file in -WorkDir (no dialog):
                     gdi-sensitive   a GDI document (System.Drawing) with a
                                     fake card number, IBAN, CNIC and
                                     password -> expect inspected, findings,
                                     blocked, no PDF written
                     gdi-benign      a GDI document with ordinary text
                                     -> expect inspected, clean, allowed, PDF
                     xps-sensitive   an XPS document submitted as XPS_PASS
                                     -> expect inspected, findings, blocked
                     raw-text        plain text sent as RAW -> expect
                                     inspected (text), findings, blocked
                     raw-pcl         the same text inside a PCL stream
                                     -> expect unsupported_format, no
                                     findings, the "not inspectable" action
                   A printer that refuses a datatype is reported, not hidden.
    -Step Check    waits for the decisions, then reports for each job: the
                   agent.log decision line, whether the output file exists,
                   and (with -ManagerEnv) the print_events row: inspection
                   status, masked findings, confidence, risk, decision,
                   outcome. Then scans agent.log, the agent's queue files,
                   the PDF outputs and the stored rows for the raw synthetic
                   values -- any hit is a FAIL.

    -ManagerEnv    path to the manager's server .env (SUPABASE_URL and
                   SUPABASE_SERVICE_ROLE_KEY); used read-only to fetch this
                   run's print_events rows. Keys are never printed.

  All values are synthetic: the card number is Luhn-valid but not a real or
  published test card; the IBAN is the ISO 13616 documentation example.
  The script's own state and report go to -WorkDir.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidateSet('Submit', 'Check')]
    [string]$Step,
    [string]$WorkDir = "$env:TEMP\AegisDlp-VerifyPrint",
    [string]$Printer = 'Microsoft Print to PDF',
    [string]$ServiceName = 'EndpointDLPAgent',
    [string]$ManagerEnv,
    [int]$WaitSeconds = 90
)

$ErrorActionPreference = 'Stop'
$LogPath = "$env:ProgramData\EndpointDLP\logs\agent.log"
$StatePath = Join-Path $WorkDir 'state.json'
$ReportPath = Join-Path $WorkDir 'report.txt'

# Synthetic sensitive values. RawValues are what must never appear anywhere
# except the job content itself.
$Card = '4532 0151 1283 0366'
$Iban = 'GB82 WEST 1234 5698 7654 32'
$Cnic = '35202-1234567-1'
$Password = 'Vq7#mXp2Lw9z'
$RawValues = @('4532015112830366', $Card, $Iban, 'GB82WEST12345698765432', $Cnic, $Password)
$SensitiveLines = @(
    'Payroll correction -- synthetic test data for Aegis-DLP print verification',
    "Card on file: $Card",
    "Refund IBAN: $Iban",
    "Employee CNIC: $Cnic",
    "Portal password: $Password",
    'Contact: payroll@contoso-health.org'
)
$BenignLines = @(
    'Weekly facilities update',
    'The third-floor meeting rooms are being repainted on Thursday.',
    'Please use the ground-floor rooms until Friday afternoon.'
)

$results = New-Object System.Collections.Generic.List[string]
function Say([string]$line) { Write-Host $line; $results.Add($line) | Out-Null }
function Pass([string]$what) { Say "  PASS  $what" }
function Fail([string]$what) { Say "  FAIL  $what"; $script:failed = $true }
function Info([string]$what) { Say "  info  $what" }
$script:failed = $false

Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class AegisRawPrint
{
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    public struct DOC_INFO_1 { public string pDocName; public string pOutputFile; public string pDatatype; }
    [DllImport("winspool.drv", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern bool OpenPrinter(string name, out IntPtr h, IntPtr defaults);
    [DllImport("winspool.drv", SetLastError = true)] static extern bool ClosePrinter(IntPtr h);
    [DllImport("winspool.drv", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern int StartDocPrinter(IntPtr h, int level, ref DOC_INFO_1 info);
    [DllImport("winspool.drv", SetLastError = true)] static extern bool StartPagePrinter(IntPtr h);
    [DllImport("winspool.drv", SetLastError = true)] static extern bool WritePrinter(IntPtr h, byte[] buf, int len, out int written);
    [DllImport("winspool.drv", SetLastError = true)] static extern bool EndPagePrinter(IntPtr h);
    [DllImport("winspool.drv", SetLastError = true)] static extern bool EndDocPrinter(IntPtr h);

    // Returns the job id, or a negative Win32 error.
    public static int Submit(string printer, string doc, string outputFile, string datatype, byte[] data)
    {
        IntPtr h;
        if (!OpenPrinter(printer, out h, IntPtr.Zero)) return -Marshal.GetLastWin32Error();
        try
        {
            var info = new DOC_INFO_1 { pDocName = doc, pOutputFile = outputFile, pDatatype = datatype };
            int job = StartDocPrinter(h, 1, ref info);
            if (job == 0) return -Marshal.GetLastWin32Error();
            int written;
            bool ok = StartPagePrinter(h) && WritePrinter(h, data, data.Length, out written) && EndPagePrinter(h);
            int err = ok ? 0 : Marshal.GetLastWin32Error();
            EndDocPrinter(h);
            return ok ? job : -err;
        }
        finally { ClosePrinter(h); }
    }
}
'@

function Get-JobIdByName([string]$documentName) {
    $job = Get-PrintJob -PrinterName $Printer -ErrorAction SilentlyContinue | Where-Object { $_.DocumentName -eq $documentName } | Select-Object -First 1
    if ($job) { return [int]$job.Id } else { return $null }
}

function Submit-Gdi([string]$documentName, [string[]]$lines, [string]$outputFile) {
    Add-Type -AssemblyName System.Drawing
    $doc = New-Object System.Drawing.Printing.PrintDocument
    $doc.DocumentName = $documentName
    $doc.PrinterSettings.PrinterName = $Printer
    $doc.PrinterSettings.PrintToFile = $true
    $doc.PrinterSettings.PrintFileName = $outputFile
    $doc.PrintController = New-Object System.Drawing.Printing.StandardPrintController
    $font = New-Object System.Drawing.Font('Arial', 12)
    $doc.add_PrintPage({
            param($sender, $e)
            $y = 80
            foreach ($l in $lines) { $e.Graphics.DrawString($l, $font, [System.Drawing.Brushes]::Black, 80, $y); $y += 28 }
            $e.HasMorePages = $false
        }.GetNewClosure())
    $doc.Print()
    $doc.Dispose()
    return Get-JobIdByName $documentName
}

function New-SensitiveXps {
    # A one-page XPS package built by WPF -- the same format the v4 print
    # path spools.
    Add-Type -AssemblyName PresentationFramework, PresentationCore, WindowsBase, ReachFramework, System.Printing
    $path = Join-Path $WorkDir 'sensitive.xps'
    if (Test-Path $path) { Remove-Item $path -Force }
    $package = [System.Windows.Xps.Packaging.XpsDocument]::new($path, [System.IO.FileAccess]::ReadWrite)
    try {
        $writer = [System.Windows.Xps.Packaging.XpsDocument]::CreateXpsDocumentWriter($package)
        $page = New-Object System.Windows.Documents.FixedPage
        $page.Width = 816; $page.Height = 1056
        $block = New-Object System.Windows.Controls.TextBlock
        $block.Text = ($SensitiveLines -join "`n")
        $block.FontSize = 16
        [System.Windows.Documents.FixedPage]::SetLeft($block, 80)
        [System.Windows.Documents.FixedPage]::SetTop($block, 80)
        $page.Children.Add($block) | Out-Null
        $page.Measure([System.Windows.Size]::new(816, 1056))
        $page.Arrange([System.Windows.Rect]::new(0, 0, 816, 1056))
        $page.UpdateLayout()
        $writer.Write($page)
    }
    finally { $package.Close() }
    return $path
}

function Read-JsonFile([string]$path) { Get-Content $path -Raw | ConvertFrom-Json }

# --- preconditions --------------------------------------------------------

Say "Aegis-DLP print inspection verification -- step $Step -- $(Get-Date -Format o)"
$service = Get-CimInstance Win32_Service -Filter "Name='$ServiceName'"
if (-not $service) { throw "Service '$ServiceName' is not installed. Run agent\install.ps1 first." }
if ($service.State -ne 'Running') { Fail "service is $($service.State), not Running" } else { Pass 'service running' }
if ($service.StartName -ne 'LocalSystem') { Fail "service runs as '$($service.StartName)', not LocalSystem" } else { Pass 'service runs as LocalSystem' }
$installDir = Split-Path ($service.PathName.Trim('"') -replace '"\s.*$', '') -Parent
$dll = Join-Path $installDir 'EndpointDlp.Agent.dll'
if (-not (Select-String -Path $dll -Pattern 'PrintContentInspector' -SimpleMatch -Quiet -Encoding UTF8)) {
    Fail "the installed agent ($dll) predates print security -- reinstall from this repo with install.ps1"
}
else { Pass 'installed agent includes print security' }
if (-not (Get-Printer -Name $Printer -ErrorAction SilentlyContinue)) { throw "Printer '$Printer' is not installed." }
New-Item -ItemType Directory -Force -Path $WorkDir | Out-Null

if ($Step -eq 'Submit') {
    $run = (Get-Date -Format 'yyyyMMddHHmmss')
    $jobs = @()
    $plain = [System.Text.Encoding]::ASCII.GetBytes(($SensitiveLines -join "`r`n") + "`r`n")
    $esc = [char]27
    $pcl = [System.Text.Encoding]::ASCII.GetBytes("$esc" + 'E' + "$esc&l0O$esc(s0p12h10v0s0b3T" + ($SensitiveLines -join "`r`n") + "`r`n$esc" + 'E')
    $xps = New-SensitiveXps
    $cases = @(
        @{ Case = 'gdi-sensitive'; Kind = 'gdi'; Lines = $SensitiveLines; Expect = 'inspected, findings, blocked, no PDF' },
        @{ Case = 'gdi-benign'; Kind = 'gdi'; Lines = $BenignLines; Expect = 'inspected, clean, allowed, PDF written' },
        @{ Case = 'xps-sensitive'; Kind = 'raw'; Datatype = 'XPS_PASS'; Data = [System.IO.File]::ReadAllBytes($xps); Expect = 'inspected, findings, blocked, no PDF' },
        @{ Case = 'raw-text'; Kind = 'raw'; Datatype = 'RAW'; Data = $plain; Expect = 'inspected (text), findings, blocked' },
        @{ Case = 'raw-pcl'; Kind = 'raw'; Datatype = 'RAW'; Data = $pcl; Expect = 'unsupported_format, no findings, not-inspectable action' }
    )
    foreach ($c in $cases) {
        $name = "AegisPrintVerify-$run-$($c.Case)"
        $out = Join-Path $WorkDir "$name.pdf"
        $jobId = $null; $submitError = $null
        try {
            if ($c.Kind -eq 'gdi') { $jobId = Submit-Gdi $name $c.Lines $out }
            else {
                $r = [AegisRawPrint]::Submit($Printer, $name, $out, $c.Datatype, $c.Data)
                if ($r -lt 0) { $submitError = "Win32 error $(-$r) (the printer may not accept datatype $($c.Datatype))" } else { $jobId = $r }
            }
        }
        catch { $submitError = $_.Exception.Message }
        if ($submitError) { Info "$($c.Case): not submitted -- $submitError" }
        else { Info "$($c.Case): submitted as '$name' (job $(if ($jobId) { $jobId } else { 'id not captured' })); expect $($c.Expect)" }
        $jobs += [pscustomobject]@{ Case = $c.Case; Name = $name; JobId = $jobId; Output = $out; SubmitError = $submitError; Expect = $c.Expect; SubmittedAt = (Get-Date).ToUniversalTime().ToString('o') }
    }
    [pscustomobject]@{ Run = $run; Jobs = $jobs } | ConvertTo-Json -Depth 4 | Set-Content -Path $StatePath -Encoding UTF8
    Say "Submitted. Next: .\Verify-PrintInspection.ps1 -Step Check -ManagerEnv <manager\server\.env>"
}
else {
    if (-not (Test-Path $StatePath)) { throw 'Run -Step Submit first.' }
    $state = Read-JsonFile $StatePath
    Say "Run $($state.Run): waiting up to $WaitSeconds s for the agent's decisions and upload..."
    $deadline = (Get-Date).AddSeconds($WaitSeconds)
    $rows = @()
    $haveDb = $false
    if ($ManagerEnv) {
        $serverDir = Split-Path (Resolve-Path $ManagerEnv) -Parent
        $query = Join-Path $WorkDir 'query.js'
        @'
// Read-only: this run's print_events rows. Never prints keys.
const path = require('path');
const [serverDir, envPath, prefix] = process.argv.slice(2);
require(path.join(serverDir, 'node_modules/dotenv')).config({ path: envPath });
const { createClient } = require(path.join(serverDir, 'node_modules/@supabase/supabase-js'));
const db = createClient(process.env.SUPABASE_URL, process.env.SUPABASE_SERVICE_ROLE_KEY, { auth: { persistSession: false } });
db.from('print_events').select('*').like('document_name', `${prefix}%`).then(({ data, error }) => {
  if (error) { console.error(error.message); process.exit(2); }
  process.stdout.write(JSON.stringify(data));
});
'@ | Set-Content -Path $query -Encoding UTF8
    }
    do {
        Start-Sleep -Seconds 5
        if ($ManagerEnv) {
            $json = & node $query $serverDir (Resolve-Path $ManagerEnv) "AegisPrintVerify-$($state.Run)-"
            if ($LASTEXITCODE -eq 0 -and $json) { $rows = @($json | ConvertFrom-Json); $haveDb = $true }
        }
        $submitted = @($state.Jobs | Where-Object { -not $_.SubmitError }).Count
    } while ((Get-Date) -lt $deadline -and $ManagerEnv -and $rows.Count -lt $submitted)

    $log = if (Test-Path $LogPath) { Get-Content $LogPath -Raw } else { '' }
    foreach ($j in $state.Jobs) {
        Say ""
        Say "[$($j.Case)] '$($j.Name)' -- expected: $($j.Expect)"
        if ($j.SubmitError) { Info "not submitted: $($j.SubmitError)"; continue }
        $row = $rows | Where-Object { $_.document_name -eq $j.Name } | Select-Object -First 1
        # GDI jobs don't return a job id to the submitter; the stored row has it.
        $jobId = if ($j.JobId) { $j.JobId } elseif ($row) { $row.job_id } else { $null }
        if ($jobId) {
            $line = [regex]::Matches($log, "\[PRINT\] Job $jobId on '$([regex]::Escape($Printer))'[^\r\n]*") | Select-Object -Last 1
            if ($line) { Info "agent.log: $($line.Value)" } else { Info "agent.log: no decision line for job $jobId" }
        }
        else { Info 'agent.log: job id unknown (no stored row)' }
        # Blocked jobs must leave no output. RAW jobs leave an empty file even
        # when printed (the PDF driver renders nothing from RAW data).
        Info ("output file: " + $(if (Test-Path $j.Output) { "written ($((Get-Item $j.Output).Length) bytes)" } else { 'not written' }))
        if (-not $haveDb) { Info 'database: not checked (no -ManagerEnv)'; continue }
        if (-not $row) { Fail 'no print_events row'; continue }
        $findings = @($row.findings | ForEach-Object { "$($_.detector)=$($_.masked_value) (conf $($_.confidence), x$($_.count))" }) -join '; '
        Info "row: inspection $($row.inspection_status)$(if ($row.inspection_detail) { " ($($row.inspection_detail))" }), spool format $($row.document_meta.spool_format), verdict $($row.verdict), confidence $($row.confidence), risk $($row.risk_score) $($row.risk_band)"
        Info "row: decision $($row.decision) ($($row.decision_reason)), outcome $($row.outcome), enforcement $($row.enforcement_result), policy $($row.policy_source)"
        Info "row: findings: $(if ($findings) { $findings } else { 'none' })"
        switch ($j.Case) {
            { $_ -in 'gdi-sensitive', 'xps-sensitive', 'raw-text' } {
                if ($row.inspection_status -eq 'inspected') { Pass 'spool content was read by the service' } else { Fail "inspection_status is $($row.inspection_status)" }
                if (@($row.findings | Where-Object { $_.detector -eq 'card_number' }).Count -gt 0) { Pass 'synthetic card number found (masked)' } else { Fail 'card number not found' }
                if ($row.outcome -eq 'blocked') { Pass 'blocked (deletion confirmed)' } else { Fail "outcome is $($row.outcome)" }
            }
            'gdi-benign' {
                if ($row.inspection_status -eq 'inspected' -and $row.verdict -eq 'clean') { Pass 'inspected and clean' } else { Fail "inspection $($row.inspection_status), verdict $($row.verdict)" }
                if ($row.outcome -eq 'allowed') { Pass 'allowed' } else { Fail "outcome is $($row.outcome)" }
            }
            'raw-pcl' {
                if ($row.inspection_status -eq 'unsupported_format') { Pass 'PCL reported as unsupported' } else { Fail "inspection_status is $($row.inspection_status)" }
                if (@($row.findings).Count -eq 0) { Pass 'no findings claimed from unread content' } else { Fail 'findings reported for unsupported content' }
            }
        }
    }

    Say ""
    Say 'Raw-value leak scan (any hit is a FAIL):'
    $targets = @()
    if (Test-Path $LogPath) { $targets += Get-Item $LogPath }
    $targets += Get-ChildItem "$env:ProgramData\EndpointDLP" -Filter '*print*' -File -ErrorAction SilentlyContinue
    # The raw-pcl job is allowed by design (its content can't be inspected),
    # so its output legitimately holds what was printed; it is not scanned.
    $targets += Get-ChildItem $WorkDir -Filter 'AegisPrintVerify-*.pdf' -File -ErrorAction SilentlyContinue | Where-Object { $_.Name -notlike '*-raw-pcl.pdf' }
    foreach ($t in $targets) {
        $text = [System.Text.Encoding]::UTF8.GetString([System.IO.File]::ReadAllBytes($t.FullName))
        $hits = @($RawValues | Where-Object { $text.Contains($_) })
        if ($t.Extension -eq '.pdf') {
            # Best effort: PDF text is usually compressed. The decisive check
            # is that blocked jobs left no output file (reported above).
            if ($hits.Count) { Fail "$($t.Name) contains raw sensitive values (a sensitive job printed)" } else { Pass "$($t.Name): none" }
        }
        elseif ($hits.Count) { Fail "$($t.FullName) contains $($hits.Count) raw value(s)" } else { Pass "$($t.Name): none" }
    }
    if ($haveDb) {
        $dbText = $rows | ConvertTo-Json -Depth 8 -Compress
        $hits = @($RawValues | Where-Object { $dbText.Contains($_) })
        if ($hits.Count) { Fail "stored print_events rows contain $($hits.Count) raw value(s)" } else { Pass "stored print_events rows ($($rows.Count)): none" }
    }
    Say ""
    Say $(if ($script:failed) { 'RESULT: FAIL' } else { 'RESULT: PASS' })
}

$results | Set-Content -Path $ReportPath -Encoding UTF8
Write-Host "Report: $ReportPath"
