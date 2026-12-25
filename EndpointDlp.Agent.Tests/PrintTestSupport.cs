using System.IO.Compression;
using System.Runtime.InteropServices;
using System.Security;
using System.Text;
using EndpointDlp.Agent.Models;
using EndpointDlp.Agent.Services;
using Microsoft.Extensions.Logging.Abstractions;

namespace EndpointDlp.Agent.Tests;

// Test doubles and synthetic spool data for print security. The spool
// formats are built the way Windows writes them: XPS packages (incl.
// interleaved pieces) per the XPS spec, and EMF recorded by real GDI calls,
// wrapped in an NT EMF spool header. All content is synthetic.
internal static class PrintTestData
{
    // Luhn-valid, not a published test number, not a real card.
    public const string CardDigits = "4532015112830366";
    public const string CardGrouped = "4532 0151 1283 0366";

    public static PrinterInfo Printer(string name = "Office Laser", string port = "USB001", string driver = "HP Universal Printing PCL 6",
        uint attributes = PrinterInfo.AttributeLocal, string? server = null, string? monitor = "USB Monitor") =>
        new(name, server, null, port, driver, monitor, null, "RAW", "winprint", attributes, PrinterMetadataStatuses.Complete);

    public static SpoolJob Job(uint id = 7, string printer = "Office Laser", string user = "alice", string document = "Quarterly report.docx",
        uint status = 0, uint pages = 2, uint printed = 0) =>
        new(id, printer, @"\\" + Environment.MachineName, user, document, "NT EMF 1.008", "HP Universal Printing PCL 6", status, pages, printed, 4096,
            new DateTimeOffset(2026, 10, 10, 9, 0, 0, TimeSpan.Zero).AddSeconds(id), 1);

    public static PrintPolicySnapshot Snapshot(bool monitor = false, bool block = false, bool legacy = false, PrintConfig? config = null) =>
        PrintPolicySnapshot.FromPolicies(new List<PolicyItem>
        {
            new("11111111-1111-1111-1111-111111111111", PrintPolicyTypes.MonitorPrinting, monitor, "2026-10-10T00:00:00Z", PrintConfig: monitor ? config : null),
            new("22222222-2222-2222-2222-222222222222", PrintPolicyTypes.BlockSensitivePrinting, block, "2026-10-10T00:00:00Z", PrintConfig: block ? config : null),
            new("33333333-3333-3333-3333-333333333333", PrintPolicyTypes.LegacyBlockPrinting, legacy, "2026-10-10T00:00:00Z"),
        }, "hash-1");

    // --- XPS -----------------------------------------------------------------------------

    public static string FixedPage(params string[] lines)
    {
        var sb = new StringBuilder("<FixedPage xmlns=\"http://schemas.microsoft.com/xps/2005/06\" Width=\"816\" Height=\"1056\">");
        for (var i = 0; i < lines.Length; i++)
            sb.Append($"<Glyphs OriginX=\"40\" OriginY=\"{40 + i * 20}\" FontRenderingEmSize=\"12\" FontUri=\"/Resources/f.odttf\" UnicodeString=\"{SecurityElement.Escape(lines[i])}\" />");
        return sb.Append("</FixedPage>").ToString();
    }

    public static byte[] Xps(params string[] pages) => Zip(pages.Select((p, i) => ($"Documents/1/Pages/{i + 1}.fpage", p)));

    public static byte[] Zip(IEnumerable<(string Name, string Content)> parts)
    {
        using var ms = new MemoryStream();
        using (var zip = new ZipArchive(ms, ZipArchiveMode.Create, leaveOpen: true))
        {
            zip.CreateEntry("[Content_Types].xml").Open().Dispose();
            foreach (var (name, content) in parts)
            {
                using var w = new StreamWriter(zip.CreateEntry(name).Open(), new UTF8Encoding(false));
                w.Write(content);
            }
        }
        return ms.ToArray();
    }

    // --- EMF (real GDI recording) --------------------------------------------------------

    public static byte[] Emf(IEnumerable<string> lines, bool glyphIndices = false)
    {
        var hdc = CreateEnhMetaFileW(IntPtr.Zero, null, IntPtr.Zero, null);
        if (hdc == IntPtr.Zero) throw new InvalidOperationException("CreateEnhMetaFile failed");
        var y = 10;
        foreach (var line in lines)
        {
            if (glyphIndices)
            {
                var glyphs = line.Select(c => (ushort)(c % 200 + 3)).ToArray();
                ExtTextOutW(hdc, 10, y, 0x10 /*ETO_GLYPH_INDEX*/, IntPtr.Zero, glyphs, (uint)glyphs.Length, IntPtr.Zero);
            }
            else
            {
                TextOutW(hdc, 10, y, line, line.Length);
            }
            y += 20;
        }
        var emf = CloseEnhMetaFile(hdc);
        try
        {
            var size = GetEnhMetaFileBits(emf, 0, null);
            var bytes = new byte[size];
            GetEnhMetaFileBits(emf, size, bytes);
            return bytes;
        }
        finally
        {
            DeleteEnhMetaFile(emf);
        }
    }

    // NT EMF spool file: SPL header + one EMRI_METAFILE_DATA per page (+ the
    // EMRI_METAFILE_EXT offset record Windows writes after each).
    public static byte[] EmfSpool(params byte[][] pages)
    {
        using var ms = new MemoryStream();
        using var w = new BinaryWriter(ms);
        var docName = Encoding.Unicode.GetBytes("Document\0");
        w.Write(0x00010000u);
        w.Write((uint)(16 + docName.Length));
        w.Write(16u);
        w.Write(0u);
        w.Write(docName);
        foreach (var page in pages)
        {
            var at = ms.Position;
            w.Write(12u);
            w.Write((uint)page.Length);
            w.Write(page);
            w.Write(13u);
            w.Write(8u);
            w.Write((long)(ms.Position - at));
        }
        w.Flush();
        return ms.ToArray();
    }

    [DllImport("gdi32.dll", CharSet = CharSet.Unicode)]
    private static extern IntPtr CreateEnhMetaFileW(IntPtr hdcRef, string? fileName, IntPtr rect, string? description);

    [DllImport("gdi32.dll", CharSet = CharSet.Unicode)]
    private static extern bool TextOutW(IntPtr hdc, int x, int y, string text, int count);

    [DllImport("gdi32.dll")]
    private static extern bool ExtTextOutW(IntPtr hdc, int x, int y, uint options, IntPtr rect, ushort[] glyphs, uint count, IntPtr dx);

    [DllImport("gdi32.dll")]
    private static extern IntPtr CloseEnhMetaFile(IntPtr hdc);

    [DllImport("gdi32.dll")]
    private static extern uint GetEnhMetaFileBits(IntPtr hemf, uint size, byte[]? buffer);

    [DllImport("gdi32.dll")]
    private static extern bool DeleteEnhMetaFile(IntPtr hemf);
}

internal sealed class ListSink : IPrintEventSink
{
    public List<PrintEventItem> Events { get; } = new();

    public void Enqueue(PrintEventItem item)
    {
        lock (Events) Events.Add(item);
    }
}

// An in-memory spooler. Jobs, spool bytes, command results and watch
// behavior are set by the test; every command is recorded.
internal sealed class FakeSpooler : IPrintSpooler
{
    private readonly object _lock = new();
    public List<PrinterInfo> Printers { get; } = new();
    public string? EnumerationError { get; set; }
    public Dictionary<(string, uint), SpoolJob> Jobs { get; } = new();
    public Dictionary<(string, uint), byte[]> SpoolData { get; } = new();
    public Exception? SpoolOpenError { get; set; }
    public List<(string Printer, uint Job, PrintJobCommand Command)> Commands { get; } = new();
    public Dictionary<PrintJobCommand, SpoolerCallResult> CommandResults { get; } = new();
    // Delete returns success but the job stays queued (unconfirmed).
    public bool DeleteHasNoEffect { get; set; }
    // Status the job is switched to on the first GetJob (e.g. printing before deletion).
    public uint? StatusAfterObserve { get; set; }
    public int SpoolOpens { get; private set; }
    public int EnumJobsCalls { get; private set; }
    public int ResolveSessionCalls { get; private set; }
    public Dictionary<string, FakeWatch> Watches { get; } = new(StringComparer.OrdinalIgnoreCase);
    public HashSet<string> UnwatchablePrinters { get; } = new(StringComparer.OrdinalIgnoreCase);
    public int OpenWatchCalls { get; private set; }

    public void Add(SpoolJob job, byte[]? spool = null)
    {
        lock (_lock)
        {
            Jobs[(job.PrinterName, job.JobId)] = job;
            if (spool is not null) SpoolData[(job.PrinterName, job.JobId)] = spool;
        }
    }

    public PrinterEnumeration EnumeratePrinters()
    {
        lock (_lock) return new PrinterEnumeration(EnumerationError is null ? Printers.ToList() : new List<PrinterInfo>(), EnumerationError);
    }

    public IPrinterWatch? OpenWatch(string printerName, out string? error)
    {
        lock (_lock)
        {
            OpenWatchCalls++;
            if (UnwatchablePrinters.Contains(printerName))
            {
                error = "access denied";
                return null;
            }
            error = null;
            var watch = new FakeWatch();
            Watches[printerName] = watch;
            return watch;
        }
    }

    public JobEnumeration EnumJobs(string printerName)
    {
        lock (_lock)
        {
            EnumJobsCalls++;
            return new JobEnumeration(Jobs.Values.Where(j => j.PrinterName == printerName).ToList(), null);
        }
    }

    public SpoolJob? GetJob(string printerName, uint jobId, out int win32Error)
    {
        lock (_lock)
        {
            if (!Jobs.TryGetValue((printerName, jobId), out var job))
            {
                win32Error = SpoolerCallResult.ErrorInvalidParameter;
                return null;
            }
            if (StatusAfterObserve is { } s)
            {
                job = Jobs[(printerName, jobId)] = job with { Status = s };
                StatusAfterObserve = null;
            }
            win32Error = 0;
            return job;
        }
    }

    public SpoolerCallResult ControlJob(string printerName, uint jobId, PrintJobCommand command)
    {
        lock (_lock)
        {
            Commands.Add((printerName, jobId, command));
            if (CommandResults.TryGetValue(command, out var forced) && !forced.Ok) return forced;
            if (!Jobs.TryGetValue((printerName, jobId), out var job)) return new SpoolerCallResult(false, SpoolerCallResult.ErrorInvalidParameter);
            switch (command)
            {
                case PrintJobCommand.Pause:
                    Jobs[(printerName, jobId)] = job with { Status = job.Status | SpoolJob.StatusPaused };
                    break;
                case PrintJobCommand.Resume:
                    Jobs[(printerName, jobId)] = job with { Status = job.Status & ~SpoolJob.StatusPaused };
                    break;
                case PrintJobCommand.Delete when !DeleteHasNoEffect:
                    Jobs.Remove((printerName, jobId));
                    break;
            }
            return SpoolerCallResult.Success;
        }
    }

    public Stream OpenSpoolFile(string printerName, uint jobId, long maxBytes)
    {
        lock (_lock)
        {
            SpoolOpens++;
            if (SpoolOpenError is not null) throw SpoolOpenError;
            return SpoolData.TryGetValue((printerName, jobId), out var data)
                ? new MemoryStream(data, writable: false)
                : throw new FileNotFoundException("no spool file");
        }
    }

    public SessionAttribution ResolveSession(string? userName, string? machineName)
    {
        ResolveSessionCalls++;
        return new SessionAttribution(3, SessionAttribution.MatchedSingleSession);
    }

    public List<PrintJobCommand> CommandsFor(uint job)
    {
        lock (_lock) return Commands.Where(c => c.Job == job).Select(c => c.Command).ToList();
    }
}

internal sealed class FakeWatch : IPrinterWatch
{
    private readonly SemaphoreSlim _signal = new(0);
    private volatile bool _failed;
    private volatile bool _disposed;
    public bool RearmFails { get; set; }
    public int Waits;

    public void Signal() => _signal.Release();

    public void Fail()
    {
        _failed = true;
        _signal.Release();
    }

    public bool Disposed => _disposed;

    public PrinterWaitResult Wait(int timeoutMs)
    {
        Interlocked.Increment(ref Waits);
        if (_disposed || _failed) return PrinterWaitResult.Failed;
        var signaled = _signal.Wait(Math.Min(timeoutMs, 200));
        if (_disposed || _failed) return PrinterWaitResult.Failed;
        return signaled ? PrinterWaitResult.Signaled : PrinterWaitResult.Timeout;
    }

    public bool Rearm() => !RearmFails && !_disposed;

    public void Dispose()
    {
        _disposed = true;
        _signal.Release();
    }
}

internal static class PrintHarness
{
    public static PrintJobProcessor Processor(FakeSpooler spooler, ListSink sink) =>
        new(spooler, sink, NullLogger.Instance, pollInterval: TimeSpan.FromMilliseconds(5));

    // Observe + Process, as the monitor does.
    public static PrintEventItem? Run(FakeSpooler spooler, ListSink sink, PrinterInfo printer, SpoolJob job, PrintPolicySnapshot snapshot)
    {
        var processor = Processor(spooler, sink);
        var pending = processor.Observe(printer, job, snapshot);
        return pending is null ? null : processor.Process(pending, CancellationToken.None);
    }

    public static bool WaitUntil(Func<bool> condition, int timeoutMs = 5000)
    {
        var until = DateTime.UtcNow.AddMilliseconds(timeoutMs);
        while (DateTime.UtcNow < until)
        {
            if (condition()) return true;
            Thread.Sleep(10);
        }
        return condition();
    }
}
