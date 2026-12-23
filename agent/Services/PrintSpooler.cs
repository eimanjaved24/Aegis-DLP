namespace EndpointDlp.Agent.Services;

// The Windows Print Spooler, as print security needs it. WindowsPrintSpooler
// implements it with winspool.drv; tests use a fake, so job detection,
// deduplication, policy decisions and enforcement outcomes are tested
// without a printer.

// One job as JOB_INFO_2 reports it (+ copies from its DEVMODE). Nullable
// values were not provided by the spooler or driver.
public sealed record SpoolJob(
    uint JobId,
    string PrinterName,
    string? MachineName,
    string? UserName,
    string? Document,
    string? Datatype,
    string? DriverName,
    uint Status,
    uint TotalPages,
    uint PagesPrinted,
    uint Size,
    DateTimeOffset? Submitted,
    int? Copies)
{
    public const uint StatusPaused = 0x1;
    public const uint StatusError = 0x2;
    public const uint StatusDeleting = 0x4;
    public const uint StatusSpooling = 0x8;
    public const uint StatusPrinting = 0x10;
    public const uint StatusOffline = 0x20;
    public const uint StatusPrinted = 0x80;
    public const uint StatusDeleted = 0x100;
    public const uint StatusComplete = 0x1000;

    public bool IsSpooling => (Status & StatusSpooling) != 0;
    public bool IsPaused => (Status & StatusPaused) != 0;
    public bool IsDeleting => (Status & (StatusDeleting | StatusDeleted)) != 0;

    // Evidence that output may already have reached the port.
    public bool HasStartedPrinting => (Status & (StatusPrinting | StatusPrinted | StatusComplete)) != 0 || PagesPrinted > 0;

    public string Lifecycle =>
        IsDeleting ? "deleting"
        : (Status & (StatusPrinted | StatusComplete)) != 0 ? "printed"
        : (Status & StatusPrinting) != 0 ? "printing"
        : IsSpooling ? "spooling"
        : IsPaused ? "paused"
        : (Status & StatusError) != 0 ? "error"
        : "queued";
}

public enum PrintJobCommand : uint
{
    Pause = 1,  // JOB_CONTROL_PAUSE
    Resume = 2, // JOB_CONTROL_RESUME
    Delete = 5, // JOB_CONTROL_DELETE
}

public sealed record SpoolerCallResult(bool Ok, int Win32Error)
{
    public const int ErrorAccessDenied = 5;
    public const int ErrorInvalidParameter = 87; // no such job (it left the queue)
    public const int ErrorInvalidPrinterName = 1801;

    public static readonly SpoolerCallResult Success = new(true, 0);
}

public enum PrinterWaitResult
{
    Signaled,
    Timeout,
    Failed, // handle invalid: printer removed or spooler restarted
}

// A change-notification subscription on one printer.
public interface IPrinterWatch : IDisposable
{
    PrinterWaitResult Wait(int timeoutMs);

    // Re-arms after a signal; false when the subscription is broken.
    bool Rearm();
}

public sealed record PrinterEnumeration(IReadOnlyList<PrinterInfo> Printers, string? Error);

public sealed record JobEnumeration(IReadOnlyList<SpoolJob> Jobs, string? Error);

// Which interactive session a job's owner is in, and how that was decided.
public sealed record SessionAttribution(int? SessionId, string Status)
{
    public const string MatchedSingleSession = "matched_single_session";
    public const string Ambiguous = "ambiguous";             // the user has several sessions
    public const string NoMatchingSession = "no_matching_session";
    public const string RemoteSubmission = "remote_submission"; // submitted from another machine
    public const string Unavailable = "unavailable";
}

public interface IPrintSpooler
{
    PrinterEnumeration EnumeratePrinters();

    IPrinterWatch? OpenWatch(string printerName, out string? error);

    JobEnumeration EnumJobs(string printerName);

    // Null when the job is no longer queued (win32Error says why).
    SpoolJob? GetJob(string printerName, uint jobId, out int win32Error);

    SpoolerCallResult ControlJob(string printerName, uint jobId, PrintJobCommand command);

    // The job's spool data. Only ever the spooler's own file for this job
    // id -- never a path taken from the document title. Throws
    // FileNotFoundException / UnauthorizedAccessException / IOException.
    // Reads at most maxBytes + 1 bytes when the data has to be copied, so the
    // caller can still tell that the job is over its limit.
    Stream OpenSpoolFile(string printerName, uint jobId, long maxBytes);

    SessionAttribution ResolveSession(string? userName, string? machineName);
}
