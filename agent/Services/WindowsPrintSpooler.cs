using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using Microsoft.Win32;

namespace EndpointDlp.Agent.Services;

// IPrintSpooler over the documented Print Spooler API (winspool.drv):
// EnumPrinters/EnumPorts for printer metadata, FindFirst/NextPrinterChange-
// Notification for job changes, EnumJobs/GetJob for job metadata, SetJob for
// pause/resume/delete, and OpenPrinter("printer,Job n") + ReadPrinter for the
// job's content (its spool file if that is refused). No
// driver, port monitor or system-wide hook is installed.
//
// Limits of what this API can tell (documented, not guessed around):
//   * the submitting process is not reported for a job -- application
//     attribution is always "unavailable";
//   * the job owner is a user name without a domain; the session is found by
//     matching that name against the machine's sessions (WTS), and only
//     when exactly one matches;
//   * spool data exists only while the job is queued locally, and reading
//     another user's job needs LocalSystem (or admin) rights;
//   * for a connection to a print-server queue, the device behind the
//     server is not visible.
[SupportedOSPlatform("windows")]
public sealed class WindowsPrintSpooler : IPrintSpooler
{
    private readonly ILogger<WindowsPrintSpooler>? _logger;

    public WindowsPrintSpooler(ILogger<WindowsPrintSpooler>? logger = null) => _logger = logger;

    public PrinterEnumeration EnumeratePrinters()
    {
        var printers = new List<PrinterInfo>();
        var ports = EnumeratePorts();
        const uint flags = PRINTER_ENUM_LOCAL | PRINTER_ENUM_CONNECTIONS;
        uint needed = 0, returned = 0;
        EnumPrinters(flags, null, 2, IntPtr.Zero, 0, ref needed, ref returned);
        if (needed == 0)
        {
            var error = Marshal.GetLastWin32Error();
            return new PrinterEnumeration(printers, error is 0 or ERROR_INSUFFICIENT_BUFFER ? null : $"EnumPrinters failed (Win32 error {error})");
        }

        var buffer = Marshal.AllocHGlobal((int)needed);
        try
        {
            if (!EnumPrinters(flags, null, 2, buffer, needed, ref needed, ref returned))
                return new PrinterEnumeration(printers, $"EnumPrinters failed (Win32 error {Marshal.GetLastWin32Error()})");
            var size = Marshal.SizeOf<PRINTER_INFO_2>();
            for (var i = 0; i < returned; i++)
            {
                var info = Marshal.PtrToStructure<PRINTER_INFO_2>(buffer + i * size);
                if (string.IsNullOrWhiteSpace(info.pPrinterName)) continue;
                var portName = info.pPortName?.Split(',')[0].Trim();
                ports.TryGetValue(portName ?? "", out var port);
                printers.Add(new PrinterInfo(
                    info.pPrinterName!, NullIfEmpty(info.pServerName), NullIfEmpty(info.pShareName), NullIfEmpty(info.pPortName),
                    NullIfEmpty(info.pDriverName), port.Monitor, port.Description, NullIfEmpty(info.pDatatype), NullIfEmpty(info.pPrintProcessor),
                    info.Attributes,
                    port.Monitor is not null || info.pServerName is not null ? PrinterMetadataStatuses.Complete : PrinterMetadataStatuses.Partial));
            }
        }
        finally
        {
            Marshal.FreeHGlobal(buffer);
        }
        return new PrinterEnumeration(printers, null);
    }

    private static Dictionary<string, (string? Monitor, string? Description)> EnumeratePorts()
    {
        var result = new Dictionary<string, (string?, string?)>(StringComparer.OrdinalIgnoreCase);
        uint needed = 0, returned = 0;
        EnumPorts(null, 2, IntPtr.Zero, 0, ref needed, ref returned);
        if (needed == 0) return result;
        var buffer = Marshal.AllocHGlobal((int)needed);
        try
        {
            if (!EnumPorts(null, 2, buffer, needed, ref needed, ref returned)) return result;
            var size = Marshal.SizeOf<PORT_INFO_2>();
            for (var i = 0; i < returned; i++)
            {
                var p = Marshal.PtrToStructure<PORT_INFO_2>(buffer + i * size);
                if (!string.IsNullOrEmpty(p.pPortName)) result[p.pPortName!] = (NullIfEmpty(p.pMonitorName), NullIfEmpty(p.pDescription));
            }
        }
        finally
        {
            Marshal.FreeHGlobal(buffer);
        }
        return result;
    }

    public IPrinterWatch? OpenWatch(string printerName, out string? error)
    {
        if (!TryOpen(printerName, out var printer, out var openError))
        {
            error = $"OpenPrinter failed (Win32 error {openError})";
            return null;
        }
        var change = FindFirstPrinterChangeNotification(printer, PRINTER_CHANGE_JOB, 0, IntPtr.Zero);
        if (change == IntPtr.Zero || change == InvalidHandleValue)
        {
            error = $"FindFirstPrinterChangeNotification failed (Win32 error {Marshal.GetLastWin32Error()})";
            ClosePrinter(printer);
            return null;
        }
        error = null;
        return new Watch(printer, change);
    }

    private sealed class Watch : IPrinterWatch
    {
        private IntPtr _printer;
        private IntPtr _change;
        private int _disposed;

        public Watch(IntPtr printer, IntPtr change)
        {
            _printer = printer;
            _change = change;
        }

        public PrinterWaitResult Wait(int timeoutMs)
        {
            if (Volatile.Read(ref _disposed) != 0) return PrinterWaitResult.Failed;
            return WaitForSingleObject(_change, (uint)timeoutMs) switch
            {
                WAIT_OBJECT_0 => PrinterWaitResult.Signaled,
                WAIT_TIMEOUT => PrinterWaitResult.Timeout,
                _ => PrinterWaitResult.Failed, // WAIT_FAILED / abandoned: never retried in a tight loop
            };
        }

        public bool Rearm() =>
            Volatile.Read(ref _disposed) == 0 && FindNextPrinterChangeNotification(_change, out _, IntPtr.Zero, IntPtr.Zero);

        public void Dispose()
        {
            if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
            // Closing the change handle makes a pending Wait return.
            if (_change != IntPtr.Zero && _change != InvalidHandleValue) FindClosePrinterChangeNotification(_change);
            if (_printer != IntPtr.Zero) ClosePrinter(_printer);
            _change = IntPtr.Zero;
            _printer = IntPtr.Zero;
        }
    }

    public JobEnumeration EnumJobs(string printerName)
    {
        if (!TryOpen(printerName, out var printer, out var openError))
            return new JobEnumeration(Array.Empty<SpoolJob>(), $"OpenPrinter failed (Win32 error {openError})");
        try
        {
            uint needed = 0, returned = 0;
            EnumJobs(printer, 0, uint.MaxValue, 2, IntPtr.Zero, 0, ref needed, ref returned);
            if (needed == 0) return new JobEnumeration(Array.Empty<SpoolJob>(), null);
            var buffer = Marshal.AllocHGlobal((int)needed);
            try
            {
                if (!EnumJobs(printer, 0, uint.MaxValue, 2, buffer, needed, ref needed, ref returned))
                    return new JobEnumeration(Array.Empty<SpoolJob>(), $"EnumJobs failed (Win32 error {Marshal.GetLastWin32Error()})");
                var size = Marshal.SizeOf<JOB_INFO_2>();
                var jobs = new List<SpoolJob>((int)returned);
                for (var i = 0; i < returned; i++)
                    jobs.Add(ToJob(printerName, Marshal.PtrToStructure<JOB_INFO_2>(buffer + i * size)));
                return new JobEnumeration(jobs, null);
            }
            finally
            {
                Marshal.FreeHGlobal(buffer);
            }
        }
        finally
        {
            ClosePrinter(printer);
        }
    }

    public SpoolJob? GetJob(string printerName, uint jobId, out int win32Error)
    {
        if (!TryOpen(printerName, out var printer, out win32Error)) return null;
        try
        {
            uint needed = 0;
            GetJob(printer, jobId, 2, IntPtr.Zero, 0, ref needed);
            if (needed == 0)
            {
                win32Error = Marshal.GetLastWin32Error();
                return null;
            }
            var buffer = Marshal.AllocHGlobal((int)needed);
            try
            {
                if (!GetJob(printer, jobId, 2, buffer, needed, ref needed))
                {
                    win32Error = Marshal.GetLastWin32Error();
                    return null;
                }
                win32Error = 0;
                return ToJob(printerName, Marshal.PtrToStructure<JOB_INFO_2>(buffer));
            }
            finally
            {
                Marshal.FreeHGlobal(buffer);
            }
        }
        finally
        {
            ClosePrinter(printer);
        }
    }

    public SpoolerCallResult ControlJob(string printerName, uint jobId, PrintJobCommand command)
    {
        if (!TryOpen(printerName, out var printer, out var openError)) return new SpoolerCallResult(false, openError);
        try
        {
            return SetJob(printer, jobId, 0, IntPtr.Zero, (uint)command)
                ? SpoolerCallResult.Success
                : new SpoolerCallResult(false, Marshal.GetLastWin32Error());
        }
        finally
        {
            ClosePrinter(printer);
        }
    }

    // ReadPrinter cannot be cancelled; a read that hangs is abandoned.
    private static readonly TimeSpan JobReadTimeout = TimeSpan.FromSeconds(15);

    public Stream OpenSpoolFile(string printerName, uint jobId, long maxBytes)
    {
        // Asked for by job id first: the spool file's number is not always the
        // job id (seen on Windows 11 with Microsoft Print to PDF), so a file
        // found by name could be missing or belong to another job.
        var read = Task.Factory.StartNew(() => ReadJob(printerName, jobId, maxBytes), CancellationToken.None,
            TaskCreationOptions.LongRunning, TaskScheduler.Default);
        if (!read.Wait(JobReadTimeout)) throw new IOException("reading the job from the spooler timed out");
        return read.Result ?? OpenSpoolFileByName(printerName, jobId);
    }

    // The job's data through the spooler, in memory only. Null when the
    // spooler refuses or returns nothing.
    private static MemoryStream? ReadJob(string printerName, uint jobId, long maxBytes)
    {
        if (!OpenPrinter($"{printerName},Job {jobId}", out var job, IntPtr.Zero)) return null;
        try
        {
            var data = new MemoryStream();
            var buffer = new byte[64 * 1024];
            while (data.Length <= maxBytes)
            {
                if (!ReadPrinter(job, buffer, (uint)buffer.Length, out var count)) return null; // never a silently cut document
                if (count == 0) break;
                data.Write(buffer, 0, (int)Math.Min(count, maxBytes + 1 - data.Length));
            }
            if (data.Length == 0) return null;
            data.Position = 0;
            return data;
        }
        finally
        {
            ClosePrinter(job);
        }
    }

    private static Stream OpenSpoolFileByName(string printerName, uint jobId)
    {
        var directory = SpoolDirectoryFor(printerName);
        // The spooler names a job's data FPnnnnn.SPL (older systems: nnnnn.SPL).
        foreach (var name in new[] { $"FP{jobId:D5}.SPL", $"{jobId:D5}.SPL" })
        {
            var path = Path.GetFullPath(Path.Combine(directory, name));
            if (!path.StartsWith(Path.GetFullPath(directory), StringComparison.OrdinalIgnoreCase)) continue;
            // Opened directly, not after File.Exists: without rights to the
            // spool directory, Exists says "false" and hides the real cause.
            // The spooler keeps the file open; share everything, never write.
            try
            {
                return new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 64 * 1024, FileOptions.RandomAccess);
            }
            catch (FileNotFoundException)
            {
                // try the other naming scheme
            }
        }
        // Not found -- or not visible: an unreadable spool directory is
        // reported as access denied, not as a missing job.
        try
        {
            _ = Directory.EnumerateFiles(directory, "*.SPL").Take(1).Count();
        }
        catch (UnauthorizedAccessException)
        {
            throw new UnauthorizedAccessException("the spool directory is not readable by this process");
        }
        throw new FileNotFoundException("no spool file for this job");
    }

    private static string SpoolDirectoryFor(string printerName)
    {
        // A local queue may have its own spool directory; connections to a
        // print server don't (their spool data, if any, is local default).
        if (!printerName.StartsWith(@"\\", StringComparison.Ordinal))
        {
            try
            {
                using var key = Registry.LocalMachine.OpenSubKey($@"SYSTEM\CurrentControlSet\Control\Print\Printers\{printerName}");
                if (key?.GetValue("SpoolDirectory") is string own && !string.IsNullOrWhiteSpace(own) && Path.IsPathFullyQualified(own)) return own;
            }
            catch (Exception ex) when (ex is System.Security.SecurityException or UnauthorizedAccessException or IOException or ArgumentException)
            {
                // fall through to the default
            }
        }
        try
        {
            using var key = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Control\Print\Printers");
            if (key?.GetValue("DefaultSpoolDirectory") is string d && !string.IsNullOrWhiteSpace(d) && Path.IsPathFullyQualified(d)) return d;
        }
        catch (Exception ex) when (ex is System.Security.SecurityException or UnauthorizedAccessException or IOException)
        {
            // fall through
        }
        return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "spool", "PRINTERS");
    }

    public SessionAttribution ResolveSession(string? userName, string? machineName)
    {
        var user = PrintRuleList.NormalizeUser(userName);
        if (user is null) return new SessionAttribution(null, SessionAttribution.Unavailable);
        var machine = machineName?.Trim().TrimStart('\\');
        if (!string.IsNullOrEmpty(machine) && !machine.Equals(Environment.MachineName, StringComparison.OrdinalIgnoreCase)
            && !machine.Equals("localhost", StringComparison.OrdinalIgnoreCase))
            return new SessionAttribution(null, SessionAttribution.RemoteSubmission);

        if (!WTSEnumerateSessions(IntPtr.Zero, 0, 1, out var sessions, out var count))
            return new SessionAttribution(null, SessionAttribution.Unavailable);
        var matches = new List<int>();
        try
        {
            var size = Marshal.SizeOf<WTS_SESSION_INFO>();
            for (var i = 0; i < count; i++)
            {
                var s = Marshal.PtrToStructure<WTS_SESSION_INFO>(sessions + i * size);
                if (s.State is not (WTSActive or WTSDisconnected)) continue;
                if (PrintRuleList.NormalizeUser(QuerySessionUser(s.SessionId)) == user) matches.Add(s.SessionId);
            }
        }
        finally
        {
            WTSFreeMemory(sessions);
        }
        return matches.Count switch
        {
            1 => new SessionAttribution(matches[0], SessionAttribution.MatchedSingleSession),
            0 => new SessionAttribution(null, SessionAttribution.NoMatchingSession),
            _ => new SessionAttribution(null, SessionAttribution.Ambiguous),
        };
    }

    private static string? QuerySessionUser(int sessionId)
    {
        if (!WTSQuerySessionInformation(IntPtr.Zero, sessionId, WTSUserName, out var buffer, out _)) return null;
        try
        {
            return Marshal.PtrToStringUni(buffer);
        }
        finally
        {
            WTSFreeMemory(buffer);
        }
    }

    // Administer access when this process has it (LocalSystem: needed to
    // delete other users' jobs), otherwise the default (own jobs only).
    private static bool TryOpen(string printerName, out IntPtr printer, out int error)
    {
        var defaults = new PRINTER_DEFAULTS { DesiredAccess = PRINTER_ACCESS_ADMINISTER | PRINTER_ACCESS_USE };
        if (OpenPrinter(printerName, out printer, ref defaults))
        {
            error = 0;
            return true;
        }
        if (OpenPrinter(printerName, out printer, IntPtr.Zero))
        {
            error = 0;
            return true;
        }
        error = Marshal.GetLastWin32Error();
        printer = IntPtr.Zero;
        return false;
    }

    private static SpoolJob ToJob(string printerName, JOB_INFO_2 j) =>
        new(j.JobId, printerName, NullIfEmpty(j.pMachineName), NullIfEmpty(j.pUserName), NullIfEmpty(j.pDocument), NullIfEmpty(j.pDatatype),
            NullIfEmpty(j.pDriverName), j.Status, j.TotalPages, j.PagesPrinted, j.Size, ToUtc(j.Submitted), CopiesOf(j.pDevMode));

    private static DateTimeOffset? ToUtc(SYSTEMTIME t)
    {
        try
        {
            return t.wYear < 1601 ? null : new DateTimeOffset(t.wYear, t.wMonth, t.wDay, t.wHour, t.wMinute, t.wSecond, t.wMilliseconds, TimeSpan.Zero);
        }
        catch (ArgumentOutOfRangeException)
        {
            return null;
        }
    }

    // DEVMODEW.dmCopies (offset 86) when dmFields has DM_COPIES.
    private static int? CopiesOf(IntPtr devMode)
    {
        if (devMode == IntPtr.Zero) return null;
        try
        {
            var fields = (uint)Marshal.ReadInt32(devMode, 72);
            if ((fields & DM_COPIES) == 0) return null;
            var copies = Marshal.ReadInt16(devMode, 86);
            return copies > 0 ? copies : null;
        }
        catch (AccessViolationException)
        {
            return null;
        }
    }

    private static string? NullIfEmpty(string? s) => string.IsNullOrWhiteSpace(s) ? null : s;

    // ---------------------------------------------------------------
    // Win32 interop
    // ---------------------------------------------------------------

    private const uint PRINTER_CHANGE_JOB = 0x0000FF00; // add / set / delete / write job
    private const uint PRINTER_ENUM_LOCAL = 0x00000002;
    private const uint PRINTER_ENUM_CONNECTIONS = 0x00000004;
    private const uint PRINTER_ACCESS_ADMINISTER = 0x00000004;
    private const uint PRINTER_ACCESS_USE = 0x00000008;
    private const uint WAIT_OBJECT_0 = 0;
    private const uint WAIT_TIMEOUT = 0x102;
    private const int ERROR_INSUFFICIENT_BUFFER = 122;
    private const uint DM_COPIES = 0x00000100;
    private const int WTSUserName = 5;
    private const int WTSActive = 0;
    private const int WTSDisconnected = 4;
    private static readonly IntPtr InvalidHandleValue = new(-1);

    [StructLayout(LayoutKind.Sequential)]
    private struct PRINTER_DEFAULTS
    {
        public IntPtr pDatatype;
        public IntPtr pDevMode;
        public uint DesiredAccess;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct PRINTER_INFO_2
    {
        [MarshalAs(UnmanagedType.LPWStr)] public string? pServerName;
        [MarshalAs(UnmanagedType.LPWStr)] public string? pPrinterName;
        [MarshalAs(UnmanagedType.LPWStr)] public string? pShareName;
        [MarshalAs(UnmanagedType.LPWStr)] public string? pPortName;
        [MarshalAs(UnmanagedType.LPWStr)] public string? pDriverName;
        [MarshalAs(UnmanagedType.LPWStr)] public string? pComment;
        [MarshalAs(UnmanagedType.LPWStr)] public string? pLocation;
        public IntPtr pDevMode;
        [MarshalAs(UnmanagedType.LPWStr)] public string? pSepFile;
        [MarshalAs(UnmanagedType.LPWStr)] public string? pPrintProcessor;
        [MarshalAs(UnmanagedType.LPWStr)] public string? pDatatype;
        [MarshalAs(UnmanagedType.LPWStr)] public string? pParameters;
        public IntPtr pSecurityDescriptor;
        public uint Attributes;
        public uint Priority;
        public uint DefaultPriority;
        public uint StartTime;
        public uint UntilTime;
        public uint Status;
        public uint cJobs;
        public uint AveragePPM;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct PORT_INFO_2
    {
        [MarshalAs(UnmanagedType.LPWStr)] public string? pPortName;
        [MarshalAs(UnmanagedType.LPWStr)] public string? pMonitorName;
        [MarshalAs(UnmanagedType.LPWStr)] public string? pDescription;
        public uint fPortType;
        public uint Reserved;
    }

    // SYSTEMTIME (8 WORDs), as in JOB_INFO_2.Submitted -- not a FILETIME.
    [StructLayout(LayoutKind.Sequential)]
    private struct SYSTEMTIME
    {
        public ushort wYear;
        public ushort wMonth;
        public ushort wDayOfWeek;
        public ushort wDay;
        public ushort wHour;
        public ushort wMinute;
        public ushort wSecond;
        public ushort wMilliseconds;
    }

    // JOB_INFO_2 has no printer-handle member; SetJob takes the handle from OpenPrinter.
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct JOB_INFO_2
    {
        public uint JobId;
        [MarshalAs(UnmanagedType.LPWStr)] public string? pPrinterName;
        [MarshalAs(UnmanagedType.LPWStr)] public string? pMachineName;
        [MarshalAs(UnmanagedType.LPWStr)] public string? pUserName;
        [MarshalAs(UnmanagedType.LPWStr)] public string? pDocument;
        [MarshalAs(UnmanagedType.LPWStr)] public string? pNotifyName;
        [MarshalAs(UnmanagedType.LPWStr)] public string? pDatatype;
        [MarshalAs(UnmanagedType.LPWStr)] public string? pPrintProcessor;
        [MarshalAs(UnmanagedType.LPWStr)] public string? pParameters;
        [MarshalAs(UnmanagedType.LPWStr)] public string? pDriverName;
        public IntPtr pDevMode;
        [MarshalAs(UnmanagedType.LPWStr)] public string? pStatus;
        public IntPtr pSecurityDescriptor;
        public uint Status;
        public uint Priority;
        public uint Position;
        public uint StartTime;
        public uint UntilTime;
        public uint TotalPages;
        public uint Size;
        public SYSTEMTIME Submitted;
        public uint Time;
        public uint PagesPrinted;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct WTS_SESSION_INFO
    {
        public int SessionId;
        public IntPtr pWinStationName;
        public int State;
    }

    [DllImport("winspool.drv", SetLastError = true, CharSet = CharSet.Unicode, EntryPoint = "OpenPrinterW")]
    private static extern bool OpenPrinter(string printerName, out IntPtr phPrinter, ref PRINTER_DEFAULTS pDefault);

    [DllImport("winspool.drv", SetLastError = true, CharSet = CharSet.Unicode, EntryPoint = "OpenPrinterW")]
    private static extern bool OpenPrinter(string printerName, out IntPtr phPrinter, IntPtr pDefault);

    [DllImport("winspool.drv", SetLastError = true)]
    private static extern bool ClosePrinter(IntPtr hPrinter);

    [DllImport("winspool.drv", SetLastError = true)]
    private static extern bool ReadPrinter(IntPtr hPrinter, [Out] byte[] buffer, uint size, out uint read);

    [DllImport("winspool.drv", SetLastError = true, CharSet = CharSet.Unicode, EntryPoint = "EnumPrintersW")]
    private static extern bool EnumPrinters(uint flags, string? name, uint level, IntPtr buffer, uint bufferSize, ref uint bytesNeeded, ref uint countReturned);

    [DllImport("winspool.drv", SetLastError = true, CharSet = CharSet.Unicode, EntryPoint = "EnumPortsW")]
    private static extern bool EnumPorts(string? name, uint level, IntPtr buffer, uint bufferSize, ref uint bytesNeeded, ref uint countReturned);

    [DllImport("winspool.drv", SetLastError = true, CharSet = CharSet.Unicode, EntryPoint = "EnumJobsW")]
    private static extern bool EnumJobs(IntPtr hPrinter, uint firstJob, uint noJobs, uint level, IntPtr buffer, uint bufferSize, ref uint bytesNeeded, ref uint countReturned);

    [DllImport("winspool.drv", SetLastError = true, CharSet = CharSet.Unicode, EntryPoint = "GetJobW")]
    private static extern bool GetJob(IntPtr hPrinter, uint jobId, uint level, IntPtr buffer, uint bufferSize, ref uint bytesNeeded);

    [DllImport("winspool.drv", SetLastError = true, CharSet = CharSet.Unicode, EntryPoint = "SetJobW")]
    private static extern bool SetJob(IntPtr hPrinter, uint jobId, uint level, IntPtr buffer, uint command);

    [DllImport("winspool.drv", SetLastError = true)]
    private static extern IntPtr FindFirstPrinterChangeNotification(IntPtr hPrinter, uint flags, uint reserved, IntPtr filter);

    [DllImport("winspool.drv", SetLastError = true)]
    private static extern bool FindNextPrinterChangeNotification(IntPtr hChange, out uint change, IntPtr filter, IntPtr info);

    [DllImport("winspool.drv", SetLastError = true)]
    private static extern bool FindClosePrinterChangeNotification(IntPtr hChange);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern uint WaitForSingleObject(IntPtr hHandle, uint dwMilliseconds);

    [DllImport("wtsapi32.dll", SetLastError = true)]
    private static extern bool WTSEnumerateSessions(IntPtr hServer, int reserved, int version, out IntPtr ppSessionInfo, out int pCount);

    [DllImport("wtsapi32.dll", SetLastError = true, CharSet = CharSet.Unicode, EntryPoint = "WTSQuerySessionInformationW")]
    private static extern bool WTSQuerySessionInformation(IntPtr hServer, int sessionId, int infoClass, out IntPtr ppBuffer, out int pBytesReturned);

    [DllImport("wtsapi32.dll")]
    private static extern void WTSFreeMemory(IntPtr pMemory);
}
