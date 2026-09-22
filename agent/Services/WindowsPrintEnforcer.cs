using System.Collections.Concurrent;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using EndpointDlp.Agent.Models;

namespace EndpointDlp.Agent.Services;

// Blocks/unblocks printing by watching every installed printer for new
// jobs and pausing+deleting them as they arrive (FindFirstPrinterChangeNotification
// + EnumJobs + SetJob -- the Print Spooler API). Chosen over a port-monitor/
// print-processor filter driver for this milestone: no code-signing/WHQL
// requirement, far lower complexity and stability risk, consistent with
// how USB enforcement chose the registry approach over device-installation-
// restriction policy for the same reasons.
//
// THIS IS NOT PREVENTION, same honesty requirement as IFileCopyEnforcer:
// by the time a PRINTER_CHANGE_ADD_JOB notification fires, the job is
// already spooled. A very fast or very small job may complete printing
// before this enforcer's Pause+Delete calls land -- this mirrors the USB
// replug gap and the file-copy race window. Never describe this as
// guaranteed prevention anywhere it's surfaced (logs, console, docs).
//
// New printers installed while blocking is active are picked up within
// one rescan interval (RescanIntervalMs below), not instantly -- there is
// no reliable OS-level "a printer was installed" push notification this
// service can cheaply subscribe to, so discovery is periodic re-enumeration
// via EnumPrinters, same spirit as WindowsUsbStorageEnforcer re-enumerating
// connected devices on each Block()/Unblock() rather than assuming a static
// snapshot -- just done on a timer here since job-watching must keep
// running between calls, not only at Block()/Unblock() time.
//
// Detection events (deliverable #4) are queued locally via PrintEventQueue
// and flushed to POST /api/agents/print-events on the same rescan timer,
// following the same offline-safe peek/send/remove-only-on-success shape
// as FileActivityWatcher.MaybeFlushAsync -- a failed flush leaves the
// queue untouched and retries next tick, never silently dropping an event.
[SupportedOSPlatform("windows")]
public sealed class WindowsPrintEnforcer : IPrintEnforcer, IDisposable
{
    private const int RescanIntervalMs = 30_000;
    private const int FlushIntervalSeconds = 30;
    private const int FlushBatchSize = 100;

    private readonly ILogger<WindowsPrintEnforcer> _logger;
    private readonly PrintEventQueue _eventQueue;
    private readonly ManagerApiClient _api;
    private readonly ConfigStore _configStore;
    private readonly ConcurrentDictionary<string, TrackedPrinter> _tracked = new();
    private readonly object _stateLock = new();

    private Timer? _rescanTimer;
    private volatile bool _blocking;
    private DateTime _lastFlush = DateTime.MinValue;

    public WindowsPrintEnforcer(
        ILogger<WindowsPrintEnforcer> logger,
        PrintEventQueue eventQueue,
        ManagerApiClient api,
        ConfigStore configStore)
    {
        _logger = logger;
        _eventQueue = eventQueue;
        _api = api;
        _configStore = configStore;
    }

    public bool IsCurrentlyBlocked() => _blocking;

    public PrintEnforcementResult Block()
    {
        lock (_stateLock)
        {
            if (_blocking)
            {
                return new PrintEnforcementResult(true, false, "Print job watcher already running.");
            }

            var (found, failed) = RescanPrinters();
            _rescanTimer = new Timer(RescanAndFlush, null, RescanIntervalMs, RescanIntervalMs);
            _blocking = true;

            var detail = failed == 0
                ? $"Print job watcher started; watching {found} printer(s)."
                : $"Print job watcher started; watching {found} printer(s), {failed} failed to attach (see prior warnings).";
            return new PrintEnforcementResult(true, true, detail);
        }
    }

    public PrintEnforcementResult Unblock()
    {
        lock (_stateLock)
        {
            if (!_blocking)
            {
                return new PrintEnforcementResult(true, false, "Print job watcher already stopped.");
            }

            _rescanTimer?.Dispose();
            _rescanTimer = null;
            var count = _tracked.Count;
            foreach (var name in _tracked.Keys.ToList())
            {
                DetachPrinter(name);
            }
            _blocking = false;

            return new PrintEnforcementResult(true, true, $"Print job watcher stopped; released {count} printer(s).");
        }
    }

    // Timer callback: re-enumerate printers, then flush queued print
    // events. Combined into one timer tick rather than a second timer --
    // both are lightweight periodic maintenance tasks with no reason to
    // run on different schedules.
    private void RescanAndFlush(object? state)
    {
        RescanPrinters();
        _ = FlushEventsAsync();
    }

    // Re-enumerates installed printers, attaches to any not already
    // tracked, and detaches any tracked printer that's no longer present
    // (uninstalled/removed). Never throws -- individual attach/detach
    // failures are logged and skipped, same "one bad instance doesn't
    // fail the whole operation" discipline as ForEachConnectedUsbStorDevice.
    // Returns (currentlyWatchedCount, attachFailuresThisPass).
    private (int watched, int failed) RescanPrinters()
    {
        var failed = 0;
        var currentNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        try
        {
            foreach (var name in EnumeratePrinterNames())
            {
                currentNames.Add(name);
                if (!_tracked.ContainsKey(name))
                {
                    if (!TryAttachPrinter(name))
                    {
                        failed++;
                    }
                }
            }
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Failed to enumerate printers during rescan; existing watches are unaffected.");
        }

        foreach (var name in _tracked.Keys.ToList())
        {
            if (!currentNames.Contains(name))
            {
                _logger.LogInformation("Printer '{Printer}' no longer present; releasing its watch.", name);
                DetachPrinter(name);
            }
        }

        return (_tracked.Count, failed);
    }

    private bool TryAttachPrinter(string printerName)
    {
        IntPtr printerHandle = IntPtr.Zero;
        IntPtr changeHandle = IntPtr.Zero;
        try
        {
            if (!OpenPrinter(printerName, out printerHandle, IntPtr.Zero))
            {
                _logger.LogWarning("Could not open printer '{Printer}' (Win32 error {Error}); will retry on next rescan.",
                    printerName, Marshal.GetLastWin32Error());
                return false;
            }

            changeHandle = FindFirstPrinterChangeNotification(printerHandle, PRINTER_CHANGE_ADD_JOB, 0, IntPtr.Zero);
            if (changeHandle == IntPtr.Zero || changeHandle == InvalidHandleValue)
            {
                _logger.LogWarning("Could not register change notification for printer '{Printer}' (Win32 error {Error}); will retry on next rescan.",
                    printerName, Marshal.GetLastWin32Error());
                ClosePrinter(printerHandle);
                return false;
            }

            var tracked = new TrackedPrinter(printerName, printerHandle, changeHandle);
            _tracked[printerName] = tracked;

            var waitThread = new Thread(() => WatchLoop(tracked)) { IsBackground = true, Name = $"PrintWatch-{printerName}" };
            tracked.WatchThread = waitThread;
            waitThread.Start();

            _logger.LogInformation("Attached print job watcher to '{Printer}'.", printerName);
            return true;
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Exception attaching to printer '{Printer}'; will retry on next rescan.", printerName);
            if (changeHandle != IntPtr.Zero && changeHandle != InvalidHandleValue) FindClosePrinterChangeNotification(changeHandle);
            if (printerHandle != IntPtr.Zero) ClosePrinter(printerHandle);
            return false;
        }
    }

    private void DetachPrinter(string printerName)
    {
        if (!_tracked.TryRemove(printerName, out var tracked)) return;

        tracked.StopRequested = true;
        try
        {
            // Signal the wait loop to exit by closing the change handle --
            // FindNextPrinterChangeNotification/wait will return/fault, and
            // the loop checks StopRequested before touching anything further.
            if (tracked.ChangeHandle != IntPtr.Zero && tracked.ChangeHandle != InvalidHandleValue)
            {
                FindClosePrinterChangeNotification(tracked.ChangeHandle);
            }
            if (tracked.PrinterHandle != IntPtr.Zero)
            {
                ClosePrinter(tracked.PrinterHandle);
            }
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Error releasing watcher for printer '{Printer}'.", printerName);
        }
    }

    // Runs on a dedicated background thread per printer: blocks on the
    // change-notification handle, and on every signal, enumerates jobs and
    // pauses+deletes any it finds. Exits when StopRequested is set (via
    // DetachPrinter closing the handle, which causes the wait to return).
    private void WatchLoop(TrackedPrinter tracked)
    {
        while (!tracked.StopRequested)
        {
            var waitResult = WaitForSingleObject(tracked.ChangeHandle, 5000);
            if (tracked.StopRequested) break;
            if (waitResult != WAIT_OBJECT_0)
            {
                continue; // timeout or spurious wake -- loop and re-check StopRequested
            }

            try
            {
                HandleNewJobs(tracked);
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Error handling print job notification for '{Printer}'.", tracked.Name);
            }

            try
            {
                FindNextPrinterChangeNotification(tracked.ChangeHandle, out _, IntPtr.Zero, IntPtr.Zero);
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "Error re-arming change notification for '{Printer}'; watch may stall until next rescan re-attaches.", tracked.Name);
                break;
            }
        }
    }

    private void HandleNewJobs(TrackedPrinter tracked)
    {
        // JOB_INFO_2: has TotalPages / page count where the driver reports
        // it (not universally populated -- see README limitations and the
        // static verification report).
        const int level = 2;
        uint needed = 0, returned = 0;
        EnumJobs(tracked.PrinterHandle, 0, uint.MaxValue, level, IntPtr.Zero, 0, ref needed, ref returned);
        if (needed == 0) return;

        var buffer = Marshal.AllocHGlobal((int)needed);
        try
        {
            if (!EnumJobs(tracked.PrinterHandle, 0, uint.MaxValue, level, buffer, needed, ref needed, ref returned))
            {
                _logger.LogWarning("EnumJobs failed for '{Printer}' (Win32 error {Error}).", tracked.Name, Marshal.GetLastWin32Error());
                return;
            }

            var size = Marshal.SizeOf<JOB_INFO_2>();
            for (var i = 0; i < returned; i++)
            {
                var job = Marshal.PtrToStructure<JOB_INFO_2>(buffer + i * size);
                LogAndBlockJob(tracked.PrinterHandle, tracked.Name, job);
            }
        }
        finally
        {
            Marshal.FreeHGlobal(buffer);
        }
    }

    // NOTE: SetJob is called with the *printer's* handle (from OpenPrinter,
    // via TryAttachPrinter -> TrackedPrinter.PrinterHandle), not a per-job
    // handle -- JOB_INFO_2 has no such field in the real Win32 struct. An
    // earlier draft of this file incorrectly included a fabricated
    // `hPrinter` member on JOB_INFO_2, which both misaligned every field
    // after it (corrupting pDocument/pUserName on read) and passed a
    // garbage handle to SetJob (causing pause/delete to silently fail).
    private void LogAndBlockJob(IntPtr printerHandle, string printerName, JOB_INFO_2 job)
    {
        var document = job.pDocument ?? "(unknown document)";
        var user = job.pUserName ?? "(unknown user)";
        var pages = job.TotalPages > 0 ? job.TotalPages.ToString() : "unknown";

        var pauseOk = SetJob(printerHandle, job.JobId, 0, IntPtr.Zero, JOB_CONTROL_PAUSE);
        var deleteOk = SetJob(printerHandle, job.JobId, 0, IntPtr.Zero, JOB_CONTROL_DELETE);
        var blocked = pauseOk && deleteOk;

        var outcome = blocked ? "blocked" : "attempted";
        try
        {
            _eventQueue.Enqueue(new PrintEventItem(
                Outcome: outcome,
                DocumentName: job.pDocument,
                PrinterName: printerName,
                UserName: job.pUserName,
                PageCount: job.TotalPages > 0 ? (int)job.TotalPages : null,
                OccurredAt: DateTimeOffset.UtcNow.ToString("O")));
        }
        catch (Exception ex)
        {
            // Failing to *record* this job (e.g. the queue's at-rest
            // encryption refusing to write, which never falls back to
            // plaintext) must not throw out of HandleNewJobs' per-job
            // loop -- that would skip *blocking* every later job in the
            // same notification. The log lines below still record it.
            _logger.LogError(ex, "Failed to queue a print event for printer '{Printer}'.", printerName);
        }

        if (blocked)
        {
            _logger.LogInformation(
                "Blocked print job: document='{Document}' printer='{Printer}' user='{User}' pages={Pages}",
                document, printerName, user, pages);
        }
        else
        {
            _logger.LogWarning(
                "Failed to fully block print job (pause={Pause}, delete={Delete}): document='{Document}' printer='{Printer}' user='{User}' pages={Pages} -- job may have printed partially or fully before this ran.",
                pauseOk, deleteOk, document, printerName, user, pages);
        }
    }

    // Batches and POSTs queued print events, following the same
    // peek-send-remove-only-on-success shape as FileActivityWatcher.
    // MaybeFlushAsync -- a failed POST leaves the queue untouched so the
    // next rescan-timer tick retries the same events; nothing is dropped.
    private async Task FlushEventsAsync()
    {
        var queued = _eventQueue.Count();
        if (queued == 0)
        {
            return;
        }

        if (DateTime.UtcNow - _lastFlush < TimeSpan.FromSeconds(FlushIntervalSeconds))
        {
            return;
        }

        var identity = _configStore.Load();
        if (identity is null)
        {
            _logger.LogDebug("Not registered with the manager yet -- {Count} print event(s) remain queued locally.", queued);
            return;
        }

        var batch = _eventQueue.PeekBatch(FlushBatchSize);
        if (batch.Count == 0)
        {
            return;
        }

        try
        {
            var response = await _api.UploadPrintEventsAsync(identity.ApiToken, new PrintEventBatchRequest(batch), CancellationToken.None);
            _eventQueue.RemoveFlushed(batch.Count);
            _lastFlush = DateTime.UtcNow;
            _logger.LogInformation(
                "Flushed {Sent} print event(s) to the manager ({Accepted} accepted, {Remaining} still queued locally).",
                batch.Count,
                response.Inserted,
                _eventQueue.Count());
        }
        catch (Exception ex)
        {
            _lastFlush = DateTime.UtcNow;
            _logger.LogWarning(ex, "Failed to flush queued print events to the manager -- still buffered locally ({Remaining} events), will retry next cycle.", _eventQueue.Count());
        }
    }

    private static IEnumerable<string> EnumeratePrinterNames()
    {
        const uint flags = PRINTER_ENUM_LOCAL | PRINTER_ENUM_CONNECTIONS;
        const int level = 2;
        uint needed = 0, returned = 0;
        EnumPrinters(flags, null!, level, IntPtr.Zero, 0, ref needed, ref returned);
        if (needed == 0) yield break;

        var buffer = Marshal.AllocHGlobal((int)needed);
        try
        {
            if (!EnumPrinters(flags, null!, level, buffer, needed, ref needed, ref returned))
            {
                yield break;
            }

            var size = Marshal.SizeOf<PRINTER_INFO_2>();
            for (var i = 0; i < returned; i++)
            {
                var info = Marshal.PtrToStructure<PRINTER_INFO_2>(buffer + i * size);
                if (!string.IsNullOrWhiteSpace(info.pPrinterName))
                {
                    yield return info.pPrinterName!;
                }
            }
        }
        finally
        {
            Marshal.FreeHGlobal(buffer);
        }
    }

    public void Dispose()
    {
        Unblock();
    }

    private sealed class TrackedPrinter
    {
        public TrackedPrinter(string name, IntPtr printerHandle, IntPtr changeHandle)
        {
            Name = name;
            PrinterHandle = printerHandle;
            ChangeHandle = changeHandle;
        }

        public string Name { get; }
        public IntPtr PrinterHandle { get; }
        public IntPtr ChangeHandle { get; }
        public Thread? WatchThread { get; set; }
        public volatile bool StopRequested;
    }

    // ---------------------------------------------------------------
    // Win32 interop: winspool.drv (Print Spooler API) + kernel32 (wait).
    // NOTE: signatures below are drawn from documented Win32 API shapes
    // and were confirmed by actually building and running against a live
    // Windows Print Spooler -- see the static verification report for
    // what's confirmed vs. still assumed (e.g. TotalPages population
    // varies by driver).
    // ---------------------------------------------------------------

    private const uint PRINTER_CHANGE_ADD_JOB = 0x00000100;
    private const uint PRINTER_ENUM_LOCAL = 0x00000002;
    private const uint PRINTER_ENUM_CONNECTIONS = 0x00000004;
    private const uint JOB_CONTROL_PAUSE = 1;
    private const uint JOB_CONTROL_DELETE = 5;
    private const uint WAIT_OBJECT_0 = 0;
    private static readonly IntPtr InvalidHandleValue = new(-1);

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

    // Win32 SYSTEMTIME -- 8 WORDs (16 bytes). This is what JOB_INFO_2's
    // Submitted field actually is; it is NOT a FILETIME (2 DWORDs, 8
    // bytes) -- using the wrong type here silently misaligns every field
    // declared after it in the struct.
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

    // NOTE: no hPrinter field -- JOB_INFO_2 does not carry a printer handle.
    // SetJob is called with the printer handle obtained from OpenPrinter
    // (TrackedPrinter.PrinterHandle), passed explicitly into
    // LogAndBlockJob/HandleNewJobs instead.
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

    [DllImport("winspool.drv", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool OpenPrinter(string printerName, out IntPtr phPrinter, IntPtr pDefault);

    [DllImport("winspool.drv", SetLastError = true)]
    private static extern bool ClosePrinter(IntPtr hPrinter);

    [DllImport("winspool.drv", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool EnumPrinters(uint flags, string name, uint level, IntPtr buffer, uint bufferSize, ref uint bytesNeeded, ref uint countReturned);

    [DllImport("winspool.drv", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool EnumJobs(IntPtr hPrinter, uint firstJob, uint noJobs, uint level, IntPtr buffer, uint bufferSize, ref uint bytesNeeded, ref uint countReturned);

    [DllImport("winspool.drv", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool SetJob(IntPtr hPrinter, uint jobId, uint level, IntPtr buffer, uint command);

    [DllImport("winspool.drv", SetLastError = true)]
    private static extern IntPtr FindFirstPrinterChangeNotification(IntPtr hPrinter, uint flags, uint reserved, IntPtr filter);

    [DllImport("winspool.drv", SetLastError = true)]
    private static extern bool FindNextPrinterChangeNotification(IntPtr hChange, out uint change, IntPtr filter, IntPtr info);

    [DllImport("winspool.drv", SetLastError = true)]
    private static extern bool FindClosePrinterChangeNotification(IntPtr hChange);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern uint WaitForSingleObject(IntPtr hHandle, uint dwMilliseconds);
}