using System.Runtime.Versioning;
using System.Windows.Forms;

namespace EndpointDlp.Agent.Services;

// Shows a Windows notification (balloon tip via a throwaway NotifyIcon --
// the simplest built-in way to raise a real Windows notification without
// pulling in a UWP/toast package) when ScreenIntelligenceWorker gets a
// phishing verdict back and PhishingWarningState.NotifyEnabled is true.
// This is deliberately a *nudge*, not a block: nothing in this pipeline
// can intercept the click itself (no browser hook, no mail-client plugin --
// see EmailContentExtractor's doc comment on why detection here is
// OCR-based at all). The goal is "the user sees a warning before they act
// on it", same spirit as a browser's own phishing interstitial, just
// arriving a poll-cycle later since it's driven by an OCR scan, not a
// real-time navigation hook.
//
// THREAD AFFINITY, and why this class owns a dedicated thread:
// NotifyIcon is a WinForms component -- its underlying Win32 window
// handle is affinitized to whatever thread created it, and Windows
// delivers shell/taskbar messages to that specific thread's message
// queue. ScreenIntelligenceWorker calls into this class from an async
// BackgroundService loop, where every `await` can (and normally does)
// resume on a *different* .NET thread-pool thread. An earlier version of
// this class created the NotifyIcon lazily on whichever thread happened
// to call Show() first -- the icon object reference stayed alive, but
// its window ended up orphaned on a thread that was never pumping
// messages, so the shell had nothing reliable to render against: no
// exception, no log warning, just nothing on screen. Giving the icon its
// own dedicated STA thread with a real Application.Run() message loop,
// and marshaling every call onto it via a hidden message-only Form's
// Invoke, is the standard fix for using WinForms components from a
// non-UI host (service/console app) -- not a workaround, this is how
// Microsoft's own docs say to do it.
//
// KNOWN LIMITATION, same shape as the one already documented for
// clipboard/screen capture running as a Session-0 Windows Service: a
// NotifyIcon balloon can only be shown into the *interactive* desktop
// session. When this agent is installed and run as an actual Windows
// Service (Session 0), this is a no-op -- there is no user session to
// draw into. It works today when the agent runs as a normal process in
// the logged-in user's own session (which is how this and the clipboard
// module are being tested so far). Making this work under a real
// Session-0 service install needs the same fix clipboard/screen capture
// already flagged as outstanding: a small session-companion process
// running in the user's session, with the Windows Service forwarding the
// notification request into it (e.g. over a local named pipe).
// Documenting this rather than solving it now, given project timeline --
// exactly the same tradeoff already made for the clipboard Session-0 gap.
[SupportedOSPlatform("windows")]
public class PhishingNotifier : IDisposable
{
    private readonly ILogger<PhishingNotifier> _logger;
    private readonly PhishingWarningState _state;

    // A hidden, never-shown Form exists purely to give this thread a
    // window handle to Invoke/BeginInvoke against from other threads --
    // it is never Show()n, so nothing about it is visible itself. The
    // NotifyIcon is created on the same thread so it shares that
    // thread's message queue.
    private readonly Thread _uiThread;
    private readonly ManualResetEventSlim _ready = new(false);
    private Form? _messageWindow;
    private NotifyIcon? _icon;
    private volatile bool _disposed;

    public PhishingNotifier(ILogger<PhishingNotifier> logger, PhishingWarningState state)
    {
        _logger = logger;
        _state = state;

        _uiThread = new Thread(RunMessageLoop)
        {
            IsBackground = true,
            Name = "PhishingNotifier-UI",
        };
        _uiThread.SetApartmentState(ApartmentState.STA);
        _uiThread.Start();

        // Block construction briefly until the loop + icon actually
        // exist, so an immediate NotifyXxx call right after DI resolves
        // this singleton doesn't race the thread startup.
        _ready.Wait(TimeSpan.FromSeconds(5));
    }

    private void RunMessageLoop()
    {
        _messageWindow = new Form
        {
            ShowInTaskbar = false,
            WindowState = FormWindowState.Minimized,
            FormBorderStyle = FormBorderStyle.FixedToolWindow,
            Opacity = 0,
        };
        // Force handle creation now rather than on first Show() (which
        // never happens) -- Invoke/BeginInvoke need a real handle to
        // marshal onto.
        _ = _messageWindow.Handle;

        _icon = new NotifyIcon
        {
            Icon = System.Drawing.SystemIcons.Warning,
            Visible = true,
            Text = "EndpointDLP Agent",
        };

        _ready.Set();
        Application.Run();
    }

    public void NotifyPhishingEmail(string subject, string? sender, double confidence)
    {
        if (!_state.NotifyEnabled)
        {
            _logger.LogDebug("[PHISHING-WARN] warn_on_phishing is disabled for this endpoint -- not notifying.");
            return;
        }

        var title = "Suspicious email detected";
        var body =
            $"This looks like a phishing email (confidence {confidence:P0}). " +
            $"Do not click any links or enter credentials.\n" +
            $"Subject: {Truncate(subject, 80)}" +
            (string.IsNullOrWhiteSpace(sender) ? "" : $"\nFrom: {Truncate(sender, 80)}");

        Show(title, body);
    }

    public void NotifyPhishingUrl(string url, double confidence)
    {
        if (!_state.NotifyEnabled)
        {
            _logger.LogDebug("[PHISHING-WARN] warn_on_phishing is disabled for this endpoint -- not notifying.");
            return;
        }

        var title = "Suspicious link detected";
        var body =
            $"A link on your screen looks like phishing (confidence {confidence:P0}). " +
            $"Do not click it or enter credentials.\n{Truncate(url, 120)}";

        Show(title, body);
    }

    // Called from whatever thread-pool thread the async scan cycle
    // happens to be on -- marshals the actual icon manipulation onto the
    // dedicated UI thread via the hidden form's Invoke.
    private void Show(string title, string body)
    {
        if (_disposed || _messageWindow is not { IsHandleCreated: true } window || _icon is not { } icon)
        {
            _logger.LogWarning("[PHISHING-WARN] Notifier UI thread not ready -- skipping notification.");
            return;
        }

        try
        {
            window.Invoke(() =>
            {
                icon.BalloonTipIcon = ToolTipIcon.Warning;
                icon.BalloonTipTitle = title;
                icon.BalloonTipText = body;
                icon.ShowBalloonTip(10_000); // 10s -- Windows treats this as a minimum/hint, actual duration is OS-controlled
            });
            _logger.LogWarning("[PHISHING-WARN] Notification shown: {Title} -- {Body}", title, body);
        }
        catch (Exception ex)
        {
            // Most likely cause: no interactive desktop session available
            // (see the Session-0 limitation documented on this class).
            // A failed notification must never crash a scan cycle -- the
            // detection itself was already reported to the manager
            // regardless of whether the local nudge could be shown.
            _logger.LogWarning(ex, "[PHISHING-WARN] Failed to show notification (likely no interactive session available).");
        }
    }

    private static string Truncate(string value, int maxLength) =>
        value.Length <= maxLength ? value : value[..maxLength] + "…";

    public void Dispose()
    {
        _disposed = true;
        try
        {
            _messageWindow?.Invoke(() =>
            {
                _icon?.Dispose();
                Application.ExitThread();
            });
        }
        catch
        {
            // Best-effort cleanup only -- if the UI thread is already
            // gone there's nothing left to dispose.
        }
    }
}