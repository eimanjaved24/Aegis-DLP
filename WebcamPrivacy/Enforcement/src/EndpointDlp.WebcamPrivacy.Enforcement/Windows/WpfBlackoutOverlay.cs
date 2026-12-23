using System.Runtime.Versioning;
using System.Windows.Threading;

namespace EndpointDlp.WebcamPrivacy.Enforcement.Windows;

// IBlackoutOverlay on WPF windows, one per covered monitor.
//
// Owns a dedicated background STA thread running its own Dispatcher, so it
// works from any host (console, WPF app, the future session helper) and
// never depends on the caller's UI thread. Background thread: if the host
// process exits or crashes, the thread and every overlay window go with it.
// Windows destroys a dead process's windows, so a crash can never leave
// the screen black.
//
// Must run in the interactive user's session. A Session 0 service cannot
// show anything on the user's desktop; see README.md.
[SupportedOSPlatform("windows")]
public sealed class WpfBlackoutOverlay : IBlackoutOverlay
{
    private readonly Dispatcher _dispatcher;
    private readonly Thread _thread;
    private readonly List<BlackoutOverlayWindow> _windows = [];
    private DispatcherTimer? _lifetimeTimer;
    private bool _closingProgrammatically;
    private volatile bool _shown;
    private int _disposed;

    public WpfBlackoutOverlay()
    {
        Dispatcher? dispatcher = null;
        using var ready = new ManualResetEventSlim();
        _thread = new Thread(() =>
        {
            dispatcher = Dispatcher.CurrentDispatcher;
            ready.Set();
            Dispatcher.Run();
        })
        {
            IsBackground = true,
            Name = "Aegis privacy overlay UI",
        };
        _thread.SetApartmentState(ApartmentState.STA);
        _thread.Start();
        ready.Wait();
        _dispatcher = dispatcher!;
    }

    public bool IsShown => _shown;

    // Optional: start WPF (assemblies, JIT, render thread) before the first
    // real blackout, so that one is not slowed down by it. Shows a 1x1
    // window far off screen, never activated and not in the taskbar, and
    // closes it at once. Errors are ignored: a blackout still works without it.
    public void WarmUp()
    {
        if (_disposed != 0) return;
        _dispatcher.InvokeAsync(() =>
        {
            try
            {
                var w = new System.Windows.Window
                {
                    Width = 1, Height = 1, Left = -32000, Top = -32000,
                    WindowStyle = System.Windows.WindowStyle.None,
                    ResizeMode = System.Windows.ResizeMode.NoResize,
                    ShowInTaskbar = false, ShowActivated = false, Focusable = false,
                    Background = System.Windows.Media.Brushes.Black,
                };
                w.Show();
                w.Close();
            }
            catch (Exception)
            {
            }
        }, DispatcherPriority.Background);
    }

    public event EventHandler<OverlayUserActionEventArgs>? UserAction;

    public Task ShowAsync(OverlayRequest request, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(request);
        ObjectDisposedException.ThrowIf(_disposed != 0, this);
        if (request.Displays.Count == 0) throw new ArgumentException("no displays to cover", nameof(request));
        if (request.MaxLifetime <= TimeSpan.Zero) throw new ArgumentException("max lifetime must be positive", nameof(request));
        cancellationToken.ThrowIfCancellationRequested();
        return _dispatcher.InvokeAsync(() => ShowCore(request), DispatcherPriority.Send, cancellationToken).Task;
    }

    public Task HideAsync(CancellationToken cancellationToken)
    {
        if (_disposed != 0 && !_shown) return Task.CompletedTask;
        return _dispatcher.InvokeAsync(CloseAll, DispatcherPriority.Send, cancellationToken).Task;
    }

    // Live window state, for the demo and smoke tests.
    public Task<IReadOnlyList<OverlayWindowDiagnostics>> GetDiagnosticsAsync() =>
        _dispatcher.InvokeAsync<IReadOnlyList<OverlayWindowDiagnostics>>(
            () => _windows.Select(w => w.GetDiagnostics()).ToList()).Task;

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
        try
        {
            await _dispatcher.InvokeAsync(CloseAll, DispatcherPriority.Send).Task.WaitAsync(TimeSpan.FromSeconds(5)).ConfigureAwait(false);
        }
        catch
        {
            // Fall through: shutting the dispatcher down destroys the windows anyway.
        }
        _dispatcher.InvokeShutdown();
        _thread.Join(TimeSpan.FromSeconds(5));
    }

    private void ShowCore(OverlayRequest request)
    {
        CloseAll(); // a new request replaces whatever is up
        try
        {
            var focus = request.Displays.FirstOrDefault(d => d.IsPrimary) ?? request.Displays[0];
            foreach (var display in request.Displays)
            {
                var isFocus = ReferenceEquals(display, focus);
                var window = new BlackoutOverlayWindow(display, request.Title, request.Message,
                    request.ShowManualRestore && isFocus, isFocus);
                if (request.ShowManualRestore)
                    window.ManualRestoreRequested += (_, _) => Notify(OverlayUserActionKind.ManualRestore);
                window.EmergencyRestoreRequested += (_, _) => Notify(OverlayUserActionKind.EmergencyRestore);
                window.Closed += OnWindowClosed;
                _windows.Add(window);
                window.Show();
            }
            _windows.FirstOrDefault(w => w.ShowActivated)?.Activate();

            // Backstop, independent of the controller: close no matter what
            // once the lifetime is up.
            _lifetimeTimer = new DispatcherTimer(DispatcherPriority.Send, _dispatcher) { Interval = request.MaxLifetime };
            _lifetimeTimer.Tick += (_, _) =>
            {
                CloseAll();
                Notify(OverlayUserActionKind.SelfExpired);
            };
            _lifetimeTimer.Start();
            _shown = true;
        }
        catch
        {
            CloseAll();
            throw;
        }
    }

    private void CloseAll()
    {
        _lifetimeTimer?.Stop();
        _lifetimeTimer = null;
        _closingProgrammatically = true;
        try
        {
            foreach (var window in _windows.ToList())
            {
                try { window.Close(); } catch { /* already gone */ }
            }
        }
        finally
        {
            _closingProgrammatically = false;
            _windows.Clear();
            _shown = false;
        }
    }

    // The user closed a window themselves (Alt+F4 etc.). Allowed: take the
    // rest down too and tell the controller.
    private void OnWindowClosed(object? sender, EventArgs e)
    {
        if (_closingProgrammatically || !_shown) return;
        CloseAll();
        Notify(OverlayUserActionKind.ClosedByUser);
    }

    private void Notify(OverlayUserActionKind kind)
    {
        var handler = UserAction;
        if (handler is null) return;
        ThreadPool.QueueUserWorkItem(_ =>
        {
            try { handler(this, new OverlayUserActionEventArgs(kind)); } catch { /* a handler's problem, not the overlay's */ }
        });
    }
}
