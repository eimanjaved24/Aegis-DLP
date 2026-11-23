using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Interop;
using System.Windows.Media;

namespace EndpointDlp.WebcamPrivacy.Enforcement.Windows;

// One borderless, topmost, solid-black window covering one monitor.
//
// What it deliberately does NOT do: capture or show anything from the
// screen or webcam, hook the keyboard or mouse globally, cancel its own
// closing, re-grab focus when the user switches away, or touch the
// registry. Alt+Tab, the Windows key, Ctrl+Alt+Del, Ctrl+Shift+Esc (Task
// Manager) and Alt+F4 all keep working. It is a curtain, not a lock.
[SupportedOSPlatform("windows")]
internal sealed class BlackoutOverlayWindow : Window
{
    public const string EmergencyRestoreHint = "Emergency restore: Ctrl+Shift+R";

    private readonly DisplayInfo _display;

    public event EventHandler? ManualRestoreRequested;
    public event EventHandler? EmergencyRestoreRequested;

    public BlackoutOverlayWindow(DisplayInfo display, string? title, string? message, bool showManualRestore, bool isFocusTarget)
    {
        _display = display;
        Title = "Aegis Privacy Protection";
        WindowStyle = WindowStyle.None;
        ResizeMode = ResizeMode.NoResize;
        WindowStartupLocation = WindowStartupLocation.Manual;
        Topmost = true;
        ShowInTaskbar = false;
        ShowActivated = isFocusTarget;
        Background = Brushes.Black;
        // Rough placement in DIPs; SourceInitialized sets the exact
        // physical-pixel bounds before the window is first drawn.
        Left = display.Left;
        Top = display.Top;
        Width = Math.Max(1, display.Width);
        Height = Math.Max(1, display.Height);
        Content = BuildContent(title, message, showManualRestore, isFocusTarget);

        SourceInitialized += (_, _) => ApplyBounds();
        DpiChanged += (_, _) => ApplyBounds();
        PreviewKeyDown += OnPreviewKeyDown;
    }

    public IntPtr Handle => new WindowInteropHelper(this).Handle;

    private UIElement BuildContent(string? title, string? message, bool showManualRestore, bool isFocusTarget)
    {
        var root = new Grid { Background = Brushes.Black };
        // Only the focus window carries text and controls; the others are plain black.
        if (!isFocusTarget) return root;

        var panel = new StackPanel { HorizontalAlignment = HorizontalAlignment.Center, VerticalAlignment = VerticalAlignment.Center };
        if (title is not null)
            panel.Children.Add(Text(title, 26, Color.FromRgb(0xE6, 0xE6, 0xE6), FontWeights.SemiBold));
        if (message is not null)
            panel.Children.Add(Text(message, 16, Color.FromRgb(0xA6, 0xA6, 0xA6), FontWeights.Normal, top: 10));
        if (showManualRestore)
        {
            var button = new Button
            {
                Content = "Restore screen (Esc)",
                Margin = new Thickness(0, 28, 0, 0),
                Padding = new Thickness(18, 8, 18, 8),
                HorizontalAlignment = HorizontalAlignment.Center,
                FontSize = 14,
            };
            button.Click += (_, _) => ManualRestoreRequested?.Invoke(this, EventArgs.Empty);
            panel.Children.Add(button);
        }
        root.Children.Add(panel);

        var hint = Text(EmergencyRestoreHint, 12, Color.FromRgb(0x70, 0x70, 0x70), FontWeights.Normal);
        hint.HorizontalAlignment = HorizontalAlignment.Center;
        hint.VerticalAlignment = VerticalAlignment.Bottom;
        hint.Margin = new Thickness(0, 0, 0, 24);
        root.Children.Add(hint);
        return root;
    }

    private static TextBlock Text(string text, double size, Color color, FontWeight weight, double top = 0) => new()
    {
        Text = text,
        FontSize = size,
        FontWeight = weight,
        Foreground = new SolidColorBrush(color),
        TextAlignment = TextAlignment.Center,
        TextWrapping = TextWrapping.Wrap,
        MaxWidth = 720,
        Margin = new Thickness(0, top, 0, 0),
        HorizontalAlignment = HorizontalAlignment.Center,
    };

    private void OnPreviewKeyDown(object sender, KeyEventArgs e)
    {
        var mods = Keyboard.Modifiers;
        if (e.Key == Key.R && mods == (ModifierKeys.Control | ModifierKeys.Shift))
        {
            e.Handled = true;
            EmergencyRestoreRequested?.Invoke(this, EventArgs.Empty);
        }
        else if (e.Key == Key.Escape && mods == ModifierKeys.None)
        {
            e.Handled = true;
            ManualRestoreRequested?.Invoke(this, EventArgs.Empty);
        }
    }

    // Exact physical-pixel bounds, topmost, independent of WPF's DIP scaling.
    private void ApplyBounds()
    {
        var hwnd = Handle;
        if (hwnd == IntPtr.Zero) return;
        SetWindowPos(hwnd, HwndTopmost, _display.Left, _display.Top, _display.Width, _display.Height,
            SwpNoOwnerZOrder | (ShowActivated ? 0u : SwpNoActivate));
    }

    // Diagnostics for the demo / smoke tests: what Windows actually has on screen.
    internal OverlayWindowDiagnostics GetDiagnostics()
    {
        var hwnd = Handle;
        GetWindowRect(hwnd, out var r);
        var exStyle = GetWindowLongPtr(hwnd, GwlExStyle).ToInt64();
        return new OverlayWindowDiagnostics(_display.DeviceName, IsWindowVisible(hwnd), (exStyle & WsExTopmost) != 0,
            r.Left, r.Top, r.Right - r.Left, r.Bottom - r.Top);
    }

    private static readonly IntPtr HwndTopmost = new(-1);
    private const uint SwpNoActivate = 0x0010;
    private const uint SwpNoOwnerZOrder = 0x0200;
    private const int GwlExStyle = -20;
    private const long WsExTopmost = 0x00000008;

    [StructLayout(LayoutKind.Sequential)]
    private struct Rect
    {
        public int Left, Top, Right, Bottom;
    }

    [DllImport("user32.dll", SetLastError = true)]
    private static extern bool SetWindowPos(IntPtr hWnd, IntPtr insertAfter, int x, int y, int cx, int cy, uint flags);

    [DllImport("user32.dll")]
    private static extern bool GetWindowRect(IntPtr hWnd, out Rect rect);

    [DllImport("user32.dll")]
    private static extern bool IsWindowVisible(IntPtr hWnd);

    [DllImport("user32.dll", EntryPoint = "GetWindowLongPtrW")]
    private static extern IntPtr GetWindowLongPtr(IntPtr hWnd, int index);
}

public sealed record OverlayWindowDiagnostics(string DeviceName, bool Visible, bool Topmost, int Left, int Top, int Width, int Height);
