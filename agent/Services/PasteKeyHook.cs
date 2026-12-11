using System.Runtime.InteropServices;
using System.Runtime.Versioning;

namespace EndpointDlp.Agent.Services;

// What the helper does with one paste attempt: Ignore (nothing sensitive on
// the clipboard), Allow (sensitive, but allowed -- reported), Block.
public enum PasteDecision { Ignore, Allow, Block }

// Which keystrokes count as a paste. Keyboard paste only -- the only paste
// mechanism a low-level keyboard hook can see:
//   * Ctrl+V, and Ctrl+Shift+V (terminals, "paste as plain text")
//   * Shift+Insert
// Not Ctrl+Alt+V: Ctrl+Alt is AltGr, which types characters on some
// layouts. Not with the Windows key held. Context-menu/Edit-menu/toolbar
// paste, drag-and-drop and remote-session paste produce no such keystroke
// and are not seen by the hook (the clipboard guard, ClipboardGuard,
// covers menu/toolbar/app-initiated reads of plain text).
public static class PasteKeystroke
{
    public const uint VK_V = 0x56;
    public const uint VK_INSERT = 0x2D;

    public static bool IsPaste(uint vk, bool ctrl, bool shift, bool alt, bool win) =>
        !alt && !win && (
            (vk == VK_V && ctrl) ||
            (vk == VK_INSERT && shift && !ctrl));

    // The whole blocking decision: a paste keystroke while the clipboard's
    // current sequence has a sensitive verdict from the service. No verdict,
    // a pending one, a non-sensitive one, or one for other content -> allow.
    public static bool ShouldBlock(bool isPaste, uint currentSequence, ClipboardSensitivityTracker tracker) =>
        isPaste && tracker.IsSensitiveNow(currentSequence);
}

// The paste consumer of the helper's shared low-level keyboard hook
// (SharedKeyboardHook -- one WH_KEYBOARD_LL per helper, shared with
// screenshot-shortcut detection). The hook's thread, message loop and
// install/remove lifecycle moved there unchanged; this class keeps its
// public shape (TryStart / IsInstalled / Dispose) and its decision path.
//
// The decision stays trivial: read the key and modifier state, read the
// clipboard sequence number, a lock-free tracker read, and on a block a
// lock-free enqueue + event signal. No clipboard access, pipe I/O, logging,
// locks, waits or cross-thread calls. Any exception -> the key passes.
// Key-down only, as before.
[SupportedOSPlatform("windows")]
public sealed class PasteKeyHook : IDisposable, IKeyboardHookConsumer
{
    private readonly Func<uint> _currentSequence;
    private readonly Func<uint, uint, PasteDecision> _decide; // (sequence, foreground pid); must not block
    private readonly IKeyboardHookHost _host;
    private IDisposable? _registration;
    private int _disposed;

    public PasteKeyHook(Func<uint> currentSequence, Func<uint, uint, PasteDecision> decide, IKeyboardHookHost? host = null)
    {
        _currentSequence = currentSequence;
        _decide = decide;
        _host = host ?? SharedKeyboardHook.Instance;
    }

    public bool IsInstalled => Volatile.Read(ref _registration) is not null && _host.IsInstalled;

    // Registers with the shared hook (installing it if this is the first
    // consumer). False (with the reason) if Windows refused it.
    public bool TryStart(out string? error)
    {
        if (Volatile.Read(ref _disposed) == 1)
        {
            error = "The paste hook was already removed.";
            return false;
        }
        if (_registration is not null)
        {
            error = null;
            return IsInstalled;
        }
        var registration = _host.Register(this, out error);
        if (registration is null)
        {
            return false;
        }
        Volatile.Write(ref _registration, registration);
        return true;
    }

    // Unregisters (removing the hook if no other consumer needs it). Idempotent.
    public void Dispose()
    {
        Interlocked.Exchange(ref _disposed, 1);
        Interlocked.Exchange(ref _registration, null)?.Dispose();
    }

    public bool OnKey(uint vk, bool keyDown, bool injected) => keyDown && Decide(vk);

    // The callback's decision, separated so tests can drive it without
    // real keystrokes. Modifier state comes from GetAsyncKeyState, which in
    // a low-level hook reflects every key pressed before this one.
    internal bool Decide(uint vk) => Decide(vk, Down(VK_CONTROL), Down(VK_SHIFT), Down(VK_MENU), Down(VK_LWIN) || Down(VK_RWIN));

    internal bool Decide(uint vk, bool ctrl, bool shift, bool alt, bool win)
    {
        if (vk != PasteKeystroke.VK_V && vk != PasteKeystroke.VK_INSERT)
        {
            return false; // the common case: one comparison and out
        }
        if (!PasteKeystroke.IsPaste(vk, ctrl, shift, alt, win))
        {
            return false;
        }
        var sequence = _currentSequence();
        if (sequence == 0)
        {
            return false; // GetClipboardSequenceNumber failed: no basis to block
        }
        return _decide(sequence, ForegroundProcessId()) == PasteDecision.Block;
    }

    private static bool Down(int vk) => SharedKeyboardHook.IsDown(vk);

    internal static uint ForegroundProcessId()
    {
        var window = GetForegroundWindow();
        return window == IntPtr.Zero ? 0 : GetWindowThreadProcessId(window, out var pid) == 0 ? 0 : pid;
    }

    private const int VK_SHIFT = 0x10;
    private const int VK_CONTROL = 0x11;
    private const int VK_MENU = 0x12;
    private const int VK_LWIN = 0x5B;
    private const int VK_RWIN = 0x5C;

    [DllImport("user32.dll")]
    private static extern IntPtr GetForegroundWindow();

    [DllImport("user32.dll")]
    private static extern uint GetWindowThreadProcessId(IntPtr hwnd, out uint pid);
}
