using System.Runtime.InteropServices;
using System.Runtime.Versioning;

namespace EndpointDlp.Agent.Services;

// The clipboard guard: protection for pastes the keyboard hook cannot see
// (right-click / Edit-menu / toolbar paste, an application reading the
// clipboard by itself, clipboard managers).
//
// How: when the service says the current PLAIN-TEXT clipboard content is to
// be blocked, the helper takes clipboard ownership and re-publishes the same
// text with delayed rendering (SetClipboardData(CF_UNICODETEXT, NULL)).
// Windows then asks the owner (WM_RENDERFORMAT) whenever any process
// requests the text. The guard identifies the requesting process -- the
// window that has the clipboard open (GetOpenClipboardWindow), else the
// foreground window -- and applies the clipboard policy's destination rules:
//   allowed -> renders the text, then re-arms shortly after (the rendered
//              data would otherwise stay on the clipboard for everyone);
//   blocked -> renders nothing: GetClipboardData returns NULL and the paste
//              comes out empty. Reported as a blocked clipboard_read.
// Windows synthesizes CF_TEXT / CF_OEMTEXT from CF_UNICODETEXT, so those
// requests are decided the same way.
//
// Limits (documented in docs/clipboard-security.md):
//   * Plain text only. Rich content (HTML/RTF), files and images can't be
//     re-offered faithfully, so they are protected by the keyboard hook only.
//   * The requester is identified per process, from the window holding the
//     clipboard open; an app that opens the clipboard without a window is
//     attributed to the foreground window's process.
//   * Between an allowed render and the re-arm (ReArmDelay) the text is on
//     the clipboard in the clear; re-arming is rate-limited (MaxReArms).
//   * Windows clipboard history / cloud clipboard (svchost.exe) is denied
//     the text silently -- sensitive content is kept out of history.
//   * Not covered: drag-and-drop (no clipboard involved), remote-desktop
//     clipboard redirection on the remote side, screen capture, retyping.
//   * If the helper exits unexpectedly while guarding, the guarded text is
//     gone from the clipboard (fail closed: WM_RENDERALLFORMATS renders
//     nothing). A normal stop or turning blocking off releases the text.
//
// Window thread only: every method runs inside HelperMessageWindow (Invoke
// or an owner callback).
[SupportedOSPlatform("windows")]
public sealed class ClipboardGuard : IClipboardOwnerHandler
{
    public static readonly TimeSpan ReArmDelay = TimeSpan.FromMilliseconds(300);
    public const int MaxReArms = 30;
    private const uint CF_UNICODETEXT = 13;
    private const uint GMEM_MOVEABLE = 0x0002;
    private static readonly HashSet<string> SilentlyDenied = new(StringComparer.Ordinal) { "svchost.exe" };

    private readonly HelperMessageWindow _window;
    private readonly ClipboardSensitivityTracker _tracker;
    // (original sequence, requesting pid) -> decision; reports a read.
    private readonly Func<uint, uint, string, PasteDecision> _decide;
    private readonly uint _ownProcessId = (uint)Environment.ProcessId;

    private uint _original;
    private string? _text;
    private int _reArms;
    private bool _changing;   // our own EmptyClipboard is about to raise WM_DESTROYCLIPBOARD
    private bool _rendered;   // the text was handed out since the last arm

    public ClipboardGuard(HelperMessageWindow window, ClipboardSensitivityTracker tracker, Func<uint, uint, string, PasteDecision> decide)
    {
        _window = window;
        _tracker = tracker;
        _decide = decide;
    }

    public bool IsGuarding => _text is not null;
    public uint GuardedSequence => _original;

    // Takes ownership of the clipboard holding `text` (sequence `sequence`).
    // Refuses if the clipboard changed since it was read.
    public bool Arm(uint sequence, string text)
    {
        Disarm(release: false);
        if (!OpenClipboard(_window.Handle))
        {
            return false;
        }
        try
        {
            if (GetClipboardSequenceNumber() != sequence)
            {
                return false; // new content arrived: its own verdict will follow
            }
            _changing = true;
            if (!EmptyClipboard())
            {
                return false;
            }
            SetClipboardData(CF_UNICODETEXT, IntPtr.Zero); // delayed rendering
        }
        finally
        {
            _changing = false;
            CloseClipboard();
        }
        _original = sequence;
        _text = text;
        _reArms = 0;
        _rendered = false;
        _tracker.Alias(sequence, GetClipboardSequenceNumber());
        return true;
    }

    // Stops guarding. release: hand the text back to the clipboard (blocking
    // turned off, helper stopping) so the user does not lose it.
    public void Disarm(bool release)
    {
        if (_text is null)
        {
            return;
        }
        if (release && GetClipboardOwner() == _window.Handle && OpenClipboard(_window.Handle))
        {
            try
            {
                Render(_text);
            }
            finally
            {
                CloseClipboard();
            }
        }
        _text = null;
        _original = 0;
    }

    public void OnRenderFormat(uint format)
    {
        if (_text is null || format != CF_UNICODETEXT)
        {
            return;
        }
        var pid = RequesterProcessId();
        var exe = pid == 0 ? ClipboardApplications.Unknown : ClipboardApplications.Normalize(ProcessNames.Of(pid));
        if (pid == _ownProcessId || SilentlyDenied.Contains(exe))
        {
            return; // render nothing, report nothing
        }
        if (_decide(_original, pid, exe) == PasteDecision.Block)
        {
            return; // render nothing: the requester gets no data
        }
        Render(_text);
        _rendered = true;
        if (_reArms < MaxReArms)
        {
            _window.ScheduleGuardTimer(ReArmDelay);
        }
    }

    // The window is being destroyed while owning the clipboard: fail closed
    // (nothing rendered). A normal stop calls Disarm(release: true) first.
    public void OnRenderAllFormats()
    {
    }

    public void OnDestroyClipboard()
    {
        if (_changing)
        {
            return;
        }
        // Someone else emptied the clipboard (a new copy): nothing to guard.
        _text = null;
        _original = 0;
    }

    // Re-arm after an allowed render: put the text back behind delayed
    // rendering so the next requester is decided again.
    public void OnGuardTimer()
    {
        if (_text is null || !_rendered || GetClipboardOwner() != _window.Handle)
        {
            return;
        }
        if (!OpenClipboard(_window.Handle))
        {
            _window.ScheduleGuardTimer(ReArmDelay);
            return;
        }
        try
        {
            _changing = true;
            if (!EmptyClipboard())
            {
                return;
            }
            SetClipboardData(CF_UNICODETEXT, IntPtr.Zero);
        }
        finally
        {
            _changing = false;
            CloseClipboard();
        }
        _reArms++;
        _rendered = false;
        _tracker.Alias(_original, GetClipboardSequenceNumber());
    }

    // Must be called with the clipboard open by us, or inside WM_RENDERFORMAT.
    private static void Render(string text)
    {
        var bytes = (text.Length + 1) * 2;
        var memory = GlobalAlloc(GMEM_MOVEABLE, (UIntPtr)bytes);
        if (memory == IntPtr.Zero) return;
        var ptr = GlobalLock(memory);
        if (ptr == IntPtr.Zero)
        {
            GlobalFree(memory);
            return;
        }
        try
        {
            Marshal.Copy(text.ToCharArray(), 0, ptr, text.Length);
            Marshal.WriteInt16(ptr, text.Length * 2, 0);
        }
        finally
        {
            GlobalUnlock(memory);
        }
        if (SetClipboardData(CF_UNICODETEXT, memory) == IntPtr.Zero)
        {
            GlobalFree(memory); // ownership passes to the system only on success
        }
    }

    private static uint RequesterProcessId()
    {
        var window = GetOpenClipboardWindow();
        if (window == IntPtr.Zero || GetWindowThreadProcessId(window, out var pid) == 0 || pid == 0)
        {
            return PasteKeyHook.ForegroundProcessId();
        }
        return pid;
    }

    [DllImport("user32.dll")] private static extern bool OpenClipboard(IntPtr owner);
    [DllImport("user32.dll")] private static extern bool CloseClipboard();
    [DllImport("user32.dll")] private static extern bool EmptyClipboard();
    [DllImport("user32.dll")] private static extern IntPtr SetClipboardData(uint format, IntPtr memory);
    [DllImport("user32.dll")] private static extern uint GetClipboardSequenceNumber();
    [DllImport("user32.dll")] private static extern IntPtr GetClipboardOwner();
    [DllImport("user32.dll")] private static extern IntPtr GetOpenClipboardWindow();
    [DllImport("user32.dll")] private static extern uint GetWindowThreadProcessId(IntPtr hwnd, out uint pid);
    [DllImport("kernel32.dll")] private static extern IntPtr GlobalAlloc(uint flags, UIntPtr bytes);
    [DllImport("kernel32.dll")] private static extern IntPtr GlobalFree(IntPtr memory);
    [DllImport("kernel32.dll")] private static extern IntPtr GlobalLock(IntPtr memory);
    [DllImport("kernel32.dll")] private static extern bool GlobalUnlock(IntPtr memory);
}

// Executable name of a process: QueryFullProcessImageName with limited
// query rights (works across integrity levels, no handle to the process's
// memory), base name only. Never a window title or a path.
[SupportedOSPlatform("windows")]
public static class ProcessNames
{
    public const string Unknown = "unknown";

    public static string Of(uint processId)
    {
        if (processId == 0) return Unknown;
        var handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, processId);
        if (handle == IntPtr.Zero) return Unknown;
        try
        {
            var buffer = new char[1024];
            var size = (uint)buffer.Length;
            if (!QueryFullProcessImageNameW(handle, 0, buffer, ref size) || size == 0) return Unknown;
            var path = new string(buffer, 0, (int)size);
            var name = path[(path.LastIndexOf('\\') + 1)..];
            return name.Length == 0 ? Unknown : name.ToLowerInvariant();
        }
        finally
        {
            CloseHandle(handle);
        }
    }

    private const uint PROCESS_QUERY_LIMITED_INFORMATION = 0x1000;
    [DllImport("kernel32.dll")] private static extern IntPtr OpenProcess(uint access, bool inherit, uint pid);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode)] private static extern bool QueryFullProcessImageNameW(IntPtr process, uint flags, char[] name, ref uint size);
    [DllImport("kernel32.dll")] private static extern bool CloseHandle(IntPtr handle);
}
