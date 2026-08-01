using System.Runtime.InteropServices;
using System.Text;

namespace EndpointDlp.Agent.Services;

public enum ClipboardKind
{
    Empty,
    Text,
    Files,
}

// One read of "what's on the clipboard right now". Only ever Text or
// Files, never both -- matches how CF_UNICODETEXT and CF_HDROP are
// mutually exclusive in practice (an app puts one or the other on the
// clipboard for a given copy action).
public record ClipboardSnapshot(ClipboardKind Kind, string? Text, IReadOnlyList<string> FilePaths)
{
    public static readonly ClipboardSnapshot None = new(ClipboardKind.Empty, null, Array.Empty<string>());
}

// Raw Win32 clipboard access, deliberately not System.Windows.Forms.Clipboard:
// that type requires the calling thread to be STA and pumps its own
// message loop underneath, which doesn't fit a Worker Service's thread
// pool. Reading via OpenClipboard/GetClipboardData works from any thread.
//
// GetClipboardSequenceNumber is the cheap "did anything change" check --
// it increments on every clipboard content change, system-wide, so
// ClipboardMonitorWorker can poll just that (one interop call, no
// clipboard open/close) on a tight timer and only do the more expensive
// OpenClipboard+read when it actually changes. Same "cheap check before
// expensive work" shape as ScreenIntelligenceWorker checking OCR output
// isn't blank before running PiiDetector.
public static class NativeClipboard
{
    private const uint CF_UNICODETEXT = 13;
    private const uint CF_HDROP = 15;

    public static uint GetSequenceNumber() => GetClipboardSequenceNumber();

    // Clipboard access is briefly exclusive to whichever app is actively
    // writing to it, so OpenClipboard can fail transiently under normal
    // use (another app mid-copy). A handful of short retries is the
    // standard mitigation; if it still fails we just skip this cycle and
    // pick the content up next poll once the sequence number check fires
    // again (it won't have changed, so nothing is lost, we just retry the
    // read on the next real change).
    public static ClipboardSnapshot TryReadCurrent()
    {
        const int maxAttempts = 5;
        for (var attempt = 0; attempt < maxAttempts; attempt++)
        {
            if (OpenClipboard(IntPtr.Zero))
            {
                try
                {
                    return ReadOpenClipboard();
                }
                finally
                {
                    CloseClipboard();
                }
            }

            Thread.Sleep(15);
        }

        return ClipboardSnapshot.None;
    }

    private static ClipboardSnapshot ReadOpenClipboard()
    {
        if (IsClipboardFormatAvailable(CF_UNICODETEXT))
        {
            var text = ReadUnicodeText();
            if (!string.IsNullOrEmpty(text))
            {
                return new ClipboardSnapshot(ClipboardKind.Text, text, Array.Empty<string>());
            }
        }

        if (IsClipboardFormatAvailable(CF_HDROP))
        {
            var files = ReadDroppedFiles();
            if (files.Count > 0)
            {
                return new ClipboardSnapshot(ClipboardKind.Files, null, files);
            }
        }

        return ClipboardSnapshot.None;
    }

    private static string? ReadUnicodeText()
    {
        var handle = GetClipboardData(CF_UNICODETEXT);
        if (handle == IntPtr.Zero)
        {
            return null;
        }

        var ptr = GlobalLock(handle);
        if (ptr == IntPtr.Zero)
        {
            return null;
        }

        try
        {
            return Marshal.PtrToStringUni(ptr);
        }
        finally
        {
            GlobalUnlock(handle);
        }
    }

    private static List<string> ReadDroppedFiles()
    {
        var files = new List<string>();
        var hDrop = GetClipboardData(CF_HDROP);
        if (hDrop == IntPtr.Zero)
        {
            return files;
        }

        var count = DragQueryFile(hDrop, 0xFFFFFFFF, null, 0);
        for (uint i = 0; i < count; i++)
        {
            var len = DragQueryFile(hDrop, i, null, 0);
            if (len == 0)
            {
                continue;
            }

            var buffer = new StringBuilder((int)len + 1);
            DragQueryFile(hDrop, i, buffer, (uint)buffer.Capacity);
            files.Add(buffer.ToString());
        }

        return files;
    }

    [DllImport("user32.dll")]
    private static extern uint GetClipboardSequenceNumber();

    [DllImport("user32.dll", SetLastError = true)]
    private static extern bool OpenClipboard(IntPtr hWndNewOwner);

    [DllImport("user32.dll")]
    private static extern bool CloseClipboard();

    [DllImport("user32.dll")]
    private static extern bool IsClipboardFormatAvailable(uint format);

    [DllImport("user32.dll")]
    private static extern IntPtr GetClipboardData(uint uFormat);

    [DllImport("kernel32.dll")]
    private static extern IntPtr GlobalLock(IntPtr hMem);

    [DllImport("kernel32.dll")]
    private static extern bool GlobalUnlock(IntPtr hMem);

    [DllImport("shell32.dll", CharSet = CharSet.Unicode)]
    private static extern uint DragQueryFile(IntPtr hDrop, uint iFile, StringBuilder? lpszFile, uint cch);
}
