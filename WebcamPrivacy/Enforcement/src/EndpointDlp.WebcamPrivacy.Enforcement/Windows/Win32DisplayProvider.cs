using System.Runtime.InteropServices;
using System.Runtime.Versioning;

namespace EndpointDlp.WebcamPrivacy.Enforcement.Windows;

// Monitors via EnumDisplayMonitors / GetMonitorInfo, in the calling
// process's DPI-awareness coordinate space. The overlay positions its
// windows with SetWindowPos in the same process, so the two agree.
[SupportedOSPlatform("windows")]
public sealed class Win32DisplayProvider : IDisplayProvider
{
    public IReadOnlyList<DisplayInfo> GetDisplays()
    {
        var result = new List<DisplayInfo>();
        MonitorEnumProc callback = (IntPtr hMonitor, IntPtr hdc, ref Rect rect, IntPtr data) =>
        {
            var info = new MonitorInfoEx { cbSize = Marshal.SizeOf<MonitorInfoEx>() };
            if (GetMonitorInfo(hMonitor, ref info))
            {
                var r = info.rcMonitor;
                result.Add(new DisplayInfo(info.szDevice, r.Left, r.Top, r.Right - r.Left, r.Bottom - r.Top,
                    (info.dwFlags & MonitorInfoPrimary) != 0));
            }
            return true;
        };
        if (!EnumDisplayMonitors(IntPtr.Zero, IntPtr.Zero, callback, IntPtr.Zero))
            throw new InvalidOperationException($"EnumDisplayMonitors failed ({Marshal.GetLastWin32Error()})");
        GC.KeepAlive(callback);
        return result;
    }

    private const uint MonitorInfoPrimary = 1;

    private delegate bool MonitorEnumProc(IntPtr hMonitor, IntPtr hdc, ref Rect rect, IntPtr data);

    [StructLayout(LayoutKind.Sequential)]
    private struct Rect
    {
        public int Left, Top, Right, Bottom;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct MonitorInfoEx
    {
        public int cbSize;
        public Rect rcMonitor;
        public Rect rcWork;
        public uint dwFlags;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 32)] public string szDevice;
    }

    [DllImport("user32.dll", SetLastError = true)]
    private static extern bool EnumDisplayMonitors(IntPtr hdc, IntPtr clip, MonitorEnumProc callback, IntPtr data);

    [DllImport("user32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool GetMonitorInfo(IntPtr hMonitor, ref MonitorInfoEx info);
}
