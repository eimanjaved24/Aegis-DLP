using System.Drawing;
using System.Drawing.Imaging;
using System.Runtime.InteropServices;

namespace EndpointDlp.Agent.Services;

public class ScreenCaptureService
{
    public byte[] CaptureScreenPng()
    {
        var bounds = GetForegroundWindowBounds() ?? GetVirtualScreenBounds();

        using var bitmap = new Bitmap(bounds.Width, bounds.Height, PixelFormat.Format32bppArgb);
        using (var graphics = Graphics.FromImage(bitmap))
        {
            graphics.CopyFromScreen(bounds.Left, bounds.Top, 0, 0, bounds.Size, CopyPixelOperation.SourceCopy);
        }

        using var stream = new MemoryStream();
        bitmap.Save(stream, ImageFormat.Png);
        return stream.ToArray();
    }

    private static Rectangle? GetForegroundWindowBounds()
    {
        var hwnd = NativeMethods.GetForegroundWindow();
        if (hwnd == IntPtr.Zero)
        {
            return null;
        }

        if (!NativeMethods.GetWindowRect(hwnd, out var rect))
        {
            return null;
        }

        var width = rect.Right - rect.Left;
        var height = rect.Bottom - rect.Top;
        if (width <= 0 || height <= 0)
        {
            return null;
        }

        return new Rectangle(rect.Left, rect.Top, width, height);
    }

    private static Rectangle GetVirtualScreenBounds()
    {
        return new Rectangle(
            0,
            0,
            (int)SystemMetrics.PrimaryScreenWidth,
            (int)SystemMetrics.PrimaryScreenHeight);
    }
}

internal static class SystemMetrics
{
    private const int SM_CXSCREEN = 0;
    private const int SM_CYSCREEN = 1;

    [DllImport("user32.dll")]
    private static extern int GetSystemMetrics(int nIndex);

    public static int PrimaryScreenWidth => GetSystemMetrics(SM_CXSCREEN);
    public static int PrimaryScreenHeight => GetSystemMetrics(SM_CYSCREEN);
}

internal static class NativeMethods
{
    [DllImport("user32.dll")]
    public static extern IntPtr GetForegroundWindow();

    [DllImport("user32.dll")]
    public static extern bool GetWindowRect(IntPtr hWnd, out RECT lpRect);
}

internal struct RECT
{
    public int Left;
    public int Top;
    public int Right;
    public int Bottom;
}