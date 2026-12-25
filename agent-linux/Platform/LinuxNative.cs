using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace EndpointDlp.Agent.Platform;

internal static class Native
{
    [DllImport("libc", SetLastError = true)] public static extern int inotify_init1(int flags);
    [DllImport("libc", SetLastError = true)] public static extern int inotify_add_watch(int fd, [MarshalAs(UnmanagedType.LPUTF8Str)] string path, uint mask);
    [DllImport("libc", SetLastError = true)] public static extern int inotify_rm_watch(int fd, int wd);
    [DllImport("libc", SetLastError = true)] public static extern nint read(int fd, byte[] buffer, nint count);
    [DllImport("libc", SetLastError = true)] public static extern int close(int fd);
    [DllImport("libc", SetLastError = true)] public static extern int poll([In, Out] PollFd[] fds, nuint count, int timeoutMs);
    [DllImport("libc", SetLastError = true)] public static extern int socket(int domain, int type, int protocol);
    [DllImport("libc", SetLastError = true)] public static extern int bind(int fd, byte[] address, int length);
    [DllImport("libc", SetLastError = true)] public static extern long syscall(long number, long a, long b, long c, long d);

    [StructLayout(LayoutKind.Sequential)]
    public struct PollFd { public int Fd; public short Events; public short Revents; }

    public const short PollIn = 1;
    public const int NonBlock = 0x800, CloExec = 0x80000; // O_* / IN_* / SOCK_* share these values on x64 and arm64
    public const int ENOSPC = 28;

    // True when fd has something to read within the time given.
    public static bool WaitReadable(int fd, int timeoutMs)
    {
        var p = new[] { new PollFd { Fd = fd, Events = PollIn } };
        return poll(p, 1, timeoutMs) > 0 && p[0].Revents != 0;
    }
}
