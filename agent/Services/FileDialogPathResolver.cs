using System.IO;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Text;
using Microsoft.Win32;

namespace EndpointDlp.Agent.Services;

// Turns what a file dialog's name field shows into real paths. Explorer
// hides known extensions by default, so a file clicked in the list appears
// as "report": no extension (so it looks out of scope) and no folder (so it
// can't be hashed or scanned). When Open is clicked, the common dialog
// records the chosen file's full path at the top of the user's own
// OpenSavePidlMRU list; that is what a bare name is looked up in.
//
// Only the newest entries count, as many as there are names: an older entry
// could be another file of the same name in another folder. A cancelled
// dialog records nothing, so its names normally stay as they were.
//
// Reads HKCU, so it must run as the user (the session helper, or an agent
// started by hand).
public sealed class FileDialogPathResolver
{
    private readonly Func<int, IReadOnlyList<string>> _recentPaths;
    private readonly Func<string, IEnumerable<string>> _filesIn;
    private readonly Action<int> _wait;
    private const int Attempts = 5;
    private const int WaitMilliseconds = 200;

    [SupportedOSPlatform("windows")]
    public FileDialogPathResolver()
        : this(ReadRecentPaths, d => Directory.EnumerateFiles(d), Thread.Sleep)
    {
    }

    internal FileDialogPathResolver(
        Func<int, IReadOnlyList<string>> recentPaths, Func<string, IEnumerable<string>> filesIn, Action<int> wait)
    {
        _recentPaths = recentPaths;
        _filesIn = filesIn;
        _wait = wait;
    }

    // Same count and order as names; a name that can't be resolved is returned unchanged.
    public IReadOnlyList<string> Resolve(IReadOnlyList<string> names)
    {
        if (names.Count == 0 || names.All(IsFullPath))
        {
            return names;
        }
        // The dialog may write its list just after its window closes.
        for (var attempt = 0; ; attempt++)
        {
            try
            {
                if (Match(names, _recentPaths(names.Count)) is { } resolved)
                {
                    return resolved;
                }
            }
            catch (Exception)
            {
                return names; // no access, or an unexpected format
            }
            if (attempt >= Attempts - 1)
            {
                return names;
            }
            _wait(WaitMilliseconds);
        }
    }

    // Null when none of the bare names is among the recent paths.
    private IReadOnlyList<string>? Match(IReadOnlyList<string> names, IReadOnlyList<string> recent)
    {
        var resolved = names.Select(n => IsFullPath(n) ? n : recent.FirstOrDefault(p => IsNamed(p, n))).ToArray();
        var folder = names.Select((n, i) => IsFullPath(n) || resolved[i] is null ? null : Path.GetDirectoryName(resolved[i]))
            .FirstOrDefault(d => d is not null);
        if (folder is null)
        {
            return null;
        }
        if (resolved.Any(r => r is null))
        {
            // One dialog returns files of one folder: find the rest beside
            // the one that was recorded, if the name fits a single file.
            var files = SafeFilesIn(folder);
            for (var i = 0; i < names.Count; i++)
            {
                if (resolved[i] is null)
                {
                    var fits = files.Where(f => IsNamed(f, names[i])).Take(2).ToList();
                    resolved[i] = fits.Count == 1 ? fits[0] : names[i];
                }
            }
        }
        return resolved!;
    }

    private List<string> SafeFilesIn(string folder)
    {
        try { return _filesIn(folder).ToList(); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return new List<string>(); }
    }

    private static bool IsNamed(string path, string shown) =>
        string.Equals(Path.GetFileName(path), shown, StringComparison.OrdinalIgnoreCase)
        || string.Equals(Path.GetFileNameWithoutExtension(path), shown, StringComparison.OrdinalIgnoreCase);

    private static bool IsFullPath(string name) => Path.IsPathFullyQualified(name);

    [SupportedOSPlatform("windows")]
    private static IReadOnlyList<string> ReadRecentPaths(int count)
    {
        using var key = Registry.CurrentUser.OpenSubKey(
            @"Software\Microsoft\Windows\CurrentVersion\Explorer\ComDlg32\OpenSavePidlMRU\*");
        var paths = new List<string>();
        if (key?.GetValue("MRUListEx") is not byte[] order)
        {
            return paths;
        }
        for (var i = 0; i + 4 <= order.Length && paths.Count < count; i += 4)
        {
            var index = BitConverter.ToInt32(order, i);
            if (index < 0)
            {
                break;
            }
            var path = new StringBuilder(MaxPath);
            if (key.GetValue(index.ToString(System.Globalization.CultureInfo.InvariantCulture)) is byte[] pidl
                && IsWellFormed(pidl) && SHGetPathFromIDListEx(pidl, path, MaxPath, 0))
            {
                paths.Add(path.ToString());
            }
        }
        return paths;
    }

    // An ITEMIDLIST is a chain of length-prefixed items ending in a zero
    // length. Checked first: the shell would read past a truncated one.
    internal static bool IsWellFormed(byte[] pidl)
    {
        for (var at = 0; at + 2 <= pidl.Length;)
        {
            var size = BitConverter.ToUInt16(pidl, at);
            if (size == 0)
            {
                return true;
            }
            if (size < 2)
            {
                return false;
            }
            at += size;
        }
        return false;
    }

    private const int MaxPath = SessionHelperProtocol.MaxPathChars;

    [DllImport("shell32.dll", CharSet = CharSet.Unicode)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SHGetPathFromIDListEx(byte[] pidl, StringBuilder path, int capacity, int options);
}
