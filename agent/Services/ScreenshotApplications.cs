using System.Collections.Concurrent;
using System.Diagnostics;
#if !AEGIS_LINUX
using System.Management;
#endif
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace EndpointDlp.Agent.Services;

// Screenshot application detection (Module 3): who a process is, from its
// executable -- not from its name alone.
//
//   ExecutableIdentity   what the service could establish about an image:
//                        version-resource names (OriginalFilename survives a
//                        rename), SHA-256, Authenticode status and signer.
//   ScreenshotAppCatalogue  the built-in list of capture tools.
//   ScreenshotAppMatcher    identity -> catalogue entry with a confidence and
//                        the evidence it rests on.
//   WindowsExecutableIdentityResolver / WmiProcessStartSource  the Windows
//                        side, in the LocalSystem service.
//
// A launch is never reported as a capture: it becomes application_detected,
// and only correlation with a clipboard image (ScreenshotCorrelator) can
// make it part of a suspected/confirmed screenshot.

public static class ExecutableSignatureStatus
{
    public const string Valid = "valid";             // WinVerifyTrust succeeded (embedded signature)
    public const string Unsigned = "unsigned";       // no embedded signature (may still be catalog/package signed)
    public const string Invalid = "invalid";         // a signature exists and did not verify
    public const string Unavailable = "unavailable"; // could not be checked (file gone, access denied)
    public static readonly IReadOnlyList<string> All = new[] { Valid, Unsigned, Invalid, Unavailable };
}

// Path is used for matching only and is never uploaded (it can contain a
// user name); events carry ProcessName and the version-resource fields.
public sealed record ExecutableIdentity(
    string ProcessName,
    string? Path,
    string? OriginalFilename,
    string? ProductName,
    string? CompanyName,
    string? FileVersion,
    string? Sha256,
    string SignatureStatus,
    string? Signer)
{
    public static ExecutableIdentity NameOnly(string processName) =>
        new(Normalize(processName), null, null, null, null, null, null, ExecutableSignatureStatus.Unavailable, null);

    public static string Normalize(string? name) =>
        string.IsNullOrWhiteSpace(name) ? "unknown" : System.IO.Path.GetFileName(name.Trim()).ToLowerInvariant();
}

public sealed record ScreenshotAppEntry(
    string Key,
    string DisplayName,
    IReadOnlyList<string> OriginalFilenames,
    IReadOnlyList<string> ProductNames,
    IReadOnlyList<string> ProcessNames,
    // Signers are listed only where the publisher's signing identity is
    // known with confidence; others match on version resources. Every value
    // here is configurable through policy rules (signer:/file:/sha256:),
    // and none was verified against a downloaded binary (none were
    // downloaded -- see docs/SCREENSHOT_SECURITY_TEST_PLAN.md).
    IReadOnlyList<string> Signers,
    // Lower-case path fragments of OS-protected install locations.
    IReadOnlyList<string> TrustedPathMarkers);

public static class ScreenshotAppCatalogue
{
    private static readonly string[] Microsoft = { "Microsoft Corporation", "Microsoft Windows" };

    public static readonly IReadOnlyList<ScreenshotAppEntry> Entries = new[]
    {
        new ScreenshotAppEntry("snipping_tool", "Windows Snipping Tool",
            new[] { "snippingtool.exe" }, new[] { "snipping tool" }, new[] { "snippingtool.exe" }, Microsoft,
            new[] { @"\windowsapps\microsoft.screensketch_", @"\windows\system32\snippingtool.exe" }),
        new ScreenshotAppEntry("screen_clipping_host", "Windows Screen Clipping Host (Win+Shift+S)",
            new[] { "screenclippinghost.exe" }, Array.Empty<string>(), new[] { "screenclippinghost.exe" }, Microsoft,
            new[] { @"\windows\systemapps\" }),
        new ScreenshotAppEntry("sharex", "ShareX",
            new[] { "sharex.exe" }, new[] { "sharex" }, new[] { "sharex.exe" }, Array.Empty<string>(), Array.Empty<string>()),
        new ScreenshotAppEntry("greenshot", "Greenshot",
            new[] { "greenshot.exe" }, new[] { "greenshot" }, new[] { "greenshot.exe" }, Array.Empty<string>(), Array.Empty<string>()),
        new ScreenshotAppEntry("lightshot", "Lightshot",
            new[] { "lightshot.exe" }, new[] { "lightshot" }, new[] { "lightshot.exe" }, Array.Empty<string>(), Array.Empty<string>()),
        new ScreenshotAppEntry("snagit", "Snagit",
            new[] { "snagit32.exe", "snagiteditor.exe", "snagitcapture.exe" }, new[] { "snagit" },
            new[] { "snagit32.exe", "snagiteditor.exe", "snagitcapture.exe" }, new[] { "TechSmith Corporation" }, Array.Empty<string>()),
        new ScreenshotAppEntry("picpick", "PicPick",
            new[] { "picpick.exe" }, new[] { "picpick" }, new[] { "picpick.exe" }, Array.Empty<string>(), Array.Empty<string>()),
        new ScreenshotAppEntry("flameshot", "Flameshot",
            new[] { "flameshot.exe" }, new[] { "flameshot" }, new[] { "flameshot.exe" }, Array.Empty<string>(), Array.Empty<string>()),
    };

    public static readonly IReadOnlyDictionary<string, ScreenshotAppEntry> ByKey =
        Entries.ToDictionary(e => e.Key, StringComparer.Ordinal);

    // Whether a (shallow, version-resource-only) identity could belong to a
    // catalogued tool -- by process name, OriginalFilename or ProductName,
    // so a renamed copy still qualifies. Only candidates (or processes a
    // sha256/signer rule could match) get hashed and signature-checked.
    public static bool IsCandidate(ExecutableIdentity id)
    {
        var original = id.OriginalFilename?.Trim().ToLowerInvariant();
        var product = id.ProductName?.Trim().ToLowerInvariant();
        return Entries.Any(e => e.ProcessNames.Contains(id.ProcessName)
            || (original is not null && e.OriginalFilenames.Contains(original))
            || (product is not null && e.ProductNames.Contains(product)));
    }
}

public sealed record ScreenshotAppMatch(ScreenshotAppEntry Entry, string Confidence, string Basis);

public static class ScreenshotAppMatcher
{
    // high:   a verified signer of the entry plus a matching name/resource,
    //         or an OS-protected install path plus a matching resource name.
    // medium: version resources match (OriginalFilename / ProductName) --
    //         survives a rename; can be forged in an unsigned binary.
    // low:    the process name only.
    public static ScreenshotAppMatch? Match(ExecutableIdentity id)
    {
        ScreenshotAppMatch? best = null;
        foreach (var e in ScreenshotAppCatalogue.Entries)
        {
            var m = MatchOne(e, id);
            if (m is not null && (best is null || ScreenshotConfidence.Rank(m.Confidence) > ScreenshotConfidence.Rank(best.Confidence)))
            {
                best = m;
            }
        }
        return best;
    }

    private static ScreenshotAppMatch? MatchOne(ScreenshotAppEntry e, ExecutableIdentity id)
    {
        var original = id.OriginalFilename?.Trim().ToLowerInvariant();
        var product = id.ProductName?.Trim().ToLowerInvariant();
        var originalMatch = original is not null && e.OriginalFilenames.Contains(original);
        var productMatch = product is not null && e.ProductNames.Contains(product);
        var nameMatch = e.ProcessNames.Contains(id.ProcessName);
        var resourceMatch = originalMatch || productMatch;
        var renamed = resourceMatch && !nameMatch;

        var signerMatch = id.SignatureStatus == ExecutableSignatureStatus.Valid && id.Signer is not null
                          && e.Signers.Any(s => string.Equals(s, id.Signer, StringComparison.OrdinalIgnoreCase));
        var path = id.Path?.ToLowerInvariant();
        var trustedPath = path is not null && e.TrustedPathMarkers.Any(path.Contains);

        if (signerMatch && (resourceMatch || nameMatch))
            return new(e, ScreenshotConfidence.High, renamed ? "verified_signer+version_resource+renamed" : "verified_signer+version_resource");
        if (trustedPath && (resourceMatch || nameMatch))
            return new(e, ScreenshotConfidence.High, "protected_install_path");
        if (resourceMatch)
            return new(e, ScreenshotConfidence.Medium, renamed ? "version_resource+renamed" : "version_resource");
        if (nameMatch)
            return new(e, ScreenshotConfidence.Low, "process_name_only");
        return null;
    }
}

public interface IExecutableIdentityResolver
{
    // Null when the process is gone or cannot be opened. Version resources
    // are always read (cheap; that is what catches a renamed tool); the
    // SHA-256 and the signature check run only when needsDeep says the
    // result could matter (a catalogue candidate, or sha256/signer rules).
    ExecutableIdentity? Resolve(int processId, string? processName, Func<ExecutableIdentity, bool>? needsDeep = null);
}

// Windows implementation, in the LocalSystem service. Results are cached by
// (path, size, last write) so a tool started repeatedly is hashed and
// signature-checked once.
[SupportedOSPlatform("windows")]
public sealed class WindowsExecutableIdentityResolver : IExecutableIdentityResolver
{
    private const long MaxHashBytes = 512L * 1024 * 1024;
    private readonly ConcurrentDictionary<(string, long, DateTime), ExecutableIdentity> _cache = new();

    public ExecutableIdentity? Resolve(int processId, string? processName, Func<ExecutableIdentity, bool>? needsDeep = null)
    {
        var path = ImagePath(processId);
        if (path is null)
        {
            return processName is null ? null : ExecutableIdentity.NameOnly(processName);
        }
        FileInfo file;
        try
        {
            file = new FileInfo(path);
            if (!file.Exists) return ExecutableIdentity.NameOnly(processName ?? path);
        }
        catch (Exception)
        {
            return ExecutableIdentity.NameOnly(processName ?? path);
        }
        var key = (path.ToLowerInvariant(), file.Length, file.LastWriteTimeUtc);
        if (_cache.TryGetValue(key, out var cached))
        {
            if (cached.Sha256 is not null || cached.SignatureStatus != ExecutableSignatureStatus.Unavailable || needsDeep?.Invoke(cached) != true)
            {
                return cached;
            }
        }
        if (_cache.Count > 2048) _cache.Clear();

        string? original = null, product = null, company = null, version = null;
        try
        {
            var v = FileVersionInfo.GetVersionInfo(path);
            original = Clean(v.OriginalFilename);
            product = Clean(v.ProductName);
            company = Clean(v.CompanyName);
            version = Clean(v.FileVersion);
        }
        catch (Exception)
        {
        }

        var identity = new ExecutableIdentity(ExecutableIdentity.Normalize(path), path, original, product, company, version,
            null, ExecutableSignatureStatus.Unavailable, null);
        if (needsDeep?.Invoke(identity) == true)
        {
            var (status, signer) = Signature(path);
            identity = identity with { Sha256 = Hash(path, file.Length), SignatureStatus = status, Signer = signer };
        }
        _cache[key] = identity;
        return identity;
    }

    private static string? Clean(string? s)
    {
        if (string.IsNullOrWhiteSpace(s)) return null;
        var t = new string(s.Where(c => !char.IsControl(c)).ToArray()).Trim();
        return t.Length == 0 ? null : t.Length > 128 ? t[..128] : t;
    }

    private static string? Hash(string path, long length)
    {
        if (length > MaxHashBytes) return null;
        try
        {
            using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            return Convert.ToHexString(SHA256.HashData(stream)).ToLowerInvariant();
        }
        catch (Exception)
        {
            return null;
        }
    }

    private static string? ImagePath(int processId)
    {
        if (processId <= 0) return null;
        var handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, (uint)processId);
        if (handle == IntPtr.Zero) return null;
        try
        {
            var buffer = new char[1024];
            var size = (uint)buffer.Length;
            return QueryFullProcessImageNameW(handle, 0, buffer, ref size) && size > 0 ? new string(buffer, 0, (int)size) : null;
        }
        finally
        {
            CloseHandle(handle);
        }
    }

    // Embedded Authenticode only (WinVerifyTrust, no UI, no revocation
    // network fetch). Catalog- or package-signed files report "unsigned";
    // the matcher then relies on protected install paths / resources.
    private static (string Status, string? Signer) Signature(string path)
    {
        var fileInfo = new WINTRUST_FILE_INFO
        {
            cbStruct = (uint)Marshal.SizeOf<WINTRUST_FILE_INFO>(),
            pcwszFilePath = path,
        };
        var filePtr = Marshal.AllocHGlobal(Marshal.SizeOf<WINTRUST_FILE_INFO>());
        try
        {
            Marshal.StructureToPtr(fileInfo, filePtr, false);
            var data = new WINTRUST_DATA
            {
                cbStruct = (uint)Marshal.SizeOf<WINTRUST_DATA>(),
                dwUIChoice = WTD_UI_NONE,
                fdwRevocationChecks = WTD_REVOKE_NONE,
                dwUnionChoice = WTD_CHOICE_FILE,
                pFile = filePtr,
                dwStateAction = WTD_STATEACTION_VERIFY,
                dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL,
            };
            var action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
            var result = WinVerifyTrust(IntPtr.Zero, ref action, ref data);
            data.dwStateAction = WTD_STATEACTION_CLOSE;
            WinVerifyTrust(IntPtr.Zero, ref action, ref data);

            if (result == 0)
            {
                return (ExecutableSignatureStatus.Valid, SignerName(path));
            }
            return unchecked((uint)result) switch
            {
                TRUST_E_NOSIGNATURE or TRUST_E_SUBJECT_FORM_UNKNOWN or TRUST_E_PROVIDER_UNKNOWN => (ExecutableSignatureStatus.Unsigned, null),
                _ => (ExecutableSignatureStatus.Invalid, null),
            };
        }
        catch (Exception)
        {
            return (ExecutableSignatureStatus.Unavailable, null);
        }
        finally
        {
            Marshal.FreeHGlobal(filePtr);
        }
    }

    private static string? SignerName(string path)
    {
        try
        {
#pragma warning disable SYSLIB0057
            using var cert = new X509Certificate2(X509Certificate.CreateFromSignedFile(path));
#pragma warning restore SYSLIB0057
            var cn = cert.GetNameInfo(X509NameType.SimpleName, forIssuer: false);
            return Clean(cn);
        }
        catch (Exception)
        {
            return null;
        }
    }

    private const uint PROCESS_QUERY_LIMITED_INFORMATION = 0x1000;
    private const uint WTD_UI_NONE = 2;
    private const uint WTD_REVOKE_NONE = 0;
    private const uint WTD_CHOICE_FILE = 1;
    private const uint WTD_STATEACTION_VERIFY = 1;
    private const uint WTD_STATEACTION_CLOSE = 2;
    private const uint WTD_CACHE_ONLY_URL_RETRIEVAL = 0x1000;
    private const uint TRUST_E_NOSIGNATURE = 0x800B0100;
    private const uint TRUST_E_SUBJECT_FORM_UNKNOWN = 0x800B0003;
    private const uint TRUST_E_PROVIDER_UNKNOWN = 0x800B0001;
    private static Guid WINTRUST_ACTION_GENERIC_VERIFY_V2 = new("00AAC56B-CD44-11d0-8CC2-00C04FC295EE");

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct WINTRUST_FILE_INFO
    {
        public uint cbStruct;
        [MarshalAs(UnmanagedType.LPWStr)] public string pcwszFilePath;
        public IntPtr hFile;
        public IntPtr pgKnownSubject;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct WINTRUST_DATA
    {
        public uint cbStruct;
        public IntPtr pPolicyCallbackData;
        public IntPtr pSIPClientData;
        public uint dwUIChoice;
        public uint fdwRevocationChecks;
        public uint dwUnionChoice;
        public IntPtr pFile;
        public uint dwStateAction;
        public IntPtr hWVTStateData;
        public IntPtr pwszURLReference;
        public uint dwProvFlags;
        public uint dwUIContext;
        public IntPtr pSignatureSettings;
    }

    [DllImport("wintrust.dll", ExactSpelling = true, SetLastError = false)]
    private static extern int WinVerifyTrust(IntPtr hwnd, ref Guid action, ref WINTRUST_DATA data);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr OpenProcess(uint access, bool inherit, uint processId);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool QueryFullProcessImageNameW(IntPtr process, uint flags, char[] buffer, ref uint size);

    [DllImport("kernel32.dll")]
    private static extern bool CloseHandle(IntPtr handle);
}

public sealed record ProcessStart(int ProcessId, string ProcessName, int SessionId, bool AlreadyRunning);

public interface IProcessStartSource
{
    // Starts delivering process starts; false (with a reason) if Windows refused.
    bool TryStart(Action<ProcessStart> onStart, out string? error);
    void Stop();
    // Processes running right now (used once when monitoring starts).
    IEnumerable<ProcessStart> Snapshot();
}

#if !AEGIS_LINUX // WMI exists only on Windows
// Win32_ProcessStartTrace (WMI, kernel process-start trace): needs
// Administrator/LocalSystem, which the service has. Delivers name, pid and
// session id; identity is resolved separately from the image.
[SupportedOSPlatform("windows")]
public sealed class WmiProcessStartSource : IProcessStartSource, IDisposable
{
    private readonly object _lock = new();
    private ManagementEventWatcher? _watcher;

    public bool TryStart(Action<ProcessStart> onStart, out string? error)
    {
        lock (_lock)
        {
            if (_watcher is not null)
            {
                error = null;
                return true;
            }
            try
            {
                var watcher = new ManagementEventWatcher(new WqlEventQuery("SELECT ProcessID, ProcessName, SessionID FROM Win32_ProcessStartTrace"));
                watcher.EventArrived += (_, e) =>
                {
                    try
                    {
                        var p = e.NewEvent;
                        onStart(new ProcessStart(
                            Convert.ToInt32(p["ProcessID"]), Convert.ToString(p["ProcessName"]) ?? "", Convert.ToInt32(p["SessionID"]), false));
                    }
                    catch (Exception)
                    {
                        // One malformed event must not stop the watcher.
                    }
                };
                watcher.Start();
                _watcher = watcher;
                error = null;
                return true;
            }
            catch (Exception ex)
            {
                error = $"Win32_ProcessStartTrace unavailable ({ex.GetType().Name}).";
                return false;
            }
        }
    }

    public void Stop()
    {
        lock (_lock)
        {
            if (_watcher is null) return;
            try
            {
                _watcher.Stop();
            }
            catch (Exception)
            {
            }
            _watcher.Dispose();
            _watcher = null;
        }
    }

    public IEnumerable<ProcessStart> Snapshot()
    {
        var result = new List<ProcessStart>();
        foreach (var p in Process.GetProcesses())
        {
            using (p)
            {
                try
                {
                    if (p.SessionId != 0) result.Add(new ProcessStart(p.Id, p.ProcessName + ".exe", p.SessionId, true));
                }
                catch (Exception)
                {
                }
            }
        }
        return result;
    }

    public void Dispose() => Stop();
}
#endif
