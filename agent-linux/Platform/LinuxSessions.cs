using System.Diagnostics;
using EndpointDlp.Agent.Models;
using EndpointDlp.Agent.Platform;

namespace EndpointDlp.Agent.Platform
{
    // Runs one fixed system tool (absolute path, no shell, no user input in
    // the arguments) with a time and output limit.
    public static class SystemTool
    {
        public static string? Run(string path, IEnumerable<string> args, out string? error, int timeoutMs = 5000)
        {
            error = null;
            if (!File.Exists(path)) { error = $"{path} is not installed"; return null; }
            var info = new ProcessStartInfo(path) { RedirectStandardOutput = true, RedirectStandardError = true, UseShellExecute = false };
            info.Environment["LC_ALL"] = "C";
            foreach (var a in args) info.ArgumentList.Add(a);
            try
            {
                using var p = Process.Start(info)!;
                var stdout = p.StandardOutput.ReadToEndAsync();
                var stderr = p.StandardError.ReadToEndAsync();
                if (!p.WaitForExit(timeoutMs))
                {
                    p.Kill();
                    error = $"{Path.GetFileName(path)} timed out";
                    return null;
                }
                if (p.ExitCode == 0) return stdout.GetAwaiter().GetResult();
                error = $"{Path.GetFileName(path)} exit {p.ExitCode}: {stderr.GetAwaiter().GetResult().Split('\n')[0]}";
                return null;
            }
            catch (Exception ex)
            {
                error = $"{Path.GetFileName(path)}: {ex.GetType().Name}";
                return null;
            }
        }
    }

    public sealed record LinuxAccount(string Name, int Uid, string Home);

    public static class LinuxAccounts
    {
        // HOST\user, the form Windows local accounts have in this product:
        // "alice" on two machines is not the same person. Directory names
        // that already carry a domain (user@domain, DOMAIN\user) stay.
        public static string Qualified(string name) =>
            name.Contains('@') || name.Contains('\\') ? name : Environment.MachineName + "\\" + name;

        // /etc/passwd first; getent for directory (LDAP / SSSD) accounts.
        public static LinuxAccount? ByUid(int uid) => Find(File.Exists("/etc/passwd") ? File.ReadLines("/etc/passwd") : Array.Empty<string>(), uid)
            ?? (SystemTool.Run("/usr/bin/getent", new[] { "passwd", uid.ToString() }, out _) is { } line ? Find(line.Split('\n'), uid) : null);

        internal static LinuxAccount? Find(IEnumerable<string> passwdLines, int uid)
        {
            foreach (var l in passwdLines)
            {
                var f = l.Split(':');
                if (f.Length >= 7 && int.TryParse(f[2], out var u) && u == uid) return new LinuxAccount(f[0], u, f[5]);
            }
            return null;
        }
    }

    public sealed record LogindSession(string Id, int Uid, string Name, bool Remote, string Type, string Class, string State, bool Active, bool LockedHint, string Seat);

    // systemd-logind's sessions, read with loginctl.
    public class LogindReader
    {
        private static readonly string[] Properties = { "Id", "User", "Name", "Remote", "Type", "Class", "State", "Active", "LockedHint", "Seat" };

        // Null: logind could not be asked (which is not "nobody is logged in").
        public virtual IReadOnlyList<LogindSession>? Read(out string? error)
        {
            var list = SystemTool.Run("/usr/bin/loginctl", new[] { "list-sessions", "--no-legend", "--no-pager" }, out error);
            if (list is null) return null;
            var ids = list.Split('\n').Select(l => l.Split(' ', StringSplitOptions.RemoveEmptyEntries).FirstOrDefault())
                .OfType<string>().Where(i => i.All(char.IsLetterOrDigit)).Take(256).ToList();
            if (ids.Count == 0) return Array.Empty<LogindSession>();
            var args = new List<string> { "show-session", "--no-pager" };
            args.AddRange(ids);
            foreach (var p in Properties) { args.Add("-p"); args.Add(p); }
            // A session can end between the two calls: the exit code is then
            // non-zero, and the next poll sees the new state.
            var shown = SystemTool.Run("/usr/bin/loginctl", args, out error);
            return shown is null ? null : Parse(shown);
        }

        internal static IReadOnlyList<LogindSession> Parse(string text)
        {
            var result = new List<LogindSession>();
            foreach (var block in text.Replace("\r", "").Split("\n\n", StringSplitOptions.RemoveEmptyEntries))
            {
                var kv = block.Split('\n').Select(l => l.Split('=', 2)).Where(p => p.Length == 2)
                    .GroupBy(p => p[0]).ToDictionary(g => g.Key, g => g.First()[1]);
                string V(string k) => kv.TryGetValue(k, out var v) ? v : "";
                if (V("Id").Length == 0 || !int.TryParse(V("User"), out var uid)) continue;
                result.Add(new LogindSession(V("Id"), uid, V("Name"), V("Remote") == "yes", V("Type"), V("Class"), V("State"),
                    V("Active") == "yes", V("LockedHint") == "yes", V("Seat")));
            }
            return result;
        }
    }
}

namespace EndpointDlp.Agent.Services
{
    // logind as the shared code's session source. Session ids: logind's own
    // number when it is one; "c2"-style ids get 40000 and up (the contract
    // wants 1..65535).
    //   Connected  the session is the active one on its seat (or a live
    //              remote session); a switched-away console is not.
    //   Locked     true when the desktop set LockedHint. "no" is only
    //              believed once that session has reported a lock before:
    //              many desktops never set the hint, so until then it is
    //              unknown (null), not "unlocked".
    public sealed class LinuxUserSessions : IWindowsUserSessions
    {
        private readonly LogindReader _reader;
        private readonly object _lock = new();
        private readonly Dictionary<string, int> _ids = new();
        private readonly HashSet<string> _reportsLock = new();
        private IReadOnlyList<LogindSession> _last = Array.Empty<LogindSession>();
        private DateTime _readAt = DateTime.MinValue;
        private int _next = 40000;

        public LinuxUserSessions(LogindReader? reader = null) => _reader = reader ?? new LogindReader();

        public string? LastError { get; private set; }

        // User sessions only (no greeter, no background manager sessions).
        // On a failed read the previous list is kept.
        public IReadOnlyList<LogindSession> Sessions(bool fresh = false)
        {
            lock (_lock)
            {
                if (!fresh && DateTime.UtcNow - _readAt < TimeSpan.FromSeconds(3)) return _last;
                var read = _reader.Read(out var error);
                LastError = read is null ? error ?? "logind unavailable" : null;
                _readAt = DateTime.UtcNow;
                if (read is null) return _last;
                _last = read.Where(s => s.Class == "user" && s.State != "closing").ToList();
                foreach (var s in _last.Where(s => s.LockedHint)) _reportsLock.Add(s.Id);
                return _last;
            }
        }

        public int IdOf(LogindSession s)
        {
            lock (_lock)
            {
                if (_ids.TryGetValue(s.Id, out var id)) return id;
                id = int.TryParse(s.Id, out var n) && n is > 0 and < 40000 ? n : _next++;
                if (_next > 65535) _next = 40000;
                return _ids[s.Id] = id;
            }
        }

        private static bool Connected(LogindSession s) => s.Remote ? s.State is "active" or "online" : s.Active;

        private bool? Locked(LogindSession s)
        {
            lock (_lock) return s.LockedHint ? true : _reportsLock.Contains(s.Id) ? false : null;
        }

        private WindowsSessionIdentity Identity(LogindSession s) => new(IdOf(s), null, s.Name.Length == 0 ? null : LinuxAccounts.Qualified(s.Name),
            "unknown", s.Remote ? UserActivityValues.Remote : UserActivityValues.Console,
            s.Name.Length == 0 ? UserActivityValues.Unresolved : UserActivityValues.SessionQuery);

        public IReadOnlyList<WindowsSessionSnapshot> Enumerate() =>
            Sessions().Select(s => new WindowsSessionSnapshot(Identity(s), Connected(s), Locked(s))).ToList();

        public WindowsSessionIdentity? Identify(int sessionId) =>
            Sessions().Where(s => IdOf(s) == sessionId).Select(Identity).FirstOrDefault();

        public int ActiveConsoleSessionId() =>
            Sessions().Where(s => !s.Remote && s.Active && s.Seat.Length > 0).Select(IdOf).DefaultIfEmpty(-1).First();

        public DateTimeOffset BootTimeUtc() => ProcFs.BootTimeUtc();
    }

    // Same name and contract as the Windows class it stands in for (Worker
    // calls it): the person at the machine's own screen, or null.
    public static class LoggedInUserResolver
    {
        internal static LinuxUserSessions? Source { get; set; }

        public static string? GetActiveConsoleUser() =>
            Source?.Sessions().FirstOrDefault(s => !s.Remote && s.Active && s.Seat.Length > 0 && s.Name.Length > 0) is { } s ? LinuxAccounts.Qualified(s.Name) : null;
    }

    // Turns logind polls into the logon / logoff / lock changes the shared
    // UserActivityMonitor consumes. Sessions already open at the first poll
    // are the baseline: no logon is invented for them.
    public sealed class LinuxSessionWatcher : BackgroundService
    {
        private readonly LinuxUserSessions _sessions;
        private readonly SessionChangeNotifications _changes;
        private readonly Microsoft.Extensions.Options.IOptions<LinuxAgentOptions> _options;
        private readonly ILogger<LinuxSessionWatcher> _logger;
        private Dictionary<int, WindowsSessionSnapshot>? _known;
        private string? _reported;

        public LinuxSessionWatcher(LinuxUserSessions sessions, SessionChangeNotifications changes,
            Microsoft.Extensions.Options.IOptions<LinuxAgentOptions> options, ILogger<LinuxSessionWatcher> logger)
        {
            _sessions = sessions;
            _changes = changes;
            _options = options;
            _logger = logger;
        }

        protected override async Task ExecuteAsync(CancellationToken ct)
        {
            while (!ct.IsCancellationRequested)
            {
                try
                {
                    await Task.Run(Poll, ct);
                    await Task.Delay(TimeSpan.FromSeconds(Math.Clamp(_options.Value.SessionPollIntervalSeconds, 2, 60)), ct);
                }
                catch (OperationCanceledException) when (ct.IsCancellationRequested)
                {
                    return;
                }
                catch (Exception ex)
                {
                    _logger.LogWarning(ex, "[SESSIONS] Poll failed; will retry.");
                    await Task.Delay(5000, ct).ContinueWith(_ => { }, CancellationToken.None);
                }
            }
        }

        internal void Poll()
        {
            _sessions.Sessions(fresh: true);
            if (_sessions.LastError is { } error)
            {
                if (_reported != error) _logger.LogWarning("[SESSIONS] logind cannot be read ({Error}); session changes are not observed.", error);
                _reported = error;
                return; // unknown is not "everyone logged off"
            }
            _reported = null;
            var now = _sessions.Enumerate().ToDictionary(s => s.Identity.SessionId);
            var before = _known;
            _known = now;
            if (before is null) return;
            foreach (var id in before.Keys.Where(k => !now.ContainsKey(k))) _changes.Report(SessionChangeKind.Logoff, id);
            foreach (var (id, s) in now)
            {
                if (!before.TryGetValue(id, out var old))
                {
                    _changes.Report(SessionChangeKind.Logon, id);
                    continue;
                }
                if (s.Locked == true && old.Locked != true) _changes.Report(SessionChangeKind.Lock, id);
                if (s.Locked == false && old.Locked == true) _changes.Report(SessionChangeKind.Unlock, id);
                if (s.Connected != old.Connected)
                {
                    var remote = s.Identity.SessionKind == UserActivityValues.Remote;
                    _changes.Report(s.Connected
                        ? remote ? SessionChangeKind.RemoteConnect : SessionChangeKind.ConsoleConnect
                        : remote ? SessionChangeKind.RemoteDisconnect : SessionChangeKind.ConsoleDisconnect, id);
                }
            }
        }
    }

    // The shared tracker names the Windows sources; say what it really was.
    public sealed class LinuxUserActivityEventQueue : UserActivityEventQueue
    {
        public LinuxUserActivityEventQueue(string dir, Security.ISecureFileStore store, ILogger<UserActivityEventQueue> logger) : base(dir, store, logger) { }

        public override void Enqueue(UserActivityEventItem item) => base.Enqueue(item with
        {
            Source = item.Source switch { "scm" => "logind", "wts_reconcile" => "logind_reconcile", var other => other },
        });
    }
}
