using System.Text.Json;
using EndpointDlp.Agent.Models;
using EndpointDlp.Agent.Security;

namespace EndpointDlp.Agent.Services;

// User activity monitoring (monitor_user_activity, manager migration 0058).
// This file holds the platform-independent logic, so it can be unit tested:
// policy settings, session identity, the session state machine and the
// per-hour application usage accumulator. The Windows sources are in
// WindowsUserSessions.cs, the service loop in UserActivityMonitor.cs and the
// in-session sensors in UserActivityHelperSensors.cs.
//
// Privacy: metadata only. No keystrokes, pointer positions or typed text
// (idle state is "seconds since the last input", from GetLastInputInfo), no
// window titles, screenshots, clipboard or document contents.

public sealed record UserActivitySettings(
    bool TrackSessions,
    bool TrackIdle,
    bool TrackApplications,
    bool RecordExecutablePath,
    bool RecordPublisher,
    int IdleThresholdSeconds,
    int SampleIntervalSeconds,
    IReadOnlyList<string> ExcludedUsers)
{
    public static readonly UserActivitySettings Defaults = new(
        TrackSessions: true, TrackIdle: true, TrackApplications: true,
        // A path can name a user's folders; off unless an admin opts in.
        RecordExecutablePath: false, RecordPublisher: true,
        IdleThresholdSeconds: 300, SampleIntervalSeconds: 15, ExcludedUsers: Array.Empty<string>());

    public static UserActivitySettings From(UserActivityConfig? c) => c is null ? Defaults : new(
        TrackSessions: c.TrackSessions ?? Defaults.TrackSessions,
        TrackIdle: c.TrackIdle ?? Defaults.TrackIdle,
        TrackApplications: c.TrackApplications ?? Defaults.TrackApplications,
        RecordExecutablePath: c.RecordExecutablePath ?? Defaults.RecordExecutablePath,
        RecordPublisher: c.RecordPublisher ?? Defaults.RecordPublisher,
        IdleThresholdSeconds: Math.Clamp(c.IdleThresholdSeconds ?? Defaults.IdleThresholdSeconds, 60, 7200),
        SampleIntervalSeconds: Math.Clamp(c.SampleIntervalSeconds ?? Defaults.SampleIntervalSeconds, 5, 300),
        ExcludedUsers: (c.ExcludedUsers ?? new List<string>()).Select(u => u.Trim()).Where(u => u.Length > 0)
            .Distinct(StringComparer.OrdinalIgnoreCase).ToList());

    public bool IsExcluded(string? userName) =>
        userName is not null && ExcludedUsers.Any(u => string.Equals(u, userName, StringComparison.OrdinalIgnoreCase));

    public bool Equals(UserActivitySettings? other) =>
        other is not null && TrackSessions == other.TrackSessions && TrackIdle == other.TrackIdle
        && TrackApplications == other.TrackApplications && RecordExecutablePath == other.RecordExecutablePath
        && RecordPublisher == other.RecordPublisher && IdleThresholdSeconds == other.IdleThresholdSeconds
        && SampleIntervalSeconds == other.SampleIntervalSeconds && ExcludedUsers.SequenceEqual(other.ExcludedUsers, StringComparer.OrdinalIgnoreCase);

    public override int GetHashCode() => HashCode.Combine(TrackSessions, TrackIdle, TrackApplications, IdleThresholdSeconds, SampleIntervalSeconds, ExcludedUsers.Count);
}

public sealed record UserActivityPolicySnapshot(bool Active, UserActivitySettings Settings, string? PolicyId)
{
    public static readonly UserActivityPolicySnapshot Off = new(false, UserActivitySettings.Defaults, null);

    public static UserActivityPolicySnapshot FromPolicies(IEnumerable<PolicyItem>? policies)
    {
        var item = policies?.FirstOrDefault(p => p.Type == "monitor_user_activity" && p.Enabled);
        return item is null ? Off : new UserActivityPolicySnapshot(true, UserActivitySettings.From(item.UserActivityConfig), item.Id);
    }

    // What the per-session helper must sense, or null when it senses nothing
    // for user activity (then this policy alone never starts a helper).
    public HelperUserActivityPolicy? HelperPolicy =>
        Active && (Settings.TrackIdle || Settings.TrackApplications)
            ? new HelperUserActivityPolicy(Settings.SampleIntervalSeconds, Settings.IdleThresholdSeconds, Settings.TrackIdle, Settings.TrackApplications)
            : null;
}

public sealed class UserActivityPolicyState
{
    private UserActivityPolicySnapshot _current = UserActivityPolicySnapshot.Off;
    public UserActivityPolicySnapshot Current => Volatile.Read(ref _current);
    public event Action? Changed;

    public bool Apply(UserActivityPolicySnapshot next)
    {
        ArgumentNullException.ThrowIfNull(next);
        var previous = Interlocked.Exchange(ref _current, next);
        var changed = !previous.Equals(next);
        if (changed) Changed?.Invoke();
        return changed;
    }
}

// ---------------------------------------------------------------------------
// Session identity
// ---------------------------------------------------------------------------

public static class UserActivityValues
{
    public const string Console = "console";
    public const string Remote = "remote";
    public const string Unknown = "unknown";

    public const string SessionToken = "session_token";
    public const string SessionQuery = "session_query";
    public const string Unresolved = "unresolved";

    public const string Active = "active";
    public const string Locked = "locked";
    public const string Disconnected = "disconnected";

    // SYSTEM, LOCAL SERVICE, NETWORK SERVICE, window manager (DWM-n), font
    // driver host (UMFD-n): never a person.
    public static bool IsServiceSid(string? sid) =>
        sid is "S-1-5-18" or "S-1-5-19" or "S-1-5-20"
        || (sid is not null && (sid.StartsWith("S-1-5-90-", StringComparison.Ordinal) || sid.StartsWith("S-1-5-96-", StringComparison.Ordinal)));

    public static bool IsServiceName(string? userName)
    {
        if (string.IsNullOrWhiteSpace(userName)) return false;
        var name = userName.Contains('\\') ? userName[(userName.LastIndexOf('\\') + 1)..] : userName;
        return name.Equals("SYSTEM", StringComparison.OrdinalIgnoreCase)
            || name.Equals("LOCAL SERVICE", StringComparison.OrdinalIgnoreCase)
            || name.Equals("NETWORK SERVICE", StringComparison.OrdinalIgnoreCase)
            || name.StartsWith("DWM-", StringComparison.OrdinalIgnoreCase)
            || name.StartsWith("UMFD-", StringComparison.OrdinalIgnoreCase);
    }

    public const int MaxSeconds = 31 * 86400;

    // Printable text only (the manager refuses control characters), bounded.
    public static string? Printable(string? s, int max)
    {
        if (string.IsNullOrWhiteSpace(s)) return null;
        var clean = new string(s.Where(ch => !char.IsControl(ch)).ToArray()).Trim();
        if (clean.Length == 0) return null;
        return clean.Length <= max ? clean : clean[..max];
    }

    public static string Timestamp(DateTimeOffset at) => at.ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ss.fffZ", System.Globalization.CultureInfo.InvariantCulture);
}

// Who is in a Windows session. UserSid from the session's own token
// (WTSQueryUserToken) -- Resolution session_token; just the WTS name --
// session_query; nothing -- unresolved.
public sealed record WindowsSessionIdentity(
    int SessionId, string? UserSid, string? UserName, string AccountScope, string SessionKind, string Resolution)
{
    public bool IsServiceAccount => UserActivityValues.IsServiceSid(UserSid) || UserActivityValues.IsServiceName(UserName);

    // Same person in the same Windows session: by SID when both have one,
    // else by name (case-insensitive).
    public bool SamePerson(string? sid, string? name) =>
        UserSid is not null && sid is not null
            ? string.Equals(UserSid, sid, StringComparison.OrdinalIgnoreCase)
            : string.Equals(UserName, name, StringComparison.OrdinalIgnoreCase);
}

// A session as Windows lists it now. Connected: WTSActive (a user can be at
// it; disconnected RDP sessions are false). Locked: from WTSINFOEX; null when
// Windows did not say.
public sealed record WindowsSessionSnapshot(WindowsSessionIdentity Identity, bool Connected, bool? Locked);

public enum SessionChangeKind
{
    Logon,
    Logoff,
    Lock,
    Unlock,
    ConsoleConnect,
    ConsoleDisconnect,
    RemoteConnect,
    RemoteDisconnect,
}

// ---------------------------------------------------------------------------
// Session state machine
// ---------------------------------------------------------------------------

// One tracked logon instance. Persisted (encrypted) so a restarted agent
// keeps the same session_key and can tell which sessions ended while it was
// down.
public sealed record TrackedSession(
    string SessionKey, int WindowsSessionId, string? UserSid, string? UserName, string AccountScope,
    string SessionKind, string Resolution, string State, DateTimeOffset FirstSeen, DateTimeOffset? LogonAt);

public sealed record UserSessionTrackerState(DateTimeOffset? BootTime, List<TrackedSession> Sessions);

public interface IUserSessionStateStore
{
    UserSessionTrackerState? Load();
    void Save(UserSessionTrackerState state);
    void Delete();
}

// %ProgramData%\EndpointDLP\user-sessions-state.json, DPAPI-encrypted like
// every other agent state file. Holds open sessions only (account names and
// session ids), nothing else.
public sealed class SecureUserSessionStateStore : IUserSessionStateStore
{
    private readonly string _path;
    private readonly ISecureFileStore _store;
    private readonly ILogger? _logger;

    public SecureUserSessionStateStore(ISecureFileStore store, string? configDir = null, ILogger? logger = null)
    {
        _store = store;
        _path = Path.Combine(configDir ?? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "EndpointDLP"),
            "user-sessions-state.json");
        _logger = logger;
    }

    public UserSessionTrackerState? Load()
    {
        try
        {
            var bytes = _store.ReadDecrypted(_path);
            return bytes is null ? null : JsonSerializer.Deserialize<UserSessionTrackerState>(bytes);
        }
        catch (Exception ex) when (ex is SecureStorageException or JsonException or IOException or UnauthorizedAccessException)
        {
            // Unreadable state: start over. Open sessions are then re-observed
            // (inferred), never invented as ended or started.
            _logger?.LogWarning("[USER-ACTIVITY] Session state could not be read ({Error}); starting from the current session list.", ex.GetType().Name);
            return null;
        }
    }

    public void Save(UserSessionTrackerState state)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(_path)!);
        _store.WriteEncrypted(_path, JsonSerializer.SerializeToUtf8Bytes(state));
    }

    public void Delete()
    {
        try
        {
            if (File.Exists(_path)) File.Delete(_path);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            _logger?.LogWarning("[USER-ACTIVITY] Could not delete the session state file ({Error}).", ex.GetType().Name);
        }
    }
}

public sealed class InMemoryUserSessionStateStore : IUserSessionStateStore
{
    public UserSessionTrackerState? State { get; private set; }
    public UserSessionTrackerState? Load() => State;
    public void Save(UserSessionTrackerState state) => State = state with { Sessions = state.Sessions.ToList() };
    public void Delete() => State = null;
}

// Turns Windows session notifications and periodic session-list snapshots
// into session events. Not thread-safe: UserActivityMonitor drives it from a
// single loop.
//
//   * SCM notifications (logon, logoff, lock, unlock, connect, disconnect) are
//     confirmed; duplicates (same state again) are dropped.
//   * A session already open when tracking starts is session.observed
//     (inferred; its start time is unknown and is not invented).
//   * A tracked session that disappears without a logoff report is
//     session.end_unobserved (no end time): system_restart when the boot time
//     changed, agent_restart when it vanished while the agent was not
//     running, session_missing when it vanished while running (only after
//     MissingGrace, because Windows' logoff report can arrive late).
//   * A new logon on a Windows session id that is still tracked ends the old
//     instance as session_missing first.
public sealed class UserSessionTracker
{
    public static readonly TimeSpan MissingGrace = TimeSpan.FromSeconds(90);
    public static readonly TimeSpan BootTolerance = TimeSpan.FromMinutes(2);

    private readonly IUserSessionStateStore _store;
    private readonly Dictionary<int, TrackedSession> _sessions = new();
    private readonly Dictionary<int, DateTimeOffset> _missingSince = new();
    private DateTimeOffset? _bootTime;

    public UserSessionTracker(IUserSessionStateStore store) => _store = store;

    public IReadOnlyCollection<TrackedSession> Sessions => _sessions.Values;

    public TrackedSession? Find(int windowsSessionId) => _sessions.TryGetValue(windowsSessionId, out var s) ? s : null;

    // Called when tracking starts (agent start, or the policy switched on).
    public List<UserActivityEventItem> Start(DateTimeOffset bootTime, IReadOnlyList<WindowsSessionSnapshot> current, DateTimeOffset now)
    {
        var events = new List<UserActivityEventItem>();
        _sessions.Clear();
        _missingSince.Clear();
        var saved = _store.Load();
        var rebooted = saved?.BootTime is { } b && (b - bootTime).Duration() > BootTolerance;
        var present = People(current);

        foreach (var old in saved?.Sessions ?? new List<TrackedSession>())
        {
            var stillThere = !rebooted && present.TryGetValue(old.WindowsSessionId, out var snap) && snap.Identity.SamePerson(old.UserSid, old.UserName);
            if (stillThere)
            {
                _sessions[old.WindowsSessionId] = old; // same logon instance, same key
            }
            else
            {
                events.Add(End(old, now, rebooted ? "system_restart" : "agent_restart"));
            }
        }

        foreach (var snap in present.Values)
        {
            if (!_sessions.ContainsKey(snap.Identity.SessionId))
            {
                events.Add(Observe(snap, now, "wts_reconcile"));
            }
        }
        _bootTime = bootTime;
        Persist();
        return events;
    }

    // Tracking stops (policy off): forget everything, keep nothing on disk.
    public void Stop()
    {
        _sessions.Clear();
        _missingSince.Clear();
        _store.Delete();
    }

    public List<UserActivityEventItem> OnChange(SessionChangeKind kind, int sessionId, WindowsSessionIdentity? identity, DateTimeOffset at)
    {
        var events = new List<UserActivityEventItem>();
        if (sessionId <= 0 || identity is { IsServiceAccount: true }) return events;
        _sessions.TryGetValue(sessionId, out var tracked);

        switch (kind)
        {
            case SessionChangeKind.Logon:
                if (tracked is not null)
                {
                    // The previous instance's logoff was never reported.
                    events.Add(End(tracked, at, "session_missing"));
                    _sessions.Remove(sessionId);
                }
                var id = identity ?? new WindowsSessionIdentity(sessionId, null, null, "unknown", UserActivityValues.Unknown, UserActivityValues.Unresolved);
                var started = new TrackedSession(Guid.NewGuid().ToString(), sessionId, id.UserSid, id.UserName, id.AccountScope,
                    id.SessionKind, id.Resolution, UserActivityValues.Active, at, at);
                _sessions[sessionId] = started;
                events.Add(Make(started, "session.logon", at, "scm", "confirmed"));
                break;

            case SessionChangeKind.Logoff:
                if (tracked is null)
                {
                    if (identity is null || identity.UserName is null) break; // nothing known about it
                    tracked = Track(identity, at, UserActivityValues.Active);
                    events.Add(Make(tracked, "session.observed", at, "agent", "inferred"));
                }
                var at0 = UserActivityValues.Timestamp(at);
                events.Add(Make(tracked, "session.logoff", at, "scm", "confirmed") with
                {
                    EndedAt = at0,
                    EndReason = "logoff",
                    // Only when the logon was seen; longer than the manager's
                    // 31-day bound is left unknown rather than clipped.
                    DurationSeconds = tracked.LogonAt is { } l && at >= l && (at - l).TotalSeconds <= UserActivityValues.MaxSeconds
                        ? (int)(at - l).TotalSeconds : null,
                });
                _sessions.Remove(sessionId);
                _missingSince.Remove(sessionId);
                break;

            case SessionChangeKind.Lock:
                events.AddRange(Transition(sessionId, tracked, identity, UserActivityValues.Locked, "session.lock", at));
                break;
            case SessionChangeKind.Unlock:
                events.AddRange(Transition(sessionId, tracked, identity, UserActivityValues.Active, "session.unlock", at));
                break;
            case SessionChangeKind.ConsoleDisconnect:
            case SessionChangeKind.RemoteDisconnect:
                events.AddRange(Transition(sessionId, tracked, identity, UserActivityValues.Disconnected, "session.disconnect", at));
                break;
            case SessionChangeKind.ConsoleConnect:
            case SessionChangeKind.RemoteConnect:
                // A connect is a reconnect only for a session that was
                // disconnected; on a fresh logon Windows sends connect first.
                if (tracked is { State: UserActivityValues.Disconnected })
                {
                    events.AddRange(Transition(sessionId, tracked, identity, UserActivityValues.Active, "session.reconnect", at));
                }
                break;
        }
        Persist();
        return events;
    }

    // Periodic check against the session list.
    public List<UserActivityEventItem> Reconcile(IReadOnlyList<WindowsSessionSnapshot> current, DateTimeOffset now)
    {
        var events = new List<UserActivityEventItem>();
        var present = People(current);

        foreach (var tracked in _sessions.Values.ToList())
        {
            if (present.TryGetValue(tracked.WindowsSessionId, out var snap) && snap.Identity.SamePerson(tracked.UserSid, tracked.UserName))
            {
                _missingSince.Remove(tracked.WindowsSessionId);
                continue;
            }
            if (!_missingSince.TryGetValue(tracked.WindowsSessionId, out var since))
            {
                _missingSince[tracked.WindowsSessionId] = now;
                continue;
            }
            if (now - since >= MissingGrace)
            {
                events.Add(End(tracked, now, "session_missing"));
                _sessions.Remove(tracked.WindowsSessionId);
                _missingSince.Remove(tracked.WindowsSessionId);
            }
        }

        foreach (var snap in present.Values)
        {
            if (!_sessions.ContainsKey(snap.Identity.SessionId))
            {
                events.Add(Observe(snap, now, "wts_reconcile"));
            }
        }
        if (events.Count > 0) Persist();
        return events;
    }

    public bool IsLocked(int sessionId) => _sessions.TryGetValue(sessionId, out var s) && s.State != UserActivityValues.Active;

    private IEnumerable<UserActivityEventItem> Transition(int sessionId, TrackedSession? tracked, WindowsSessionIdentity? identity, string state, string eventType, DateTimeOffset at)
    {
        if (tracked is null)
        {
            if (identity is null || identity.UserName is null) yield break;
            tracked = Track(identity, at, UserActivityValues.Active);
            yield return Make(tracked, "session.observed", at, "agent", "inferred");
        }
        if (tracked.State == state) yield break; // duplicate notification
        _sessions[sessionId] = tracked with { State = state };
        yield return Make(tracked, eventType, at, "scm", "confirmed");
    }

    private TrackedSession Track(WindowsSessionIdentity id, DateTimeOffset at, string state)
    {
        var t = new TrackedSession(Guid.NewGuid().ToString(), id.SessionId, id.UserSid, id.UserName, id.AccountScope,
            id.SessionKind, id.Resolution, state, at, LogonAt: null);
        _sessions[id.SessionId] = t;
        return t;
    }

    private UserActivityEventItem Observe(WindowsSessionSnapshot snap, DateTimeOffset now, string source)
    {
        var state = !snap.Connected ? UserActivityValues.Disconnected : snap.Locked == true ? UserActivityValues.Locked : UserActivityValues.Active;
        var t = Track(snap.Identity, now, state);
        return Make(t, "session.observed", now, source, "inferred");
    }

    private static UserActivityEventItem End(TrackedSession t, DateTimeOffset at, string reason) =>
        Make(t, "session.end_unobserved", at, "agent", "inferred") with { EndReason = reason };

    // Sessions with a person in them, by Windows session id.
    private static Dictionary<int, WindowsSessionSnapshot> People(IReadOnlyList<WindowsSessionSnapshot> current) =>
        current.Where(s => s.Identity.SessionId > 0 && s.Identity.UserName is not null && !s.Identity.IsServiceAccount)
            .GroupBy(s => s.Identity.SessionId).ToDictionary(g => g.Key, g => g.First());

    public static UserActivityEventItem Make(TrackedSession t, string eventType, DateTimeOffset at, string source, string confidence)
    {
        var name = UserActivityValues.Printable(t.UserName, 256);
        var resolved = name is not null && t.Resolution != UserActivityValues.Unresolved;
        return new UserActivityEventItem
        {
            EventId = Guid.NewGuid().ToString(),
            EventType = eventType,
            OccurredAt = UserActivityValues.Timestamp(at),
            SessionKey = t.SessionKey,
            WindowsSessionId = t.WindowsSessionId,
            UserSid = resolved ? t.UserSid : null,
            UserName = resolved ? name : null,
            UserResolution = resolved ? t.Resolution : UserActivityValues.Unresolved,
            AccountScope = t.AccountScope,
            SessionKind = t.SessionKind,
            Source = source,
            Confidence = confidence,
        };
    }

    private void Persist()
    {
        _store.Save(new UserSessionTrackerState(_bootTime, _sessions.Values.ToList()));
    }
}

// ---------------------------------------------------------------------------
// Application usage: foreground seconds per application, session and hour
// ---------------------------------------------------------------------------

public sealed record ForegroundApplication(int ProcessId, string ProcessName, string? ExecutablePath, string? Publisher);

// Credits the foreground application with wall-clock time while the session
// is unlocked and the user is not idle, splitting at clock-hour boundaries,
// and emits one app.usage event per (session, application, hour) once that
// hour is over (or the session / tracking ends). Time is only credited up to
// MaxEvidenceGap past the last report from the session helper, so a sleeping
// machine, a hung helper or a lost report never turns into invented usage.
// Not thread-safe (driven by UserActivityMonitor's loop).
public sealed class ApplicationUsageAccumulator
{
    private sealed class Running
    {
        public required TrackedSession Session;
        public required ForegroundApplication App;
        public DateTimeOffset Since;
        public DateTimeOffset LastEvidence;
    }

    private sealed class Bucket
    {
        public required TrackedSession Session;
        public required ForegroundApplication App;
        public DateTimeOffset Hour;
        public double Seconds;
        public int Activations;
        public DateTimeOffset First;
        public DateTimeOffset Last;
    }

    private readonly Dictionary<string, Running> _running = new(StringComparer.Ordinal); // by session key
    private readonly Dictionary<(string Key, string App, DateTimeOffset Hour), Bucket> _buckets = new();
    private readonly TimeSpan _maxEvidenceGap;

    public ApplicationUsageAccumulator(TimeSpan maxEvidenceGap) => _maxEvidenceGap = maxEvidenceGap;

    public int OpenBuckets => _buckets.Count;

    // A report from the helper: `app` is in the foreground now (null: nothing
    // countable -- no window, or the session is idle / locked).
    public void Report(TrackedSession session, ForegroundApplication? app, DateTimeOffset at)
    {
        _running.TryGetValue(session.SessionKey, out var cur);
        if (cur is not null)
        {
            Credit(cur, at);
            if (app is not null && SameApp(cur.App, app))
            {
                cur.LastEvidence = at;
                return;
            }
            _running.Remove(session.SessionKey);
        }
        if (app is null) return;
        var bucket = BucketFor(session, app, at);
        bucket.Activations += 1;
        if (at < bucket.First) bucket.First = at;
        if (at > bucket.Last) bucket.Last = at;
        _running[session.SessionKey] = new Running { Session = session, App = app, Since = at, LastEvidence = at };
    }

    // Lock, disconnect, idle, helper gone: stop counting for the session.
    public void Pause(string sessionKey, DateTimeOffset at)
    {
        if (_running.Remove(sessionKey, out var cur)) Credit(cur, at);
    }

    // Emits every bucket whose hour has ended (all of a session's buckets
    // when `endSessionKey` is given, everything when `all`).
    public List<UserActivityEventItem> Flush(DateTimeOffset now, string? endSessionKey = null, bool all = false)
    {
        foreach (var cur in _running.Values) Credit(cur, now);
        var events = new List<UserActivityEventItem>();
        foreach (var (key, b) in _buckets.ToList())
        {
            var hourOver = now >= b.Hour.AddHours(1);
            if (!(all || hourOver || key.Key == endSessionKey)) continue;
            _buckets.Remove(key);
            var ev = ToEvent(b);
            if (ev is not null) events.Add(ev);
        }
        if (all) _running.Clear();
        else if (endSessionKey is not null) _running.Remove(endSessionKey);
        return events;
    }

    private void Credit(Running cur, DateTimeOffset until)
    {
        var limit = cur.LastEvidence + _maxEvidenceGap;
        if (until > limit) until = limit;
        while (cur.Since < until)
        {
            var hour = HourOf(cur.Since);
            var segmentEnd = until < hour.AddHours(1) ? until : hour.AddHours(1);
            var b = BucketFor(cur.Session, cur.App, cur.Since);
            b.Seconds += (segmentEnd - cur.Since).TotalSeconds;
            if (cur.Since < b.First) b.First = cur.Since;
            if (segmentEnd > b.Last) b.Last = segmentEnd;
            cur.Since = segmentEnd;
        }
        if (cur.Since < until) cur.Since = until;
    }

    private Bucket BucketFor(TrackedSession session, ForegroundApplication app, DateTimeOffset at)
    {
        var hour = HourOf(at);
        var key = (session.SessionKey, app.ProcessName.ToLowerInvariant(), hour);
        if (!_buckets.TryGetValue(key, out var b))
        {
            b = new Bucket { Session = session, App = app, Hour = hour, First = at, Last = at };
            _buckets[key] = b;
        }
        return b;
    }

    private static UserActivityEventItem? ToEvent(Bucket b)
    {
        var seconds = (int)Math.Floor(b.Seconds);
        if (seconds <= 0 && b.Activations == 0) return null;
        var span = (int)Math.Ceiling((b.Last - b.First).TotalSeconds);
        return UserSessionTracker.Make(b.Session, "app.usage", b.Last, "helper", "confirmed") with
        {
            StartedAt = UserActivityValues.Timestamp(b.First),
            EndedAt = UserActivityValues.Timestamp(b.Last),
            ProcessName = b.App.ProcessName,
            ExecutablePath = b.App.ExecutablePath,
            Publisher = b.App.Publisher,
            ProcessId = b.App.ProcessId > 0 ? b.App.ProcessId : null,
            ForegroundSeconds = Math.Min(Math.Min(seconds, span), 3600),
            Activations = b.Activations,
        };
    }

    private static bool SameApp(ForegroundApplication a, ForegroundApplication b) =>
        a.ProcessId == b.ProcessId && string.Equals(a.ProcessName, b.ProcessName, StringComparison.OrdinalIgnoreCase);

    private static DateTimeOffset HourOf(DateTimeOffset at)
    {
        var u = at.ToUniversalTime();
        return new DateTimeOffset(u.Year, u.Month, u.Day, u.Hour, 0, 0, TimeSpan.Zero);
    }
}

// Input-idle transitions per session, from the helper's reports. Emits
// activity.idle when the user went idle (at the time of their last input) and
// activity.active when input resumed (with how long it was idle). A locked or
// disconnected session is not "active": its idle state is dropped silently
// and the lock / disconnect event says what happened.
public sealed class IdleStateTracker
{
    private readonly Dictionary<string, DateTimeOffset> _idleSince = new(StringComparer.Ordinal);

    public bool IsIdle(string sessionKey) => _idleSince.ContainsKey(sessionKey);

    public UserActivityEventItem? Report(TrackedSession session, bool idle, int idleSeconds, DateTimeOffset at)
    {
        var key = session.SessionKey;
        if (idle)
        {
            if (_idleSince.ContainsKey(key)) return null;
            var since = at - TimeSpan.FromSeconds(Math.Max(0, idleSeconds));
            _idleSince[key] = since;
            return UserSessionTracker.Make(session, "activity.idle", since, "helper", "confirmed");
        }
        if (!_idleSince.Remove(key, out var start)) return null;
        var seconds = (int)Math.Clamp((at - start).TotalSeconds, 0, UserActivityValues.MaxSeconds);
        return UserSessionTracker.Make(session, "activity.active", at, "helper", "confirmed") with { IdleSeconds = seconds };
    }

    public void Forget(string sessionKey) => _idleSince.Remove(sessionKey);

    public void Clear() => _idleSince.Clear();
}
