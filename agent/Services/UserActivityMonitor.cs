using System.Text.Json;
using System.Threading.Channels;
using EndpointDlp.Agent.Models;
using EndpointDlp.Agent.Security;

namespace EndpointDlp.Agent.Services;

// Local, encrypted, bounded queue of user activity events (same shape as the
// other *-events-queue.jsonl files).
public class UserActivityEventQueue
{
    public const int MaxQueuedEvents = 20_000;

    private readonly object _lock = new();
    private readonly string _configDir;
    private readonly ISecureFileStore _store;
    private readonly ILogger<UserActivityEventQueue>? _logger;

    public UserActivityEventQueue(string? configDir = null, ISecureFileStore? secureFileStore = null, ILogger<UserActivityEventQueue>? logger = null)
    {
        _configDir = configDir ?? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "EndpointDLP");
        _store = secureFileStore ?? new DpapiSecureFileStore(new DpapiEncryptionService());
        _logger = logger;
    }

    private string QueuePath => Path.Combine(_configDir, "user-activity-events-queue.jsonl");

    public virtual void Enqueue(UserActivityEventItem item)
    {
        lock (_lock)
        {
            Directory.CreateDirectory(_configDir);
            if (_store.CountLines(QueuePath) >= MaxQueuedEvents)
            {
                _logger?.LogError("User activity queue is full ({Max} events waiting for the manager); dropping a {Type} event.", MaxQueuedEvents, item.EventType);
                return;
            }
            _store.AppendEncryptedLine(QueuePath, JsonSerializer.SerializeToUtf8Bytes(item));
        }
    }

    public List<UserActivityEventItem> PeekBatch(int maxCount)
    {
        lock (_lock)
        {
            var result = new List<UserActivityEventItem>(maxCount);
            foreach (var bytes in _store.ReadDecryptedLines(QueuePath, maxCount))
            {
                if (result.Count >= maxCount) break;
                try
                {
                    if (JsonSerializer.Deserialize<UserActivityEventItem>(bytes) is { } item) result.Add(item);
                }
                catch (JsonException)
                {
                    // Skip a corrupt line, keep reading.
                }
            }
            return result;
        }
    }

    public void RemoveFlushed(int count)
    {
        lock (_lock) _store.RemoveLines(QueuePath, count);
    }

    public int Count()
    {
        lock (_lock) return _store.CountLines(QueuePath);
    }
}

// POST /api/agents/user-activity-events: peek / send / remove on success.
// Re-sent events are ignored by the manager (event_id).
public sealed class UserActivityEventUploader : BackgroundService
{
    private static readonly TimeSpan Interval = TimeSpan.FromSeconds(30);
    private const int BatchSize = 200;

    private readonly ILogger<UserActivityEventUploader> _logger;
    private readonly UserActivityEventQueue _queue;
    private readonly ManagerApiClient _api;
    private readonly ConfigStore _configStore;

    public UserActivityEventUploader(ILogger<UserActivityEventUploader> logger, UserActivityEventQueue queue, ManagerApiClient api, ConfigStore configStore)
    {
        _logger = logger;
        _queue = queue;
        _api = api;
        _configStore = configStore;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                await Task.Delay(Interval, stoppingToken);
                if (_queue.Count() == 0) continue;
                var identity = _configStore.Load();
                if (identity is null) continue;
                while (!stoppingToken.IsCancellationRequested)
                {
                    var batch = _queue.PeekBatch(BatchSize);
                    if (batch.Count == 0) break;
                    try
                    {
                        var response = await _api.UploadUserActivityEventsAsync(identity.ApiToken, new UserActivityEventBatchRequest(batch), stoppingToken);
                        _logger.LogInformation("Flushed {Sent} user activity event(s) to the manager ({Accepted} accepted).", batch.Count, response.Inserted);
                    }
                    catch (HttpRequestException ex) when (ex.StatusCode == System.Net.HttpStatusCode.BadRequest)
                    {
                        // The manager refuses the whole batch for one invalid
                        // event; send them one at a time so only the invalid
                        // one is dropped (it can never be accepted) and the
                        // queue does not stall behind it.
                        var dropped = 0;
                        foreach (var item in batch)
                        {
                            try
                            {
                                await _api.UploadUserActivityEventsAsync(identity.ApiToken, new UserActivityEventBatchRequest(new List<UserActivityEventItem> { item }), stoppingToken);
                            }
                            catch (HttpRequestException one) when (one.StatusCode == System.Net.HttpStatusCode.BadRequest)
                            {
                                dropped++;
                                _logger.LogError("The manager refused a {Type} user activity event; dropping it.", item.EventType);
                            }
                        }
                        _logger.LogWarning("Flushed {Sent} user activity event(s) one by one; {Dropped} refused and dropped.", batch.Count, dropped);
                    }
                    _queue.RemoveFlushed(batch.Count);
                    if (batch.Count < BatchSize) break;
                }
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                break;
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "Failed to flush queued user activity events -- still buffered locally; retrying next cycle.");
            }
        }
    }
}

// Resolves the foreground process the helper reported, in the service (the
// helper's own name is only a fallback: the helper runs as the user).
public interface IForegroundApplicationResolver
{
    ForegroundApplication? Resolve(uint processId, string? helperName, UserActivitySettings settings);
}

public sealed class ForegroundApplicationResolver : IForegroundApplicationResolver
{
    private readonly IProcessInfoResolver _processes;
    private readonly IExecutableIdentityResolver? _identities;
    private readonly Dictionary<(uint Pid, DateTime? Start), (string Name, string? Path, string? Publisher)> _cache = new();

    public ForegroundApplicationResolver(IProcessInfoResolver processes, IExecutableIdentityResolver? identities = null)
    {
        _processes = processes;
        _identities = identities;
    }

    public ForegroundApplication? Resolve(uint processId, string? helperName, UserActivitySettings settings)
    {
        if (processId == 0) return null;
        var info = _processes.Resolve((int)processId);
        var key = (processId, info.StartTimeUtc);
        if (!_cache.TryGetValue(key, out var c))
        {
            var name = Clean(info.Name) ?? Clean(helperName) ?? "unknown";
            string? publisher = null;
            if (_identities is not null && info.Name is not null)
            {
                try
                {
                    publisher = _identities.Resolve((int)processId, info.Name)?.CompanyName;
                }
                catch (Exception)
                {
                    publisher = null;
                }
            }
            c = (name, UserActivityValues.Printable(info.Path, 1024), UserActivityValues.Printable(publisher, 256));
            if (_cache.Count > 512) _cache.Clear();
            _cache[key] = c;
        }
        return new ForegroundApplication((int)processId, c.Name,
            settings.RecordExecutablePath ? c.Path : null,
            settings.RecordPublisher ? c.Publisher : null);
    }

    // Executable file name only, lower-case.
    internal static string? Clean(string? name)
    {
        if (string.IsNullOrWhiteSpace(name) || name == ClipboardHelperSensors.UnknownProcess) return null;
        var n = name.Trim();
        var slash = Math.Max(n.LastIndexOf('\\'), n.LastIndexOf('/'));
        if (slash >= 0) n = n[(slash + 1)..];
        n = new string(n.Where(ch => !char.IsControl(ch)).ToArray()).ToLowerInvariant();
        return n.Length == 0 ? null : Truncate(n, 260);
    }

    private static string? Truncate(string? s, int max) => s is null ? null : s.Length <= max ? s : s[..max];
}

// The user activity service loop. Session changes (from the SCM, via
// SessionChangeNotifications) and helper samples are queued and handled on
// one thread, together with a periodic reconcile against the session list.
// Does nothing -- and keeps nothing on disk -- unless monitor_user_activity
// is on. Never blocks, delays or changes a session.
public sealed class UserActivityMonitor : BackgroundService
{
    public static readonly TimeSpan ReconcileInterval = TimeSpan.FromSeconds(30);

    internal abstract record Input(DateTimeOffset At);
    internal sealed record Change(SessionChangeKind Kind, int SessionId, DateTimeOffset At) : Input(At);
    internal sealed record Sample(int SessionId, string? UserName, UserActivitySample Message, DateTimeOffset At) : Input(At);
    internal sealed record HelperGone(int SessionId, DateTimeOffset At) : Input(At);
    internal sealed record Tick(DateTimeOffset At) : Input(At);

    private readonly UserActivityPolicyState _policy;
    private readonly IWindowsUserSessions _sessions;
    private readonly UserActivityEventQueue _queue;
    private readonly IForegroundApplicationResolver _apps;
    private readonly ILogger<UserActivityMonitor> _logger;
    private readonly UserSessionTracker _tracker;
    private readonly Channel<Input> _inputs = Channel.CreateBounded<Input>(new BoundedChannelOptions(4096)
    {
        FullMode = BoundedChannelFullMode.DropOldest,
        SingleReader = true,
    });
    private ApplicationUsageAccumulator _usage;
    private readonly IdleStateTracker _idle = new();
    private bool _active;
    private UserActivitySettings _settings = UserActivitySettings.Defaults;

    internal Func<DateTimeOffset> UtcNow { get; set; } = () => DateTimeOffset.UtcNow;

    public UserActivityMonitor(UserActivityPolicyState policy, IWindowsUserSessions sessions, UserActivityEventQueue queue,
        IForegroundApplicationResolver apps, SessionChangeNotifications changes, IUserSessionStateStore stateStore, ILogger<UserActivityMonitor> logger)
    {
        _policy = policy;
        _sessions = sessions;
        _queue = queue;
        _apps = apps;
        _logger = logger;
        _tracker = new UserSessionTracker(stateStore);
        _usage = NewAccumulator(UserActivitySettings.Defaults);
        changes.Changed += (kind, id, at) => _inputs.Writer.TryWrite(new Change(kind, id, at));
        _policy.Changed += () => _inputs.Writer.TryWrite(new Tick(UtcNow()));
    }

    // From SessionHelperMessageRouter (pipe threads).
    public void OnSample(InteractiveSessionInfo session, UserActivitySample message) =>
        _inputs.Writer.TryWrite(new Sample(session.SessionId, session.UserName, message, UtcNow()));

    public void OnHelperDisconnected(InteractiveSessionInfo session) =>
        _inputs.Writer.TryWrite(new HelperGone(session.SessionId, UtcNow()));

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        using var timer = new PeriodicTimer(ReconcileInterval);
        var ticker = Task.Run(async () =>
        {
            try
            {
                while (await timer.WaitForNextTickAsync(stoppingToken)) _inputs.Writer.TryWrite(new Tick(UtcNow()));
            }
            catch (OperationCanceledException)
            {
            }
        }, CancellationToken.None);

        _inputs.Writer.TryWrite(new Tick(UtcNow()));
        try
        {
            await foreach (var input in _inputs.Reader.ReadAllAsync(stoppingToken))
            {
                try
                {
                    Handle(input);
                }
                catch (Exception ex)
                {
                    _logger.LogWarning(ex, "[USER-ACTIVITY] Failed to handle a {Input}; continuing.", input.GetType().Name);
                }
            }
        }
        catch (OperationCanceledException)
        {
        }
        finally
        {
            // Agent stopping: the hour buckets so far are real usage; send them.
            // Open sessions stay open and are reconciled on the next start.
            if (_active)
            {
                try
                {
                    Emit(_usage.Flush(UtcNow(), all: true));
                }
                catch (Exception ex)
                {
                    _logger.LogWarning("[USER-ACTIVITY] Could not save application usage on shutdown ({Error}).", ex.GetType().Name);
                }
            }
            await ticker;
        }
    }

    internal void Handle(object input)
    {
        var policy = _policy.Current;
        if (!SyncPolicy(policy)) return;

        switch (input)
        {
            case Change c:
                if (c.Kind is SessionChangeKind.Logon or SessionChangeKind.Logoff && _sessions is WindowsUserSessions w) w.Forget(c.SessionId);
                var before = _tracker.Find(c.SessionId);
                var identity = c.Kind == SessionChangeKind.Logoff ? null : _sessions.Identify(c.SessionId);
                var events = _tracker.OnChange(c.Kind, c.SessionId, identity, c.At);
                if (c.Kind is SessionChangeKind.Logoff || (c.Kind == SessionChangeKind.Logon && before is not null))
                {
                    if (before is not null) EndSessionUsage(before.SessionKey, c.At);
                }
                else if (c.Kind is SessionChangeKind.Lock or SessionChangeKind.ConsoleDisconnect or SessionChangeKind.RemoteDisconnect
                         && _tracker.Find(c.SessionId) is { } locked)
                {
                    _usage.Pause(locked.SessionKey, c.At);
                    _idle.Forget(locked.SessionKey); // locked is not idle-at-the-desk; the lock event says what happened
                }
                EmitSession(events);
                break;

            case Sample s:
                OnSampleCore(s);
                break;

            case HelperGone g:
                if (_tracker.Find(g.SessionId) is { } gone) _usage.Pause(gone.SessionKey, g.At);
                break;

            case Tick t:
                var reconciled = _tracker.Reconcile(_sessions.Enumerate(), t.At);
                foreach (var e in reconciled.Where(e => e.EventType == "session.end_unobserved")) EndSessionUsage(e.SessionKey, t.At);
                EmitSession(reconciled);
                Emit(_usage.Flush(t.At));
                break;
        }
    }

    private void OnSampleCore(Sample s)
    {
        var tracked = _tracker.Find(s.SessionId);
        if (tracked is null || !string.Equals(tracked.UserName, s.UserName, StringComparison.OrdinalIgnoreCase))
        {
            return; // not a session we track (or the id was reused): never attribute it to someone else
        }
        if (_settings.IsExcluded(tracked.UserName)) return;
        if (_tracker.IsLocked(s.SessionId))
        {
            _usage.Pause(tracked.SessionKey, s.At);
            return;
        }
        var idle = _settings.TrackIdle && s.Message.Idle;
        if (_settings.TrackIdle)
        {
            var transition = _idle.Report(tracked, idle, s.Message.IdleSeconds, s.At);
            if (transition is not null) Emit(new[] { transition });
        }
        if (!_settings.TrackApplications) return;
        if (idle)
        {
            // Time is credited only up to the user's last input.
            _usage.Pause(tracked.SessionKey, s.At - TimeSpan.FromSeconds(s.Message.IdleSeconds));
            return;
        }
        var app = _apps.Resolve(s.Message.ForegroundProcessId, s.Message.ForegroundProcess, _settings);
        _usage.Report(tracked, app, s.At);
    }

    private void EndSessionUsage(string sessionKey, DateTimeOffset at)
    {
        _usage.Pause(sessionKey, at);
        _idle.Forget(sessionKey);
        Emit(_usage.Flush(at, endSessionKey: sessionKey));
    }

    // Starts / stops tracking with the policy. Returns whether it is on.
    private bool SyncPolicy(UserActivityPolicySnapshot policy)
    {
        if (!policy.Active)
        {
            if (_active)
            {
                Emit(_usage.Flush(UtcNow(), all: true));
                _tracker.Stop();
                _idle.Clear();
                _active = false;
                _logger.LogInformation("[USER-ACTIVITY] monitor_user_activity is off; session tracking stopped and its local state removed.");
            }
            return false;
        }
        if (!_active || !policy.Settings.Equals(_settings))
        {
            if (_active) Emit(_usage.Flush(UtcNow(), all: true));
            _settings = policy.Settings;
            _usage = NewAccumulator(_settings);
            if (!_active)
            {
                var now = UtcNow();
                EmitSession(_tracker.Start(_sessions.BootTimeUtc(), _sessions.Enumerate(), now));
                _active = true;
                _logger.LogInformation("[USER-ACTIVITY] Session tracking started ({Count} open session(s)).", _tracker.Sessions.Count);
            }
        }
        return true;
    }

    private static ApplicationUsageAccumulator NewAccumulator(UserActivitySettings s) =>
        // A report is due at least every keep-alive; allow one missed report.
        new(TimeSpan.FromSeconds(UserActivitySample.KeepAliveSeconds * 2 + s.SampleIntervalSeconds));

    private void EmitSession(IEnumerable<UserActivityEventItem> events)
    {
        if (!_settings.TrackSessions) return;
        Emit(events);
    }

    private void Emit(IEnumerable<UserActivityEventItem> events)
    {
        foreach (var e in events)
        {
            if (_settings.IsExcluded(e.UserName)) continue;
            _queue.Enqueue(e);
        }
    }
}

// USB events with console-session attribution (manager migration 0058),
// added only while monitor_user_activity is on. Decorates the USB queue.
public sealed class AttributingUsbEventSink : IUsbEventSink
{
    private readonly IUsbEventSink _inner;
    private readonly UserActivityPolicyState _policy;
    private readonly IWindowsUserSessions _sessions;

    public AttributingUsbEventSink(IUsbEventSink inner, UserActivityPolicyState policy, IWindowsUserSessions sessions)
    {
        _inner = inner;
        _policy = policy;
        _sessions = sessions;
    }

    public void Enqueue(UsbDeviceEventItem item)
    {
        if (_policy.Current.Active && item.EventType is "connected" or "removed")
        {
            ConsoleAttribution a;
            try
            {
                a = ConsoleAttribution.Decide(_sessions.ActiveConsoleSessionId(), _sessions.Enumerate());
            }
            catch (Exception)
            {
                a = ConsoleAttribution.Unavailable;
            }
            if (a.UserName is not null && _policy.Current.Settings.IsExcluded(a.UserName)) a = ConsoleAttribution.Unavailable;
            item = item with
            {
                UserAttribution = a.Attribution,
                AttributedUserName = a.UserName,
                AttributedUserSid = a.UserSid,
                AttributedSessionId = a.SessionId,
            };
        }
        _inner.Enqueue(item);
    }
}
