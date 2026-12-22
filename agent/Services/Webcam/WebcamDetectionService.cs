using EndpointDlp.Agent.Models;
using EndpointDlp.Agent.Options;
using EndpointDlp.Agent.Security;
using EndpointDlp.Agent.Services.Policy;
using Microsoft.Extensions.Options;

namespace EndpointDlp.Agent.Services;

public interface IWebcamEventSink
{
    void Add(WebcamEventItem item);
}

// %ProgramData%\EndpointDLP\webcam-events-queue.jsonl, encrypted and bounded.
public sealed class WebcamEventQueue : EncryptedEventQueue<WebcamEventItem>, IWebcamEventSink
{
    public const int MaxQueuedEvents = 20_000;
    private readonly ILogger<WebcamEventQueue>? _logger;

    public WebcamEventQueue(string? configDir = null, ISecureFileStore? secureFileStore = null, ILogger<WebcamEventQueue>? logger = null)
        : base("webcam-events-queue.jsonl", configDir, secureFileStore) => _logger = logger;

    public void Add(WebcamEventItem item)
    {
        if (Count() >= MaxQueuedEvents)
        {
            _logger?.LogError("[WEBCAM] The event queue is full ({Max} events waiting for the manager); dropping a {Type} event.", MaxQueuedEvents, item.EventType);
            return;
        }
        Enqueue(item);
    }
}

// Turns the helpers' webcam reports into events: policy decision, user
// attribution, throttling. Takes no action itself: in blackout mode the
// helper covers the screen and says so on each detection (report.Blackout),
// which is carried to the event as screen_blackout.
public sealed class WebcamDetectionService : BackgroundService
{
    // A helper runs as the user, so what it can make the service store is bounded.
    public const int MaxStatusEventsPerHour = 60;
    private static readonly TimeSpan TickInterval = TimeSpan.FromSeconds(5);

    // The detections of one class in one session since the last event for it.
    private sealed class Window
    {
        public required WebcamReport Report;
        public DateTimeOffset Start;
        public DateTimeOffset First;
        public DateTimeOffset Last;
        public int Count;
        public double MaxConfidence;
        public bool Blackout; // the screen was covered for a detection in this window
    }

    private sealed class SessionState
    {
        public required InteractiveSessionInfo Session;
        public string? UserSid;
        public bool Monitoring;
        public WebcamReport? Started;
        public PolicyDecision<WebcamDecision>? LastDecision;
        public readonly Dictionary<string, Window> Windows = new(StringComparer.Ordinal);
    }

    private readonly WebcamPolicyState _policy;
    private readonly WebcamSessionGate _gate;
    private readonly IWindowsUserSessions _sessions;
    private readonly IWebcamEventSink _sink;
    private readonly ILogger<WebcamDetectionService> _logger;
    private readonly IPolicyEvaluationService _evaluator;
    private readonly Func<DateTimeOffset> _now;
    private readonly object _lock = new();
    private readonly Dictionary<int, SessionState> _states = new();
    private DateTimeOffset _statusHour;
    private int _statusCount;

    public WebcamDetectionService(WebcamPolicyState policy, WebcamSessionGate gate, IWindowsUserSessions sessions, IWebcamEventSink sink,
        ILogger<WebcamDetectionService> logger, IPolicyEvaluationService? evaluator = null, Func<DateTimeOffset>? now = null)
    {
        _policy = policy;
        _gate = gate;
        _sessions = sessions;
        _sink = sink;
        _logger = logger;
        _evaluator = evaluator ?? PolicyEvaluationService.Shared;
        _now = now ?? (() => DateTimeOffset.UtcNow);
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        try
        {
            while (!stoppingToken.IsCancellationRequested)
            {
                await Task.Delay(TickInterval, stoppingToken);
                FlushDue();
            }
        }
        catch (OperationCanceledException)
        {
        }
        StopAll();
    }

    public void OnReport(InteractiveSessionInfo session, WebcamReport report)
    {
        lock (_lock)
        {
            var now = _now();
            if (!_states.TryGetValue(session.SessionId, out var state) || state.Session.UserName != session.UserName)
            {
                if (state is not null) End(state, WebcamReasons.HelperEnded, now);
                if (report.Kind == WebcamReport.Stopped) return; // already ended here
                var identity = _sessions.Identify(session.SessionId);
                _states[session.SessionId] = state = new SessionState
                {
                    Session = session,
                    // The SID only when Windows names the same user for the session.
                    UserSid = session.UserName is not null && identity?.SamePerson(null, session.UserName) == true ? identity.UserSid : null,
                };
            }

            switch (report.Kind)
            {
                case WebcamReport.Detection:
                    OnDetection(state, report, now);
                    break;
                case WebcamReport.Started:
                    state.Monitoring = true;
                    state.Started = report;
                    Status(state, WebcamEventTypes.MonitoringStarted, report, null, now);
                    break;
                case WebcamReport.Unavailable:
                    Flush(state);
                    state.Monitoring = false;
                    Status(state, WebcamEventTypes.Unavailable, report, report.Reason, now);
                    break;
                case WebcamReport.Error:
                    Flush(state);
                    state.Monitoring = false;
                    Status(state, WebcamEventTypes.DetectionError, report, report.Reason, now);
                    break;
                case WebcamReport.Stopped:
                    End(state, _gate.WhyNot(session) ?? WebcamReasons.SettingsChanged, now);
                    break;
            }
        }
    }

    public void OnHelperDisconnected(InteractiveSessionInfo session)
    {
        lock (_lock)
        {
            if (_states.TryGetValue(session.SessionId, out var state)) End(state, WebcamReasons.HelperEnded, _now());
        }
    }

    internal void FlushDue()
    {
        lock (_lock)
        {
            var now = _now();
            foreach (var state in _states.Values) FlushDue(state, now);
        }
    }

    internal void StopAll()
    {
        lock (_lock)
        {
            foreach (var state in _states.Values.ToList()) End(state, WebcamReasons.AgentStopping, _now());
        }
    }

    private void OnDetection(SessionState state, WebcamReport report, DateTimeOffset now)
    {
        var policy = _policy.Current;
        // Only while monitoring, and only what the loaded model can report.
        if (!policy.Active || !state.Monitoring || state.Started?.SupportedClasses?.Contains(report.DetectionClass!) != true) return;
        var confidence = report.Confidence!.Value;
        var decision = _evaluator.Evaluate(WebcamPolicyRuleSet.Instance, policy, new WebcamSubject(report.DetectionClass, confidence));
        if (decision.Detail is not { Report: true }) return;
        state.LastDecision = decision;

        FlushDue(state, now);
        if (state.Windows.TryGetValue(report.DetectionClass!, out var w))
        {
            if (w.Count++ == 0) w.First = now;
            w.Last = now;
            w.MaxConfidence = Math.Max(w.MaxConfidence, confidence);
            w.Blackout |= report.Blackout == true;
            return;
        }
        state.Windows[report.DetectionClass!] = new Window { Report = report, Start = now };
        Detection(state, report, confidence, 1, now, now, report.Blackout == true);
    }

    private void FlushDue(SessionState state, DateTimeOffset now)
    {
        var throttle = TimeSpan.FromSeconds(_policy.Current.Settings.ThrottleSeconds);
        foreach (var (cls, w) in state.Windows.ToList())
        {
            if (now - w.Start < throttle) continue;
            if (w.Count == 0)
            {
                state.Windows.Remove(cls); // quiet: the next detection is sent at once
                continue;
            }
            Detection(state, w.Report, w.MaxConfidence, w.Count, w.First, w.Last, w.Blackout);
            w.Start = now;
            w.Count = 0;
            w.MaxConfidence = 0;
            w.Blackout = false;
        }
    }

    // Nothing counted is lost when monitoring ends inside a window.
    private void Flush(SessionState state)
    {
        foreach (var w in state.Windows.Values.Where(w => w.Count > 0)) Detection(state, w.Report, w.MaxConfidence, w.Count, w.First, w.Last, w.Blackout);
        state.Windows.Clear();
    }

    private void End(SessionState state, string reason, DateTimeOffset now)
    {
        Flush(state);
        if (state is { Monitoring: true, Started: { } started }) Status(state, WebcamEventTypes.MonitoringStopped, started, reason, now);
        _states.Remove(state.Session.SessionId);
    }

    private void Status(SessionState state, string type, WebcamReport report, string? reason, DateTimeOffset now)
    {
        if (now - _statusHour >= TimeSpan.FromHours(1))
        {
            _statusHour = now;
            _statusCount = 0;
        }
        if (++_statusCount > MaxStatusEventsPerHour)
        {
            if (_statusCount == MaxStatusEventsPerHour + 1)
                _logger.LogWarning("[WEBCAM] More than {Max} status events in an hour; dropping the rest.", MaxStatusEventsPerHour);
            return;
        }
        // A policy that was just turned off no longer describes why
        // monitoring ran: keep the decision it ran under.
        if (_policy.Current.Active) state.LastDecision = _evaluator.Evaluate(WebcamPolicyRuleSet.Instance, _policy.Current, new WebcamSubject(null, 0));
        Enqueue(Base(state, type, report, now) with
        {
            DetectionSource = "agent",
            StatusReason = reason,
            SupportedClasses = type == WebcamEventTypes.MonitoringStarted ? report.SupportedClasses : null,
        });
    }

    private void Detection(SessionState state, WebcamReport report, double confidence, int count, DateTimeOffset first, DateTimeOffset last, bool blackout) =>
        Enqueue(Base(state, report.DetectionClass == WebcamDetectionClasses.Phone ? WebcamEventTypes.PhoneDetected : WebcamEventTypes.CameraDeviceDetected, report, last) with
        {
            ScreenBlackout = _policy.Current.Settings.Blackout ? blackout : null,
            DetectionClass = report.DetectionClass,
            Confidence = confidence,
            RecurrenceCount = count,
            FirstSeenAt = UserActivityValues.Timestamp(first),
            LastSeenAt = UserActivityValues.Timestamp(last),
        });

    private WebcamEventItem Base(SessionState state, string type, WebcamReport report, DateTimeOffset at)
    {
        var d = state.LastDecision;
        return new WebcamEventItem
        {
            Mode = _policy.Current.Mode,
            EventId = Guid.NewGuid().ToString(),
            EventType = type,
            OccurredAt = UserActivityValues.Timestamp(at),
            WindowsSessionId = state.Session.SessionId,
            UserName = state.Session.UserName,
            UserSid = state.UserSid,
            UserAttribution = state.Session.UserName is null ? "unresolved" : "console_session",
            WebcamDeviceId = report.CameraId is { } id ? $"camera-{id}" : null,
            ModelName = report.ModelName,
            ModelVersion = report.ModelVersion,
            DetectionSource = "webcam_model",
            PolicyId = d?.Provenance.PolicyId,
            PolicyVersion = d?.Provenance.PolicyVersion,
            PolicyContentHash = d?.Provenance.ContentHash,
            PolicyDecisionId = d?.DecisionId,
        };
    }

    private void Enqueue(WebcamEventItem item)
    {
        try
        {
            _sink.Add(item);
            _logger.LogInformation("[WEBCAM] Session {Session}: {Type}{Reason} ({Mode}{Blackout}).",
                item.WindowsSessionId, item.EventType, item.StatusReason is null ? "" : $" ({item.StatusReason})",
                item.Mode, item.ScreenBlackout == true ? ", screen covered" : "");
        }
        catch (Exception ex)
        {
            _logger.LogError("[WEBCAM] Could not queue a {Type} event ({Error}).", item.EventType, ex.GetType().Name);
        }
    }
}

// POST /api/agents/webcam-events: peek / send / remove on success. Re-sent
// events are ignored by the manager (event_id).
public sealed class WebcamEventUploader : BackgroundService
{
    private const int BatchSize = 100;
    private readonly ILogger<WebcamEventUploader> _logger;
    private readonly WebcamEventQueue _queue;
    private readonly ManagerApiClient _api;
    private readonly ConfigStore _configStore;
    private readonly IOptionsMonitor<AgentOptions> _options;

    public WebcamEventUploader(ILogger<WebcamEventUploader> logger, WebcamEventQueue queue, ManagerApiClient api, ConfigStore configStore, IOptionsMonitor<AgentOptions> options)
    {
        _logger = logger;
        _queue = queue;
        _api = api;
        _configStore = configStore;
        _options = options;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                await Task.Delay(TimeSpan.FromSeconds(Math.Max(5, _options.CurrentValue.WebcamEventFlushIntervalSeconds)), stoppingToken);
                if (_configStore.Load() is { } identity) await FlushAsync(identity.ApiToken, stoppingToken);
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                break;
            }
            catch (Exception ex)
            {
                _logger.LogWarning("[WEBCAM] Upload failed ({Error}); events stay queued for the next attempt.", ex.GetType().Name);
            }
        }
    }

    internal async Task FlushAsync(string apiToken, CancellationToken ct)
    {
        while (true)
        {
            var batch = _queue.PeekBatch(BatchSize);
            if (batch.Count == 0) return;
            try
            {
                await _api.UploadWebcamEventsAsync(apiToken, new WebcamEventBatchRequest(batch), ct);
            }
            catch (HttpRequestException ex) when (ex.StatusCode == System.Net.HttpStatusCode.BadRequest)
            {
                // One invalid event refuses the whole batch: send them one at
                // a time and drop only what can never be accepted.
                foreach (var item in batch)
                {
                    try
                    {
                        await _api.UploadWebcamEventsAsync(apiToken, new WebcamEventBatchRequest(new() { item }), ct);
                    }
                    catch (HttpRequestException one) when (one.StatusCode == System.Net.HttpStatusCode.BadRequest)
                    {
                        _logger.LogError("[WEBCAM] The manager refused a {Type} event; dropping it.", item.EventType);
                    }
                }
            }
            _queue.RemoveFlushed(batch.Count);
            _logger.LogInformation("[WEBCAM] Uploaded {Sent} event(s); {Remaining} still queued.", batch.Count, _queue.Count());
            if (batch.Count < BatchSize) return;
        }
    }
}
