using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;

namespace EndpointDlp.WebcamPrivacy.Enforcement;

// Turns detection events into blackout / restore decisions.
//
// Concurrency: every public operation, and the timeout timer, runs under
// one async gate, so overlapping events cannot interleave (two events
// cannot both activate, a restore cannot run halfway through an
// activation). Overlay calls inside the gate are bounded by a timeout, so
// a wedged UI thread cannot hold the gate forever and block emergency
// restore.
//
// Failure handling is fail-open everywhere: any doubt (bad config, no
// displays, overlay error, overlay timeout, restore error) ends in
// "not enforcing", never in "screen stays black".
public sealed class PrivacyEnforcementController : IAsyncDisposable
{
    public const string DefaultTitle = "Aegis Privacy Protection Active";
    public const string DefaultMessage = "Potential visual capture device detected. Screen protection is active.";

    // Extra time the overlay is allowed beyond the configured duration
    // before it closes itself, the backstop if the timer never fires.
    public static readonly TimeSpan OverlayLifetimeGrace = TimeSpan.FromSeconds(5);
    public static readonly TimeSpan DefaultOperationTimeout = TimeSpan.FromSeconds(5);

    private readonly IBlackoutOverlay _overlay;
    private readonly IDisplayProvider _displays;
    private readonly TimeProvider _time;
    private readonly TimeSpan _operationTimeout;
    private readonly ILogger _logger;
    private readonly PrivacyRestoreController _restorer;
    private readonly SemaphoreSlim _gate = new(1, 1);
    private readonly Dictionary<DetectionType, Streak> _streaks = [];

    private PrivacyEnforcementOptions _options;
    private IReadOnlyList<string> _configErrors;
    private ActiveBlackout? _active;
    private ITimer? _deadlineTimer;
    private long _generation;
    private DateTimeOffset? _cooldownUntil;
    private string? _lastAction;
    private string? _lastReason;
    private string? _lastError;
    private bool _stopped;
    private volatile PrivacyEnforcementState _state;

    public PrivacyEnforcementController(
        PrivacyEnforcementOptions options,
        IBlackoutOverlay overlay,
        IDisplayProvider displays,
        TimeProvider? time = null,
        ILogger? logger = null,
        TimeSpan? operationTimeout = null)
    {
        ArgumentNullException.ThrowIfNull(options);
        _overlay = overlay ?? throw new ArgumentNullException(nameof(overlay));
        _displays = displays ?? throw new ArgumentNullException(nameof(displays));
        _time = time ?? TimeProvider.System;
        _logger = logger ?? NullLogger.Instance;
        _operationTimeout = operationTimeout ?? DefaultOperationTimeout;
        if (_operationTimeout <= TimeSpan.Zero) throw new ArgumentOutOfRangeException(nameof(operationTimeout));
        _restorer = new PrivacyRestoreController(_overlay, _time, _operationTimeout, _logger);
        _options = options;
        _configErrors = options.Validate();
        _state = BuildState();
        _overlay.UserAction += OnOverlayUserAction;
    }

    public PrivacyEnforcementState State => _state;

    public PrivacyEnforcementOptions Options => _options;

    // Raised after every state change. Handlers run on the caller's thread
    // and must not call back into the controller synchronously.
    public event EventHandler<PrivacyEnforcementState>? StateChanged;

    // One metadata record per decision that concerns a specific event
    // (activations, suppressions, restores...). Never contains image data.
    public event EventHandler<PrivacyEnforcementRecord>? EnforcementRecorded;

    public async Task<PrivacyEnforcementDecision> HandleDetectionAsync(PrivacyDetectionEvent detection, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(detection);
        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            var decision = await HandleCoreAsync(detection, cancellationToken).ConfigureAwait(false);
            Complete(decision, IsAuditable(decision.Action) ? ToRecord(detection, decision) : null);
            return decision;
        }
        catch (OperationCanceledException)
        {
            Complete(new(EnforcementAction.Ignored, "activation_cancelled"), record: null);
            throw;
        }
        finally
        {
            _gate.Release();
        }
    }

    // The detection layer reports the object is no longer in view.
    public async Task<PrivacyEnforcementDecision> ClearDetectionAsync(CancellationToken cancellationToken = default)
    {
        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            _streaks.Clear();
            if (_active is null)
            {
                var none = new PrivacyEnforcementDecision(EnforcementAction.Ignored, "not_active");
                Complete(none, record: null);
                return none;
            }
            if (!_options.RestoreOnDetectionClear)
            {
                var kept = new PrivacyEnforcementDecision(EnforcementAction.Ignored, "restore_on_detection_clear_disabled");
                Complete(kept, record: null);
                return kept;
            }
            return await RestoreCoreAsync(RestoreReason.DetectionCleared).ConfigureAwait(false);
        }
        finally
        {
            _gate.Release();
        }
    }

    // Manual restore honours manual_override_enabled; every other reason
    // (emergency included) is always allowed.
    public async Task<PrivacyEnforcementDecision> RestoreAsync(RestoreReason reason, CancellationToken cancellationToken = default)
    {
        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            if (_active is null)
            {
                var none = new PrivacyEnforcementDecision(EnforcementAction.Ignored, "not_active");
                Complete(none, record: null);
                return none;
            }
            if (!PrivacyRestoreController.IsAllowed(reason, _options))
            {
                var denied = new PrivacyEnforcementDecision(EnforcementAction.RestoreDenied, "manual_override_disabled");
                Complete(denied, ToRecord(_active, denied));
                return denied;
            }
            return await RestoreCoreAsync(reason).ConfigureAwait(false);
        }
        finally
        {
            _gate.Release();
        }
    }

    // Replace the configuration at runtime (e.g. a policy update). Turning
    // enforcement or blackout off, or an invalid configuration, ends an
    // active blackout immediately.
    public async Task<IReadOnlyList<string>> UpdateOptionsAsync(PrivacyEnforcementOptions options, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(options);
        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            _options = options;
            _configErrors = options.Validate();
            if (_configErrors.Count > 0)
                _logger.LogWarning("Privacy enforcement configuration invalid, enforcement off: {Errors}", string.Join("; ", _configErrors));
            if (_active is not null && (!CanEnforce || !_options.BlackoutEnabled))
                await RestoreCoreAsync(RestoreReason.Disabled).ConfigureAwait(false);
            else
                Complete(new(EnforcementAction.Ignored, "options_updated"), record: null);
            return _configErrors;
        }
        finally
        {
            _gate.Release();
        }
    }

    // Restores the screen and stops. Safe to call more than once.
    public async ValueTask DisposeAsync()
    {
        await _gate.WaitAsync().ConfigureAwait(false);
        try
        {
            if (_stopped) return;
            if (_active is not null) await RestoreCoreAsync(RestoreReason.Shutdown).ConfigureAwait(false);
            else await _restorer.HideAsync().ConfigureAwait(false); // belt and braces
            _overlay.UserAction -= OnOverlayUserAction;
            _stopped = true;
            Complete(new(EnforcementAction.Ignored, "controller_stopped"), record: null);
        }
        finally
        {
            _gate.Release();
        }
    }

    // Outcomes worth an audit record. Per-frame outcomes (counted, ignored,
    // already active, cooldown) are not: at 2-5 FPS they would flood the log.
    private static bool IsAuditable(EnforcementAction action) => action is
        EnforcementAction.BlackoutActivated or EnforcementAction.LogOnly or EnforcementAction.ActivationFailed
        or EnforcementAction.Restored or EnforcementAction.RestoreFailed or EnforcementAction.RestoreDenied;

    private bool CanEnforce => !_stopped && _options.Enabled && _configErrors.Count == 0;

    private async Task<PrivacyEnforcementDecision> HandleCoreAsync(PrivacyDetectionEvent detection, CancellationToken ct)
    {
        if (_stopped) return new(EnforcementAction.Ignored, "controller_stopped");
        if (_configErrors.Count > 0) return new(EnforcementAction.Ignored, "invalid_configuration");
        if (!_options.Enabled) return new(EnforcementAction.Ignored, "enforcement_disabled");

        if (detection.Validate() is { } invalid) return new(EnforcementAction.Rejected, $"invalid_event: {invalid}");
        detection.TryGetDetectionType(out var type);

        var now = _time.GetUtcNow();
        var age = now - detection.DetectedAt;
        if (age > TimeSpan.FromSeconds(_options.MaxEventAgeSeconds)) return new(EnforcementAction.Ignored, "stale_event");
        if (age < -TimeSpan.FromSeconds(_options.MaxEventAgeSeconds)) return new(EnforcementAction.Rejected, "invalid_event: detected_at is in the future");

        if (!_options.Targets(type)) return new(EnforcementAction.Ignored, "class_not_targeted");

        if (detection.Confidence < _options.MinimumConfidence)
        {
            // A low-confidence frame breaks a run of consecutive detections.
            _streaks.Remove(type);
            return new(EnforcementAction.Ignored, "below_confidence_threshold");
        }

        // Repeated events while the overlay is up never restart or extend it.
        if (_active is not null) return new(EnforcementAction.AlreadyActive, "blackout_already_active");

        if (_cooldownUntil is { } until && now < until) return new(EnforcementAction.SuppressedByCooldown, "cooldown_active");

        if (!IsPersistent(detection, type, out var count))
            return new(EnforcementAction.Counted, $"awaiting_consecutive_detections ({count}/{_options.RequiredConsecutiveDetections})");

        if (!_options.BlackoutEnabled)
        {
            _streaks.Remove(type);
            return new(EnforcementAction.LogOnly, "blackout_disabled");
        }

        return await ActivateAsync(detection, type, now, ct).ConfigureAwait(false);
    }

    private bool IsPersistent(PrivacyDetectionEvent detection, DetectionType type, out int count)
    {
        var required = _options.RequiredConsecutiveDetections;
        if (detection.Confirmed)
        {
            count = required;
            return true;
        }

        var window = TimeSpan.FromSeconds(_options.ConsecutiveWindowSeconds);
        count = _streaks.TryGetValue(type, out var s) && (detection.DetectedAt - s.LastAt).Duration() <= window
            ? s.Count + 1
            : 1;
        count = Math.Max(count, detection.ConsecutiveDetections ?? 0);
        _streaks[type] = new Streak(count, detection.DetectedAt);
        return count >= required;
    }

    private async Task<PrivacyEnforcementDecision> ActivateAsync(PrivacyDetectionEvent detection, DetectionType type, DateTimeOffset now, CancellationToken ct)
    {
        IReadOnlyList<DisplayInfo> targets;
        try
        {
            targets = DisplaySelector.Select(_displays.GetDisplays(), _options.MonitorAllDisplays);
        }
        catch (Exception ex)
        {
            _lastError = $"display enumeration failed: {ex.GetType().Name}";
            return new(EnforcementAction.ActivationFailed, "display_enumeration_failed");
        }
        if (targets.Count == 0)
        {
            _lastError = "no usable display found";
            return new(EnforcementAction.ActivationFailed, "no_display_available");
        }

        var duration = TimeSpan.FromSeconds(_options.BlackoutDurationSeconds);
        var request = new OverlayRequest(
            targets,
            _options.ShowStatusMessage ? DefaultTitle : null,
            _options.ShowStatusMessage ? DefaultMessage : null,
            _options.ManualOverrideEnabled,
            duration + OverlayLifetimeGrace);

        Task showTask;
        try { showTask = _overlay.ShowAsync(request, ct); }
        catch (Exception ex) { showTask = Task.FromException(ex); } // synchronous throw: same handling
        try
        {
            await showTask.WaitAsync(_operationTimeout, _time, ct).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            // A cancelled activation must never leave anything on screen.
            await _restorer.HideAsync().ConfigureAwait(false);
            _streaks.Remove(type);
            throw;
        }
        catch (Exception ex)
        {
            _lastError = ex is TimeoutException ? "overlay activation timed out" : $"overlay activation failed: {ex.GetType().Name}";
            _logger.LogError("Privacy overlay activation failed ({Error}); failing open", _lastError);
            await _restorer.HideAsync().ConfigureAwait(false);
            _streaks.Remove(type);
            if (ex is TimeoutException) _ = HideLateShowAsync(showTask, _generation);
            return new(EnforcementAction.ActivationFailed, ex is TimeoutException ? "overlay_activation_timeout" : "overlay_activation_failed");
        }

        var generation = ++_generation;
        _active = new ActiveBlackout(detection, now, now + duration, targets.Count, generation);
        _streaks.Clear();
        _lastError = null;
        _deadlineTimer = _time.CreateTimer(
            static state => { var (self, gen) = ((PrivacyEnforcementController, long))state!; _ = self.OnDeadlineAsync(gen); },
            (this, generation), duration, Timeout.InfiniteTimeSpan);
        _logger.LogInformation("Privacy blackout activated for {Type} (event {EventId}) on {Count} display(s) for {Seconds}s",
            DetectionTypes.ToWire(type), detection.EventId, targets.Count, _options.BlackoutDurationSeconds);
        return new(EnforcementAction.BlackoutActivated, detection.Reason is { Length: > 0 } r ? r : $"confirmed_{DetectionTypes.ToWire(type)}_detection");
    }

    // Must be called with the gate held and _active set.
    private async Task<PrivacyEnforcementDecision> RestoreCoreAsync(RestoreReason reason)
    {
        var active = _active!;
        _deadlineTimer?.Dispose();
        _deadlineTimer = null;
        _active = null;
        _generation++;
        _streaks.Clear();

        var (ok, error) = await _restorer.HideAsync().ConfigureAwait(false);

        // Cooldown starts after every restoration, whatever the reason, so a
        // user who just restored is not immediately blacked out again.
        _cooldownUntil = _options.CooldownSeconds > 0
            ? _time.GetUtcNow() + TimeSpan.FromSeconds(_options.CooldownSeconds)
            : null;

        var wire = EnforcementWire.ToWire(reason);
        PrivacyEnforcementDecision decision;
        if (ok)
        {
            _lastError = null;
            decision = new(EnforcementAction.Restored, wire);
        }
        else
        {
            _lastError = error;
            decision = new(EnforcementAction.RestoreFailed, $"{wire}: {error}");
        }
        _logger.LogInformation("Privacy blackout ended ({Reason}) for event {EventId}", wire, active.Detection.EventId);
        Complete(decision, ToRecord(active, decision));
        return decision;
    }

    // A show that timed out may still finish later and put windows up that
    // nothing tracks. Once it finishes, take them down again, unless a newer
    // activation has happened since (then those windows are its own).
    private async Task HideLateShowAsync(Task showTask, long generationAtFailure)
    {
        try
        {
            try { await showTask.ConfigureAwait(false); } catch { /* failed late: nothing shown */ }
            await _gate.WaitAsync().ConfigureAwait(false);
            try
            {
                if (_active is null && _generation == generationAtFailure && _overlay.IsShown)
                    await _restorer.HideAsync().ConfigureAwait(false);
            }
            finally
            {
                _gate.Release();
            }
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Privacy overlay late-show cleanup failed");
        }
    }

    private async Task OnDeadlineAsync(long generation)
    {
        try
        {
            await _gate.WaitAsync().ConfigureAwait(false);
            try
            {
                if (_active?.Generation == generation) await RestoreCoreAsync(RestoreReason.Timeout).ConfigureAwait(false);
            }
            finally
            {
                _gate.Release();
            }
        }
        catch (Exception ex)
        {
            // Never let a timer callback crash the process; the overlay's own
            // lifetime limit still closes it.
            _logger.LogError(ex, "Privacy blackout timeout restore failed");
        }
    }

    private void OnOverlayUserAction(object? sender, OverlayUserActionEventArgs e)
    {
        var reason = e.Kind switch
        {
            OverlayUserActionKind.ManualRestore => RestoreReason.Manual,
            OverlayUserActionKind.EmergencyRestore => RestoreReason.Emergency,
            OverlayUserActionKind.ClosedByUser => RestoreReason.OverlayClosedByUser,
            _ => RestoreReason.OverlaySelfExpired,
        };
        // Off the overlay's thread: the gate may be held by a call that is
        // waiting on that very thread.
        _ = Task.Run(async () =>
        {
            try { await RestoreAsync(reason).ConfigureAwait(false); }
            catch (Exception ex) { _logger.LogError(ex, "Privacy overlay user action {Kind} failed", e.Kind); }
        });
    }

    private void Complete(PrivacyEnforcementDecision decision, PrivacyEnforcementRecord? record)
    {
        _lastAction = decision.ActionWire;
        _lastReason = decision.Reason;
        var state = BuildState();
        _state = state;
        if (record is not null) Raise(EnforcementRecorded, record);
        Raise(StateChanged, state);
    }

    private void Raise<T>(EventHandler<T>? handler, T args)
    {
        if (handler is null) return;
        foreach (var h in handler.GetInvocationList().Cast<EventHandler<T>>())
        {
            try { h(this, args); }
            catch (Exception ex) { _logger.LogWarning(ex, "Privacy enforcement event handler threw"); }
        }
    }

    private PrivacyEnforcementState BuildState()
    {
        var now = _time.GetUtcNow();
        var cooldown = _cooldownUntil is { } until && now < until ? until : (DateTimeOffset?)null;
        var status = _stopped ? EnforcementStatus.Stopped
            : _configErrors.Count > 0 ? EnforcementStatus.ConfigurationInvalid
            : _active is not null ? EnforcementStatus.Active
            : !_options.Enabled ? EnforcementStatus.Disabled
            : cooldown is not null ? EnforcementStatus.Cooldown
            : EnforcementStatus.Idle;
        return new PrivacyEnforcementState(
            status,
            _active?.Detection.EventId,
            _active?.Detection.DetectionType.Trim().ToLowerInvariant(),
            _active?.ActivatedAt,
            _active?.Deadline,
            cooldown,
            _active?.DisplayCount ?? 0,
            _lastAction,
            _lastReason,
            _lastError,
            _configErrors);
    }

    private static PrivacyEnforcementRecord ToRecord(PrivacyDetectionEvent e, PrivacyEnforcementDecision d) =>
        new(e.EventId ?? "", (e.DetectionType ?? "").Trim().ToLowerInvariant(), e.Confidence, e.DetectedAt, e.CameraId ?? "", d.ActionWire, d.Reason);

    private static PrivacyEnforcementRecord ToRecord(ActiveBlackout a, PrivacyEnforcementDecision d) => ToRecord(a.Detection, d);

    private sealed record Streak(int Count, DateTimeOffset LastAt);

    private sealed record ActiveBlackout(PrivacyDetectionEvent Detection, DateTimeOffset ActivatedAt, DateTimeOffset Deadline, int DisplayCount, long Generation);
}
