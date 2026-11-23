using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;

namespace EndpointDlp.WebcamPrivacy.Enforcement;

// Taking the overlay down, and who is allowed to ask for that.
//
// Fail-open by design: removing the overlay is retried, bounded in time,
// and never throws. If it still fails, the caller treats the blackout as
// over anyway and the overlay's own MaxLifetime closes it. Being unable to
// prove the screen is restored must never mean "keep enforcing".
public sealed class PrivacyRestoreController
{
    public const int MaxAttempts = 2;

    private readonly IBlackoutOverlay _overlay;
    private readonly TimeProvider _time;
    private readonly TimeSpan _operationTimeout;
    private readonly ILogger _logger;

    public PrivacyRestoreController(IBlackoutOverlay overlay, TimeProvider time, TimeSpan operationTimeout, ILogger? logger = null)
    {
        _overlay = overlay ?? throw new ArgumentNullException(nameof(overlay));
        _time = time ?? throw new ArgumentNullException(nameof(time));
        if (operationTimeout <= TimeSpan.Zero) throw new ArgumentOutOfRangeException(nameof(operationTimeout));
        _operationTimeout = operationTimeout;
        _logger = logger ?? NullLogger.Instance;
    }

    // Manual restore can be turned off by configuration. Everything else,
    // emergency restore included, is always allowed.
    public static bool IsAllowed(RestoreReason reason, PrivacyEnforcementOptions options) =>
        reason != RestoreReason.Manual || options.ManualOverrideEnabled;

    // Never throws. Ok = the overlay reports it is no longer shown.
    public async Task<(bool Ok, string? Error)> HideAsync()
    {
        string? error = null;
        for (var attempt = 1; attempt <= MaxAttempts; attempt++)
        {
            try
            {
                await _overlay.HideAsync(CancellationToken.None).WaitAsync(_operationTimeout, _time).ConfigureAwait(false);
                if (!_overlay.IsShown) return (true, null);
                error = "overlay still shown after hide";
            }
            catch (TimeoutException)
            {
                error = "overlay hide timed out";
            }
            catch (Exception ex)
            {
                error = $"overlay hide failed: {ex.GetType().Name}";
            }
            _logger.LogWarning("Privacy overlay restore attempt {Attempt}/{Max} failed: {Error}", attempt, MaxAttempts, error);
        }
        _logger.LogError("Privacy overlay could not be confirmed hidden ({Error}); failing open, the overlay's own lifetime limit will close it", error);
        return (false, error);
    }
}
