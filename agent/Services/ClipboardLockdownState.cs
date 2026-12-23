namespace EndpointDlp.Agent.Services;

// Timed clipboard lockdown (remote command disable_clipboard, sent by an
// administrator or automatically by the manager when a risk score crosses
// the enforcement threshold -- FYP Module 8).
//
// While active, every session helper blocks the paste shortcuts (Ctrl+V,
// Ctrl+Shift+V, Shift+Insert) for all content and all applications,
// independent of the clipboard policies. Nothing is read from the clipboard
// for this: the helper's paste hook is installed and refuses the keystroke.
//
// Limits: keyboard pastes only (menu / app-initiated reads are not covered
// unless block_sensitive_clipboard's clipboard guard already protects that
// content); a lockdown lives in memory, so an agent restart ends it early.
public class ClipboardLockdownState
{
    public const int DefaultMinutes = 30;
    public const int MaxMinutes = 240;

    private readonly object _lock = new();
    private DateTimeOffset? _until;

    // Raised after a lockdown starts or is cleared, so the helper supervisor
    // can push the new policy without waiting for its next poll.
    public event Action? Changed;

    public DateTimeOffset? Until
    {
        get { lock (_lock) return _until; }
    }

    public bool IsActive(DateTimeOffset now)
    {
        lock (_lock) return _until is { } u && u > now;
    }

    // Starts (or extends; never shortens) a lockdown. Returns its end time.
    public DateTimeOffset Activate(TimeSpan duration, DateTimeOffset now)
    {
        if (duration <= TimeSpan.Zero || duration > TimeSpan.FromMinutes(MaxMinutes))
        {
            throw new ArgumentOutOfRangeException(nameof(duration));
        }
        DateTimeOffset end;
        lock (_lock)
        {
            var wanted = now + duration;
            _until = _until is { } u && u > wanted ? u : wanted;
            end = _until.Value;
        }
        Changed?.Invoke();
        return end;
    }

    public void Clear()
    {
        lock (_lock) _until = null;
        Changed?.Invoke();
    }

    // The "minutes" parameter of a disable_clipboard command: absent means
    // the default; anything that is not a whole number from 1 to MaxMinutes
    // is refused (null + reason).
    public static (int? Minutes, string? Error) ParseMinutes(IReadOnlyDictionary<string, string>? parameters)
    {
        if (parameters is null || !parameters.TryGetValue("minutes", out var raw) || string.IsNullOrWhiteSpace(raw))
        {
            return (DefaultMinutes, null);
        }
        return int.TryParse(raw, System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out var m)
               && m is >= 1 and <= MaxMinutes
            ? (m, null)
            : (null, $"minutes must be a whole number from 1 to {MaxMinutes}");
    }
}
