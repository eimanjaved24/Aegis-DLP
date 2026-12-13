using System.Collections.Concurrent;
using System.Runtime.Versioning;
using System.ServiceProcess;
using Microsoft.Extensions.Hosting.WindowsServices;
using Microsoft.Extensions.Options;

namespace EndpointDlp.Agent.Services;

// Logoffs as Windows reports them to the service (SERVICE_CONTROL_
// SESSIONCHANGE / WTS_SESSION_LOGOFF), handed to SessionHelperSupervisor.
// Trusted (it comes from the Service Control Manager, so nothing in the
// user's session can forge or suppress it) but LATE: on the installed
// service it arrived ~13 s after the helper had already exited, i.e. after
// the crash-restart backoff. It is a backstop -- it stops a helper that was
// relaunched into a closing session -- not what prevents the relaunch; the
// helper's session_ending message is what does that, when it gets through.
public sealed class SessionLogoffNotifications
{
    private readonly ConcurrentQueue<int> _loggedOff = new();

    // Raised (on the SCM's thread) after each report, so the supervisor can
    // act now instead of on its next poll.
    public event Action? Reported;

    public void ReportLoggedOff(int sessionId)
    {
        _loggedOff.Enqueue(sessionId);
        Reported?.Invoke();
    }

    public bool TryTake(out int sessionId) => _loggedOff.TryDequeue(out sessionId);
}

// The generic host's Windows service lifetime, with session-change
// notifications turned on (they're off by default and the host doesn't
// surface them). Logoffs go to SessionHelperSupervisor (as before); every
// change also goes to SessionChangeNotifications for user activity
// monitoring, which ignores them unless monitor_user_activity is on.
[SupportedOSPlatform("windows")]
public sealed class SessionAwareWindowsServiceLifetime : WindowsServiceLifetime
{
    private readonly SessionLogoffNotifications _notifications;
    private readonly SessionChangeNotifications _changes;
    private readonly ILogger _logger;

    public SessionAwareWindowsServiceLifetime(
        IHostEnvironment environment,
        IHostApplicationLifetime applicationLifetime,
        ILoggerFactory loggerFactory,
        IOptions<HostOptions> optionsAccessor,
        IOptions<WindowsServiceLifetimeOptions> windowsServiceOptionsAccessor,
        SessionLogoffNotifications notifications,
        SessionChangeNotifications changes)
        : base(environment, applicationLifetime, loggerFactory, optionsAccessor, windowsServiceOptionsAccessor)
    {
        CanHandleSessionChangeEvent = true;
        _notifications = notifications;
        _changes = changes;
        _logger = loggerFactory.CreateLogger<SessionAwareWindowsServiceLifetime>();
    }

    protected override void OnSessionChange(SessionChangeDescription changeDescription)
    {
        if (changeDescription.Reason == SessionChangeReason.SessionLogoff)
        {
            _logger.LogInformation("[HELPER] Session {Session}: Windows reports the user logged off.", changeDescription.SessionId);
            _notifications.ReportLoggedOff(changeDescription.SessionId);
        }
        var kind = changeDescription.Reason switch
        {
            SessionChangeReason.SessionLogon => SessionChangeKind.Logon,
            SessionChangeReason.SessionLogoff => SessionChangeKind.Logoff,
            SessionChangeReason.SessionLock => SessionChangeKind.Lock,
            SessionChangeReason.SessionUnlock => SessionChangeKind.Unlock,
            SessionChangeReason.ConsoleConnect => SessionChangeKind.ConsoleConnect,
            SessionChangeReason.ConsoleDisconnect => SessionChangeKind.ConsoleDisconnect,
            SessionChangeReason.RemoteConnect => SessionChangeKind.RemoteConnect,
            SessionChangeReason.RemoteDisconnect => SessionChangeKind.RemoteDisconnect,
            _ => (SessionChangeKind?)null, // remote control, session-state notifications
        };
        if (kind is { } k)
        {
            try
            {
                _changes.Report(k, changeDescription.SessionId);
            }
            catch (Exception ex)
            {
                // Never let monitoring interfere with the SCM callback.
                _logger.LogWarning("[USER-ACTIVITY] Session change handler failed: {Error}", ex.GetType().Name);
            }
        }
        base.OnSessionChange(changeDescription);
    }
}
