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
// surface them). Only logoffs are forwarded.
[SupportedOSPlatform("windows")]
public sealed class SessionAwareWindowsServiceLifetime : WindowsServiceLifetime
{
    private readonly SessionLogoffNotifications _notifications;
    private readonly ILogger _logger;

    public SessionAwareWindowsServiceLifetime(
        IHostEnvironment environment,
        IHostApplicationLifetime applicationLifetime,
        ILoggerFactory loggerFactory,
        IOptions<HostOptions> optionsAccessor,
        IOptions<WindowsServiceLifetimeOptions> windowsServiceOptionsAccessor,
        SessionLogoffNotifications notifications)
        : base(environment, applicationLifetime, loggerFactory, optionsAccessor, windowsServiceOptionsAccessor)
    {
        CanHandleSessionChangeEvent = true;
        _notifications = notifications;
        _logger = loggerFactory.CreateLogger<SessionAwareWindowsServiceLifetime>();
    }

    protected override void OnSessionChange(SessionChangeDescription changeDescription)
    {
        if (changeDescription.Reason == SessionChangeReason.SessionLogoff)
        {
            _logger.LogInformation("[HELPER] Session {Session}: Windows reports the user logged off.", changeDescription.SessionId);
            _notifications.ReportLoggedOff(changeDescription.SessionId);
        }
        base.OnSessionChange(changeDescription);
    }
}
