namespace EndpointDlp.Agent.Services;

// Handler used until the clipboard and screen-text pipelines exist: records
// what each helper says it is doing and discards any content unscanned.
public class StatusOnlySessionHelperHandler : ISessionHelperMessageHandler
{
    private readonly ILogger _logger;

    public StatusOnlySessionHelperHandler(ILogger<StatusOnlySessionHelperHandler> logger) : this((ILogger)logger) { }

    protected StatusOnlySessionHelperHandler(ILogger logger) => _logger = logger;

    public virtual Task OnClipboardChangedAsync(InteractiveSessionInfo session, ClipboardChanged message, ISessionHelperChannel channel, CancellationToken ct) =>
        Task.CompletedTask;

    public virtual Task OnPasteAttemptedAsync(InteractiveSessionInfo session, PasteAttempted message, CancellationToken ct) =>
        Task.CompletedTask;

    public virtual Task OnScreenTextAsync(InteractiveSessionInfo session, ScreenTextCaptured message, CancellationToken ct) =>
        Task.CompletedTask;

    public virtual void OnStatus(InteractiveSessionInfo session, HelperStatus message)
    {
        _logger.LogInformation(
            "[HELPER] Session {Session}: clipboard watching={Clipboard}, paste interception={Hook}, screen capture={Screen}{Dialogs}{Reason}.",
            session.SessionId, message.ClipboardWatching, message.PasteHookInstalled, message.ScreenCaptureActive,
            message.FileDialogWatching is { } dialogs ? $", browser file dialogs={dialogs}" : "",
            message.Reason is null ? "" : " -- " + SanitizeForLog(message.Reason));
    }

    public virtual void OnDisconnected(InteractiveSessionInfo session) { }

    // The reason text comes from the helper (a user-session process): one
    // line, printable characters only.
    internal static string SanitizeForLog(string value) =>
        new(value.Where(c => !char.IsControl(c)).Take(SessionHelperProtocol.MaxReasonChars).ToArray());
}
