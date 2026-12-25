namespace EndpointDlp.Agent.Services;

// Names the shared source mentions but the Linux agent never uses: the
// classes behind them drive the Windows desktop and are not compiled here.

public sealed class BrowserSensingPolicyState // never registered on Linux
{
    public volatile bool UploadsActive;
}

internal static class ClipboardHelperSensors
{
    public const string UnknownProcess = "unknown";
}

internal static class InteractiveSessionLauncher
{
    public static Task<(bool, string)> LockActiveInteractiveSessionAsync(CancellationToken ct) =>
        Task.FromResult((false, "Locking the workstation is not supported by the Linux agent."));
}
