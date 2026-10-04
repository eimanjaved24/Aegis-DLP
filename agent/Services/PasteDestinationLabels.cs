namespace EndpointDlp.Agent.Services;

// A readable name for where a blocked paste was headed, for clipboard_events.
// destination_label (and so the incident summary: "Paste into Slack was
// blocked ..." rather than "... into slack.exe ..."). Ported from
// split/clipboard-monitoring's PasteDestinationClassifier, adapted to
// main's privacy rule: it works from the executable name ONLY -- never the
// window title (which routinely carries document names, email subjects and
// chat names), so browser tabs can't be told apart and are labelled by
// browser. Exact name match (not a substring), so an unrelated executable
// that merely contains "slack" or "teams" isn't mislabelled. Unknown
// executables get no label; the event keeps its destination_process.
public static class PasteDestinationLabels
{
    private static readonly Dictionary<string, string> Labels = new(StringComparer.OrdinalIgnoreCase)
    {
        ["chrome"] = "Browser (chrome)",
        ["msedge"] = "Browser (msedge)",
        ["firefox"] = "Browser (firefox)",
        ["brave"] = "Browser (brave)",
        ["opera"] = "Browser (opera)",
        ["vivaldi"] = "Browser (vivaldi)",
        ["whatsapp"] = "WhatsApp Desktop",
        ["outlook"] = "Outlook",
        ["teams"] = "Microsoft Teams",
        ["ms-teams"] = "Microsoft Teams",
        ["slack"] = "Slack",
        ["telegram"] = "Telegram Desktop",
    };

    // processExecutable: e.g. "slack.exe" (as the helper reports it).
    public static string? ForProcess(string? processExecutable)
    {
        if (string.IsNullOrWhiteSpace(processExecutable))
        {
            return null;
        }
        var name = processExecutable.Trim();
        if (name.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
        {
            name = name[..^4];
        }
        return Labels.TryGetValue(name, out var label) ? label : null;
    }
}
