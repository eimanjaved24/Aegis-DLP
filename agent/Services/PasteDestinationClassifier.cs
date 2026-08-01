namespace EndpointDlp.Agent.Services;

// Browsers all share a handful of process names but host any website --
// the only way to tell "pasted into Gmail" from "pasted into some other
// tab" from the agent's side (no browser extension involved) is the
// window/tab title, which browsers put in the OS window title. This is a
// heuristic, not a guarantee: a page can set an arbitrary title, and a
// background/inactive tab's title won't be what's foreground. Good enough
// for a milestone whose job is "give the SOC dashboard a readable label",
// not a forensic proof.
public static class PasteDestinationClassifier
{
    private static readonly HashSet<string> BrowserProcessNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "chrome", "msedge", "firefox", "brave", "opera", "vivaldi",
    };

    private static readonly (string TitleKeyword, string Label)[] KnownWebApps =
    {
        ("gmail", "Gmail (browser)"),
        ("whatsapp web", "WhatsApp Web (browser)"),
        ("outlook", "Outlook Web (browser)"),
        ("google drive", "Google Drive (browser)"),
    };

    private static readonly (string ProcessName, string Label)[] KnownDesktopApps =
    {
        ("whatsapp", "WhatsApp Desktop"),
        ("outlook", "Outlook"),
        ("teams", "Microsoft Teams"),
        ("slack", "Slack"),
        ("telegram", "Telegram Desktop"),
    };

    public static string Classify(PasteDestination destination)
    {
        var process = destination.ProcessName;
        var title = destination.WindowTitle;

        if (BrowserProcessNames.Contains(process))
        {
            foreach (var (keyword, label) in KnownWebApps)
            {
                if (title.Contains(keyword, StringComparison.OrdinalIgnoreCase))
                {
                    return label;
                }
            }

            return string.IsNullOrWhiteSpace(title) ? $"Browser ({process})" : $"Browser ({process}) — {title}";
        }

        foreach (var (name, label) in KnownDesktopApps)
        {
            if (process.Contains(name, StringComparison.OrdinalIgnoreCase))
            {
                return label;
            }
        }

        return string.IsNullOrWhiteSpace(title) ? process : $"{process} — {title}";
    }
}
