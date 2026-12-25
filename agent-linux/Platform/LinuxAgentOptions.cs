namespace EndpointDlp.Agent.Platform;

// "Agent:Linux" in /etc/aegis-dlp/agent.json.
public sealed class LinuxAgentOptions
{
    public string DataDirectory { get; set; } = "/var/lib/aegis-dlp";

    // Used only when systemd did not hand the key over ($CREDENTIALS_DIRECTORY/agent-key).
    public string KeyFile { get; set; } = "/etc/aegis-dlp/agent.key";

    // First line = the enrollment code. Read once, at registration.
    public string EnrollmentCodeFile { get; set; } = "/etc/aegis-dlp/enrollment-code";

    // Extra folders. LocationType must be one the manager knows (desktop,
    // downloads, documents, network_drive, usb): pii_discovery policies are
    // scoped by it, so the administrator says which one a folder counts as.
    public List<WatchedDirectory> WatchedDirectories { get; set; } = new();
    public List<string> ExcludedDirectoryNames { get; set; } = new();
    public int MaxWatchesPerRoot { get; set; } = 8192;

    public int SessionPollIntervalSeconds { get; set; } = 5;

    // Writes process start / exit (name, pid, parent, user -- never the
    // command line) to the local journal. Nothing is sent to the manager:
    // no process event type exists there for any platform.
    public bool ProcessMonitorLocalLog { get; set; }
    public int ProcessPollIntervalSeconds { get; set; } = 5;

    // Enforcement is off until an administrator allows it on this machine
    // (and grants the matching permission, see LINUX_SECURITY_AND_PERMISSIONS.md).
    public bool AllowUsbAuthorization { get; set; }
    public bool AllowProcessTermination { get; set; }

    public sealed class WatchedDirectory
    {
        public string Path { get; set; } = "";
        public string LocationType { get; set; } = "documents";
    }
}
