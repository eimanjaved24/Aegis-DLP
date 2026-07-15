namespace EndpointDlp.Agent.Options;

public class AgentOptions
{
    public string ManagerBaseUrl { get; set; } = "http://localhost:4000";

    public int HeartbeatIntervalSeconds { get; set; } = 30;

    // Separate from the heartbeat interval on purpose -- a slow/failing
    // policy fetch should never delay heartbeats, and vice versa.
    public int PolicyPollIntervalSeconds { get; set; } = 60;

    // Single-use code from the admin console, required by the manager on
    // first registration. Only read once (during EnsureRegisteredAsync);
    // once a local identity is persisted, it's never sent again.
    public string EnrollmentCode { get; set; } = "";
}
