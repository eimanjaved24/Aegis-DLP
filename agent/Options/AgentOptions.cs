namespace EndpointDlp.Agent.Options;

public class AgentOptions
{
    public string ManagerBaseUrl { get; set; } = "http://localhost:4000";

    public int HeartbeatIntervalSeconds { get; set; } = 30;
}
