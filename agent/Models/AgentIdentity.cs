namespace EndpointDlp.Agent.Models;

// Persisted locally at %ProgramData%\EndpointDLP\config.json. DeviceGuid is
// generated once and kept forever; ApiToken is whatever the manager most
// recently issued (reissued if the manager doesn't recognize the current one).
public record AgentIdentity(string DeviceGuid, string ApiToken, string? EndpointId);
