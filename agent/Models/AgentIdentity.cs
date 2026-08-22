namespace EndpointDlp.Agent.Models;

// Persisted locally at %ProgramData%\EndpointDLP\config.json. DeviceGuid is
// generated once and kept forever; ApiToken is whatever the manager most
// recently issued (reissued if the manager doesn't recognize the current one).
// InstalledVersion is null until the first simulated update completes (see
// UpdateWorker) -- while null, UpdateWorker reports UpdateWorker.BuildVersion
// (this agent's actual compiled version) as its current version instead.
public record AgentIdentity(string DeviceGuid, string ApiToken, string? EndpointId, string? InstalledVersion = null);