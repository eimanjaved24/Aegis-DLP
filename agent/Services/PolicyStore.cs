using System.Text.Json;
using EndpointDlp.Agent.Models;

namespace EndpointDlp.Agent.Services;

// Reads/writes %ProgramData%\EndpointDLP\policy.json -- the last policy set
// this endpoint successfully fetched and applied. Kept separate from
// ConfigStore's config.json (identity/token) since the two are updated on
// different triggers and by different loops (Worker vs PolicyWorker).
// Existing on disk across restarts is what lets the agent keep enforcing
// (logging) the last known policy immediately, without waiting on a fresh
// fetch, if the manager is unreachable at startup.
public class PolicyStore
{
    private static readonly JsonSerializerOptions SerializerOptions = new() { WriteIndented = true };

    private readonly string _configDir = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
        "EndpointDLP");

    private string PolicyPath => Path.Combine(_configDir, "policy.json");

    public PolicyResponse? Load()
    {
        if (!File.Exists(PolicyPath))
        {
            return null;
        }

        try
        {
            var json = File.ReadAllText(PolicyPath);
            return JsonSerializer.Deserialize<PolicyResponse>(json);
        }
        catch (Exception)
        {
            // Corrupt/partial cache file -- treat as "no policy cached yet"
            // (safe baseline) rather than crashing the service.
            return null;
        }
    }

    public void Save(PolicyResponse policy)
    {
        Directory.CreateDirectory(_configDir);
        var json = JsonSerializer.Serialize(policy, SerializerOptions);
        File.WriteAllText(PolicyPath, json);
    }
}
