using System.Text.Json;
using EndpointDlp.Agent.Models;

namespace EndpointDlp.Agent.Services;

// Reads/writes %ProgramData%\EndpointDLP\config.json, which holds the
// device's persistent GUID and its current API token. ProgramData is
// writable by the LocalSystem account the service normally runs as.
public class ConfigStore
{
    private static readonly JsonSerializerOptions SerializerOptions = new() { WriteIndented = true };

    private readonly string _configDir = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
        "EndpointDLP");

    private string ConfigPath => Path.Combine(_configDir, "config.json");

    public AgentIdentity? Load()
    {
        if (!File.Exists(ConfigPath))
        {
            return null;
        }

        try
        {
            var json = File.ReadAllText(ConfigPath);
            return JsonSerializer.Deserialize<AgentIdentity>(json);
        }
        catch (Exception)
        {
            // Corrupt/partial config file -- treat as "not registered yet"
            // rather than crashing the service.
            return null;
        }
    }

    public void Save(AgentIdentity identity)
    {
        Directory.CreateDirectory(_configDir);
        var json = JsonSerializer.Serialize(identity, SerializerOptions);
        File.WriteAllText(ConfigPath, json);
    }
}
