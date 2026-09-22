using EndpointDlp.Agent.Models;
using EndpointDlp.Agent.Services;
using Xunit;

namespace EndpointDlp.Agent.Tests;

// Exercises ConfigStore's actual runtime Save()/Load() path -- proves the
// API token is genuinely encrypted on disk (not just that
// DpapiEncryptionService works in isolation), and that an existing
// installation's legacy plaintext config.json migrates safely.
public class ConfigStoreEncryptionTests : IDisposable
{
    private readonly string _tempDir;

    public ConfigStoreEncryptionTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), "AegisDlpConfigStoreTests_" + Guid.NewGuid());
        Directory.CreateDirectory(_tempDir);
    }

    public void Dispose()
    {
        try { Directory.Delete(_tempDir, recursive: true); }
        catch { /* best-effort cleanup, not the point of the test */ }
    }

    private string ConfigPath => Path.Combine(_tempDir, "config.json");

    [Fact]
    public void Save_ThenLoad_RoundTripsTheFullIdentity()
    {
        var store = new ConfigStore(_tempDir);
        var identity = new AgentIdentity("device-guid-1", "edlp_supersecrettoken123", "endpoint-1", "1.2.3");

        store.Save(identity);
        var loaded = store.Load();

        Assert.Equal(identity, loaded);
    }

    [Fact]
    public void Save_ConfigJsonOnDisk_DoesNotContainPlaintextApiToken()
    {
        var store = new ConfigStore(_tempDir);
        const string token = "edlp_supersecrettoken123";
        store.Save(new AgentIdentity("device-guid-1", token, "endpoint-1", null));

        var rawText = File.ReadAllText(ConfigPath);

        Assert.DoesNotContain(token, rawText, StringComparison.Ordinal);
        // DeviceGuid is deliberately plaintext (see ConfigStore's header) --
        // this is not a bug, it's confirming the documented design.
        Assert.Contains("device-guid-1", rawText, StringComparison.Ordinal);
        Assert.Contains("ApiTokenEncrypted", rawText, StringComparison.Ordinal);
        // The legacy field is still present as an explicit `null` (Save
        // never omits it), but it must never carry an actual value --
        // that would mean a plaintext token got written back to disk.
        Assert.Contains("\"ApiToken\": null", rawText, StringComparison.Ordinal);
    }

    [Fact]
    public void Load_LegacyPlaintextConfig_MigratesToEncryptedFormat()
    {
        const string legacyToken = "edlp_legacyplaintexttoken456";
        File.WriteAllText(ConfigPath,
            $"{{\"DeviceGuid\":\"device-guid-2\",\"ApiToken\":\"{legacyToken}\",\"EndpointId\":\"endpoint-2\",\"InstalledVersion\":null}}");

        var store = new ConfigStore(_tempDir);
        var loaded = store.Load();

        Assert.NotNull(loaded);
        Assert.Equal(legacyToken, loaded!.ApiToken);
        Assert.Equal("device-guid-2", loaded.DeviceGuid);

        // The plaintext token must be gone from disk after migration --
        // not just still there alongside a new encrypted copy.
        var rawText = File.ReadAllText(ConfigPath);
        Assert.DoesNotContain(legacyToken, rawText, StringComparison.Ordinal);
        Assert.Contains("ApiTokenEncrypted", rawText, StringComparison.Ordinal);

        // And a second Load() (simulating the next service start) still
        // works from the now-encrypted file.
        var reloaded = new ConfigStore(_tempDir).Load();
        Assert.Equal(legacyToken, reloaded!.ApiToken);
    }

    [Fact]
    public void Load_CorruptedEncryptedToken_ReturnsNullInsteadOfGarbageToken()
    {
        var store = new ConfigStore(_tempDir);
        store.Save(new AgentIdentity("device-guid-3", "edlp_realtoken", "endpoint-3", null));

        // Tamper with the encrypted field's value directly on disk.
        var json = File.ReadAllText(ConfigPath);
        var tampered = json.Replace("ApiTokenEncrypted\": \"", "ApiTokenEncrypted\": \"XX");
        File.WriteAllText(ConfigPath, tampered);

        var loaded = new ConfigStore(_tempDir).Load();

        // Must never return an AgentIdentity with a garbled/undecryptable
        // token -- the agent would send that straight to the manager as
        // a bearer token. Treating this as "not registered yet" (null)
        // is the safe behavior; Worker.EnsureRegisteredAsync already
        // handles a null Load() by re-registering.
        Assert.Null(loaded);
    }

    [Fact]
    public void Load_NoConfigFileYet_ReturnsNull()
    {
        Assert.Null(new ConfigStore(_tempDir).Load());
    }
}
