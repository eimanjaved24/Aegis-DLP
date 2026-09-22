using EndpointDlp.Agent.Models;
using EndpointDlp.Agent.Services;
using Xunit;

namespace EndpointDlp.Agent.Tests;

// Exercises PolicyStore's actual runtime Save()/Load() path -- proves a
// cached policy (including a pii_discovery policy's custom detection
// rules) is genuinely encrypted on disk, and that a legacy plaintext
// policy.json from an existing installation migrates safely.
public class PolicyStoreEncryptionTests : IDisposable
{
    private readonly string _tempDir;

    public PolicyStoreEncryptionTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), "AegisDlpPolicyStoreTests_" + Guid.NewGuid());
        Directory.CreateDirectory(_tempDir);
    }

    public void Dispose()
    {
        try { Directory.Delete(_tempDir, recursive: true); }
        catch { /* best-effort cleanup, not the point of the test */ }
    }

    private string PolicyPath => Path.Combine(_tempDir, "policy.json");

    private static PolicyResponse BuildPolicyWithCustomRule()
    {
        var config = new DiscoveryConfig(
            LocationTypes: new List<string> { "desktop" },
            Detectors: new List<string> { "phone" },
            CustomRegexRules: new List<CustomRegexRuleConfig> { new("internal-id", "PROJ-EAGLE-[0-9]{4}") },
            CustomKeywordRules: new List<CustomKeywordRuleConfig> { new("codename", new List<string> { "Project Eagle" }) },
            Trigger: "on_change");

        var item = new PolicyItem(
            Id: "policy-1",
            Type: "pii_discovery",
            Enabled: true,
            UpdatedAt: "2026-01-01T00:00:00Z",
            Extensions: null,
            DiscoveryConfig: config);

        return new PolicyResponse(new List<PolicyItem> { item }, "hash-1", 60);
    }

    [Fact]
    public void Save_ThenLoad_RoundTripsThePolicy()
    {
        var store = new PolicyStore(_tempDir);
        var policy = BuildPolicyWithCustomRule();

        store.Save(policy);
        var loaded = store.Load();

        // PolicyResponse/PolicyItem are records whose List<T> properties
        // use reference equality by default -- comparing field-by-field
        // instead of `Assert.Equal(policy, loaded)` so this test is
        // actually exercising the encrypt/decrypt round trip, not
        // tripping over unrelated List<T> record-equality semantics.
        Assert.NotNull(loaded);
        Assert.Equal(policy.ResolvedHash, loaded!.ResolvedHash);
        Assert.Equal(policy.PollIntervalSeconds, loaded.PollIntervalSeconds);

        var original = Assert.Single(policy.Policies);
        var roundTripped = Assert.Single(loaded.Policies);
        Assert.Equal(original.Id, roundTripped.Id);
        Assert.Equal(original.Type, roundTripped.Type);
        Assert.Equal(
            original.DiscoveryConfig!.CustomRegexRules[0].Pattern,
            roundTripped.DiscoveryConfig!.CustomRegexRules[0].Pattern);
        Assert.Equal(
            original.DiscoveryConfig.CustomKeywordRules[0].Keywords[0],
            roundTripped.DiscoveryConfig.CustomKeywordRules[0].Keywords[0]);
    }

    [Fact]
    public void Save_PolicyJsonOnDisk_DoesNotContainCustomDetectionRuleContent()
    {
        var store = new PolicyStore(_tempDir);
        store.Save(BuildPolicyWithCustomRule());

        var rawText = File.ReadAllText(PolicyPath);

        // The custom regex/keyword content is exactly what makes this
        // file worth protecting -- see PolicyStore's header. Neither
        // must be recoverable from the raw bytes on disk.
        Assert.DoesNotContain("PROJ-EAGLE", rawText, StringComparison.Ordinal);
        Assert.DoesNotContain("Project Eagle", rawText, StringComparison.Ordinal);
    }

    [Fact]
    public void Load_LegacyPlaintextPolicyFile_MigratesToEncryptedFormat()
    {
        var legacyJson =
            "{\"policies\":[{\"id\":\"p1\",\"type\":\"block_usb_storage\",\"enabled\":true,\"updated_at\":\"2026-01-01T00:00:00Z\"}],\"resolved_hash\":\"h1\",\"poll_interval_seconds\":60}";
        File.WriteAllText(PolicyPath, legacyJson);

        var loaded = new PolicyStore(_tempDir).Load();

        Assert.NotNull(loaded);
        Assert.Equal("h1", loaded!.ResolvedHash);

        var rawText = File.ReadAllText(PolicyPath);
        Assert.DoesNotContain("resolved_hash", rawText, StringComparison.Ordinal);
        Assert.DoesNotContain("block_usb_storage", rawText, StringComparison.Ordinal);

        // Next load (simulating a service restart) still works from the
        // now-encrypted file.
        var reloaded = new PolicyStore(_tempDir).Load();
        Assert.Equal("h1", reloaded!.ResolvedHash);
    }

    [Fact]
    public void Load_NoCachedPolicyYet_ReturnsNull()
    {
        Assert.Null(new PolicyStore(_tempDir).Load());
    }

    [Fact]
    public void Load_CorruptedPolicyFile_ReturnsNullInsteadOfThrowingOrGuessing()
    {
        var store = new PolicyStore(_tempDir);
        store.Save(BuildPolicyWithCustomRule());

        var bytes = File.ReadAllBytes(PolicyPath);
        bytes[^1] ^= 0xFF; // corrupt the tail of the DPAPI payload
        File.WriteAllBytes(PolicyPath, bytes);

        // PolicyWorker treats a null Load() as "no cached policy" and
        // simply waits for a fresh fetch -- this must never throw an
        // unhandled exception out of agent startup, and must never
        // return a half-decrypted/garbage PolicyResponse.
        var loaded = new PolicyStore(_tempDir).Load();
        Assert.Null(loaded);
    }
}
