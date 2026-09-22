using System.Text;
using System.Text.Json;
using EndpointDlp.Agent.Models;
using EndpointDlp.Agent.Security;
using Microsoft.Extensions.Logging;

namespace EndpointDlp.Agent.Services;

// Reads/writes %ProgramData%\EndpointDLP\config.json, which holds the
// device's persistent GUID and its current API token. ProgramData is
// writable by the LocalSystem account the service normally runs as.
//
// The API token is the one real secret in this file, and is DPAPI-
// protected (via IEncryptionService -- see DpapiEncryptionService's
// header for the CurrentUser-scope reasoning) before it is ever
// serialized, under a differently-named JSON field ("ApiTokenEncrypted")
// rather than the whole file being wrapped in ISecureFileStore's binary
// envelope. That keeps config.json human-readable JSON on disk (matters
// for anyone debugging an install by hand) while still closing the
// actual gap: install.ps1's own ACL section grants "Everyone"
// read+execute on this whole directory specifically so logs stay
// inspectable, which also means a non-admin local user can already read
// config.json's bytes today -- this is what stops that read from also
// yielding a usable bearer token.
//
// DeviceGuid/EndpointId/InstalledVersion stay plaintext: they're
// identifiers, not secrets -- a device GUID or endpoint UUID is already
// visible to anyone with manager-console read access, and knowing it
// grants no capability by itself (only the paired ApiToken does). Only
// ApiToken gets encrypted, per this feature's "don't encrypt
// non-secret values just because you can, it hurts debuggability"
// ground rule.
public class ConfigStore
{
    private static readonly JsonSerializerOptions SerializerOptions = new() { WriteIndented = true };

    // Serializes Load's migrate-on-read with Save, so a concurrent Save
    // can never be overwritten by a migration of the older file contents.
    private readonly object _lock = new();

    private readonly string _configDir;
    private readonly IEncryptionService _encryption;
    private readonly ILogger<ConfigStore>? _logger;

    // configDir/encryption/logger overrides exist only for unit tests
    // (see EndpointDlp.Agent.Tests) -- defaults below are unchanged
    // production behavior; DI supplies the real IEncryptionService (see
    // Program.cs) and a real logger automatically.
    public ConfigStore(string? configDir = null, IEncryptionService? encryption = null, ILogger<ConfigStore>? logger = null)
    {
        _configDir = configDir ?? Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
            "EndpointDLP");
        _encryption = encryption ?? new DpapiEncryptionService();
        _logger = logger;
    }

    private string ConfigPath => Path.Combine(_configDir, "config.json");

    // On-disk shape -- distinct from the in-memory AgentIdentity record
    // the rest of the agent (Worker, ManagerApiClient, RemoteCommandWorker,
    // ...) already consumes as a plain ApiToken string. Keeping that
    // record's shape unchanged and doing the encrypt/decrypt translation
    // entirely inside this class is what avoids rippling this change
    // into every one of AgentIdentity's existing callers.
    //
    // ApiToken (no "Encrypted" suffix) is the legacy pre-encryption
    // field -- only ever read, for one-time migration of an existing
    // installation's config.json, never written again once Save() runs.
    private sealed record StoredIdentity(
        string? DeviceGuid,
        string? ApiTokenEncrypted,
        string? ApiToken,
        string? EndpointId,
        string? InstalledVersion);

    public AgentIdentity? Load()
    {
        lock (_lock)
        {
            return LoadCore();
        }
    }

    private AgentIdentity? LoadCore()
    {
        if (!File.Exists(ConfigPath))
        {
            return null;
        }

        StoredIdentity? stored;
        try
        {
            var json = File.ReadAllText(ConfigPath);
            stored = JsonSerializer.Deserialize<StoredIdentity>(json);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException)
        {
            // Corrupt/partial config file -- treat as "not registered
            // yet" rather than crashing the service, same behavior as
            // before this feature existed; now logged instead of a
            // silent catch-and-return-null.
            _logger?.LogError(ex, "Failed to read {Path}; treating device as not registered.", ConfigPath);
            return null;
        }

        if (stored is null || string.IsNullOrEmpty(stored.DeviceGuid))
        {
            return null;
        }

        string apiToken;
        var needsMigration = false;

        if (!string.IsNullOrEmpty(stored.ApiTokenEncrypted))
        {
            try
            {
                apiToken = _encryption.UnprotectString(stored.ApiTokenEncrypted);
            }
            catch (SecureStorageException ex)
            {
                // Never treat undecryptable ciphertext as a usable
                // token -- the agent behaves exactly as it already did
                // for any other unreadable config.json: re-register from
                // scratch rather than send a garbled Authorization
                // header to the manager.
                _logger?.LogError(ex, "Failed to decrypt the API token in {Path}; treating device as not registered.", ConfigPath);
                return null;
            }
        }
        else if (!string.IsNullOrEmpty(stored.ApiToken))
        {
            // Legacy plaintext installation -- accept the token once,
            // then immediately re-save in the encrypted format below so
            // the plaintext value never gets written back to disk again.
            apiToken = stored.ApiToken;
            needsMigration = true;
        }
        else
        {
            return null;
        }

        var identity = new AgentIdentity(stored.DeviceGuid, apiToken, stored.EndpointId, stored.InstalledVersion);

        if (needsMigration)
        {
            try
            {
                SaveCore(identity);
                _logger?.LogInformation("Migrated {Path} from a plaintext API token to encrypted storage.", ConfigPath);
            }
            catch (Exception ex) when (ex is SecureStorageException or IOException or UnauthorizedAccessException)
            {
                // Migration failing doesn't lose the identity already in
                // hand for this call -- config.json just stays in its
                // (still usable) legacy plaintext form for now, and
                // migration is retried on the next Load().
                _logger?.LogError(ex, "Failed to migrate {Path} to encrypted storage; will retry later.", ConfigPath);
            }
        }

        return identity;
    }

    public void Save(AgentIdentity identity)
    {
        lock (_lock)
        {
            SaveCore(identity);
        }
    }

    private void SaveCore(AgentIdentity identity)
    {
        // Encrypting the token happens before anything touches disk --
        // if DPAPI fails, this throws and config.json (old or absent) is
        // left completely untouched. No plaintext fallback.
        var apiTokenEncrypted = _encryption.ProtectString(identity.ApiToken);

        var stored = new StoredIdentity(
            identity.DeviceGuid,
            apiTokenEncrypted,
            ApiToken: null,
            identity.EndpointId,
            identity.InstalledVersion);

        var json = JsonSerializer.Serialize(stored, SerializerOptions);

        // Atomic, flushed write: a crash or power loss mid-write must
        // never leave config.json half-written or empty, which would
        // otherwise look like "corrupt file" on the next boot and force
        // an unnecessary re-registration.
        AtomicFile.WriteAllBytes(ConfigPath, Encoding.UTF8.GetBytes(json));
    }
}
