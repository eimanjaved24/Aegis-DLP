using System.Text.Json;
using EndpointDlp.Agent.Models;
using EndpointDlp.Agent.Security;
using Microsoft.Extensions.Logging;

namespace EndpointDlp.Agent.Services;

// Reads/writes %ProgramData%\EndpointDLP\policy.json -- the last policy
// set this endpoint successfully fetched and applied. Kept separate from
// ConfigStore's config.json (identity/token) since the two are updated on
// different triggers and by different loops (Worker vs PolicyWorker).
// Existing on disk across restarts is what lets the agent keep enforcing
// (logging) the last known policy immediately, without waiting on a fresh
// fetch, if the manager is unreachable at startup.
//
// Encrypted at rest via ISecureFileStore -- the whole file, unlike
// ConfigStore's single-field approach: a pii_discovery policy's
// discovery_config can carry admin-authored custom_regex_rules /
// custom_keyword_rules (see Models/PolicyModels.cs) -- e.g. a keyword
// list built around a specific client name, or a regex tuned to an
// internal ID format. That's DLP detection logic, not just operational
// config -- anyone who can read this file (install.ps1's ACL section
// grants "Everyone" read+execute on the whole directory) learns exactly
// what this endpoint is and isn't watching for, which is itself useful
// reconnaissance for evading detection. Unlike config.json there's no
// single non-secret field worth carving out for plaintext debugging: the
// file is either the endpoint's current live detection/enforcement
// configuration, or nothing.
public class PolicyStore
{
    private readonly string _configDir;
    private readonly ISecureFileStore _store;
    private readonly ILogger<PolicyStore>? _logger;

    // configDir/secureFileStore/logger overrides exist only for unit
    // tests (see EndpointDlp.Agent.Tests) -- defaults below are
    // unchanged production behavior; DI supplies the real
    // ISecureFileStore (see Program.cs) and a real logger automatically.
    public PolicyStore(string? configDir = null, ISecureFileStore? secureFileStore = null, ILogger<PolicyStore>? logger = null)
    {
        _configDir = configDir ?? Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
            "EndpointDLP");
        _store = secureFileStore ?? new DpapiSecureFileStore(new DpapiEncryptionService());
        _logger = logger;
    }

    private string PolicyPath => Path.Combine(_configDir, "policy.json");

    public PolicyResponse? Load()
    {
        try
        {
            // Lazy, one-shot-per-call migration: a no-op (a single cheap
            // header read) once the file is already encrypted, so this
            // is safe to call unconditionally on every Load() rather
            // than tracking a "have I migrated yet" flag.
            if (_store.MigratePlaintextFile(PolicyPath))
            {
                _logger?.LogInformation("Migrated {Path} from plaintext to encrypted storage.", PolicyPath);
            }

            var decrypted = _store.ReadDecrypted(PolicyPath);
            if (decrypted is null)
            {
                return null;
            }

            return JsonSerializer.Deserialize<PolicyResponse>(decrypted);
        }
        catch (Exception ex) when (ex is SecureStorageException or JsonException or IOException or UnauthorizedAccessException)
        {
            // Corrupt/undecryptable cache file -- treat as "no policy
            // cached yet" (safe baseline) rather than crashing the
            // service, same behavior as before this feature existed;
            // now logged instead of a silent catch-and-return-null.
            _logger?.LogError(ex, "Failed to load {Path}; proceeding with no cached policy.", PolicyPath);
            return null;
        }
    }

    public void Save(PolicyResponse policy)
    {
        var bytes = JsonSerializer.SerializeToUtf8Bytes(policy);
        // No plaintext fallback: WriteEncrypted throws (and leaves
        // policy.json untouched) rather than persisting anything if
        // encryption fails.
        _store.WriteEncrypted(PolicyPath, bytes);
    }
}
