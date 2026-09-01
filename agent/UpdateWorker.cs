using System.Security.Cryptography;
using EndpointDlp.Agent.Models;
using EndpointDlp.Agent.Options;
using EndpointDlp.Agent.Services;
using Microsoft.Extensions.Options;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;

namespace EndpointDlp.Agent;

// Polls GET /api/agents/update-check on its own interval (default daily,
// Agent:UpdateCheckIntervalSeconds -- separate from every other poll loop,
// same "one loop's slowness never delays another" principle used
// throughout this agent, see PolicyWorker/RemoteCommandWorker/
// FileActivityWatcher). Full design writeup in README section 11; short
// version here:
//
// HYBRID install, not a fully real self-updater (v1 decision). The
// download, SHA-256 hash check, and Ed25519 signature verification below
// are 100% real -- an update that fails either check is refused outright,
// exactly like a real installer would refuse it. What's simulated is the
// actual binary swap: a real self-updater would hand the verified bytes
// off to a separate updater/relauncher process (this running process
// can't safely replace its own executable), which would replace the
// binary, restart the service, and roll back if the new version fails a
// post-start health check. This worker doesn't do that -- it logs what it
// would do and advances a locally-persisted "installed version" record
// instead. Every status this worker reports to the manager
// (downloading/verifying/installed/failed) is genuinely accurate
// for what DID happen at that stage; only the install step itself
// is simulated, not the verification or the reporting. The
// `rolled_back` status is reserved by the API but is not currently
// reported by this worker -- there is no real binary swap or post-
// install health check to roll back from (see README Known
// limitations).
public class UpdateWorker : BackgroundService
{
    // This agent's actual compiled version (kept in sync with the
    // csproj's <Version> by hand -- no CI version-bumping in this project
    // yet). Used only as the starting point: AgentIdentity.InstalledVersion
    // is null until the first simulated update completes, and the current
    // version reported to the server falls back to this constant until
    // then. From that point on, InstalledVersion is the source of truth --
    // it advances with each simulated install without this constant or
    // the real binary ever changing, which is expected, not a bug (see
    // class header).
    public const string BuildVersion = "1.0.0";

    // Standard SPKI DER encoding of an Ed25519 public key has no variable
    // parameters (unlike RSA), so it is always exactly this 12-byte
    // prefix -- SEQUENCE { SEQUENCE { OID 1.3.101.112 }, BIT STRING {
    // 0x00 pad, 32 raw key bytes } } -- followed by the 32 raw key bytes,
    // 44 bytes total. Verified by hand against the ASN.1 structure rather
    // than trusted to a PEM/SPKI-parsing library's Ed25519 support, since
    // this is the one piece of this whole feature that must not be
    // subtly wrong -- extracting the raw key bytes ourselves and handing
    // them straight to BouncyCastle's lowest-level, parsing-free
    // Ed25519PublicKeyParameters(byte[], int) constructor means there is
    // no ASN.1 parsing behavior left to get wrong.
    private static readonly byte[] Ed25519SpkiPrefix =
    {
        0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
    };

    private readonly ILogger<UpdateWorker> _logger;
    private readonly ManagerApiClient _api;
    private readonly ConfigStore _configStore;
    private readonly IOptionsMonitor<AgentOptions> _options;

    public UpdateWorker(
        ILogger<UpdateWorker> logger,
        ManagerApiClient api,
        ConfigStore configStore,
        IOptionsMonitor<AgentOptions> options)
    {
        _logger = logger;
        _api = api;
        _configStore = configStore;
        _options = options;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        while (!stoppingToken.IsCancellationRequested)
        {
            // 300s floor: this interval defaults to a full day, so there's
            // no legitimate reason for it to be lower than a few minutes --
            // the clamp is a backstop against a misconfigured value turning
            // this into a de-facto continuous poll against the update-check
            // endpoint.
            var pollInterval = TimeSpan.FromSeconds(Math.Max(300, _options.CurrentValue.UpdateCheckIntervalSeconds));

            var identity = _configStore.Load();
            if (identity is null)
            {
                _logger.LogDebug("Not registered with the manager yet -- skipping this update-check cycle.");
            }
            else
            {
                try
                {
                    await CheckAndInstallAsync(identity, stoppingToken);
                }
                catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
                {
                    break;
                }
                catch (Exception ex)
                {
                    _logger.LogWarning(ex, "Update-check cycle failed; will retry next cycle.");
                }
            }

            try
            {
                await Task.Delay(pollInterval, stoppingToken);
            }
            catch (OperationCanceledException)
            {
                break;
            }
        }
    }

    private async Task CheckAndInstallAsync(AgentIdentity identity, CancellationToken ct)
    {
        var currentVersion = identity.InstalledVersion ?? BuildVersion;

        var check = await _api.CheckForUpdateAsync(identity.ApiToken, currentVersion, ct);
        if (!check.UpdateAvailable || check.BuildId is null || check.Version is null
            || check.Sha256Hash is null || check.Signature is null || check.DownloadUrl is null)
        {
            _logger.LogDebug("[UPDATE] No update available (current version {Version}).", currentVersion);
            return;
        }

        _logger.LogInformation("[UPDATE] Update available: {Version} (current: {Current}).", check.Version, currentVersion);

        await TryReportStatusAsync(identity.ApiToken, check.BuildId, "downloading", null, ct);

        byte[] downloaded;
        try
        {
            downloaded = await _api.DownloadBuildAsync(check.DownloadUrl, ct);
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "[UPDATE] Download failed for build {BuildId}.", check.BuildId);
            await TryReportStatusAsync(identity.ApiToken, check.BuildId, "failed", $"Download failed: {ex.Message}", ct);
            return;
        }

        await TryReportStatusAsync(identity.ApiToken, check.BuildId, "verifying", null, ct);

        if (!VerifyBuild(downloaded, check.Sha256Hash, check.Signature))
        {
            _logger.LogWarning("[UPDATE] Verification FAILED for build {BuildId} -- refusing to install.", check.BuildId);
            await TryReportStatusAsync(identity.ApiToken, check.BuildId, "failed", "Signature or hash verification failed -- update refused.", ct);
            return;
        }

        _logger.LogInformation("[UPDATE] Build {BuildId} verified OK (hash + Ed25519 signature both check out).", check.BuildId);

        // --- SIMULATED install from here down (see class header) ---
        // A real self-updater hands `downloaded` to a separate
        // updater/relauncher process at this point, which this worker
        // deliberately does not do -- see README section 11's "Planned:
        // agent-side install" for the standalone proof-of-concept that
        // demonstrates the real binary-swap mechanics instead.
        _logger.LogInformation(
            "[UPDATE] Simulating install of build {BuildId} (v{Version}) -- {Bytes} verified bytes, " +
            "would now hand off to updater process.",
            check.BuildId, check.Version, downloaded.Length);

        _configStore.Save(identity with { InstalledVersion = check.Version });

        await TryReportStatusAsync(identity.ApiToken, check.BuildId, "installed", null, ct);
        _logger.LogInformation("[UPDATE] Simulated install of {Version} complete.", check.Version);
    }

    // Real verification, not simulated (see class header). Both the hash
    // and the signature must pass; either failing means refuse, full
    // stop -- this method has exactly one job and no "verify unless
    // something's inconvenient" escape hatches.
    private bool VerifyBuild(byte[] downloaded, string expectedSha256Hex, string signatureBase64)
    {
        var publicKeyPem = _options.CurrentValue.UpdatePublicKeyPem;
        if (string.IsNullOrWhiteSpace(publicKeyPem))
        {
            _logger.LogError("[UPDATE] Agent:UpdatePublicKeyPem is not configured -- cannot verify any update. Refusing.");
            return false;
        }

        var actualHashHex = Convert.ToHexString(SHA256.HashData(downloaded)).ToLowerInvariant();
        if (!string.Equals(actualHashHex, expectedSha256Hex.Trim().ToLowerInvariant(), StringComparison.Ordinal))
        {
            _logger.LogWarning("[UPDATE] Hash mismatch -- expected {Expected}, got {Actual}. Refusing.", expectedSha256Hex, actualHashHex);
            return false;
        }

        byte[] rawPublicKey;
        try
        {
            rawPublicKey = ExtractRawEd25519PublicKey(publicKeyPem);
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "[UPDATE] Failed to parse Agent:UpdatePublicKeyPem.");
            return false;
        }

        byte[] signatureBytes;
        try
        {
            signatureBytes = Convert.FromBase64String(signatureBase64);
        }
        catch (FormatException ex)
        {
            _logger.LogWarning(ex, "[UPDATE] Signature from server is not valid base64. Refusing.");
            return false;
        }

        // The server signs the hash's raw bytes (Buffer.from(hashHex,
        // 'hex')), not the hex string's characters -- see
        // lib/updateSigning.js's signBuildHash. Verification must operate
        // over the exact same bytes the server signed.
        byte[] hashBytesForVerification;
        try
        {
            hashBytesForVerification = Convert.FromHexString(expectedSha256Hex.Trim());
        }
        catch (FormatException ex)
        {
            _logger.LogWarning(ex, "[UPDATE] sha256_hash from server is not valid hex. Refusing.");
            return false;
        }

        try
        {
            var publicKeyParams = new Ed25519PublicKeyParameters(rawPublicKey, 0);
            var verifier = new Ed25519Signer();
            verifier.Init(forSigning: false, publicKeyParams);
            verifier.BlockUpdate(hashBytesForVerification, 0, hashBytesForVerification.Length);
            return verifier.VerifySignature(signatureBytes);
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "[UPDATE] Ed25519 verification threw -- treating as failed/refused.");
            return false;
        }
    }

    private static byte[] ExtractRawEd25519PublicKey(string pem)
    {
        var base64 = pem
            .Replace("-----BEGIN PUBLIC KEY-----", "")
            .Replace("-----END PUBLIC KEY-----", "")
            .Replace("\r", "")
            .Replace("\n", "")
            .Trim();

        byte[] der;
        try
        {
            der = Convert.FromBase64String(base64);
        }
        catch (FormatException ex)
        {
            throw new InvalidOperationException("Agent:UpdatePublicKeyPem is not valid base64/PEM.", ex);
        }

        if (der.Length != 44 || !der.AsSpan(0, 12).SequenceEqual(Ed25519SpkiPrefix))
        {
            throw new InvalidOperationException(
                "Agent:UpdatePublicKeyPem is not a standard 44-byte Ed25519 SPKI public key -- " +
                "re-generate with scripts/generate-update-signing-key.js and re-paste it exactly, " +
                "including the BEGIN/END lines.");
        }

        return der[12..];
    }

    // Status-reporting failures are logged, never allowed to interrupt the
    // update flow itself -- the manager not hearing about a status change
    // promptly is recoverable (next poll cycle, or a future retry), but
    // letting a reporting failure abort verification or the install
    // decision would not be.
    private async Task TryReportStatusAsync(string apiToken, string buildId, string status, string? errorMessage, CancellationToken ct)
    {
        try
        {
            await _api.ReportUpdateStatusAsync(apiToken, buildId, new UpdateStatusRequest(status, errorMessage), ct);
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "[UPDATE] Failed to report status '{Status}' for build {BuildId} to the manager.", status, buildId);
        }
    }
}