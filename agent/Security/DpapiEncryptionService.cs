using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Text;

namespace EndpointDlp.Agent.Security;

// Windows DPAPI (System.Security.Cryptography.ProtectedData), the only
// encryption primitive used anywhere in this agent for local-storage
// protection -- no custom cipher, no agent-managed key file. See
// IEncryptionService's header for the general contract; this class is
// only where the actual ProtectedData calls and the scope decision live.
//
// --- Key management: how keys are protected -------------------------
// There is no Aegis-DLP-managed key file anywhere (no encryption.key,
// no master.key, nothing under ProgramData). DPAPI derives its key from
// Windows' own per-account/per-machine secrets and never exposes it to
// application code; this agent never sees, generates, or stores a raw
// AES key at all. That's the entire point of using DPAPI here rather
// than "AES with a key we manage": there is no key-storage problem to
// solve badly.
//
// --- DPAPI scope: CurrentUser, not LocalMachine -----------------------
// This is the one explicit, documented choice the encryption spec for
// this feature calls out by name, so the reasoning is spelled out in
// full rather than just asserted:
//
// This agent always runs as a single, fixed Windows security principal
// -- LocalSystem. It's a Windows Service created via `New-Service`
// with no -Credential (see install.ps1), and ConfigStore's own header
// already documents this ("ProgramData is writable by the LocalSystem
// account the service normally runs as"). There is no scenario in this
// codebase where the agent runs as different Windows accounts across
// installs, upgrades, or restarts -- which is exactly the condition the
// encryption spec names as the trigger for preferring CurrentUser scope
// over LocalMachine.
//
// The concrete reason CurrentUser is *more* protective here, not just
// equally valid: DataProtectionScope.LocalMachine derives its key from
// machine-wide secrets that are NOT tied to any specific Windows
// account -- by design, ANY locally authenticated process on this
// machine, admin or not, can call ProtectedData.Unprotect(...,
// DataProtectionScope.LocalMachine) and successfully decrypt data
// another account protected under that scope. LocalMachine scope only
// protects against moving the ciphertext to a *different* machine; it
// provides no protection at all against a different account on the
// *same* machine.
//
// That distinction matters concretely for this repo: install.ps1's own
// self-protection ACL section grants "Everyone" read+execute on the
// whole %ProgramData%\EndpointDLP directory ("logs stay inspectable...
// everyone else gets read+execute only" -- see that file's comments),
// specifically so a non-admin local user CAN already read config.json's
// bytes off disk today. If this class used LocalMachine scope, that
// same non-admin user could also decrypt the API token straight out of
// that file with no further privilege needed -- defeating the entire
// point of encrypting it. DataProtectionScope.CurrentUser, applied
// while running as LocalSystem, resolves to LocalSystem's own dedicated
// DPAPI key store (%SystemRoot%\System32\Microsoft\Protect\S-1-5-18\),
// which is itself restricted to SYSTEM/Administrators by the OS. A
// standard non-admin user who can read the raw ciphertext bytes still
// cannot decrypt them, because they cannot reach LocalSystem's DPAPI
// key material without already having a way to run code as SYSTEM or
// Administrator.
//
// That ceiling -- decryptable by SYSTEM/local admin, not by a
// non-admin local user -- is not a new limitation introduced here; it's
// the exact same ceiling install.ps1's ACL section already states in
// its own words: "this raises the bar against a non-admin user or a
// compromised low-privilege process, not against someone who already
// has full local admin rights on the machine." Choosing CurrentUser
// scope makes the encryption layer consistent with the protection level
// the rest of this agent's self-protection design already promises,
// instead of silently weakening it back down to "readable by anyone
// with file access" the way LocalMachine scope would.
//
// --- What happens if the machine/user context changes ----------------
// SYSTEM's CurrentUser-scope DPAPI key is derived from secrets specific
// to that Windows installation. It does NOT travel with the file: a
// config.json/policy.json/queue file copied to a different machine (or
// restored after an OS reinstall/disk re-image) cannot be decrypted
// there even by SYSTEM/an admin on the new machine -- ProtectedData
// throws CryptographicException, surfaced here as SecureStorageException,
// same as any other corrupted ciphertext. This is intentional and
// matches DPAPI's designed behavior: it prevents offline extraction (a
// stolen ProgramData folder is useless without the original machine),
// at the cost that a legitimate machine migration needs a fresh
// registration (a new API token issued to the new machine), not a
// config.json copy -- consistent with how DeviceGuid/ApiToken already
// work today (see ConfigStore/register_agent).
[SupportedOSPlatform("windows")]
public class DpapiEncryptionService : IEncryptionService
{
    private const DataProtectionScope Scope = DataProtectionScope.CurrentUser;

    public byte[] Protect(byte[] plaintext)
    {
        ArgumentNullException.ThrowIfNull(plaintext);
        if (plaintext.Length == 0)
        {
            // ProtectedData's behavior on a zero-length input isn't part
            // of its documented contract; special-cased so callers (e.g.
            // an empty queue line, which should never happen but costs
            // nothing to handle) get a deterministic, testable result
            // instead of depending on undocumented CAPI edge-case
            // behavior.
            return Array.Empty<byte>();
        }

        try
        {
            return ProtectedData.Protect(plaintext, optionalEntropy: null, Scope);
        }
        catch (CryptographicException ex)
        {
            // No plaintext fallback, ever -- matches every other
            // "never silently accept a state we know is unsafe" check
            // already in this agent (see Program.cs's HTTPS gate,
            // Worker.cs's tamper-detection). Each caller decides what
            // "fail safely" means for its own data; none of them may
            // catch this and write plaintext instead.
            throw new SecureStorageException("Failed to encrypt protected local storage.", ex);
        }
    }

    public byte[] Unprotect(byte[] ciphertext)
    {
        ArgumentNullException.ThrowIfNull(ciphertext);
        if (ciphertext.Length == 0)
        {
            return Array.Empty<byte>();
        }

        try
        {
            return ProtectedData.Unprotect(ciphertext, optionalEntropy: null, Scope);
        }
        catch (CryptographicException ex)
        {
            // Deliberately never include any part of `ciphertext` (or
            // the exception's own message, which can echo back input) in
            // a log -- callers must log only the generic message below,
            // never ex.ToString() at a level that reaches production
            // logs with payload detail.
            throw new SecureStorageException("Failed to decrypt protected local storage.", ex);
        }
    }

    public string ProtectString(string plaintext)
    {
        ArgumentNullException.ThrowIfNull(plaintext);
        if (plaintext.Length == 0)
        {
            return string.Empty;
        }

        return Convert.ToBase64String(Protect(Encoding.UTF8.GetBytes(plaintext)));
    }

    public string UnprotectString(string ciphertext)
    {
        ArgumentNullException.ThrowIfNull(ciphertext);
        if (ciphertext.Length == 0)
        {
            return string.Empty;
        }

        byte[] bytes;
        try
        {
            bytes = Convert.FromBase64String(ciphertext);
        }
        catch (FormatException ex)
        {
            // Not valid base64 at all -- same class of problem as a
            // failed Unprotect (untrusted/corrupt input), reported the
            // same way rather than leaking a raw FormatException.
            throw new SecureStorageException("Failed to decrypt protected local storage.", ex);
        }

        return Encoding.UTF8.GetString(Unprotect(bytes));
    }
}
