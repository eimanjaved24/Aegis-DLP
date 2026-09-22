namespace EndpointDlp.Agent.Security;

// Central abstraction for at-rest encryption of sensitive local agent
// state -- the API token in config.json, the cached policy (including
// admin-authored PII-detection regex/keyword rules) in policy.json, and
// every queued event batch. Every local persistence path that handles a
// secret or DLP-sensitive payload goes through this instead of calling
// System.Security.Cryptography.ProtectedData directly, so there is
// exactly one place in the agent that owns key/scope selection -- see
// DpapiEncryptionService, the one implementation, for what scope is used
// and why.
//
// This interface intentionally says nothing about *where* the encrypted
// bytes end up (a whole file, one JSON field, one line of a queue file)
// -- that's ISecureFileStore's job. IEncryptionService only ever turns
// plaintext bytes into opaque ciphertext bytes and back.
//
// Threat model / what this does NOT cover: encryption at rest protects
// data while it sits on disk. Once Unprotect/UnprotectString returns,
// the plaintext lives in normal, unencrypted process memory for as long
// as the caller holds a reference to it -- this interface does not (and
// cannot, via DPAPI) protect against a process-memory dump, a debugger
// attached to the running agent, or a kernel-mode/LSASS-level attacker.
// See README.md section 13 ("Event encryption") for the full threat model.
public interface IEncryptionService
{
    // Encrypts arbitrary bytes. Never falls back to returning `plaintext`
    // unchanged on failure -- throws SecureStorageException instead. An
    // empty input returns an empty array (see DpapiEncryptionService for
    // why this is special-cased rather than handed to DPAPI as-is).
    byte[] Protect(byte[] plaintext);

    // Decrypts bytes previously returned by Protect. Throws
    // SecureStorageException for anything that isn't valid ciphertext
    // from this same DPAPI scope/machine (corrupted, tampered, or
    // produced under a different scope/account) -- never silently
    // returns the input unchanged or a best-effort partial result.
    byte[] Unprotect(byte[] ciphertext);

    // Convenience wrappers over Protect/Unprotect for the common case of
    // a single secret string (e.g. an API token) -- UTF-8 encodes, then
    // base64-encodes the result so it's safe to embed directly as a JSON
    // string value. An empty input returns an empty string.
    string ProtectString(string plaintext);

    string UnprotectString(string ciphertext);
}
