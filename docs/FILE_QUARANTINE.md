# File Quarantine

`agent/Services/Enforcement/FileQuarantineService.cs` — reversible quarantine
of a single local file, executed by the agent service (LocalSystem).

## Storage

```
%ProgramData%\EndpointDLP\quarantine\
  items\<id>.bin     the file's bytes (not renamed with its original name)
  meta\<id>.json     QuarantineRecord: original path, size, SHA-256,
                     timestamps, attributes, state, times (written atomically)
```

The root gets a protected DACL: SYSTEM and Administrators only.
Metadata is kept separate from content; neither is uploaded. The manager
receives only the result (quarantine id, SHA-256, size, state).

## Refused targets (`rejected`)

`invalid_path`, `path_not_absolute`, `path_not_local` (UNC / `\\?\UNC`),
alternate data streams, `path_traversal` (`..` segments), `protected_location`
(Windows, Program Files, ProgramData\EndpointDLP, ProgramData\Microsoft, the
agent directory, Recovery, System Volume Information, $Recycle.Bin, the
quarantine root), a reparse point on the file or any ancestor, the System
attribute, files above 512 MB.

## Quarantine procedure

1. Open the file once: `CreateFileW(GENERIC_READ | DELETE, share none,
   FILE_FLAG_OPEN_REPARSE_POINT)` — locked files fail with `file_locked`.
2. `GetFinalPathNameByHandle` must equal the requested path (`path_changed`
   otherwise — defeats link swaps between check and open).
3. Copy through the same handle into a new blob (`CreateNew`, never
   overwrite) while hashing SHA-256; re-hash the blob (`copy_unverified`).
4. Mark the original delete-on-close on the same handle; close it; confirm
   the original is gone (`original_still_present`).
5. Any failure rolls back: the blob is deleted, the original stays.

Dry run (`dry_run=true`) performs every check and stops before copying.

## Restore

Only from state `quarantined`. The destination must not exist
(`destination_exists`, no overwrite) and its ancestors must not be reparse
points. Written with `CreateNew`, hash verified, timestamps and
ReadOnly/Hidden/Archive restored, blob deleted, state `restored`.

## Recovery

On start, `RecoverInterrupted` resolves records left in `copying` / `copied` /
`restoring` (agent stopped mid-operation):

- quarantine interrupted while the original still exists → partial copy
  removed, `rolled_back`;
- original gone and the copy's hash matches → `quarantined`;
- restore interrupted: if the restored file matches the hash → `restored`;
  otherwise, with a good copy → back to `quarantined`;
- neither the original nor a verified copy exists → `lost` (recorded, never
  silently dropped).

## Tests

Unit tests use real Windows APIs on files in a temp directory (never user
files): happy path + restore, locked file, permission denied, reparse point,
traversal, UNC, protected locations, existing destination, dry run, recovery.
