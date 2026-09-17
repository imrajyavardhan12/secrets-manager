# ADR 0003: Backups use validated atomic snapshots

## Status

Accepted. Independent security review is required before release.

## Context and threat model

The original implementation copied a live `vault.db` file directly. In WAL mode this could omit committed data. Backup writes and restores replaced their destinations in place, so interruption or malformed input could truncate the only recoverable Vault. Legacy backup metadata and unencrypted payloads were not authenticated.

The protected assets are Vault confidentiality, recoverability, and the availability of the current Vault. Inputs may be truncated, corrupted, use a wrong password, or be deliberately malformed. The filesystem may interrupt a write before its final rename. An attacker controlling the user's account, process, or backup password remains outside this boundary.

## Decision

### Backup format 2.0

New backups use a binary envelope containing:

- fixed magic bytes and format version;
- bounded metadata and payload lengths;
- PBKDF2 salt, AES-256-GCM IV, and authentication tag;
- plaintext operational metadata authenticated as GCM associated data;
- a SHA-256 envelope digest for early corruption detection; and
- an AES-256-GCM encrypted SQLite snapshot.

A separate backup password of at least 12 characters is mandatory. The unkeyed digest detects accidental corruption before password prompting; AES-GCM provides cryptographic authentication of both metadata and payload. Backup metadata contains no Secret Values.

Legacy 1.x envelopes remain readable, but they receive the same strict bounds, SQLite validation, Master Password verification, and per-Secret decryption checks before installation. Their original format cannot retroactively provide authenticated metadata.

### Atomic creation

SQLite `VACUUM INTO` creates a transactionally consistent snapshot, including committed WAL data. The envelope is written to a unique sibling temporary file, flushed, and atomically renamed over the destination. Failure before rename leaves any previous backup unchanged.

### Atomic restoration

Restore performs every fallible validation against a sibling temporary Vault before replacing the current Vault:

1. Strictly parse lengths and metadata.
2. Verify the envelope digest.
3. Authenticate and decrypt the envelope.
4. Run SQLite `integrity_check` and verify required tables.
5. Validate or migrate the schema on the temporary file.
6. Verify the restored Master Password and decrypt every Secret row.
7. Compare envelope Secret count and schema metadata with the payload.
8. Create an encrypted pre-restore snapshot of the current Vault.
9. Checkpoint the current WAL and remove stale sidecars.
10. Atomically rename the validated temporary Vault into place.

The pre-restore snapshot reuses a strong incoming backup password (or the restored Master Password for legacy envelopes), avoiding a third password. Its Secret Values remain protected by the previous Vault Master Password. Restore failure before the final rename leaves the current Vault intact. If corruption prevents snapshotting the current Vault, an explicit `--discard-current` recovery mode skips that preservation step after user confirmation.

## Consequences and residual risks

Backup and restore require both a backup password and the restored Vault Master Password. This deliberately favors recoverability and authenticated input over convenience.

Atomic rename requires the temporary file and Vault to share a filesystem, so temporary restore files are always created beside `vault.db`. Directory flushing is best-effort where the platform does not support directory `fsync`.

Concurrent restore with another independently running CLI process is not supported. SQLite busy detection prevents known active WAL checkpoints, but the repository does not yet provide a cross-process reader/writer lock covering the final rename. Users must not run Vault-mutating commands concurrently with restore.

## Validation

Automated tests cover WAL-backed snapshots, corruption, wrong backup and Master Passwords, authenticated metadata tampering, legacy 1.x restore, pre-restore recovery, simulated interruption before backup and restore commits, temporary-file cleanup, and the complete CLI backup/restore workflow.
