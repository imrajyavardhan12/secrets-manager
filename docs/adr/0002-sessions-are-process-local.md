# ADR 0002: Sessions are process-local

## Status

Accepted. Independent security review is required before release.

## Context and threat model

The original cross-process Session encrypted the Master Key with a random key and wrote both the ciphertext and that key to `~/.secrets/session`. File permissions reduced accidental exposure but did not provide cryptographic protection from an attacker able to read the user's files. Such an attacker could recover the Master Key without knowing the Master Password.

The protected asset is the Master Key. This decision addresses attackers who obtain filesystem contents without contemporaneous process-memory access. Attackers controlling the user's account or reading process memory remain outside the protection boundary.

## Decision

Master Key material is process-local:

- Every new CLI invocation that needs Vault contents prompts for the Master Password.
- No cross-process Session capability or Master Key wrapping key is persisted.
- `lock` and `unlock` commands are removed because a standalone CLI process cannot safely change another process's memory-only state.
- In-process auto-lock remains a defense-in-depth lifetime bound for long-running operations.
- Startup removes the legacy `.secrets/session` file before opening a Vault and fails closed if cleanup is unsuccessful.
- Cleanup unlinks the legacy path directly. It does not overwrite first, because overwriting can follow a malicious symlink and reliable secure erasure is unavailable on modern filesystems.

## Consequences

Users authenticate once per CLI invocation. This is less convenient than a reusable disk Session but preserves the stated at-rest boundary without adding an OS-specific keychain dependency or a privileged background agent. A future cross-process design requires a separate threat model and must use an OS-protected credential store or a memory-only authenticated agent.

## Validation

Unit tests assert that initialization writes no Session file, a separate VaultManager starts locked, and legacy Session files are removed. CLI integration tests authenticate each invocation through the password prompt. Independent review remains a release gate.
