# Security Policy

## Project status

`secrets-cli` is undergoing a security-hardening cycle. Until the items marked P0 in `docs/ROADMAP.md` are complete, do not treat the current 1.x release as a replacement for a professionally audited secrets manager.

## Supported versions

Security fixes are provided for the latest release only.

| Version | Supported |
| --- | --- |
| Latest | Yes |
| Older releases | No |

## Reporting a vulnerability

Please do not open a public issue for an undisclosed vulnerability.

Report security issues through GitHub's private vulnerability reporting for this repository. Include:

- Affected version and platform
- Reproduction steps or proof of concept
- Expected and observed behavior
- Potential impact
- Any suggested mitigation

We will acknowledge a complete report within seven days and coordinate disclosure after a fix is available.

## Current threat model

The Vault is intended to protect secrets in a copied or accidentally exposed database, and to reduce accidental plaintext storage in source repositories.

The current 1.x implementation does **not** claim to protect against:

- An attacker with control of the user's account or process
- Malware able to read the user's files or process memory
- Secrets exposed by a child process launched through `secrets run`
- Plaintext files intentionally created by `secrets sync`

### Session design

Sessions are process-local. Every CLI invocation that needs Vault contents prompts for the Master Password, and the Master Key is retained only in that process's memory. The CLI does not persist a cross-process Session capability. On startup it removes the legacy `~/.secrets/session` file used by earlier 1.x builds and fails closed if that file cannot be removed.

This protects against recovery of an active Master Key from a Session file. It does not protect Master Keys or injected Secret Values from an attacker who can read process memory or control the user's account.

### Backup and Restore

New backups are mandatory password-encrypted AES-256-GCM envelopes. Their operational metadata is authenticated as associated data, and a SHA-256 digest detects corruption before password prompting. SQLite snapshots include committed WAL data and are atomically published.

Restore verifies envelope integrity, SQLite integrity and schema, the restored Vault Master Password, and every encrypted Secret before atomically replacing `vault.db`. The previous Vault is retained as an encrypted pre-restore backup. Legacy 1.x backups receive full structural and Secret validation, but their original unauthenticated metadata cannot be retroactively authenticated.

Do not run Vault-mutating commands concurrently with restore. Cross-process locking around the final atomic rename is not currently provided.

## Cryptographic changes

Changes to key derivation, encryption formats, Session handling, password rotation, backup, import, or export require:

1. A documented threat-model update
2. Compatibility and migration tests
3. Corruption and interrupted-write tests
4. Independent review before release
