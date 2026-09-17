# Domain Context

This document defines the project vocabulary. Code, documentation, and issues should use these terms consistently.

## Vault

The encrypted local store containing secrets, metadata, project registrations, and audit records. A Vault is either uninitialized, locked, unlocked, or locked out.

## Master Password

The user-provided password used by the Key Derivation Function to derive the Master Key. It is never stored directly.

## Master Key

The derived encryption key used to encrypt Secret Values. Persisting or exposing this key changes the Vault's security guarantees and must be treated as a security-sensitive design decision.

## Session

The in-process lifetime during which a CLI operation holds the Master Key. Sessions are memory-only: separate CLI invocations authenticate independently, and no cross-process Master Key capability is persisted.

## Secret

A named value stored in the Vault. A Secret is uniquely identified by its Key and Environment.

## Environment

One of `dev`, `staging`, `prod`, or `all`. An environment-specific Secret overrides the `all` value for the same Key.

## Project

A local source directory registered with the Vault. A Project must receive only Secrets explicitly linked to it.

## Project Manifest

The portable `.secrets.yaml` file declaring which Secret keys and Environments a Project requests. Repository content is not trusted, so the manifest never grants access by itself.

## Project Link

A local Vault approval authorizing a registered Project path to access one Secret key in one Environment. Sync and Run require both a Project Manifest request and a matching Project Link.

## Sync

Materializing a Project's linked Secrets into a local output file. Sync writes plaintext and therefore requires explicit destination handling and safe serialization.

## Run

Launching a child process with a Project's linked Secrets injected into its environment without writing them to a file.

## Export

A password-encrypted, portable subset of Secrets intended for transfer between Vaults.

## Backup

A password-encrypted, versioned, transactionally consistent snapshot of the complete Vault. Backup creation commits by atomic rename. Restore validates the envelope, SQLite structure, schema, Master Password, and every Secret before atomically replacing the current Vault.
