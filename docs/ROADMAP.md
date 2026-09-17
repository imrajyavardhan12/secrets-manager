# Roadmap

The roadmap is ordered by user risk rather than feature visibility. New features do not take priority over P0 correctness and security work.

## P0 — Trustworthy core

- [x] Isolate test Vaults and Sessions from real user state
- [x] Make forced initialization create a genuinely fresh Vault
- [x] Make Master Password rotation atomic
- [x] Add cross-platform CI, distribution verification, and package smoke checks
- [x] Enforce Project Links for Sync and Run
- [x] Replace disk-recoverable Session key storage with process-local authentication
- [x] Make Backup and Restore atomic and integrity-checked
- [ ] Define and test a versioned encrypted-data format and migration policy
- [ ] Bind ciphertext to Secret identity and Environment using authenticated associated data

## P1 — Correct CLI contracts

- [ ] Implement safe dotenv, JSON, and YAML serializers
- [ ] Honor `sync --output`
- [ ] Implement or remove `list --show-values`
- [ ] Implement tag addition and removal
- [ ] Give `import --merge` distinct, documented behavior
- [ ] Validate all imported data before writing
- [ ] Replace placeholder health checks with real SQLite integrity and schema checks
- [ ] Record complete and semantically accurate audit events
- [ ] Validate numeric and date options at the CLI seam

## P2 — Open-source readiness

- [ ] Add integration tests for every command
- [ ] Add end-to-end tests for first-run, multi-project, backup, and recovery workflows
- [ ] Add migration fixtures for every released Vault format
- [ ] Add contribution guidelines, issue templates, pull-request template, and release process
- [ ] Publish architecture decisions for security-sensitive choices
- [ ] Add changelog automation and signed, reproducible releases
- [ ] Establish performance budgets and compatibility testing across supported platforms

## Release gates

A release must not be published unless:

1. Type-check, unit tests, integration tests, and package smoke tests pass.
2. `dist/index.js` exactly matches a clean build.
3. Existing Vault migration fixtures open without data loss.
4. Security-sensitive changes have a second review.
5. User-visible behavior and security claims match the implementation.
