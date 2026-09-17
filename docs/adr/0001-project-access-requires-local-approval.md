# ADR 0001: Project access requires a portable request and local approval

## Status

Accepted. Independent security review is still required before release.

## Threat model

An attacker may control repository content, including `.secrets.yaml`, and may copy a repository to another path. They do not control the user's local Vault database or already have access to the user's account. The protected assets are Secret Values belonging to other Projects or Environments.

The trust boundary is between the repository-controlled Project Manifest and approvals stored in the local Vault. A manifest is input to authorization, never an authorization grant.

## Decision

The committed `.secrets.yaml` manifest declares the Secret keys and Environments a Project requests. `secrets project link` records a separate Project Link in the local Vault, scoped to:

- the Project registration identified by its normalized real path;
- one Secret Key; and
- one Environment.

Sync and Run may read only the intersection of manifest requests and local Project Links. Project identity in a copied manifest is not trusted when creating a local registration. Unlink always revokes the local approval even if an attacker removed the corresponding manifest request first.

## Security invariants

- A manifest without a local path registration grants no access.
- A local Project Link without a matching manifest request grants no access.
- Adding a key or Environment to a manifest grants no access.
- Copying a registered manifest to another path does not inherit registration or approvals.
- Sync and Run decrypt only the effective key set, rather than decrypting the Vault and filtering afterward.
- Missing or malformed authorization state fails closed.

These invariants are covered by ProjectManager unit tests and CLI integration tests in `tests/integration/project-isolation.test.ts`.

## Consequences and residual risks

Moving a Project changes its normalized path and requires a new local registration and approvals. This is an availability cost accepted to prevent copied repositories from inheriting access. An attacker who can modify the local Vault or act as the user's OS account is outside this control's threat model.
