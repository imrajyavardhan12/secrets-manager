# Contributing

Thanks for helping improve `secrets-cli`.

## Development setup

Requirements:

- Bun 1.2.22 or newer compatible release
- Git

```bash
bun install --frozen-lockfile
bun run ci
```

## Pull requests

1. Keep each pull request focused on one behavior or architectural decision.
2. Add tests through the same public interface used by callers.
3. Include failure, corruption, and interrupted-operation coverage for persistence changes.
4. Update `CONTEXT.md` when introducing domain terminology.
5. Update `SECURITY.md` and add an ADR for security-sensitive design changes.
6. Run `bun run ci` before requesting review.

## Security-sensitive code

Changes involving cryptography, Master Keys, Sessions, password rotation, import/export, Backup/Restore, file permissions, or Project Links require explicit security review. Do not silently change encrypted formats or key derivation parameters.

## Generated distribution

`dist/index.js` is committed because it is the published CLI entry point. After changing source code:

```bash
bun run build
git add dist/index.js
```

CI fails if the committed distribution does not match a clean build.

## Commit quality

Prefer commits that explain why behavior changed. Avoid mixing formatting, generated files, refactors, and behavior changes unless they are inseparable.
