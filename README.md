<div align="center">

# secrets-cli

### Stop storing secrets in plain text. Start encrypting them.

[![npm version](https://img.shields.io/npm/v/secrets-cli.svg?style=flat-square&color=blue)](https://www.npmjs.com/package/secrets-cli)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg?style=flat-square)](https://opensource.org/licenses/MIT)
[![PRs Welcome](https://img.shields.io/badge/PRs-welcome-brightgreen.svg?style=flat-square)](http://makeapullrequest.com)

A **local-first, encrypted secrets manager** for developers.  
Store API keys, passwords, and sensitive data securely on your machine — not in plain text `.env` files.

[Installation](#-installation) •
[Quick Start](#-quick-start) •
[Commands](#-commands) •
[Security](#-security)

</div>

---

## The Problem

```bash
# Your .env file right now:
DATABASE_URL=postgres://admin:supersecret123@prod.db.com:5432/myapp
STRIPE_SECRET_KEY=sk_live_abc123xyz
AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY
```

**Plain text. Unencrypted. One `git add .` away from disaster.**

## The Solution

```bash
$ secrets add STRIPE_SECRET_KEY
Enter value for STRIPE_SECRET_KEY: ••••••••••••••••
✓ Secret added: STRIPE_SECRET_KEY (all)

$ secrets list
┌─────────────────────┬─────────────┬─────────────────────┐
│ Key                 │ Environment │ Updated             │
├─────────────────────┼─────────────┼─────────────────────┤
│ STRIPE_SECRET_KEY   │ all         │ 2 seconds ago       │
│ DATABASE_URL        │ prod        │ 5 minutes ago       │
│ AWS_SECRET_KEY      │ all         │ 1 hour ago          │
└─────────────────────┴─────────────┴─────────────────────┘
```

**Encrypted with authenticated AES-256-GCM and protected by your master password.**

> [!WARNING]
> The current 1.x release is undergoing security hardening. Versioned Secret ciphertext migration and identity binding remain incomplete. Review [SECURITY.md](SECURITY.md) before using this tool for production credentials.

---

## Why secrets-cli?

| Feature | `.env` files | secrets-cli |
|---------|:------------:|:-----------:|
| Encrypted at rest | ❌ | ✅ |
| Environment separation | ❌ | ✅ |
| Audit trail | ❌ | ✅ |
| Memory-only Master Key | ❌ | ✅ |
| CLI attempt limiting | ❌ | ✅ |
| Team sharing (encrypted) | ❌ | ✅ |
| Works offline | ✅ | ✅ |
| No cloud dependency | ✅ | ✅ |

---

## ✨ Features

- **Authenticated encryption** — AES-256-GCM with PBKDF2 key derivation (100K iterations)
- **Environment separation** — Manage `dev`, `staging`, and `prod` secrets separately
- **Memory-only keys** — Every CLI invocation authenticates; Master Key material is never persisted as a Session
- **CLI attempt limiting** — Temporarily locks the CLI after 3 failed attempts
- **Audit logging** — Track every secret access
- **Team sharing** — Export encrypted bundles for your team
- **Git-friendly** — Never accidentally commit secrets again
- **Blazing fast** — Built with Bun for instant startup

---

## 📦 Installation

**Requires [Bun](https://bun.sh) v1.0+**

```bash
# Install Bun (if not installed)
curl -fsSL https://bun.sh/install | bash

# Install secrets-cli
bun install -g secrets-cli
```

Verify installation:

```bash
secrets --version
```

---

## 🚀 Quick Start

### 1. Initialize your vault

```bash
secrets init
```

You'll create a master password. **Don't forget it** — there's no recovery option.

### 2. Add your secrets

```bash
# Interactive (hidden input)
secrets add DATABASE_URL

# Or inline
secrets add API_KEY "sk_live_xxx" --env prod
```

### 3. Use your secrets

```bash
# Get a single secret
secrets get DATABASE_URL

# Authorize secrets for the current project
secrets project init
secrets project link DATABASE_URL
secrets project link API_KEY --env prod

# Sync authorized secrets to .env
secrets sync --env prod

# Or inject authorized secrets directly into a command
secrets run --env prod npm start
```

---

## 📖 Commands

### Core Commands

| Command | Description |
|---------|-------------|
| `secrets init` | Initialize a new encrypted vault |
| `secrets add <key> [value]` | Add a secret (prompts for value if not provided) |
| `secrets get <key>` | Retrieve and display a secret |
| `secrets list` | List all secrets in a table |
| `secrets update <key> [value]` | Update an existing secret |
| `secrets delete <key>` | Delete a secret |
| `secrets rotate <key>` | Rotate a secret across all environments |

### Vault Management

| Command | Description |
|---------|-------------|
| `secrets change-password` | Change your master password |
| `secrets health` | Check vault health and stats |
| `secrets audit [key]` | View access logs |

### Project Integration

| Command | Description |
|---------|-------------|
| `secrets project init` | Initialize secrets for current project |
| `secrets project link <key>` | Authorize a secret for the current project |
| `secrets project unlink <key>` | Remove a project authorization |
| `secrets project secrets` | List requested secrets and local approval status |
| `secrets project list` | List registered projects |
| `secrets sync` | Sync authorized secrets to `.env` |
| `secrets run <cmd>` | Run a command with authorized secrets injected |

### Backup & Share

| Command | Description |
|---------|-------------|
| `secrets backup` | Create an encrypted, atomic Vault snapshot |
| `secrets restore <file>` | Validate and atomically restore a backup |
| `secrets export` | Export secrets for team sharing |
| `secrets import <file>` | Import shared secrets |

---

## 🌍 Environment Support

Manage different values for each environment:

```bash
# Development
secrets add API_URL "http://localhost:3000" --env dev

# Staging  
secrets add API_URL "https://staging.api.com" --env staging

# Production
secrets add API_URL "https://api.com" --env prod
```

Sync or run with a specific environment:

```bash
secrets sync --env prod
secrets run --env staging npm test
```

| Environment | Use Case |
|-------------|----------|
| `dev` | Local development |
| `staging` | Testing/QA |
| `prod` | Production |
| `all` | Shared across all (default) |

---

## 🔗 Project Integration

### Automatic .env Generation

```bash
cd your-project
secrets project init                  # One-time setup
secrets project link DATABASE_URL     # Explicitly authorize a secret
secrets project link API_KEY --env dev,staging
secrets sync                          # Generate .env from authorized secrets
```

`.secrets.yaml` is a value-free request manifest and is safe to review and share with the project. Repository content is not trusted: `project link` also records a local Vault approval. Both `sync` and `run` require the request and local approval, so modifying or cloning a repository cannot silently gain access to Vault Secrets.

### Run Without .env Files

Skip `.env` files entirely — inject secrets directly:

```bash
secrets run npm start
secrets run --env prod docker-compose up
secrets run python manage.py runserver
```

---

## 💾 Backup and Recovery

```bash
# Prompts for the Master Password and a separate backup password
secrets backup --output ~/vault-backup.enc

# Validates the envelope, SQLite database, schema, Master Password,
# and every encrypted Secret before replacing the current Vault
secrets restore ~/vault-backup.enc
```

Backups use a versioned AES-256-GCM envelope and a transactionally consistent SQLite snapshot. Creation and restoration commit with atomic renames. Before restoration, the current Vault is preserved as an encrypted `vault-pre-restore-*.enc` backup under `~/.secrets/backups/`; its envelope uses the incoming backup password. Restoring that snapshot still requires the previous Vault Master Password.

Do not run Vault-mutating commands concurrently with `restore`. Cross-process locking around the final restore rename is not yet implemented. If the current Vault is too corrupt to snapshot, `restore --discard-current` bypasses the pre-restore backup and requires explicit confirmation.

---

## 👥 Team Sharing

Share secrets securely with your team:

```bash
# Export (creates encrypted file)
secrets export --output secrets.enc
# Share the file via Slack, email, etc.
# Share the password via a different channel!

# Team member imports
secrets import secrets.enc
```

---

## 🔒 Security

### Encryption Details

| Component | Implementation |
|-----------|----------------|
| **Cipher** | AES-256-GCM (authenticated encryption) |
| **Key Derivation** | PBKDF2-SHA256, 100,000 iterations |
| **Storage** | SQLite with 0600 permissions |
| **Salt** | Unique 128-bit salt per vault |
| **IV** | Random 96-bit IV per encryption |

### Protection Mechanisms

- **Memory-only Master Key**: Each CLI invocation prompts for the Master Password; no cross-process Session key is written to disk
- **CLI attempt limiting**: 5-minute lockout after 3 failed attempts; this does not prevent offline attacks against a copied Vault
- **Key cleanup**: In-memory key buffers are overwritten on lock where the runtime permits
- **Validated recovery**: Backups are authenticated, SQLite-checked, fully decrypt-tested, and atomically installed
- **Audit trail**: Core CRUD operations are logged; complete Sync, Run, Import, and Export semantics are on the hardening roadmap

See [SECURITY.md](SECURITY.md) for the threat model, known limitations, and vulnerability reporting process.

### Password Requirements

Your master password must have:
- Minimum 12 characters
- Uppercase letter (A-Z)
- Lowercase letter (a-z)
- Number (0-9)
- Special character (!@#$%^&*...)

---

## 📁 File Locations

```
~/.secrets/
├── vault.db        # Encrypted database (chmod 600)
├── config.json     # User preferences
└── backups/        # Encrypted backups
```

---

## 🖥️ System Requirements

- **Runtime**: [Bun](https://bun.sh) v1.0+
- **OS**: macOS, Linux, Windows (WSL2)

---

## 🤝 Contributing

Contributions are welcome! Feel free to:

1. Fork the repository
2. Create your feature branch (`git checkout -b feature/amazing`)
3. Commit your changes (`git commit -m 'Add amazing feature'`)
4. Push to the branch (`git push origin feature/amazing`)
5. Open a Pull Request

---

## 📄 License

MIT © [Rajyavardhan Singh](https://github.com/imrajyavardhan12)

---

<div align="center">

**If this project helped you, consider giving it a ⭐**

[Report Bug](https://github.com/imrajyavardhan12/secrets-manager/issues) •
[Request Feature](https://github.com/imrajyavardhan12/secrets-manager/issues)

</div>
