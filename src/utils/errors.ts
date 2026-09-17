export class SecretsError extends Error {
  constructor(message: string, public code?: string) {
    super(message);
    this.name = 'SecretsError';
  }
}

export class VaultNotInitializedError extends SecretsError {
  constructor() {
    super('Vault not initialized. Run: secrets init', 'VAULT_NOT_INITIALIZED');
  }
}

export class VaultLockedError extends SecretsError {
  constructor() {
    super('Vault is locked. Re-run the command and enter your Master Password.', 'VAULT_LOCKED');
  }
}

export class VaultAlreadyInitializedError extends SecretsError {
  constructor() {
    super('Vault already exists. Use --force to overwrite.', 'VAULT_EXISTS');
  }
}

export class WrongPasswordError extends SecretsError {
  constructor(attemptsRemaining: number) {
    super(
      `Wrong password. ${attemptsRemaining} attempt${attemptsRemaining !== 1 ? 's' : ''} remaining.`,
      'WRONG_PASSWORD'
    );
  }
}

export class LockedOutError extends SecretsError {
  constructor(secondsRemaining: number) {
    super(
      `Too many failed attempts. Try again in ${secondsRemaining} seconds.`,
      'LOCKED_OUT'
    );
  }
}

export class SecretNotFoundError extends SecretsError {
  constructor(key: string, environment: string) {
    super(
      `Secret '${key}' not found in ${environment} environment`,
      'SECRET_NOT_FOUND'
    );
  }
}

export class SecretAlreadyExistsError extends SecretsError {
  constructor(key: string, environment: string) {
    super(
      `Secret '${key}' already exists in ${environment} environment`,
      'SECRET_EXISTS'
    );
  }
}

export class InvalidPasswordError extends SecretsError {
  constructor(errors: string[]) {
    super(
      `Password does not meet requirements:\n${errors.map(e => `  - ${e}`).join('\n')}`,
      'INVALID_PASSWORD'
    );
  }
}

export class InvalidKeyError extends SecretsError {
  constructor(key: string) {
    super(
      `Invalid key '${key}'. Key must contain only uppercase letters, numbers, and underscores.`,
      'INVALID_KEY'
    );
  }
}

export class InvalidEnvironmentError extends SecretsError {
  constructor(env: string) {
    super(
      `Invalid environment '${env}'. Must be one of: dev, staging, prod, all`,
      'INVALID_ENVIRONMENT'
    );
  }
}

export class VaultCorruptedError extends SecretsError {
  constructor() {
    super(
      'Vault database is corrupted. Restore from backup: secrets restore <backup-file>',
      'VAULT_CORRUPTED'
    );
  }
}

export class UnsupportedVaultVersionError extends SecretsError {
  constructor(version: string) {
    super(
      `Vault schema version '${version}' is not supported by this release. Upgrade secrets-cli before opening it.`,
      'UNSUPPORTED_VAULT_VERSION'
    );
  }
}

export class DecryptionError extends SecretsError {
  constructor() {
    super(
      'Failed to decrypt secret. Data may be corrupted or tampered.',
      'DECRYPTION_FAILED'
    );
  }
}

export class ProjectNotInitializedError extends SecretsError {
  constructor() {
    super(
      'Project not initialized. Run: secrets project init',
      'PROJECT_NOT_INITIALIZED'
    );
  }
}

export class PasswordMismatchError extends SecretsError {
  constructor() {
    super('Passwords do not match.', 'PASSWORD_MISMATCH');
  }
}

export class EmptyValueError extends SecretsError {
  constructor() {
    super('Value cannot be empty.', 'EMPTY_VALUE');
  }
}

export class SecretValueTooLargeError extends SecretsError {
  constructor(maxSize: number) {
    super(`Secret value exceeds maximum size of ${Math.round(maxSize / 1024)}KB.`, 'VALUE_TOO_LARGE');
  }
}

export class LegacySessionCleanupError extends SecretsError {
  constructor() {
    super(
      'Could not remove an insecure legacy Session file. Check permissions for ~/.secrets/session and try again.',
      'LEGACY_SESSION_CLEANUP_FAILED'
    );
  }
}

export class BackupNotFoundError extends SecretsError {
  constructor(path: string) {
    super(`Backup file not found: ${path}`, 'BACKUP_NOT_FOUND');
  }
}

export class InvalidBackupError extends SecretsError {
  constructor(reason: string) {
    super(`Invalid backup: ${reason}`, 'INVALID_BACKUP');
  }
}

export class BackupPasswordRequiredError extends SecretsError {
  constructor() {
    super('Backup is encrypted. A backup password is required.', 'BACKUP_PASSWORD_REQUIRED');
  }
}

export class InvalidBackupPasswordError extends SecretsError {
  constructor() {
    super('Backup password must be at least 12 characters.', 'INVALID_BACKUP_PASSWORD');
  }
}

export class BackupDecryptionError extends SecretsError {
  constructor() {
    super('Backup authentication failed. The backup password or file is invalid.', 'BACKUP_DECRYPTION_FAILED');
  }
}

export class InvalidBackupVaultPasswordError extends SecretsError {
  constructor() {
    super('The restored Vault Master Password is incorrect.', 'INVALID_BACKUP_VAULT_PASSWORD');
  }
}
