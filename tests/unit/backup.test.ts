import { afterEach, beforeEach, describe, expect, it } from 'bun:test';
import { Database } from 'bun:sqlite';
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  rmSync,
  writeFileSync
} from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';
import { createCipheriv, createHash, pbkdf2Sync, randomBytes } from 'crypto';
import { BackupManager } from '../../src/core/backup.js';
import { VaultManager } from '../../src/core/vault.js';
import { PBKDF2_ITERATIONS } from '../../src/utils/constants.js';
import {
  BackupDecryptionError,
  InvalidBackupError,
  InvalidBackupPasswordError,
  InvalidBackupVaultPasswordError
} from '../../src/utils/errors.js';

const VAULT_PASSWORD = 'TestPassword123!';
const BACKUP_PASSWORD = 'BackupPassword123!';

describe('BackupManager', () => {
  let root: string;
  let vaultPath: string;
  let backupsDir: string;
  let backupPath: string;
  let vault: VaultManager;
  let manager: BackupManager;

  beforeEach(() => {
    root = mkdtempSync(join(tmpdir(), 'secrets-cli-backup-'));
    vaultPath = join(root, 'vault.db');
    backupsDir = join(root, 'backups');
    backupPath = join(root, 'snapshot.enc');
    vault = new VaultManager(vaultPath);
    vault.initialize(VAULT_PASSWORD);
    vault.addSecret('ORIGINAL_KEY', 'original-value', 'dev');
    manager = new BackupManager(vaultPath, backupsDir);
  });

  afterEach(() => {
    try {
      vault.lock();
    } catch {}
    rmSync(root, { recursive: true, force: true });
  });

  it('creates a consistent snapshot including committed WAL data and restores it', () => {
    vault.lock();
    const journalDb = new Database(vaultPath);
    journalDb.exec('PRAGMA journal_mode = WAL;');
    journalDb.close();

    vault = new VaultManager(vaultPath);
    vault.unlock(VAULT_PASSWORD);
    vault.addSecret('WAL_KEY', 'wal-value', 'prod');

    const created = manager.createBackup(backupPath, BACKUP_PASSWORD);
    expect(created.metadata).toMatchObject({
      version: '2.0.0',
      secrets_count: 2,
      schema_version: '1.1.0',
      encrypted: true
    });

    vault.addSecret('AFTER_BACKUP', 'not-restored', 'dev');
    vault.lock();
    const restored = manager.restoreBackup(backupPath, {
      backupPassword: BACKUP_PASSWORD,
      vaultPassword: VAULT_PASSWORD
    });

    expect(restored.preRestoreBackupPath).toBeDefined();
    expect(existsSync(restored.preRestoreBackupPath!)).toBe(true);

    vault = new VaultManager(vaultPath);
    vault.unlock(VAULT_PASSWORD);
    expect(vault.getSecret('ORIGINAL_KEY', 'dev')).toBe('original-value');
    expect(vault.getSecret('WAL_KEY', 'prod')).toBe('wal-value');
    expect(vault.getSecret('AFTER_BACKUP', 'dev')).toBeNull();

    vault.lock();
    manager.restoreBackup(restored.preRestoreBackupPath!, {
      backupPassword: BACKUP_PASSWORD,
      vaultPassword: VAULT_PASSWORD
    });
    vault = new VaultManager(vaultPath);
    vault.unlock(VAULT_PASSWORD);
    expect(vault.getSecret('AFTER_BACKUP', 'dev')).toBe('not-restored');
  });

  it('rejects a corrupted backup without modifying the current Vault', () => {
    manager.createBackup(backupPath, BACKUP_PASSWORD);
    const corrupted = readFileSync(backupPath);
    corrupted[corrupted.length - 1] ^= 0xff;
    writeFileSync(backupPath, corrupted);
    vault.addSecret('CURRENT_KEY', 'must-survive', 'dev');
    vault.lock();

    expect(() => manager.restoreBackup(backupPath, {
      backupPassword: BACKUP_PASSWORD,
      vaultPassword: VAULT_PASSWORD
    })).toThrow(InvalidBackupError);

    vault = new VaultManager(vaultPath);
    vault.unlock(VAULT_PASSWORD);
    expect(vault.getSecret('CURRENT_KEY', 'dev')).toBe('must-survive');
  });

  it('rejects truncated backup headers before reading variable lengths', () => {
    manager.createBackup(backupPath, BACKUP_PASSWORD);
    writeFileSync(backupPath, readFileSync(backupPath).subarray(0, 40));

    expect(() => manager.getBackupInfo(backupPath)).toThrow(InvalidBackupError);
  });

  it('authenticates encrypted backups and their metadata', () => {
    const created = manager.createBackup(backupPath, BACKUP_PASSWORD);
    expect(created.metadata.encrypted).toBe(true);
    expect(manager.isEncryptedBackup(backupPath)).toBe(true);

    vault.lock();
    expect(() => manager.restoreBackup(backupPath, {
      backupPassword: 'WrongBackupPassword!',
      vaultPassword: VAULT_PASSWORD
    })).toThrow(BackupDecryptionError);

    const tamperedPath = join(root, 'tampered-metadata.enc');
    const tampered = Buffer.from(readFileSync(backupPath));
    const metadataLength = tampered.readUInt32BE(9);
    const metadataOffset = 97;
    const metadata = tampered.subarray(metadataOffset, metadataOffset + metadataLength);
    const countOffset = metadata.indexOf(Buffer.from('"secrets_count":1')) + '"secrets_count":'.length;
    metadata[countOffset] = '9'.charCodeAt(0);

    const digest = createHash('sha256')
      .update(tampered.subarray(0, 9))
      .update(tampered.subarray(21, 65))
      .update(tampered.subarray(metadataOffset))
      .digest();
    digest.copy(tampered, 65);
    writeFileSync(tamperedPath, tampered);

    expect(manager.getBackupInfo(tamperedPath).secrets_count).toBe(9);
    expect(() => manager.restoreBackup(tamperedPath, {
      backupPassword: BACKUP_PASSWORD,
      vaultPassword: VAULT_PASSWORD
    })).toThrow(BackupDecryptionError);

    expect(() => manager.restoreBackup(backupPath, {
      backupPassword: BACKUP_PASSWORD,
      vaultPassword: VAULT_PASSWORD
    })).not.toThrow();
  });

  it('validates the restored Master Password before replacing the current Vault', () => {
    manager.createBackup(backupPath, BACKUP_PASSWORD);
    vault.addSecret('CURRENT_KEY', 'must-survive', 'dev');
    vault.lock();

    expect(() => manager.restoreBackup(backupPath, {
      backupPassword: BACKUP_PASSWORD,
      vaultPassword: 'WrongPassword123!'
    })).toThrow(InvalidBackupVaultPasswordError);

    vault = new VaultManager(vaultPath);
    vault.unlock(VAULT_PASSWORD);
    expect(vault.getSecret('CURRENT_KEY', 'dev')).toBe('must-survive');
  });

  it('can explicitly discard an unrecoverably corrupt current Vault', () => {
    manager.createBackup(backupPath, BACKUP_PASSWORD);
    vault.lock();
    writeFileSync(vaultPath, Buffer.from('not-a-sqlite-database'));

    manager.restoreBackup(backupPath, {
      backupPassword: BACKUP_PASSWORD,
      vaultPassword: VAULT_PASSWORD,
      discardCurrent: true
    });

    vault = new VaultManager(vaultPath);
    vault.unlock(VAULT_PASSWORD);
    expect(vault.getSecret('ORIGINAL_KEY', 'dev')).toBe('original-value');
  });

  it('fails before commit when a stale SQLite sidecar cannot be removed', () => {
    manager.createBackup(backupPath, BACKUP_PASSWORD);
    vault.lock();
    mkdirSync(`${vaultPath}-wal`);

    expect(() => manager.restoreBackup(backupPath, {
      backupPassword: BACKUP_PASSWORD,
      vaultPassword: VAULT_PASSWORD,
      discardCurrent: true
    })).toThrow(InvalidBackupError);

    rmSync(`${vaultPath}-wal`, { recursive: true });
    vault = new VaultManager(vaultPath);
    vault.unlock(VAULT_PASSWORD);
    expect(vault.getSecret('ORIGINAL_KEY', 'dev')).toBe('original-value');
  });

  it('restores a structurally valid legacy 1.x backup after full validation', () => {
    vault.lock();
    const rawSnapshot = join(root, 'legacy.db');
    const db = new Database(vaultPath);
    db.prepare('VACUUM INTO ?').run(rawSnapshot);
    db.close();

    const metadata = Buffer.from(JSON.stringify({
      version: '1.0.0',
      created_at: Date.now(),
      // Released 1.x backups stored this placeholder rather than the real count.
      secrets_count: 0
    }));
    const metadataLength = Buffer.alloc(4);
    metadataLength.writeUInt32BE(metadata.length);
    writeFileSync(backupPath, Buffer.concat([
      Buffer.from([0]),
      metadataLength,
      metadata,
      readFileSync(rawSnapshot)
    ]));

    vault = new VaultManager(vaultPath);
    vault.unlock(VAULT_PASSWORD);
    vault.addSecret('CURRENT_KEY', 'replace-me', 'dev');
    vault.lock();

    manager.restoreBackup(backupPath, { vaultPassword: VAULT_PASSWORD });
    vault = new VaultManager(vaultPath);
    vault.unlock(VAULT_PASSWORD);
    expect(vault.getSecret('ORIGINAL_KEY', 'dev')).toBe('original-value');
    expect(vault.getSecret('CURRENT_KEY', 'dev')).toBeNull();
  });

  it('restores an encrypted legacy 1.x backup', () => {
    vault.lock();
    const rawSnapshot = join(root, 'legacy-encrypted.db');
    const db = new Database(vaultPath);
    db.prepare('VACUUM INTO ?').run(rawSnapshot);
    db.close();

    const metadata = Buffer.from(JSON.stringify({
      version: '1.0.0',
      created_at: Date.now(),
      secrets_count: 0
    }));
    const metadataLength = Buffer.alloc(4);
    metadataLength.writeUInt32BE(metadata.length);
    const salt = randomBytes(16);
    const iv = randomBytes(12);
    const key = pbkdf2Sync(BACKUP_PASSWORD, salt, PBKDF2_ITERATIONS, 32, 'sha256');
    const cipher = createCipheriv('aes-256-gcm', key, iv);
    const encrypted = Buffer.concat([
      cipher.update(readFileSync(rawSnapshot)),
      cipher.final()
    ]);
    writeFileSync(backupPath, Buffer.concat([
      Buffer.from([1]),
      salt,
      iv,
      cipher.getAuthTag(),
      metadataLength,
      metadata,
      encrypted
    ]));
    key.fill(0);

    manager.restoreBackup(backupPath, {
      backupPassword: BACKUP_PASSWORD,
      vaultPassword: VAULT_PASSWORD
    });
    vault = new VaultManager(vaultPath);
    vault.unlock(VAULT_PASSWORD);
    expect(vault.getSecret('ORIGINAL_KEY', 'dev')).toBe('original-value');
  });

  it('keeps the previous backup when writing is interrupted before commit', () => {
    manager.createBackup(backupPath, BACKUP_PASSWORD);
    const previousBackup = readFileSync(backupPath);
    const interruptedManager = new BackupManager(vaultPath, backupsDir, {
      beforeBackupCommit: () => {
        throw new Error('simulated interruption');
      }
    });

    expect(() => interruptedManager.createBackup(backupPath, BACKUP_PASSWORD)).toThrow(
      'simulated interruption'
    );
    expect(readFileSync(backupPath)).toEqual(previousBackup);
    expect(readdirSync(root).some(file => file.includes('.write.tmp') || file.includes('.snapshot.db')))
      .toBe(false);
  });

  it('keeps the current Vault when restore is interrupted before commit', () => {
    manager.createBackup(backupPath, BACKUP_PASSWORD);
    vault.addSecret('CURRENT_KEY', 'must-survive', 'dev');
    vault.lock();
    const interruptedManager = new BackupManager(vaultPath, backupsDir, {
      beforeRestoreCommit: () => {
        throw new Error('simulated interruption');
      }
    });

    expect(() => interruptedManager.restoreBackup(backupPath, {
      backupPassword: BACKUP_PASSWORD,
      vaultPassword: VAULT_PASSWORD
    })).toThrow('simulated interruption');

    vault = new VaultManager(vaultPath);
    vault.unlock(VAULT_PASSWORD);
    expect(vault.getSecret('CURRENT_KEY', 'dev')).toBe('must-survive');
    expect(readdirSync(root).some(file => file.includes('.restore.db'))).toBe(false);
  });

  it('rejects weak backup passwords before writing', () => {
    expect(() => manager.createBackup(backupPath, 'short')).toThrow(InvalidBackupPasswordError);
    expect(existsSync(backupPath)).toBe(false);
  });

  it('refuses to use the live Vault as backup output', () => {
    expect(() => manager.createBackup(vaultPath, BACKUP_PASSWORD)).toThrow(InvalidBackupError);
    expect(vault.getSecret('ORIGINAL_KEY', 'dev')).toBe('original-value');
  });

  it('does not alter existing output when the source Vault is missing', () => {
    const sentinel = Buffer.from('existing-backup');
    writeFileSync(backupPath, sentinel);
    const missingManager = new BackupManager(join(root, 'missing.db'), backupsDir);

    expect(() => missingManager.createBackup(backupPath, BACKUP_PASSWORD)).toThrow();
    expect(readFileSync(backupPath)).toEqual(sentinel);
  });
});
