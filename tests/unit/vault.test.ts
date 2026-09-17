import { describe, it, expect, beforeEach, afterEach } from 'bun:test';
import { VaultManager } from '../../src/core/vault.js';
import { Database } from 'bun:sqlite';
import { rmSync, existsSync, mkdirSync, writeFileSync } from 'fs';
import { join } from 'path';
import {
  VaultNotInitializedError,
  VaultLockedError,
  VaultAlreadyInitializedError,
  SecretNotFoundError,
  SecretAlreadyExistsError,
  LegacySessionCleanupError
} from '../../src/utils/errors.js';

const TEST_DB_PATH = join(import.meta.dir, '../.test-vault.db');
const TEST_SESSION_PATH = join(import.meta.dir, '../.vault-session');
const TEST_PASSWORD = 'TestPassword123!';

function removeTestFiles(): void {
  for (const path of [
    TEST_DB_PATH,
    `${TEST_DB_PATH}-wal`,
    `${TEST_DB_PATH}-shm`,
    TEST_SESSION_PATH
  ]) {
    if (existsSync(path)) {
      rmSync(path, { force: true, recursive: path === TEST_SESSION_PATH });
    }
  }
}

describe('VaultManager', () => {
  let vault: VaultManager;

  beforeEach(() => {
    removeTestFiles();
    vault = new VaultManager(TEST_DB_PATH);
  });

  afterEach(() => {
    try {
      vault.lock();
    } catch {}
    removeTestFiles();
  });

  describe('initialization', () => {
    it('should initialize a new vault without persisting a Session key', () => {
      vault.initialize(TEST_PASSWORD);
      expect(vault.isInitialized()).toBe(true);
      expect(vault.isLocked()).toBe(false);
      expect(existsSync(TEST_SESSION_PATH)).toBe(false);

      const separateProcessVault = new VaultManager(TEST_DB_PATH);
      expect(separateProcessVault.isLocked()).toBe(true);
    });

    it('removes a legacy disk Session before opening the Vault', () => {
      writeFileSync(TEST_SESSION_PATH, 'legacy-recoverable-key-material');

      const reopened = new VaultManager(TEST_DB_PATH);

      expect(existsSync(TEST_SESSION_PATH)).toBe(false);
      expect(reopened.isLocked()).toBe(true);
    });

    it('fails closed when a legacy Session path cannot be removed', () => {
      mkdirSync(TEST_SESSION_PATH);

      expect(() => new VaultManager(TEST_DB_PATH)).toThrow(LegacySessionCleanupError);
    });

    it('should throw when initializing existing vault without force', () => {
      vault.initialize(TEST_PASSWORD);
      vault.lock();

      const vault2 = new VaultManager(TEST_DB_PATH);
      expect(() => vault2.initialize(TEST_PASSWORD)).toThrow(VaultAlreadyInitializedError);
    });

    it('should replace all data during force initialization', () => {
      vault.initialize(TEST_PASSWORD);
      vault.addSecret('EXISTING_KEY', 'old-value', 'all');
      vault.lock();

      vault = new VaultManager(TEST_DB_PATH);
      vault.initialize('NewPassword123!', { force: true });

      expect(vault.isInitialized()).toBe(true);
      expect(vault.getSecret('EXISTING_KEY')).toBeNull();
      expect(() => vault.addSecret('EXISTING_KEY', 'new-value')).not.toThrow();

      vault.lock();
      expect(() => vault.unlock(TEST_PASSWORD)).toThrow();
      expect(() => vault.unlock('NewPassword123!')).not.toThrow();
      expect(vault.getSecret('EXISTING_KEY')).toBe('new-value');
    });
  });

  describe('lock/unlock', () => {
    beforeEach(() => {
      vault.initialize(TEST_PASSWORD);
    });

    it('should lock the vault', () => {
      vault.lock();
      expect(vault.isLocked()).toBe(true);
    });

    it('should unlock with correct password', () => {
      vault.lock();
      vault.unlock(TEST_PASSWORD);
      expect(vault.isLocked()).toBe(false);
    });

    it('should throw on wrong password', () => {
      vault.lock();
      expect(() => vault.unlock('WrongPassword123!')).toThrow();
    });

    it('should migrate an existing vault when it is unlocked', () => {
      vault.lock();
      const legacyDb = new Database(TEST_DB_PATH);
      legacyDb.exec('DROP TABLE project_links');
      legacyDb.prepare("UPDATE vault_meta SET value = '1.0.0' WHERE key = 'version'").run();
      legacyDb.close();

      vault.unlock(TEST_PASSWORD);

      const migratedDb = new Database(TEST_DB_PATH);
      const table = migratedDb.prepare(`
        SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'project_links'
      `).get() as { name: string } | null;
      const version = migratedDb.prepare("SELECT value FROM vault_meta WHERE key = 'version'").get() as { value: string };
      migratedDb.close();

      expect(table?.name).toBe('project_links');
      expect(version.value).toBe('1.1.0');
    });

    it('should throw when unlocking uninitialized vault', () => {
      const newVault = new VaultManager(join(import.meta.dir, '../.nonexistent.db'));
      expect(() => newVault.unlock(TEST_PASSWORD)).toThrow(VaultNotInitializedError);
    });
  });

  describe('secrets CRUD', () => {
    beforeEach(() => {
      vault.initialize(TEST_PASSWORD);
    });

    it('should add and get a secret', () => {
      vault.addSecret('DATABASE_URL', 'postgres://localhost/db', 'dev');
      const value = vault.getSecret('DATABASE_URL', 'dev');
      expect(value).toBe('postgres://localhost/db');
    });

    it('should return null for non-existent secret', () => {
      const value = vault.getSecret('NON_EXISTENT', 'dev');
      expect(value).toBeNull();
    });

    it('should fall back to all environment', () => {
      vault.addSecret('API_KEY', 'key123', 'all');
      const value = vault.getSecret('API_KEY', 'dev');
      expect(value).toBe('key123');
    });

    it('should throw when adding duplicate secret', () => {
      vault.addSecret('KEY', 'value1', 'dev');
      expect(() => vault.addSecret('KEY', 'value2', 'dev')).toThrow(SecretAlreadyExistsError);
    });

    it('should allow same key in different environments', () => {
      vault.addSecret('DATABASE_URL', 'dev-db', 'dev');
      vault.addSecret('DATABASE_URL', 'prod-db', 'prod');

      expect(vault.getSecret('DATABASE_URL', 'dev')).toBe('dev-db');
      expect(vault.getSecret('DATABASE_URL', 'prod')).toBe('prod-db');
    });

    it('should update existing secret', () => {
      vault.addSecret('KEY', 'old-value', 'dev');
      vault.updateSecret('KEY', 'new-value', 'dev');
      expect(vault.getSecret('KEY', 'dev')).toBe('new-value');
    });

    it('should throw when updating non-existent secret', () => {
      expect(() => vault.updateSecret('NON_EXISTENT', 'value', 'dev')).toThrow(SecretNotFoundError);
    });

    it('should delete secret', () => {
      vault.addSecret('KEY', 'value', 'dev');
      vault.deleteSecret('KEY', 'dev');
      expect(vault.getSecret('KEY', 'dev')).toBeNull();
    });

    it('should throw when deleting non-existent secret', () => {
      expect(() => vault.deleteSecret('NON_EXISTENT', 'dev')).toThrow(SecretNotFoundError);
    });

    it('should list secrets', () => {
      vault.addSecret('KEY1', 'value1', 'dev');
      vault.addSecret('KEY2', 'value2', 'dev');
      vault.addSecret('KEY3', 'value3', 'prod');

      const allSecrets = vault.listSecrets();
      expect(allSecrets.length).toBe(3);

      const devSecrets = vault.listSecrets('dev');
      expect(devSecrets.length).toBe(2);
    });
  });

  describe('project-scoped secret access', () => {
    beforeEach(() => {
      vault.initialize(TEST_PASSWORD);
      vault.addSecret('PROJECT_A_KEY', 'project-a', 'dev');
      vault.addSecret('PROJECT_B_KEY', 'project-b', 'dev');
      vault.addSecret('SHARED_KEY', 'shared-default', 'all');
      vault.addSecret('SHARED_KEY', 'shared-production', 'prod');
    });

    it('decrypts only explicitly linked keys', () => {
      const secrets = vault.getSecretsForProject(['PROJECT_A_KEY'], 'dev');

      expect(secrets).toEqual({ PROJECT_A_KEY: 'project-a' });
      expect(secrets.PROJECT_B_KEY).toBeUndefined();
    });

    it('returns no secrets when a project has no links', () => {
      expect(vault.getSecretsForProject([], 'dev')).toEqual({});
    });

    it('uses all-environment fallback and environment-specific overrides', () => {
      expect(vault.getSecretsForProject(['SHARED_KEY'], 'dev')).toEqual({
        SHARED_KEY: 'shared-default'
      });
      expect(vault.getSecretsForProject(['SHARED_KEY'], 'prod')).toEqual({
        SHARED_KEY: 'shared-production'
      });
    });

    it('ignores links whose keys do not exist', () => {
      expect(vault.getSecretsForProject(['MISSING_KEY'], 'dev')).toEqual({});
    });
  });

  describe('rotation', () => {
    beforeEach(() => {
      vault.initialize(TEST_PASSWORD);
    });

    it('should rotate secret across environments', () => {
      vault.addSecret('API_KEY', 'old-key', 'dev');
      vault.addSecret('API_KEY', 'old-key', 'prod');

      const count = vault.rotateSecret('API_KEY', 'new-key');
      
      expect(count).toBe(2);
      expect(vault.getSecret('API_KEY', 'dev')).toBe('new-key');
      expect(vault.getSecret('API_KEY', 'prod')).toBe('new-key');
    });

    it('should respect exclude environments', () => {
      vault.addSecret('API_KEY', 'old-key', 'dev');
      vault.addSecret('API_KEY', 'old-key', 'prod');

      vault.rotateSecret('API_KEY', 'new-key', ['prod']);

      expect(vault.getSecret('API_KEY', 'dev')).toBe('new-key');
      expect(vault.getSecret('API_KEY', 'prod')).toBe('old-key');
    });
  });

  describe('master password changes', () => {
    beforeEach(() => {
      vault.initialize(TEST_PASSWORD);
      vault.addSecret('GOOD_KEY', 'good-value', 'all');
      vault.addSecret('BAD_KEY', 'bad-value', 'all');
    });

    it('should re-encrypt every secret under the new password', () => {
      vault.changeMasterPassword(TEST_PASSWORD, 'NewPassword123!');
      vault.lock();

      expect(() => vault.unlock(TEST_PASSWORD)).toThrow();
      expect(() => vault.unlock('NewPassword123!')).not.toThrow();
      expect(vault.getSecret('GOOD_KEY')).toBe('good-value');
      expect(vault.getSecret('BAD_KEY')).toBe('bad-value');
    });

    it('should not modify valid rows when any row is corrupted', () => {
      vault.lock();

      const db = new Database(TEST_DB_PATH);
      db.prepare("UPDATE secrets SET value = 'corrupted' WHERE key = 'BAD_KEY'").run();
      db.close();

      expect(() => vault.changeMasterPassword(TEST_PASSWORD, 'NewPassword123!')).toThrow();

      expect(() => vault.unlock(TEST_PASSWORD)).not.toThrow();
      expect(vault.getSecret('GOOD_KEY')).toBe('good-value');
    });
  });

  describe('operations require unlock', () => {
    beforeEach(() => {
      vault.initialize(TEST_PASSWORD);
      vault.lock();
    });

    it('should throw on add when locked', () => {
      expect(() => vault.addSecret('KEY', 'value', 'dev')).toThrow(VaultLockedError);
    });

    it('should throw on get when locked', () => {
      expect(() => vault.getSecret('KEY', 'dev')).toThrow(VaultLockedError);
    });

    it('should throw on list when locked', () => {
      expect(() => vault.listSecrets()).toThrow(VaultLockedError);
    });
  });
});
