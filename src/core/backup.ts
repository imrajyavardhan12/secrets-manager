import { Database } from 'bun:sqlite';
import {
  chmodSync,
  closeSync,
  existsSync,
  fsyncSync,
  openSync,
  readFileSync,
  readdirSync,
  renameSync,
  unlinkSync,
  writeFileSync
} from 'fs';
import { dirname, join, resolve } from 'path';
import {
  createCipheriv,
  createDecipheriv,
  createHash,
  pbkdf2Sync,
  randomBytes,
  timingSafeEqual
} from 'crypto';
import {
  ensureDirectory,
  getVaultMeta,
  migrateDatabase
} from '../storage/database.js';
import {
  BACKUPS_DIR,
  VAULT_DB_PATH,
  FILE_PERMISSIONS,
  PBKDF2_ITERATIONS,
  SCHEMA_VERSION,
  SALT_LENGTH,
  IV_LENGTH,
  AUTH_TAG_LENGTH,
  KEY_LENGTH
} from '../utils/constants.js';
import {
  BackupDecryptionError,
  BackupNotFoundError,
  BackupPasswordRequiredError,
  InvalidBackupError,
  InvalidBackupPasswordError,
  InvalidBackupVaultPasswordError
} from '../utils/errors.js';
import { CryptoManager } from './crypto.js';

const BACKUP_MAGIC = Buffer.from('SECBKP2\0', 'ascii');
const BACKUP_FORMAT_VERSION = '2.0.0';
const FLAG_ENCRYPTED = 0x01;
const METADATA_LENGTH_BYTES = 4;
const PAYLOAD_LENGTH_BYTES = 8;
const DIGEST_LENGTH = 32;
const FIXED_HEADER_LENGTH = BACKUP_MAGIC.length
  + 1
  + METADATA_LENGTH_BYTES
  + PAYLOAD_LENGTH_BYTES
  + SALT_LENGTH
  + IV_LENGTH
  + AUTH_TAG_LENGTH
  + DIGEST_LENGTH;
const MAX_METADATA_LENGTH = 64 * 1024;
const SQLITE_HEADER = Buffer.from('SQLite format 3\0', 'binary');
const PASSWORD_VERIFICATION_KEY = '__vault_verification__';
const PASSWORD_VERIFICATION_VALUE = 'secrets-manager-v1';
const REQUIRED_TABLES = [
  'vault_meta',
  'secrets',
  'projects',
  'project_secrets',
  'audit_logs'
] as const;

export interface BackupMetadata {
  version: string;
  created_at: number;
  secrets_count: number;
  schema_version?: string;
  encrypted?: boolean;
}

export interface RestoreOptions {
  backupPassword?: string;
  vaultPassword: string;
  discardCurrent?: boolean;
}

export interface RestoreResult {
  preRestoreBackupPath?: string;
  metadata: BackupMetadata;
}

export interface BackupManagerHooks {
  beforeBackupCommit?: () => void;
  beforeRestoreCommit?: () => void;
}

interface ParsedBackup {
  encrypted: boolean;
  metadata: BackupMetadata;
  payload: Buffer;
}

interface EnvelopeParts {
  flags: number;
  salt: Buffer;
  iv: Buffer;
  authTag: Buffer;
  metadataBuffer: Buffer;
  payload: Buffer;
}

export class BackupManager {
  private vaultPath: string;
  private backupsDir: string;
  private hooks: BackupManagerHooks;

  constructor(
    vaultPath: string = VAULT_DB_PATH,
    backupsDir: string = BACKUPS_DIR,
    hooks: BackupManagerHooks = {}
  ) {
    this.vaultPath = vaultPath;
    this.backupsDir = backupsDir;
    this.hooks = hooks;
  }

  createBackup(outputPath: string | undefined, password: string): { path: string; metadata: BackupMetadata } {
    if (password.length < 12) {
      throw new InvalidBackupPasswordError();
    }
    if (!existsSync(this.vaultPath)) {
      throw new BackupNotFoundError(this.vaultPath);
    }

    ensureDirectory(this.backupsDir);
    const backupPath = outputPath ?? this.defaultBackupPath();
    if (resolve(backupPath) === resolve(this.vaultPath)) {
      throw new InvalidBackupError('Backup output cannot replace the live Vault.');
    }
    ensureDirectory(dirname(backupPath));

    const snapshotPath = this.temporaryPath(backupPath, 'snapshot.db');

    try {
      this.createConsistentSnapshot(snapshotPath);
      const { schemaVersion, secretsCount } = this.inspectVaultStructure(snapshotPath);
      const vaultData = readFileSync(snapshotPath);
      const metadata: BackupMetadata = {
        version: BACKUP_FORMAT_VERSION,
        created_at: Date.now(),
        secrets_count: secretsCount,
        schema_version: schemaVersion,
        encrypted: true
      };
      const metadataBuffer = Buffer.from(JSON.stringify(metadata), 'utf8');
      const envelope = this.encodeEnvelope(vaultData, metadataBuffer, password);

      this.writeAtomic(backupPath, envelope);
      return { path: backupPath, metadata };
    } finally {
      this.removeFileIfPresent(snapshotPath);
      this.removeFileIfPresent(`${snapshotPath}-wal`);
      this.removeFileIfPresent(`${snapshotPath}-shm`);
    }
  }

  restoreBackup(backupPath: string, options: RestoreOptions): RestoreResult {
    if (!existsSync(backupPath)) {
      throw new BackupNotFoundError(backupPath);
    }

    const parsed = this.parseBackup(readFileSync(backupPath), options.backupPassword, true);
    ensureDirectory(dirname(this.vaultPath));
    ensureDirectory(this.backupsDir);

    const restorePath = this.temporaryPath(this.vaultPath, 'restore.db');
    let installed = false;

    try {
      this.writeTemporaryFile(restorePath, parsed.payload);
      const validated = this.validateAndMigrateVault(restorePath, options.vaultPassword);
      // Released 1.x backups always wrote a placeholder Secret count of zero.
      // Format 2 metadata is authenticated and must exactly match its payload.
      if (
        parsed.metadata.schema_version !== undefined
        && parsed.metadata.secrets_count !== validated.secretsCount
      ) {
        throw new InvalidBackupError('Backup Secret count does not match its Vault payload.');
      }
      if (
        parsed.metadata.schema_version !== undefined
        && parsed.metadata.schema_version !== validated.schemaVersion
      ) {
        throw new InvalidBackupError('Backup schema metadata does not match its Vault payload.');
      }

      let preRestoreBackupPath: string | undefined;
      if (existsSync(this.vaultPath) && !options.discardCurrent) {
        preRestoreBackupPath = join(
          this.backupsDir,
          `vault-pre-restore-${this.timestampForFilename()}-${randomBytes(4).toString('hex')}.enc`
        );
        // Reuse a strong incoming backup password so recovery does not
        // introduce a third password. Older envelopes may use shorter backup
        // passwords, in which case the restored Vault Master Password is used.
        const preRestorePassword = options.backupPassword && options.backupPassword.length >= 12
          ? options.backupPassword
          : options.vaultPassword;
        this.createBackup(preRestoreBackupPath, preRestorePassword);
        this.checkpointCurrentVault();
      }

      this.removeCriticalSidecar(`${this.vaultPath}-wal`);
      this.removeCriticalSidecar(`${this.vaultPath}-shm`);
      chmodSync(restorePath, FILE_PERMISSIONS.VAULT_DB);
      this.hooks.beforeRestoreCommit?.();
      renameSync(restorePath, this.vaultPath);
      installed = true;
      this.fsyncDirectoryBestEffort(dirname(this.vaultPath));

      return { preRestoreBackupPath, metadata: parsed.metadata };
    } finally {
      if (!installed) {
        this.removeFileIfPresent(restorePath);
      }
      this.removeFileIfPresent(`${restorePath}-wal`);
      this.removeFileIfPresent(`${restorePath}-shm`);
    }
  }

  getBackupInfo(backupPath: string): BackupMetadata {
    if (!existsSync(backupPath)) {
      throw new BackupNotFoundError(backupPath);
    }
    return this.parseBackup(readFileSync(backupPath), undefined, false).metadata;
  }

  isEncryptedBackup(backupPath: string): boolean {
    if (!existsSync(backupPath)) {
      throw new BackupNotFoundError(backupPath);
    }
    return this.parseBackup(readFileSync(backupPath), undefined, false).encrypted;
  }

  listBackups(): Array<{ path: string; metadata: BackupMetadata }> {
    if (!existsSync(this.backupsDir)) {
      return [];
    }

    const backups: Array<{ path: string; metadata: BackupMetadata }> = [];
    for (const file of readdirSync(this.backupsDir)) {
      if (!file.endsWith('.enc')) {
        continue;
      }

      try {
        const backupPath = join(this.backupsDir, file);
        backups.push({ path: backupPath, metadata: this.getBackupInfo(backupPath) });
      } catch {
        // Invalid backup files are not presented as recoverable snapshots.
      }
    }

    return backups.sort((a, b) => b.metadata.created_at - a.metadata.created_at);
  }

  private encodeEnvelope(vaultData: Buffer, metadataBuffer: Buffer, password: string): Buffer {
    if (metadataBuffer.length > MAX_METADATA_LENGTH) {
      throw new InvalidBackupError('Backup metadata is too large.');
    }

    const flags = FLAG_ENCRYPTED;
    const salt = randomBytes(SALT_LENGTH);
    const iv = randomBytes(IV_LENGTH);
    let authTag: Buffer;
    let payload: Buffer;

    const key = pbkdf2Sync(password, salt, PBKDF2_ITERATIONS, KEY_LENGTH, 'sha256');
    try {
      const cipher = createCipheriv('aes-256-gcm', key, iv);
      cipher.setAAD(this.authenticationData(flags, metadataBuffer));
      payload = Buffer.concat([cipher.update(vaultData), cipher.final()]);
      authTag = cipher.getAuthTag();
    } finally {
      key.fill(0);
    }

    const digest = this.calculateDigest({
      flags,
      salt,
      iv,
      authTag,
      metadataBuffer,
      payload
    });
    const header = Buffer.alloc(FIXED_HEADER_LENGTH);
    let offset = 0;
    BACKUP_MAGIC.copy(header, offset);
    offset += BACKUP_MAGIC.length;
    header.writeUInt8(flags, offset);
    offset += 1;
    header.writeUInt32BE(metadataBuffer.length, offset);
    offset += METADATA_LENGTH_BYTES;
    header.writeBigUInt64BE(BigInt(payload.length), offset);
    offset += PAYLOAD_LENGTH_BYTES;
    salt.copy(header, offset);
    offset += SALT_LENGTH;
    iv.copy(header, offset);
    offset += IV_LENGTH;
    authTag.copy(header, offset);
    offset += AUTH_TAG_LENGTH;
    digest.copy(header, offset);

    return Buffer.concat([header, metadataBuffer, payload]);
  }

  private parseBackup(data: Buffer, password: string | undefined, decodePayload: boolean): ParsedBackup {
    if (data.subarray(0, BACKUP_MAGIC.length).equals(BACKUP_MAGIC)) {
      return this.parseCurrentBackup(data, password, decodePayload);
    }
    return this.parseLegacyBackup(data, password, decodePayload);
  }

  private parseCurrentBackup(
    data: Buffer,
    password: string | undefined,
    decodePayload: boolean
  ): ParsedBackup {
    if (data.length < FIXED_HEADER_LENGTH) {
      throw new InvalidBackupError('Backup is truncated.');
    }

    let offset = BACKUP_MAGIC.length;
    const flags = data.readUInt8(offset);
    offset += 1;
    if ((flags & ~FLAG_ENCRYPTED) !== 0) {
      throw new InvalidBackupError('Backup contains unsupported flags.');
    }

    const metadataLength = data.readUInt32BE(offset);
    offset += METADATA_LENGTH_BYTES;
    if (metadataLength === 0 || metadataLength > MAX_METADATA_LENGTH) {
      throw new InvalidBackupError('Backup metadata length is invalid.');
    }

    const payloadLengthBigInt = data.readBigUInt64BE(offset);
    offset += PAYLOAD_LENGTH_BYTES;
    if (payloadLengthBigInt > BigInt(Number.MAX_SAFE_INTEGER)) {
      throw new InvalidBackupError('Backup payload is too large.');
    }
    const payloadLength = Number(payloadLengthBigInt);

    const salt = data.subarray(offset, offset + SALT_LENGTH);
    offset += SALT_LENGTH;
    const iv = data.subarray(offset, offset + IV_LENGTH);
    offset += IV_LENGTH;
    const authTag = data.subarray(offset, offset + AUTH_TAG_LENGTH);
    offset += AUTH_TAG_LENGTH;
    const expectedDigest = data.subarray(offset, offset + DIGEST_LENGTH);
    offset += DIGEST_LENGTH;

    const expectedLength = FIXED_HEADER_LENGTH + metadataLength + payloadLength;
    if (data.length !== expectedLength) {
      throw new InvalidBackupError('Backup length does not match its header.');
    }

    const metadataBuffer = data.subarray(offset, offset + metadataLength);
    offset += metadataLength;
    const storedPayload = data.subarray(offset);
    const actualDigest = this.calculateDigest({
      flags,
      salt,
      iv,
      authTag,
      metadataBuffer,
      payload: storedPayload
    });
    if (!timingSafeEqual(expectedDigest, actualDigest)) {
      throw new InvalidBackupError('Backup integrity check failed.');
    }

    const metadata = this.parseMetadata(metadataBuffer, true);
    const encrypted = (flags & FLAG_ENCRYPTED) !== 0;
    if (metadata.encrypted !== encrypted) {
      throw new InvalidBackupError('Backup encryption metadata is inconsistent.');
    }

    if (!decodePayload) {
      return { encrypted, metadata, payload: Buffer.alloc(0) };
    }
    if (!encrypted) {
      this.assertZeroedEncryptionFields(salt, iv, authTag);
      return { encrypted, metadata, payload: Buffer.from(storedPayload) };
    }
    if (!password) {
      throw new BackupPasswordRequiredError();
    }

    const key = pbkdf2Sync(password, salt, PBKDF2_ITERATIONS, KEY_LENGTH, 'sha256');
    try {
      const decipher = createDecipheriv('aes-256-gcm', key, iv);
      decipher.setAAD(this.authenticationData(flags, metadataBuffer));
      decipher.setAuthTag(authTag);
      try {
        const payload = Buffer.concat([decipher.update(storedPayload), decipher.final()]);
        return { encrypted, metadata, payload };
      } catch {
        throw new BackupDecryptionError();
      }
    } finally {
      key.fill(0);
    }
  }

  private parseLegacyBackup(
    data: Buffer,
    password: string | undefined,
    decodePayload: boolean
  ): ParsedBackup {
    if (data.length < 1 + METADATA_LENGTH_BYTES) {
      throw new InvalidBackupError('Legacy backup is truncated.');
    }

    const mode = data.readUInt8(0);
    if (mode !== 0 && mode !== 1) {
      throw new InvalidBackupError('Backup format is not recognized.');
    }
    const encrypted = mode === 1;
    let offset = 1;
    let salt: Buffer<ArrayBufferLike> = Buffer.alloc(0);
    let iv: Buffer<ArrayBufferLike> = Buffer.alloc(0);
    let authTag: Buffer<ArrayBufferLike> = Buffer.alloc(0);

    if (encrypted) {
      const encryptionHeaderLength = SALT_LENGTH + IV_LENGTH + AUTH_TAG_LENGTH;
      if (data.length < offset + encryptionHeaderLength + METADATA_LENGTH_BYTES) {
        throw new InvalidBackupError('Legacy encrypted backup is truncated.');
      }
      salt = data.subarray(offset, offset + SALT_LENGTH);
      offset += SALT_LENGTH;
      iv = data.subarray(offset, offset + IV_LENGTH);
      offset += IV_LENGTH;
      authTag = data.subarray(offset, offset + AUTH_TAG_LENGTH);
      offset += AUTH_TAG_LENGTH;
    }

    const metadataLength = data.readUInt32BE(offset);
    offset += METADATA_LENGTH_BYTES;
    if (metadataLength === 0 || metadataLength > MAX_METADATA_LENGTH || offset + metadataLength > data.length) {
      throw new InvalidBackupError('Legacy backup metadata length is invalid.');
    }
    const metadataBuffer = data.subarray(offset, offset + metadataLength);
    offset += metadataLength;
    const metadata = this.parseMetadata(metadataBuffer, false);
    const storedPayload = data.subarray(offset);

    if (!decodePayload) {
      return { encrypted, metadata: { ...metadata, encrypted }, payload: Buffer.alloc(0) };
    }
    if (storedPayload.length === 0) {
      throw new InvalidBackupError('Legacy backup payload is empty.');
    }
    if (!encrypted) {
      return { encrypted, metadata: { ...metadata, encrypted }, payload: Buffer.from(storedPayload) };
    }
    if (!password) {
      throw new BackupPasswordRequiredError();
    }

    const key = pbkdf2Sync(password, salt, PBKDF2_ITERATIONS, KEY_LENGTH, 'sha256');
    try {
      const decipher = createDecipheriv('aes-256-gcm', key, iv);
      decipher.setAuthTag(authTag);
      try {
        const payload = Buffer.concat([decipher.update(storedPayload), decipher.final()]);
        return { encrypted, metadata: { ...metadata, encrypted }, payload };
      } catch {
        throw new BackupDecryptionError();
      }
    } finally {
      key.fill(0);
    }
  }

  private parseMetadata(buffer: Buffer, currentFormat: boolean): BackupMetadata {
    let value: unknown;
    try {
      value = JSON.parse(buffer.toString('utf8'));
    } catch {
      throw new InvalidBackupError('Backup metadata is not valid JSON.');
    }

    if (!value || typeof value !== 'object' || Array.isArray(value)) {
      throw new InvalidBackupError('Backup metadata is invalid.');
    }
    const metadata = value as Record<string, unknown>;
    if (
      typeof metadata.version !== 'string'
      || typeof metadata.created_at !== 'number'
      || !Number.isSafeInteger(metadata.created_at)
      || metadata.created_at <= 0
      || !Number.isFinite(new Date(metadata.created_at).getTime())
      || typeof metadata.secrets_count !== 'number'
      || !Number.isSafeInteger(metadata.secrets_count)
      || metadata.secrets_count < 0
    ) {
      throw new InvalidBackupError('Backup metadata fields are invalid.');
    }

    if (currentFormat) {
      if (
        metadata.version !== BACKUP_FORMAT_VERSION
        || typeof metadata.schema_version !== 'string'
        || typeof metadata.encrypted !== 'boolean'
      ) {
        throw new InvalidBackupError('Backup format version is unsupported.');
      }
    }

    return {
      version: metadata.version,
      created_at: metadata.created_at,
      secrets_count: metadata.secrets_count,
      schema_version: typeof metadata.schema_version === 'string' ? metadata.schema_version : undefined,
      encrypted: typeof metadata.encrypted === 'boolean' ? metadata.encrypted : undefined
    };
  }

  private createConsistentSnapshot(snapshotPath: string): void {
    const source = new Database(this.vaultPath);
    try {
      source.prepare('VACUUM INTO ?').run(snapshotPath);
    } finally {
      source.close();
    }
  }

  private inspectVaultStructure(vaultPath: string): { schemaVersion: string; secretsCount: number } {
    if (!readFileSync(vaultPath).subarray(0, SQLITE_HEADER.length).equals(SQLITE_HEADER)) {
      throw new InvalidBackupError('Vault snapshot is not a SQLite database.');
    }

    const db = new Database(vaultPath, { readonly: true });
    try {
      this.assertIntegrity(db);
      this.assertRequiredTables(db);
      const schemaVersion = getVaultMeta(db, 'version');
      if (!schemaVersion) {
        throw new InvalidBackupError('Vault schema version is missing.');
      }
      const count = db.prepare('SELECT COUNT(*) AS count FROM secrets').get() as { count: number };
      return { schemaVersion, secretsCount: count.count };
    } catch (error) {
      if (error instanceof InvalidBackupError) {
        throw error;
      }
      throw new InvalidBackupError('Vault snapshot structure is invalid.');
    } finally {
      db.close();
    }
  }

  private validateAndMigrateVault(
    vaultPath: string,
    vaultPassword: string
  ): { schemaVersion: string; secretsCount: number } {
    const inspected = this.inspectVaultStructure(vaultPath);
    if (inspected.schemaVersion !== '1.0.0' && inspected.schemaVersion !== SCHEMA_VERSION) {
      throw new InvalidBackupError('Vault schema version is unsupported.');
    }

    const db = new Database(vaultPath);
    let cryptoManager: CryptoManager | null = null;
    try {
      migrateDatabase(db);
      const saltBase64 = getVaultMeta(db, 'salt');
      const verification = getVaultMeta(db, PASSWORD_VERIFICATION_KEY);
      if (!saltBase64 || !verification) {
        throw new InvalidBackupError('Vault verification metadata is missing.');
      }

      const salt = Buffer.from(saltBase64, 'base64');
      if (salt.length !== SALT_LENGTH) {
        throw new InvalidBackupError('Vault salt is invalid.');
      }

      cryptoManager = new CryptoManager(vaultPassword, salt);
      if (!cryptoManager.verifyPassword(PASSWORD_VERIFICATION_VALUE, verification)) {
        throw new InvalidBackupVaultPasswordError();
      }

      const rows = db.prepare('SELECT value FROM secrets ORDER BY id').all() as Array<{ value: string }>;
      for (const row of rows) {
        cryptoManager.decrypt(row.value);
      }
      this.assertIntegrity(db);
      db.exec('PRAGMA wal_checkpoint(TRUNCATE);');
    } finally {
      cryptoManager?.clearMasterKey();
      db.close();
    }

    return inspected;
  }

  private assertIntegrity(db: Database): void {
    const rows = db.prepare('PRAGMA integrity_check').all() as Array<{ integrity_check: string }>;
    if (rows.length !== 1 || rows[0]?.integrity_check !== 'ok') {
      throw new InvalidBackupError('SQLite integrity check failed.');
    }
  }

  private assertRequiredTables(db: Database): void {
    const rows = db.prepare("SELECT name FROM sqlite_master WHERE type = 'table'").all() as Array<{ name: string }>;
    const tables = new Set(rows.map(row => row.name));
    for (const table of REQUIRED_TABLES) {
      if (!tables.has(table)) {
        throw new InvalidBackupError(`Vault table '${table}' is missing.`);
      }
    }
  }

  private checkpointCurrentVault(): void {
    const db = new Database(this.vaultPath);
    try {
      const result = db.prepare('PRAGMA wal_checkpoint(TRUNCATE)').get() as {
        busy: number;
        log: number;
        checkpointed: number;
      } | null;
      if (result && result.busy !== 0) {
        throw new InvalidBackupError('Current Vault is busy; restore was not started.');
      }
    } finally {
      db.close();
    }
  }

  private writeAtomic(targetPath: string, data: Buffer): void {
    const temporaryPath = this.temporaryPath(targetPath, 'write.tmp');
    try {
      this.writeTemporaryFile(temporaryPath, data);
      this.hooks.beforeBackupCommit?.();
      renameSync(temporaryPath, targetPath);
      this.fsyncDirectoryBestEffort(dirname(targetPath));
    } finally {
      this.removeFileIfPresent(temporaryPath);
    }
  }

  private writeTemporaryFile(path: string, data: Buffer): void {
    const fd = openSync(path, 'wx', FILE_PERMISSIONS.VAULT_DB);
    try {
      writeFileSync(fd, data);
      fsyncSync(fd);
    } finally {
      closeSync(fd);
    }
    chmodSync(path, FILE_PERMISSIONS.VAULT_DB);
  }

  private calculateDigest(parts: EnvelopeParts): Buffer {
    return createHash('sha256')
      .update(BACKUP_MAGIC)
      .update(Buffer.from([parts.flags]))
      .update(parts.salt)
      .update(parts.iv)
      .update(parts.authTag)
      .update(parts.metadataBuffer)
      .update(parts.payload)
      .digest();
  }

  private authenticationData(flags: number, metadataBuffer: Buffer): Buffer {
    return Buffer.concat([BACKUP_MAGIC, Buffer.from([flags]), metadataBuffer]);
  }

  private assertZeroedEncryptionFields(salt: Buffer, iv: Buffer, authTag: Buffer): void {
    if (
      !salt.equals(Buffer.alloc(SALT_LENGTH))
      || !iv.equals(Buffer.alloc(IV_LENGTH))
      || !authTag.equals(Buffer.alloc(AUTH_TAG_LENGTH))
    ) {
      throw new InvalidBackupError('Unencrypted backup contains encryption parameters.');
    }
  }

  private defaultBackupPath(): string {
    return join(
      this.backupsDir,
      `vault-backup-${this.timestampForFilename()}-${randomBytes(4).toString('hex')}.enc`
    );
  }

  private timestampForFilename(): string {
    return new Date().toISOString().replace(/[:.]/g, '-');
  }

  private temporaryPath(targetPath: string, suffix: string): string {
    return `${targetPath}.${process.pid}.${randomBytes(8).toString('hex')}.${suffix}`;
  }

  private removeFileIfPresent(path: string): void {
    try {
      if (existsSync(path)) {
        unlinkSync(path);
      }
    } catch {
      // Temporary-file cleanup must not hide the original operation result.
    }
  }

  private removeCriticalSidecar(path: string): void {
    if (!existsSync(path)) {
      return;
    }
    try {
      unlinkSync(path);
    } catch {
      throw new InvalidBackupError('Could not remove a stale SQLite sidecar before restore.');
    }
  }

  private fsyncDirectoryBestEffort(directory: string): void {
    let fd: number | null = null;
    try {
      fd = openSync(directory, 'r');
      fsyncSync(fd);
    } catch {
      // Directory fsync is unavailable on some supported filesystems.
    } finally {
      if (fd !== null) {
        closeSync(fd);
      }
    }
  }
}
