import { createCipheriv, createDecipheriv, pbkdf2Sync, randomBytes, timingSafeEqual } from 'crypto';
import { PBKDF2_ITERATIONS, KEY_LENGTH, IV_LENGTH, AUTH_TAG_LENGTH } from '../utils/constants.js';
import { DecryptionError } from '../utils/errors.js';
import type { Environment } from '../types/index.js';

const CIPHERTEXT_PREFIX = 'v2:';
const ASSOCIATED_DATA_DOMAIN = 'secrets-cli:ciphertext:v2';

export interface SecretEncryptionIdentity {
  id: string;
  key: string;
  environment: Environment | string;
}

export class CryptoManager {
  private masterKey: Uint8Array;

  constructor(password: string, salt: Uint8Array) {
    this.masterKey = CryptoManager.deriveMasterKey(password, salt);
  }

  static deriveMasterKey(password: string, salt: Uint8Array): Uint8Array {
    const key = pbkdf2Sync(
      password,
      salt,
      PBKDF2_ITERATIONS,
      KEY_LENGTH,
      'sha256'
    );
    return new Uint8Array(key);
  }

  encryptSecret(plaintext: string, identity: SecretEncryptionIdentity): string {
    return this.encryptV2(plaintext, this.secretAssociatedData(identity));
  }

  decryptSecret(
    ciphertext: string,
    identity: SecretEncryptionIdentity,
    options: { allowLegacy?: boolean } = {}
  ): string {
    if (ciphertext.startsWith(CIPHERTEXT_PREFIX)) {
      return this.decryptV2(ciphertext, this.secretAssociatedData(identity));
    }
    this.rejectUnknownVersionPrefix(ciphertext);
    if (!options.allowLegacy) {
      throw new DecryptionError();
    }
    return this.decryptLegacy(ciphertext);
  }

  encryptVerification(plaintext: string): string {
    return this.encryptV2(plaintext, this.verificationAssociatedData());
  }

  decryptVerification(ciphertext: string, options: { allowLegacy?: boolean } = {}): string {
    if (ciphertext.startsWith(CIPHERTEXT_PREFIX)) {
      return this.decryptV2(ciphertext, this.verificationAssociatedData());
    }
    this.rejectUnknownVersionPrefix(ciphertext);
    if (!options.allowLegacy) {
      throw new DecryptionError();
    }
    return this.decryptLegacy(ciphertext);
  }

  getCiphertextVersion(ciphertext: string): 1 | 2 {
    if (ciphertext.startsWith(CIPHERTEXT_PREFIX)) {
      return 2;
    }
    this.rejectUnknownVersionPrefix(ciphertext);
    return 1;
  }

  static generateSalt(): Uint8Array {
    return new Uint8Array(randomBytes(16));
  }

  static generateIV(): Uint8Array {
    return new Uint8Array(randomBytes(IV_LENGTH));
  }

  clearMasterKey(): void {
    this.masterKey.fill(0);
  }

  verifyPassword(testValue: string, encryptedTestValue: string): boolean {
    try {
      const decrypted = this.decryptVerification(encryptedTestValue, { allowLegacy: true });
      const actual = Buffer.from(decrypted, 'utf8');
      const expected = Buffer.from(testValue, 'utf8');
      if (actual.length !== expected.length) {
        return false;
      }
      return timingSafeEqual(actual, expected);
    } catch {
      return false;
    }
  }

  private encryptV2(plaintext: string, associatedData: Buffer): string {
    const iv = randomBytes(IV_LENGTH);
    const cipher = createCipheriv('aes-256-gcm', this.masterKey, iv);
    cipher.setAAD(associatedData);
    const encrypted = Buffer.concat([
      cipher.update(plaintext, 'utf8'),
      cipher.final()
    ]);
    const combined = Buffer.concat([iv, cipher.getAuthTag(), encrypted]);
    return `${CIPHERTEXT_PREFIX}${combined.toString('base64')}`;
  }

  private decryptV2(ciphertext: string, associatedData: Buffer): string {
    try {
      const encoded = ciphertext.slice(CIPHERTEXT_PREFIX.length);
      const combined = this.decodeCanonicalBase64(encoded);
      if (combined.length < IV_LENGTH + AUTH_TAG_LENGTH) {
        throw new DecryptionError();
      }

      const iv = combined.subarray(0, IV_LENGTH);
      const authTag = combined.subarray(IV_LENGTH, IV_LENGTH + AUTH_TAG_LENGTH);
      const encrypted = combined.subarray(IV_LENGTH + AUTH_TAG_LENGTH);
      const decipher = createDecipheriv('aes-256-gcm', this.masterKey, iv);
      decipher.setAAD(associatedData);
      decipher.setAuthTag(authTag);
      return Buffer.concat([
        decipher.update(encrypted),
        decipher.final()
      ]).toString('utf8');
    } catch (error) {
      if (error instanceof DecryptionError) {
        throw error;
      }
      throw new DecryptionError();
    }
  }

  private decryptLegacy(ciphertext: string): string {
    try {
      const combined = this.decodeCanonicalBase64(ciphertext);
      if (combined.length < IV_LENGTH + AUTH_TAG_LENGTH) {
        throw new DecryptionError();
      }

      const iv = combined.subarray(0, IV_LENGTH);
      const authTag = combined.subarray(IV_LENGTH, IV_LENGTH + AUTH_TAG_LENGTH);
      const encrypted = combined.subarray(IV_LENGTH + AUTH_TAG_LENGTH);
      const decipher = createDecipheriv('aes-256-gcm', this.masterKey, iv);
      decipher.setAuthTag(authTag);
      return Buffer.concat([
        decipher.update(encrypted),
        decipher.final()
      ]).toString('utf8');
    } catch (error) {
      if (error instanceof DecryptionError) {
        throw error;
      }
      throw new DecryptionError();
    }
  }

  private secretAssociatedData(identity: SecretEncryptionIdentity): Buffer {
    return this.encodeAssociatedData('secret', [
      identity.id,
      identity.key,
      identity.environment
    ]);
  }

  private verificationAssociatedData(): Buffer {
    return this.encodeAssociatedData('vault-verification', []);
  }

  private encodeAssociatedData(scope: string, fields: string[]): Buffer {
    const values = [ASSOCIATED_DATA_DOMAIN, scope, ...fields].map(value => Buffer.from(value, 'utf8'));
    const parts: Buffer[] = [];
    for (const value of values) {
      const length = Buffer.alloc(4);
      length.writeUInt32BE(value.length);
      parts.push(length, value);
    }
    return Buffer.concat(parts);
  }

  private decodeCanonicalBase64(value: string): Buffer {
    if (
      value.length === 0
      || value.length % 4 !== 0
      || !/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(value)
    ) {
      throw new DecryptionError();
    }
    const decoded = Buffer.from(value, 'base64');
    if (decoded.toString('base64') !== value) {
      throw new DecryptionError();
    }
    return decoded;
  }

  private rejectUnknownVersionPrefix(ciphertext: string): void {
    if (/^v[0-9]+:/.test(ciphertext)) {
      throw new DecryptionError();
    }
  }
}
