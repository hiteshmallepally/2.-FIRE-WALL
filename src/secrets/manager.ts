import crypto from 'node:crypto';

export interface EncryptedSecretRecord {
  id: string;
  tenantId: string;
  name: string;
  keyVersion: number;
  encryptedDek: string;
  iv: string;
  authTag: string;
  ciphertext: string;
  maskedPreview: string;
  revoked: boolean;
  createdAt: string;
  rotatedAt?: string;
}

export class SecretsManager {
  private readonly masterKey: Buffer;
  private readonly secrets = new Map<string, EncryptedSecretRecord>();

  constructor(masterKeyHex?: string) {
    const envKey = process.env.TCF_MASTER_KEY;
    if (process.env.NODE_ENV === 'production' && !masterKeyHex && (!envKey || envKey.length < 32)) {
      throw new Error('TCF_MASTER_KEY must be configured (>= 32 chars) in production');
    }
    const raw =
      masterKeyHex ??
      envKey ??
      crypto.createHash('sha256').update('dev-only-master-key-change-in-prod').digest('hex');
    this.masterKey = crypto.createHash('sha256').update(raw).digest();
  }

  private encryptWithKey(key: Buffer, plaintext: Buffer): { iv: string; authTag: string; ciphertext: string } {
    const iv = crypto.randomBytes(12);
    const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
    const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
    const authTag = cipher.getAuthTag();
    return {
      iv: iv.toString('base64'),
      authTag: authTag.toString('base64'),
      ciphertext: ciphertext.toString('base64'),
    };
  }

  private decryptWithKey(key: Buffer, ivB64: string, authTagB64: string, ciphertextB64: string): Buffer {
    const decipher = crypto.createDecipheriv('aes-256-gcm', key, Buffer.from(ivB64, 'base64'));
    decipher.setAuthTag(Buffer.from(authTagB64, 'base64'));
    return Buffer.concat([decipher.update(Buffer.from(ciphertextB64, 'base64')), decipher.final()]);
  }

  storeSecret(tenantId: string, name: string, plaintextValue: string): Omit<EncryptedSecretRecord, 'ciphertext' | 'encryptedDek' | 'iv' | 'authTag'> {
    const dek = crypto.randomBytes(32);
    const wrappedDek = this.encryptWithKey(this.masterKey, dek);
    const encData = this.encryptWithKey(dek, Buffer.from(plaintextValue, 'utf8'));

    const id = crypto.randomUUID();
    const maskedPreview =
      plaintextValue.length <= 8
        ? '****'
        : `${plaintextValue.slice(0, 3)}****${plaintextValue.slice(-4)}`;

    const record: EncryptedSecretRecord = {
      id,
      tenantId,
      name,
      keyVersion: 1,
      encryptedDek: JSON.stringify(wrappedDek),
      iv: encData.iv,
      authTag: encData.authTag,
      ciphertext: encData.ciphertext,
      maskedPreview,
      revoked: false,
      createdAt: new Date().toISOString(),
    };
    this.secrets.set(id, record);

    return {
      id: record.id,
      tenantId: record.tenantId,
      name: record.name,
      keyVersion: record.keyVersion,
      maskedPreview: record.maskedPreview,
      revoked: record.revoked,
      createdAt: record.createdAt,
    };
  }

  /**
   * Server-side only. Never expose decrypted secrets to frontend or logs.
   */
  resolveSecretForExecution(tenantId: string, secretId: string): string {
    const record = this.secrets.get(secretId);
    if (!record || record.tenantId !== tenantId) {
      throw new Error('Secret not found for tenant');
    }
    if (record.revoked) {
      throw new Error('Secret has been revoked');
    }
    const wrapped = JSON.parse(record.encryptedDek) as { iv: string; authTag: string; ciphertext: string };
    const dek = this.decryptWithKey(this.masterKey, wrapped.iv, wrapped.authTag, wrapped.ciphertext);
    const plaintext = this.decryptWithKey(dek, record.iv, record.authTag, record.ciphertext);
    return plaintext.toString('utf8');
  }

  rotateSecret(tenantId: string, secretId: string, newPlaintext: string): void {
    const record = this.secrets.get(secretId);
    if (!record || record.tenantId !== tenantId) {
      throw new Error('Secret not found for tenant');
    }
    const dek = crypto.randomBytes(32);
    const wrappedDek = this.encryptWithKey(this.masterKey, dek);
    const encData = this.encryptWithKey(dek, Buffer.from(newPlaintext, 'utf8'));
    record.keyVersion += 1;
    record.encryptedDek = JSON.stringify(wrappedDek);
    record.iv = encData.iv;
    record.authTag = encData.authTag;
    record.ciphertext = encData.ciphertext;
    record.maskedPreview =
      newPlaintext.length <= 8 ? '****' : `${newPlaintext.slice(0, 3)}****${newPlaintext.slice(-4)}`;
    record.rotatedAt = new Date().toISOString();
  }

  revokeSecret(tenantId: string, secretId: string): void {
    const record = this.secrets.get(secretId);
    if (!record || record.tenantId !== tenantId) {
      throw new Error('Secret not found for tenant');
    }
    record.revoked = true;
  }

  listMasked(tenantId: string): Array<{ id: string; name: string; maskedPreview: string; revoked: boolean; keyVersion: number }> {
    return Array.from(this.secrets.values())
      .filter((s) => s.tenantId === tenantId)
      .map((s) => ({
        id: s.id,
        name: s.name,
        maskedPreview: s.maskedPreview,
        revoked: s.revoked,
        keyVersion: s.keyVersion,
      }));
  }
}
