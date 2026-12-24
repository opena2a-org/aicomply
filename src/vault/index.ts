/**
 * Session vault -- in-memory AES-256-GCM encrypted storage (D9).
 *
 * Provides temporary encrypted storage for sensitive content
 * during compliance processing. Keys are derived per-session
 * and never persisted to disk. A vault that was destroyed holds
 * nothing and refuses to store.
 */

import { randomBytes, createCipheriv, createDecipheriv } from 'node:crypto';

const ALGORITHM = 'aes-256-gcm';
const IV_LENGTH = 12; // 96-bit IV for GCM
const TAG_LENGTH = 16; // 128-bit auth tag
const KEY_LENGTH = 32; // 256-bit key

// Internal map-value type. Not exported: keeps `Buffer` (Node-only) out of
// the published .d.ts surface so consumers using bundler-mode TypeScript
// without `@types/node` don't hit TS2591 when resolving the package.
interface VaultEntry {
  encrypted: Uint8Array;
  iv: Uint8Array;
  authTag: Uint8Array;
  createdAt: number;
}

/**
 * In-memory store of AES-256-GCM ciphertext under one random key per vault.
 *
 * Life cycle: a vault is live from construction until `destroy()` is called.
 * `destroy()` drops every entry, zeroes the key and marks the vault as
 * destroyed for good. A destroyed vault holds nothing and never touches its
 * key again: `store()` throws, `retrieve()` returns null, `delete()` returns
 * false and `size()` returns 0. Make a new vault to store again.
 *
 * Expiry: there is no timer. Entries past their lifetime are dropped the next
 * time the vault is used (`store()`, `retrieve()`, `delete()` or `size()`),
 * and each of those calls drops all of them, not only the id asked for.
 */
export class SessionVault {
  private readonly key: Buffer;
  private readonly entries = new Map<string, VaultEntry>();
  private readonly maxEntries: number;
  private readonly ttlMs: number;
  private destroyed = false;

  /**
   * Create a new session vault with a random encryption key.
   *
   * Both numbers are checked; a value outside the stated range throws a
   * `TypeError` that names the argument, and no vault is made.
   *
   * @param maxEntries - Maximum number of entries before the oldest is evicted:
   *   a whole number of 1 or more (default 1000)
   * @param ttlMs - Lifetime of an entry in milliseconds: a number of 0 or more
   *   (default 5 minutes). `Infinity` is allowed and means entries do not
   *   expire. `NaN` and negative numbers are refused.
   */
  constructor(maxEntries = 1000, ttlMs = 5 * 60 * 1000) {
    if (typeof maxEntries !== 'number' || !Number.isInteger(maxEntries) || maxEntries < 1) {
      throw new TypeError('SessionVault: maxEntries must be a whole number of 1 or more');
    }
    if (typeof ttlMs !== 'number' || Number.isNaN(ttlMs) || ttlMs < 0) {
      throw new TypeError('SessionVault: ttlMs must be a number of 0 or more');
    }
    this.key = randomBytes(KEY_LENGTH);
    this.maxEntries = maxEntries;
    this.ttlMs = ttlMs;
  }

  /**
   * Store a value encrypted under the vault key.
   * Returns the entry ID.
   *
   * Throws if the vault was destroyed: nothing is encrypted and nothing is
   * added. The message holds neither the id nor the value.
   */
  store(id: string, plaintext: string): string {
    if (this.destroyed) {
      throw new Error('SessionVault was destroyed: store() is refused. Create a new vault.');
    }

    this.evictExpired();

    if (this.entries.size >= this.maxEntries) {
      // Evict oldest entry
      const oldest = this.entries.keys().next().value;
      if (oldest !== undefined) {
        this.entries.delete(oldest);
      }
    }

    const iv = randomBytes(IV_LENGTH);
    const cipher = createCipheriv(ALGORITHM, this.key, iv);

    const encrypted = Buffer.concat([
      cipher.update(plaintext, 'utf8'),
      cipher.final(),
    ]);
    const authTag = cipher.getAuthTag();

    this.entries.set(id, {
      encrypted,
      iv,
      authTag,
      createdAt: Date.now(),
    });

    return id;
  }

  /**
   * Retrieve and decrypt a value by ID.
   * Returns null if not found or expired, and always on a destroyed vault.
   * Drops every expired entry first.
   */
  retrieve(id: string): string | null {
    if (this.destroyed) return null;

    this.evictExpired();

    const entry = this.entries.get(id);
    if (!entry) return null;

    const decipher = createDecipheriv(ALGORITHM, this.key, entry.iv);
    decipher.setAuthTag(entry.authTag);

    const decrypted = Buffer.concat([
      decipher.update(entry.encrypted),
      decipher.final(),
    ]);

    return decrypted.toString('utf8');
  }

  /**
   * Delete an entry by ID. Returns true if a live entry was removed.
   * Returns false for an unknown or expired id, and always on a destroyed
   * vault. Drops every expired entry first.
   */
  delete(id: string): boolean {
    if (this.destroyed) return false;

    this.evictExpired();
    return this.entries.delete(id);
  }

  /**
   * Clear all entries, zero the key material and mark the vault as destroyed.
   *
   * This cannot be undone. Afterwards the vault holds nothing and the zeroed
   * key is never used: `store()` throws, `retrieve()` returns null,
   * `delete()` returns false and `size()` returns 0. Calling `destroy()`
   * again does nothing and does not throw.
   */
  destroy(): void {
    if (this.destroyed) return;
    this.destroyed = true;
    this.entries.clear();
    this.key.fill(0);
  }

  /**
   * Number of active (non-expired) entries. 0 on a destroyed vault.
   */
  size(): number {
    if (this.destroyed) return 0;

    this.evictExpired();
    return this.entries.size;
  }

  private evictExpired(): void {
    const now = Date.now();
    for (const [id, entry] of this.entries) {
      if (now - entry.createdAt > this.ttlMs) {
        this.entries.delete(id);
      }
    }
  }
}
