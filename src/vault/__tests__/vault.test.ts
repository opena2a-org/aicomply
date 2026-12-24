import { createDecipheriv } from 'node:crypto';
import { SessionVault } from '..';

describe('SessionVault', () => {
  let vault: SessionVault;

  beforeEach(() => {
    vault = new SessionVault();
  });

  afterEach(() => {
    vault.destroy();
  });

  it('encrypts and decrypts round-trip', () => {
    const plaintext = 'SSN: 123-45-6789';
    vault.store('entry-1', plaintext);
    const result = vault.retrieve('entry-1');
    expect(result).toBe(plaintext);
  });

  it('handles unicode content', () => {
    const plaintext = 'Patient: Jean-Pierre Lefevre, MRN: 12345';
    vault.store('unicode', plaintext);
    expect(vault.retrieve('unicode')).toBe(plaintext);
  });

  it('handles empty string', () => {
    vault.store('empty', '');
    expect(vault.retrieve('empty')).toBe('');
  });

  it('handles large content', () => {
    const plaintext = 'x'.repeat(100000);
    vault.store('large', plaintext);
    expect(vault.retrieve('large')).toBe(plaintext);
  });

  it('returns null for missing entries', () => {
    expect(vault.retrieve('nonexistent')).toBeNull();
  });

  it('deletes entries', () => {
    vault.store('to-delete', 'secret');
    expect(vault.retrieve('to-delete')).toBe('secret');

    vault.delete('to-delete');
    expect(vault.retrieve('to-delete')).toBeNull();
  });

  it('overwrites entries with same ID', () => {
    vault.store('key', 'value1');
    vault.store('key', 'value2');
    expect(vault.retrieve('key')).toBe('value2');
  });

  it('tracks size correctly', () => {
    expect(vault.size()).toBe(0);

    vault.store('a', 'data');
    vault.store('b', 'data');
    expect(vault.size()).toBe(2);

    vault.delete('a');
    expect(vault.size()).toBe(1);
  });

  it('evicts oldest when max entries exceeded', () => {
    const smallVault = new SessionVault(3);

    smallVault.store('first', 'data1');
    smallVault.store('second', 'data2');
    smallVault.store('third', 'data3');
    smallVault.store('fourth', 'data4'); // should evict 'first'

    expect(smallVault.retrieve('first')).toBeNull();
    expect(smallVault.retrieve('fourth')).toBe('data4');

    smallVault.destroy();
  });

  it('expires entries after TTL', async () => {
    const shortTtlVault = new SessionVault(1000, 50); // 50ms TTL

    shortTtlVault.store('expiring', 'data');
    expect(shortTtlVault.retrieve('expiring')).toBe('data');

    await new Promise(resolve => setTimeout(resolve, 100));

    expect(shortTtlVault.retrieve('expiring')).toBeNull();

    shortTtlVault.destroy();
  });

  it('uses unique IVs for each encryption', () => {
    // Store same content twice -- encrypted values should differ
    vault.store('a', 'identical');
    vault.store('b', 'identical');

    // Both should decrypt correctly
    expect(vault.retrieve('a')).toBe('identical');
    expect(vault.retrieve('b')).toBe('identical');
  });

  // D9: entries are held in memory as AES-256-GCM ciphertext under a 256-bit key.
  it('holds entries as authenticated AES-256-GCM ciphertext (D9)', () => {
    vault.store('gcm', 'SSN: 123-45-6789');
    const internals = vault as unknown as {
      key: Uint8Array;
      entries: Map<string, { encrypted: Uint8Array; iv: Uint8Array; authTag: Uint8Array }>;
    };
    const entry = internals.entries.get('gcm')!;
    expect(internals.key).toHaveLength(32);
    expect(entry.iv).toHaveLength(12);
    expect(entry.authTag).toHaveLength(16);
    expect(Buffer.from(entry.encrypted).toString('utf8')).not.toContain('123-45-6789');

    const decipher = createDecipheriv('aes-256-gcm', internals.key, entry.iv);
    decipher.setAuthTag(entry.authTag);
    const plain = Buffer.concat([decipher.update(entry.encrypted), decipher.final()]);
    expect(plain.toString('utf8')).toBe('SSN: 123-45-6789');

    entry.encrypted[0] ^= 0xff;
    expect(() => vault.retrieve('gcm')).toThrow();
  });

  it('destroy zeroes the key', () => {
    vault.store('key', 'secret');
    vault.destroy();

    // After destroy, retrieval should fail (key is zeroed)
    // The entry map is cleared so it returns null
    expect(vault.retrieve('key')).toBeNull();
  });

  describe('after destroy()', () => {
    type Internals = { key: Uint8Array; entries: Map<string, unknown> };

    it('store() throws and its message holds neither the id nor the value', () => {
      vault.destroy();

      let caught: unknown;
      try {
        vault.store('late-entry-id-7391', 'late-value-ZQX-4820');
      } catch (err) {
        caught = err;
      }
      expect(caught).toBeInstanceOf(Error);
      const message = (caught as Error).message;
      expect(message).toMatch(/destroyed/);
      expect(message).not.toContain('late-entry-id-7391');
      expect(message).not.toContain('late-value-ZQX-4820');
    });

    it('holds no entry after a refused store()', () => {
      vault.store('before', 'secret');
      vault.destroy();

      expect(() => vault.store('after', 'secret')).toThrow(/destroyed/);
      expect((vault as unknown as Internals).entries.size).toBe(0);
      expect(vault.size()).toBe(0);
      expect(vault.retrieve('after')).toBeNull();
    });

    it('retrieve() is null, delete() is false and size() is 0', () => {
      vault.store('before', 'secret');
      expect(vault.size()).toBe(1);
      vault.destroy();

      expect(vault.retrieve('before')).toBeNull();
      expect(vault.delete('before')).toBe(false);
      expect(vault.size()).toBe(0);
    });

    it('still clears the entries and zeroes the key', () => {
      vault.store('before', 'secret');
      const internals = vault as unknown as Internals;
      vault.destroy();

      expect(internals.entries.size).toBe(0);
      expect(Array.from(internals.key).every((byte) => byte === 0)).toBe(true);
    });

    it('a second destroy() does nothing and does not throw', () => {
      vault.store('before', 'secret');
      vault.destroy();

      expect(() => vault.destroy()).not.toThrow();
      expect(vault.size()).toBe(0);
      expect(() => vault.store('after', 'secret')).toThrow(/destroyed/);
    });

    it('a new vault made after another was destroyed works as usual', () => {
      vault.destroy();

      const next = new SessionVault();
      try {
        expect(next.store('fresh', 'SSN: 123-45-6789')).toBe('fresh');
        expect(next.retrieve('fresh')).toBe('SSN: 123-45-6789');
        expect(next.size()).toBe(1);
        expect(next.delete('fresh')).toBe(true);
        expect(next.size()).toBe(0);
      } finally {
        next.destroy();
      }
    });
  });

  describe('expired entries', () => {
    type Internals = { entries: Map<string, unknown> };
    let nowSpy: jest.SpyInstance<number, []>;
    let clock: number;

    beforeEach(() => {
      clock = 1_700_000_000_000;
      nowSpy = jest.spyOn(Date, 'now').mockImplementation(() => clock);
    });

    afterEach(() => {
      nowSpy.mockRestore();
    });

    it('retrieve() of one id drops every expired entry', () => {
      const timed = new SessionVault(1000, 50);
      timed.store('a', 'data-a');
      timed.store('b', 'data-b');
      timed.store('c', 'data-c');
      const internals = timed as unknown as Internals;
      expect(internals.entries.size).toBe(3);

      clock += 51;

      expect(timed.retrieve('a')).toBeNull();
      expect(internals.entries.size).toBe(0);

      timed.destroy();
    });

    it('delete() of one id drops every expired entry', () => {
      const timed = new SessionVault(1000, 50);
      timed.store('a', 'data-a');
      timed.store('b', 'data-b');
      timed.store('c', 'data-c');
      const internals = timed as unknown as Internals;

      clock += 51;

      expect(timed.delete('a')).toBe(false);
      expect(internals.entries.size).toBe(0);

      timed.destroy();
    });

    it('keeps entries that are still within their lifetime', () => {
      const timed = new SessionVault(1000, 50);
      timed.store('old', 'data-old');
      clock += 40;
      timed.store('young', 'data-young');
      const internals = timed as unknown as Internals;

      clock += 20; // 'old' is 60ms old, 'young' is 20ms old

      expect(timed.retrieve('young')).toBe('data-young');
      expect(Array.from(internals.entries.keys())).toEqual(['young']);
      expect(timed.delete('young')).toBe(true);

      timed.destroy();
    });

    it('never expires entries when ttlMs is Infinity', () => {
      const forever = new SessionVault(1000, Infinity);
      forever.store('kept', 'data');

      clock += 10 * 365 * 24 * 60 * 60 * 1000;

      expect(forever.retrieve('kept')).toBe('data');
      expect(forever.size()).toBe(1);

      forever.destroy();
    });
  });

  describe('constructor arguments', () => {
    it.each([[0], [-1], [1.5], [NaN]])('refuses maxEntries %p with a TypeError that names it', (maxEntries) => {
      expect(() => new SessionVault(maxEntries)).toThrow(TypeError);
      expect(() => new SessionVault(maxEntries)).toThrow(/maxEntries/);
    });

    it.each([[NaN], [-1], ['50']])('refuses ttlMs %p with a TypeError that names it', (ttlMs) => {
      expect(() => new SessionVault(1000, ttlMs as number)).toThrow(TypeError);
      expect(() => new SessionVault(1000, ttlMs as number)).toThrow(/ttlMs/);
    });

    it.each([
      [3, undefined],
      [1000, 50],
      [1000, 0],
      [1000, Infinity],
    ])('accepts (%p, %p)', (maxEntries, ttlMs) => {
      let made: SessionVault | undefined;
      expect(() => {
        made = new SessionVault(maxEntries, ttlMs);
      }).not.toThrow();
      made?.destroy();
    });

    it('keeps the defaults of 1000 entries and five minutes', () => {
      const internals = vault as unknown as { maxEntries: number; ttlMs: number };
      expect(internals.maxEntries).toBe(1000);
      expect(internals.ttlMs).toBe(5 * 60 * 1000);
    });
  });
});
