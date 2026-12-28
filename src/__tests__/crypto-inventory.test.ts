/**
 * The repository carries an inventory of every cryptographic use in its code
 * and its release settings: cbom.cdx.json, a CycloneDX document with
 * cryptographic properties, and docs/cryptography-inventory.md, a page made
 * from the same data. scripts/generate-cbom.mjs writes both.
 *
 * These tests hold the inventory to its source: the generator's `--check`
 * agrees with the committed files, so a use that is added, removed or moved
 * without a regeneration fails here with the command to run; every entry says
 * where it is, what provides it, what it protects and for how long, and how it
 * would be replaced; a call planted in a copy of the TypeScript or the Python
 * source is reported by file and line, and so is a committed row that points
 * at no code; tests and detection rules are listed apart; text that only
 * looks like a call is not reported; and a release, which changes the version
 * of the package alone, leaves the committed files as they are.
 */

import { spawnSync } from 'node:child_process';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';

const REPO_ROOT = path.resolve(__dirname, '..', '..');
const GENERATOR = path.join(REPO_ROOT, 'scripts', 'generate-cbom.mjs');
const CBOM_PATH = 'cbom.cdx.json';
const TABLE_PATH = 'docs/cryptography-inventory.md';
const RECORDS_PATH = 'scripts/crypto-uses.json';
const REGENERATE_COMMAND = 'node scripts/generate-cbom.mjs';

const OWN_GROUPS = ['shipped code', 'repository script', 'setting'];
const LASTS = ['no end date', 'years', 'a release', 'a session', 'one call'];

interface Component {
  type: string;
  'bom-ref': string;
  name: string;
  evidence: { occurrences: Array<{ location: string; line: number; offset: number; symbol: string }> };
  properties: Array<{ name: string; value: string }>;
}

interface Cbom {
  bomFormat: string;
  specVersion: string;
  serialNumber?: string;
  metadata: {
    timestamp?: string;
    component: { name: string; version?: string };
    properties: Array<{ name: string; value: string }>;
  };
  components: Component[];
}

interface Use {
  file: string;
  line: number;
  api: string;
  operation: string;
  algorithm: string;
  parameters: Record<string, unknown>;
  group: string;
  offers: string;
}

jest.setTimeout(120_000);

const tempRoots: string[] = [];

afterAll(() => {
  for (const dir of tempRoots) fs.rmSync(dir, { recursive: true, force: true });
});

function tempRoot(): string {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'aicomply-cbom-'));
  tempRoots.push(root);
  return root;
}

function run(args: string[]): { status: number | null; stdout: string; stderr: string } {
  const result = spawnSync(process.execPath, [GENERATOR, ...args], {
    cwd: REPO_ROOT,
    encoding: 'utf8',
    maxBuffer: 64 * 1024 * 1024,
  });
  return { status: result.status, stdout: result.stdout, stderr: result.stderr };
}

/** The entries that are uses or rules; the locked packages have no place in the source. */
function entries(root = REPO_ROOT): Component[] {
  return readCbom(root).components.filter((c) => c.evidence !== undefined);
}

function readCbom(root = REPO_ROOT): Cbom {
  return JSON.parse(fs.readFileSync(path.join(root, CBOM_PATH), 'utf8')) as Cbom;
}

function property(component: Component, name: string): string | undefined {
  return component.properties.find((p) => p.name === `aicomply:${name}`)?.value;
}

/** A copy of what the generator reads and writes, with the installed packages linked in. */
function copyOfRepository(): string {
  const root = tempRoot();
  const skipped = new Set(['node_modules', 'dist', 'coverage', 'corpus', '__pycache__']);
  for (const entry of fs.readdirSync(REPO_ROOT)) {
    if (entry.startsWith('.') || skipped.has(entry)) continue;
    fs.cpSync(path.join(REPO_ROOT, entry), path.join(root, entry), {
      recursive: true,
      filter: (source) => {
        const name = path.basename(source);
        return !name.startsWith('.') && !skipped.has(name);
      },
    });
  }
  fs.cpSync(path.join(REPO_ROOT, '.github', 'workflows'), path.join(root, '.github', 'workflows'), { recursive: true });
  fs.symlinkSync(path.join(REPO_ROOT, 'node_modules'), path.join(root, 'node_modules'), 'dir');
  return root;
}

/** A root that holds only the given files, for reading what the generator finds in them. */
function rootWith(files: Record<string, string>): string {
  const root = tempRoot();
  const all = { 'package.json': JSON.stringify({ name: 'planted', version: '0.0.0' }), ...files };
  for (const [file, text] of Object.entries(all)) {
    fs.mkdirSync(path.dirname(path.join(root, file)), { recursive: true });
    fs.writeFileSync(path.join(root, file), text);
  }
  return root;
}

function usesOf(root: string): Use[] {
  const result = run(['--json', '--root', root]);
  expect({ status: result.status, stderr: result.stderr }).toEqual({ status: 0, stderr: '' });
  return JSON.parse(result.stdout) as Use[];
}

const found = (files: Record<string, string>): string[] =>
  usesOf(rootWith(files)).map((u) => `${u.file}:${u.line} ${u.api} ${u.operation} ${u.algorithm}`);

/** Append `line` to a file of the copy; the 1-based number of the line it becomes. */
function append(root: string, file: string, line: string): number {
  const target = path.join(root, file);
  const before = fs.readFileSync(target, 'utf8');
  expect(before.endsWith('\n')).toBe(true);
  fs.writeFileSync(target, `${before}${line}\n`);
  return before.split('\n').length;
}

describe('the committed cryptography inventory', () => {
  it('is what the generator writes from the source now', () => {
    const result = run(['--check']);
    // The message names each use that differs and the command to run.
    expect({ status: result.status, stderr: result.stderr }).toEqual({ status: 0, stderr: '' });
  });

  it('is the same file when the command is run twice', () => {
    const root = copyOfRepository();
    const written = [1, 2].map(() => {
      const result = run(['--root', root]);
      expect(result.stderr).toBe('');
      return [CBOM_PATH, TABLE_PATH].map((file) => fs.readFileSync(path.join(root, file), 'utf8'));
    });
    expect(written[1]).toEqual(written[0]);
    expect(written[0][0]).toBe(fs.readFileSync(path.join(REPO_ROOT, CBOM_PATH), 'utf8'));
    expect(readCbom().serialNumber).toBeUndefined();
    expect(readCbom().metadata.timestamp).toBeUndefined();
  });

  it('needs no regeneration after a release that changes the version of the package alone', () => {
    const root = copyOfRepository();
    for (const file of ['package.json', 'package-lock.json']) {
      const manifest = JSON.parse(fs.readFileSync(path.join(root, file), 'utf8')) as {
        version: string;
        packages?: Record<string, { version?: string }>;
      };
      manifest.version = '999.0.0';
      if (manifest.packages !== undefined) manifest.packages[''].version = '999.0.0';
      fs.writeFileSync(path.join(root, file), `${JSON.stringify(manifest, null, 2)}\n`);
    }
    const result = run(['--check', '--root', root]);
    expect({ status: result.status, stderr: result.stderr }).toEqual({ status: 0, stderr: '' });
    expect(readCbom().metadata.component.version).toBeUndefined();
  });

  it('is a CycloneDX document whose every entry points at a line that exists', () => {
    const cbom = readCbom();
    expect(cbom.bomFormat).toBe('CycloneDX');
    expect(cbom.specVersion).toBe('1.6');
    expect(cbom.metadata.component.name).toBe('@opena2a/aicomply');
    expect(entries().length).toBeGreaterThan(40);
    for (const component of entries()) {
      const { location, line, offset } = component.evidence.occurrences[0];
      const text = fs.readFileSync(path.join(REPO_ROOT, location), 'utf8').split('\n')[line - 1];
      expect({ at: component['bom-ref'], exists: text !== undefined && text.length >= offset }).toEqual({
        at: component['bom-ref'],
        exists: true,
      });
    }
  });

  it('says for every entry what provides it, what it protects, for how long, and how it would be replaced', () => {
    for (const component of entries()) {
      const at = component['bom-ref'];
      const stated = Object.fromEntries(component.properties.map((p) => [p.name.replace('aicomply:', ''), p.value]));
      const lacking = Object.entries(stated)
        .filter(([name, value]) => name !== 'parameters' && (value === '' || /^not (recorded|classified)$/.test(value)))
        .map(([name]) => name);
      expect({ at, lacking, name: component.name === 'not classified' }).toEqual({ at, lacking: [], name: false });
      expect(['yes', 'no', 'not here']).toContain(stated.replaceable);
      expect(['classical only', 'post-quantum', 'hybrid', 'none', 'not verified']).toContain(stated.kind);
      expect(LASTS).toContain(stated['trusted-for']);
      expect(stated.replacement).toMatch(/\.$/);
    }
  });

  it('covers both runtimes, the scripts and the release settings', () => {
    const files = new Set(entries().map((c) => c.evidence.occurrences[0].location));
    for (const file of [
      'src/vault/index.ts',
      'src/arp/verify.ts',
      'src/registry/index.ts',
      'src/classifier/regex/pack.ts',
      'python/src/aicomply/classifier/regex/pack.py',
      'python/src/aicomply/classifier/guard_client/nanomind_adapter.py',
      'scripts/release-gate.mjs',
      'package-lock.json',
      '.github/workflows/release.yml',
    ]) {
      expect([...files]).toContain(file);
    }
  });

  it('marks both halves of the Guard signature check hybrid', () => {
    const checks = entries().filter((c) => c.evidence.occurrences[0].location === 'src/arp/verify.ts');
    expect(checks.map((c) => `${c.name} ${property(c, 'operation')} ${property(c, 'kind')}`)).toEqual([
      'Ed25519 read key hybrid',
      'Ed25519 verify hybrid',
      'ML-DSA-44 verify hybrid',
    ]);
  });

  it('lists tests and detection rules apart, and counts only the rest at the top', () => {
    const groups = new Map<string, Component[]>();
    for (const component of entries()) {
      const group = property(component, 'listed-as') as string;
      groups.set(group, [...(groups.get(group) ?? []), component]);
    }
    for (const component of groups.get('test fixture') ?? []) {
      expect(component.evidence.occurrences[0].location).toMatch(/__tests__|^python\/tests\//);
    }
    const pack = JSON.parse(fs.readFileSync(path.join(REPO_ROOT, 'pack', 'patterns.json'), 'utf8')) as {
      patterns: Array<{ id: string; class: string }>;
    };
    const credentials = pack.patterns.filter((p) => p.class === 'CREDENTIAL').map((p) => p.id);
    // Once for the pack and once for the copy in the Python package.
    expect((groups.get('detection rule') ?? []).map((c) => c.evidence.occurrences[0].symbol)).toEqual([
      ...credentials,
      ...credentials,
    ]);

    const own = OWN_GROUPS.flatMap((group) => groups.get(group) ?? []);
    const summary = readCbom().metadata.properties;
    const count = (name: string) => Number(summary.find((p) => p.name === `aicomply:summary:${name}`)?.value);
    expect(count('uses')).toBe(own.length);
    const families = summary.filter((p) => p.name.startsWith('aicomply:summary:family:'));
    expect(families.reduce((sum, p) => sum + Number(p.value), 0)).toBe(own.length);
    for (const family of ['classical signature', 'post-quantum', 'hybrid', 'symmetric', 'hash', 'key derivation', 'transport']) {
      expect(count(`family:${family}`)).toBe(own.filter((c) => property(c, 'family') === family).length);
    }
    expect(count('replacement-breaks-old-records')).toBe(own.filter((c) => property(c, 'replaceable') === 'no').length);
  });

  it('has one row on the page for every entry, and three things that must stay trusted the longest', () => {
    const page = fs.readFileSync(path.join(REPO_ROOT, TABLE_PATH), 'utf8');
    const rows = page.split('\n').filter((line) => /^\| `[^`]+:\d+` in `/.test(line));
    const places = (list: string[]) => [...list].sort();
    expect(places(rows.map((row) => row.split('`')[1]))).toEqual(
      places(entries().map((c) => `${c.evidence.occurrences[0].location}:${c.evidence.occurrences[0].line}`)),
    );
    const longest = page.slice(page.indexOf('What must stay trusted the longest:'), page.indexOf('## How to read'));
    expect(longest.match(/^\d\. /gm)).toEqual(['1. ', '2. ', '3. ']);
  });

  it('names a default address only where the file it is recorded for holds it', () => {
    const records = JSON.parse(fs.readFileSync(path.join(REPO_ROOT, RECORDS_PATH), 'utf8')) as Record<
      string,
      Record<string, { address?: string }>
    >;
    let checked = 0;
    for (const [file, byKey] of Object.entries(records)) {
      if (file.startsWith('//')) continue;
      for (const { address } of Object.values(byKey)) {
        if (address === undefined) continue;
        expect(fs.readFileSync(path.join(REPO_ROOT, file), 'utf8')).toContain(address);
        checked += 1;
      }
    }
    expect(checked).toBeGreaterThan(0);
  });
});

describe('a use that the committed inventory does not match', () => {
  it('fails the check and is named by file and line when a hash call is added to a TypeScript file', () => {
    const root = copyOfRepository();
    const clean = run(['--check', '--root', root]);
    expect({ status: clean.status, stderr: clean.stderr }).toEqual({ status: 0, stderr: '' });

    const line = append(root, 'src/classifier/regex/pack.ts', "export const planted = createHash('sha512').update('x').digest('hex');");
    const failed = run(['--check', '--root', root]);
    expect(failed.status).toBe(1);
    expect(failed.stderr).toContain(`not in the inventory: src/classifier/regex/pack.ts:${line} hash, SHA-512`);
    expect(failed.stderr).toContain(REGENERATE_COMMAND);

    // Regenerating lists it, with no record of what it protects yet.
    const written = run(['--root', root]);
    expect(written.stdout).toContain(`no record in ${RECORDS_PATH}: "src/classifier/regex/pack.ts" -> "planted/createHash" (line ${line})`);
    expect(run(['--check', '--root', root]).status).toBe(0);
    const entry = entries(root).find((c) => c.evidence.occurrences[0].line === line && c.name === 'SHA-512');
    expect(property(entry as Component, 'protects')).toBe('not recorded');
  });

  it('fails the check and is named by file and line when a hash call is added to a Python file', () => {
    const root = copyOfRepository();
    const file = 'python/src/aicomply/classifier/regex/pack.py';
    const line = append(root, file, 'PLANTED = hashlib.md5(b"x").hexdigest()');
    const failed = run(['--check', '--root', root]);
    expect(failed.status).toBe(1);
    expect(failed.stderr).toContain(`not in the inventory: ${file}:${line} hash, MD5`);
  });

  it('fails the check when a committed row points at a line that does not exist', () => {
    const root = copyOfRepository();
    const cbom = readCbom(root);
    const row = cbom.components.find((c) => c.evidence?.occurrences[0].location === 'src/vault/index.ts') as Component;
    const { line } = row.evidence.occurrences[0];
    row.evidence.occurrences[0].line = 99999;
    fs.writeFileSync(path.join(root, CBOM_PATH), `${JSON.stringify(cbom, null, 2)}\n`);
    const failed = run(['--check', '--root', root]);
    expect(failed.status).toBe(1);
    expect(failed.stderr).toContain('no longer in the source: src/vault/index.ts:99999');
    expect(failed.stderr).toContain(`not in the inventory: src/vault/index.ts:${line} `);
  });

  it('fails the check when the code of a committed row is gone', () => {
    const root = copyOfRepository();
    const file = path.join(root, 'scripts', 'release-gate.mjs');
    const text = fs.readFileSync(file, 'utf8');
    const call = "createHash('sha256').update(pack.bytes).digest('hex')";
    expect(text).toContain(call);
    fs.writeFileSync(file, text.replace(call, "'fixed'"));
    const failed = run(['--check', '--root', root]);
    // The record of what the call protected now matches no call: that stops the program first.
    expect(failed.status).toBe(2);
    expect(failed.stderr).toContain('scripts/release-gate.mjs refusals/createHash');
  });

  it('fails the check when a row is edited by hand', () => {
    const root = copyOfRepository();
    const target = path.join(root, CBOM_PATH);
    fs.writeFileSync(target, fs.readFileSync(target, 'utf8').replace('"name": "AES-256-GCM"', '"name": "AES-128-GCM"'));
    const failed = run(['--check', '--root', root]);
    expect(failed.status).toBe(1);
    expect(failed.stderr).toMatch(/listed otherwise in the inventory: src\/vault\/\S+ \w+, AES-256-GCM/);
  });
});

describe('what the generator reads as a use', () => {
  it('follows aliases, promisified functions, properties, require and destructuring', () => {
    expect(
      found({
        'src/a.ts': [
          "import nodeCrypto from 'node:crypto';",
          "import { promisify } from 'util';",
          'const kdf = promisify(nodeCrypto.scrypt);',
          "export const a = kdf('a', 'b', 32);",
          'const { randomBytes: bytes } = nodeCrypto;',
          'export const b = bytes(24);',
          "const { createSign } = require('crypto');",
          "export const c = createSign('RSA-SHA256');",
          'const tools = { mac: nodeCrypto.createHmac };',
          "export const d = tools.mac('sha256', 'k');",
          "export const e = (data: Uint8Array) => crypto.subtle.digest('SHA-256', data);",
          'export const f = [8, 16].map(nodeCrypto.randomBytes);',
          'export const g = Math.random();',
        ].join('\n'),
      }),
    ).toEqual([
      'src/a.ts:4 scrypt derive key scrypt',
      'src/a.ts:6 randomBytes random platform random generator',
      'src/a.ts:8 createSign sign RSA-SHA256',
      'src/a.ts:10 createHmac mac HMAC-SHA-256',
      'src/a.ts:11 subtle.digest hash SHA-256',
      'src/a.ts:12 randomBytes random platform random generator',
      'src/a.ts:13 Math.random random non-cryptographic generator',
    ]);
  });

  it('lists connections and what the code sets of their protocol and suites', () => {
    const uses = usesOf(
      rootWith({
        'src/a.ts': [
          "import * as https from 'node:https';",
          "import { connect } from 'node:tls';",
          "import * as tls from 'node:tls';",
          "export const a = https.get('https://example.com', { minVersion: 'TLSv1.3' });",
          "export const b = connect({ host: 'example.com', ciphers: 'X' });",
          "export const c = fetch('https://example.com');",
          "tls.DEFAULT_MIN_VERSION = 'TLSv1.2';",
          "process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';",
          'const go = fetch;',
          "export const d = go('https://example.com');",
        ].join('\n'),
      }),
    );
    expect(uses.map((u) => [u.line, u.api, u.operation, u.parameters])).toEqual([
      [4, 'https.get', 'transport', { minVersion: 'TLSv1.3' }],
      [5, 'tls.connect', 'transport', { ciphers: 'X' }],
      [6, 'fetch', 'transport', { protocolAndSuites: 'not set in the code' }],
      [7, 'tls.DEFAULT_MIN_VERSION', 'set transport', { value: 'TLSv1.2' }],
      [8, 'NODE_TLS_REJECT_UNAUTHORIZED', 'set transport', { value: '0' }],
      [10, 'fetch', 'transport', { protocolAndSuites: 'not set in the code' }],
    ]);
  });

  it('reads the Python standard library, through aliases and an import from another file', () => {
    expect(
      found({
        'python/src/pkg/a.py': [
          'import hashlib as h, hmac, os, secrets, ssl',
          'from urllib.request import urlopen as go',
          'digest = h.sha384',
          'A = digest(b"x")',
          'B = hmac.new(b"k", b"m", h.sha256)',
          'C = h.new("sha3-256", b"x")',
          'D = os.urandom(16) + secrets.token_bytes(8)',
          'E = h.pbkdf2_hmac("sha512", b"p", b"s", 1000)',
          'F = ssl.create_default_context()',
          'G = f"{h.sha256(b\'x\').hexdigest()}"',
          'def call(url):',
          '    return go(url)',
          'TABLE = {"md5": h.md5}',
        ].join('\n'),
        'python/src/pkg/b.py': 'from .a import digest as d\nX = d(b"y")\n',
        'python/src/pkg/c.py': 'from cryptography.fernet import Fernet\nX = Fernet(b"k")\n',
      }),
    ).toEqual([
      'python/src/pkg/a.py:4 hashlib.sha384 hash SHA-384',
      'python/src/pkg/a.py:5 hmac.new mac HMAC-SHA-256',
      'python/src/pkg/a.py:6 hashlib.new hash SHA3-256',
      'python/src/pkg/a.py:7 os.urandom random platform random generator',
      'python/src/pkg/a.py:7 secrets.token_bytes random platform random generator',
      'python/src/pkg/a.py:8 hashlib.pbkdf2_hmac derive key PBKDF2-HMAC-SHA-512',
      'python/src/pkg/a.py:9 ssl.create_default_context set transport TLS as this call sets it',
      'python/src/pkg/a.py:10 hashlib.sha256 hash SHA-256',
      'python/src/pkg/a.py:12 urllib.request.urlopen transport TLS chosen by the runtime, only when the address is https',
      'python/src/pkg/a.py:13 hashlib.md5 hash MD5',
      'python/src/pkg/b.py:2 hashlib.sha384 hash SHA-384',
      'python/src/pkg/c.py:2 cryptography.fernet.Fernet not classified not classified',
    ]);
  });

  it('lists a function or a package it has no row for as not classified', () => {
    expect(
      found({
        'src/a.ts': [
          "import * as crypto from 'crypto';",
          "import { sha256 } from '@noble/hashes/sha2.js';",
          'export const a = crypto.someNewPrimitive(1);',
          'export const b = (data: Uint8Array) => sha256(data);',
        ].join('\n'),
      }),
    ).toEqual(['src/a.ts:3 someNewPrimitive not classified set by the key', 'src/a.ts:4 sha256 not classified not classified']);
  });

  it('marks tests and vendored code by where they are', () => {
    const uses = usesOf(
      rootWith({
        'src/a.ts': "import { randomUUID } from 'crypto';\nexport const a = randomUUID();\n",
        'src/__tests__/a.test.ts': "import { randomUUID } from 'crypto';\nexport const a = randomUUID();\n",
        'src/vendor/a.ts': "import { randomUUID } from 'crypto';\nexport const a = randomUUID();\n",
        'scripts/a.mjs': "import { randomUUID } from 'crypto';\nexport const a = randomUUID();\n",
      }),
    );
    expect(uses.map((u) => `${u.file} ${u.group}`)).toEqual([
      'scripts/a.mjs repository script',
      'src/__tests__/a.test.ts test fixture',
      'src/a.ts shipped code',
      'src/vendor/a.ts vendored code',
    ]);
  });

  it('does not list a type, a comment, a string, a property name or a stand-in of a test', () => {
    expect(
      found({
        'src/a.ts': [
          "import * as crypto from 'crypto';",
          'export type Key = crypto.KeyObject;',
          "// crypto.createHash('sha256') is named here and not called.",
          "export const text = \"crypto.createHash('sha256')\";",
          'export const names = { fetch: 1 };',
          'const signer = { sign: (x: string) => x };',
          "export const a = signer.sign('x');",
        ].join('\n'),
        'src/__tests__/a.test.ts': 'export const calls = (globalThis.fetch as jest.Mock).mock.calls;\n',
        'python/src/a.py': '"""hashlib.sha256(x)"""\nimport hashlib\nNAMES = hashlib.algorithms_available\n',
      }),
    ).toEqual([]);
  });
});

describe('what a library offers', () => {
  const lockfile = JSON.stringify({ packages: { 'node_modules/@noble/post-quantum': { version: '9.9.9' } } });
  const source = "import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';\nexport const a = ml_dsa65.keygen();\n";
  const installed = (version: string): Record<string, string> => ({
    'src/a.ts': source,
    'package-lock.json': lockfile,
    'node_modules/@noble/post-quantum/package.json': JSON.stringify({ version }),
    'node_modules/@noble/post-quantum/ml-dsa.d.ts': 'export declare const ml_dsa65: unknown;\n',
  });

  it('is read from the files of the version the lockfile pins', () => {
    expect(usesOf(rootWith(installed('9.9.9')))[0].offers).toBe('ml-dsa.d.ts: ml_dsa65');
  });

  it('is not verified when another version, or none, is installed', () => {
    expect(usesOf(rootWith(installed('9.9.8')))[0].offers).toBe('not verified');
    expect(usesOf(rootWith({ 'src/a.ts': source, 'package-lock.json': lockfile }))[0].offers).toBe('not verified');
  });
});
