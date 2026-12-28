#!/usr/bin/env node

/**
 * generate-cbom.mjs: writes the inventory of every cryptographic use in this
 * repository, as a CycloneDX document with cryptographic properties
 * (cbom.cdx.json) and as a page for a reader (docs/cryptography-inventory.md).
 *
 * Usage: node scripts/generate-cbom.mjs            write both files
 *        node scripts/generate-cbom.mjs --check    write nothing; exit 1 when
 *                                                  a committed file differs
 *        node scripts/generate-cbom.mjs --json     print the uses, write nothing
 *        ... --root <dir>                          read and write under <dir>
 *
 * The form is the one of the same program in opena2a-org/secretless-ai, so the
 * inventories of the two repositories can be read side by side. What is read:
 *
 *   - TypeScript and JavaScript, with the TypeScript parser: every call into
 *     the platform crypto module and the global Web Crypto object, every
 *     connection that can carry TLS (`fetch`, `https`, `http2`, `tls`) or that
 *     carries none (`http`, `net`), `Math.random`, and every call of a name
 *     imported from a package whose purpose is cryptography. Names are followed
 *     through imports, `require`, destructuring, aliases, properties and
 *     exports. A function that is named and not called is listed at the line
 *     that names it, so none leaves through a value this program does not follow;
 *   - Python, with the `ast` module of a Python 3.9 or later on PATH, in
 *     scripts/crypto_uses.py: the same for `hashlib`, `hmac`, `secrets`,
 *     `random`, `ssl`, `urllib.request` and the cryptography packages;
 *   - package-lock.json, for the version of each library, the packages that
 *     provide cryptography and the digest the lockfile pins packages with;
 *   - package.json and .github/workflows, for the settings that sign a release;
 *   - pack/patterns.json and its copy in the Python package, for the detection
 *     rules about the keys of other people, which are listed apart.
 *
 * What a parser cannot see is what a result protects, for how long, whether
 * the data it lands in names the algorithm, and how the algorithm would be
 * replaced. Those are read from scripts/crypto-uses.json, keyed by file,
 * enclosing function and function called, never by line. A use with no record
 * there is listed with "not recorded", and a record that matches no use stops
 * this program.
 *
 * What a library offers besides the algorithm in use is read from the type
 * declarations of the version package-lock.json pins, under node_modules, and
 * says "not verified" where the installed version is another one or where the
 * library has no file there.
 *
 * The same source gives the same bytes: no timestamp, no serial number, no
 * network, uses in the order of file, line and column.
 *
 * src/__tests__/crypto-inventory.test.ts runs `--check`, so a use that is
 * added, removed or moved without a regeneration fails `npm test`.
 */

import { spawnSync } from 'node:child_process';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { fileURLToPath } from 'node:url';
import ts from 'typescript';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(HERE, '..');

/** Where the files are committed, relative to the root of the repository. */
export const CBOM_PATH = 'cbom.cdx.json';
export const TABLE_PATH = 'docs/cryptography-inventory.md';
export const USES_PATH = 'scripts/crypto-uses.json';

/** The command that writes both files again, printed when `--check` fails. */
export const REGENERATE_COMMAND = 'node scripts/generate-cbom.mjs';

/**
 * The CycloneDX version that introduced `cryptoProperties`. What the
 * specification has no field for is an `aicomply:` property of the component.
 */
const SPEC_VERSION = '1.6';

const NOT_RECORDED = 'not recorded';
const NOT_CLASSIFIED = 'not classified';
const NOT_VERIFIED = 'not verified';

// ---------------------------------------------------------------------------
// Which files are read, and what each one is
// ---------------------------------------------------------------------------

/** Directories that hold no code of this repository; hidden ones are skipped as well. */
const SKIPPED_DIRS = new Set(['node_modules', 'dist', 'coverage', 'build', 'venv', 'site-packages', '__pycache__', '__snapshots__']);

const SHIPPED = 'shipped code';
const SCRIPT = 'repository script';
const SETTING = 'setting';
const TEST = 'test fixture';
const RULE = 'detection rule';
const VENDORED = 'vendored code';

/** What a file is: the group its uses are listed under. */
function groupOf(file) {
  if (/(^|\/)(vendor|vendored|_vendor|third_party)\//.test(file)) return VENDORED;
  if (/(^|\/)(__tests__|tests?|fixtures)\//.test(file) || /\.test\.[cm]?[jt]s$/.test(file) || /^jest\./.test(file)) return TEST;
  if (/^(src|python\/src)\//.test(file)) return SHIPPED;
  return SCRIPT;
}

/** Every file under `root` with one of the endings, relative to it, sorted. */
function listFiles(root, ending) {
  const found = [];
  const walk = (rel) => {
    for (const entry of fs.readdirSync(path.join(root, rel), { withFileTypes: true })) {
      const child = rel === '' ? entry.name : `${rel}/${entry.name}`;
      if (entry.isDirectory()) {
        if (!SKIPPED_DIRS.has(entry.name) && !entry.name.startsWith('.')) walk(child);
      } else if (entry.isFile() && ending.test(entry.name) && !/\.d\.[cm]?ts$/.test(entry.name)) {
        found.push(child);
      }
    }
  };
  walk('');
  return found.sort();
}

function readText(root, file) {
  const target = path.join(root, file);
  return fs.existsSync(target) ? fs.readFileSync(target, 'utf8') : null;
}

function readJson(root, file) {
  const text = readText(root, file);
  return text === null ? null : JSON.parse(text);
}

// ---------------------------------------------------------------------------
// The platform crypto module
// ---------------------------------------------------------------------------

/** A table's own entry for a key, so `constructor` and `toString` find nothing. */
const own = (table, key) => (Object.hasOwn(table, key) ? table[key] : undefined);

const PLATFORM_MODULES = new Set(['crypto', 'node:crypto']);

/** Members of the module that are not functions doing cryptography. */
const NOT_A_USE = new Set([
  'constants', 'webcrypto', 'subtle', 'getHashes', 'getCiphers', 'getCurves', 'getFips', 'setFips',
  'getCipherInfo', 'setEngine', 'secureHeapUsed',
]);

/** operation, CycloneDX primitive, CycloneDX cryptoFunctions, for each function. */
const PLATFORM = {
  createHash: ['hash', 'hash', ['digest']],
  hash: ['hash', 'hash', ['digest']],
  createHmac: ['mac', 'mac', ['tag']],
  createCipheriv: ['encrypt', 'block-cipher', ['encrypt']],
  createDecipheriv: ['decrypt', 'block-cipher', ['decrypt']],
  createSign: ['sign', 'signature', ['sign']],
  createVerify: ['verify', 'signature', ['verify']],
  sign: ['sign', 'signature', ['sign']],
  verify: ['verify', 'signature', ['verify']],
  scrypt: ['derive key', 'kdf', ['keyderive']],
  scryptSync: ['derive key', 'kdf', ['keyderive']],
  pbkdf2: ['derive key', 'kdf', ['keyderive']],
  pbkdf2Sync: ['derive key', 'kdf', ['keyderive']],
  hkdf: ['derive key', 'kdf', ['keyderive']],
  hkdfSync: ['derive key', 'kdf', ['keyderive']],
  argon2: ['derive key', 'kdf', ['keyderive']],
  argon2Sync: ['derive key', 'kdf', ['keyderive']],
  generateKeyPair: ['generate key', 'other', ['keygen']],
  generateKeyPairSync: ['generate key', 'other', ['keygen']],
  generateKey: ['generate key', 'other', ['keygen']],
  generateKeySync: ['generate key', 'other', ['keygen']],
  randomBytes: ['random', 'drbg', ['generate']],
  randomFill: ['random', 'drbg', ['generate']],
  randomFillSync: ['random', 'drbg', ['generate']],
  randomInt: ['random', 'drbg', ['generate']],
  randomUUID: ['random', 'drbg', ['generate']],
  getRandomValues: ['random', 'drbg', ['generate']],
  createPublicKey: ['read key', 'other', ['other']],
  createPrivateKey: ['read key', 'other', ['other']],
  createSecretKey: ['read key', 'other', ['other']],
  timingSafeEqual: ['compare', 'other', ['other']],
  publicEncrypt: ['encrypt', 'pke', ['encrypt']],
  privateDecrypt: ['decrypt', 'pke', ['decrypt']],
  privateEncrypt: ['sign', 'pke', ['sign']],
  publicDecrypt: ['verify', 'pke', ['verify']],
  diffieHellman: ['agree key', 'key-agree', ['other']],
  createECDH: ['agree key', 'key-agree', ['other']],
  createDiffieHellman: ['agree key', 'key-agree', ['other']],
  createDiffieHellmanGroup: ['agree key', 'key-agree', ['other']],
  getDiffieHellman: ['agree key', 'key-agree', ['other']],
  encapsulate: ['encapsulate key', 'kem', ['encapsulate']],
  decapsulate: ['decapsulate key', 'kem', ['decapsulate']],
  'Math.random': ['random', 'drbg', ['generate']],
  fetch: ['transport', 'other', ['other']],
  WebSocket: ['transport', 'other', ['other']],
  'http.request': ['transport', 'other', ['other']],
  'http.get': ['transport', 'other', ['other']],
  'https.request': ['transport', 'other', ['other']],
  'https.get': ['transport', 'other', ['other']],
  'https.createServer': ['transport', 'other', ['other']],
  'https.Agent': ['set transport', 'other', ['other']],
  'http2.connect': ['transport', 'other', ['other']],
  'http2.createSecureServer': ['transport', 'other', ['other']],
  'net.connect': ['transport', 'other', ['other']],
  'net.createConnection': ['transport', 'other', ['other']],
  'tls.connect': ['transport', 'other', ['other']],
  'tls.createServer': ['transport', 'other', ['other']],
  'tls.createSecureContext': ['set transport', 'other', ['other']],
  'subtle.digest': ['hash', 'hash', ['digest']],
  'subtle.sign': ['sign', 'signature', ['sign']],
  'subtle.verify': ['verify', 'signature', ['verify']],
  'subtle.encrypt': ['encrypt', 'other', ['encrypt']],
  'subtle.decrypt': ['decrypt', 'other', ['decrypt']],
  'subtle.deriveKey': ['derive key', 'kdf', ['keyderive']],
  'subtle.deriveBits': ['derive key', 'kdf', ['keyderive']],
  'subtle.generateKey': ['generate key', 'other', ['keygen']],
  'subtle.importKey': ['read key', 'other', ['other']],
  'subtle.exportKey': ['write key', 'other', ['other']],
  'subtle.wrapKey': ['encrypt', 'other', ['encrypt']],
  'subtle.unwrapKey': ['decrypt', 'other', ['decrypt']],
};

/**
 * Modules that open a connection. Only the members that have a row above are
 * uses: a plain local server sets no cryptography and is not one.
 */
const TRANSPORT_MODULES = new Set(['http', 'https', 'http2', 'net', 'tls']);

/** Functions the runtime gives every file, with no import. */
const GLOBAL_FUNCTIONS = new Set(['fetch', 'WebSocket']);

const transportModule = (spec) => {
  const name = spec === null ? '' : spec.replace(/^node:/, '');
  return TRANSPORT_MODULES.has(name) ? name : null;
};

// ---------------------------------------------------------------------------
// Crypto dependencies
// ---------------------------------------------------------------------------

const NOBLE_PQ = '@noble/post-quantum';
const NOBLE_METHODS = {
  keygen: ['generate key', ['keygen']],
  sign: ['sign', ['sign']],
  verify: ['verify', ['verify']],
  encapsulate: ['encapsulate key', ['encapsulate']],
  decapsulate: ['decapsulate key', ['decapsulate']],
  getPublicKey: ['read key', ['other']],
};
const NOBLE_ALGORITHM = /\b(ml_dsa|ml_kem|slh_dsa)_?([0-9a-z_]+)\b/;

/**
 * Packages whose whole purpose is cryptography. A call of anything imported
 * from one is a use, listed as not classified until a table above names it.
 */
const CRYPTO_PACKAGE =
  /^(@noble\/|@scure\/|@stablelib\/|@peculiar\/|tweetnacl|libsodium|sodium-native|sodium-plus|node-forge|@opena2a\/(aim-core|atx-verify)$|jose$|jose\/|jsonwebtoken|jws$|bcrypt|argon2|crypto-js|elliptic|openpgp|hash-wasm|js-sha|sha\.js|md5$|scrypt-js|pbkdf2$|hkdf$|secp256k1|ed25519|mlkem|pqc|hash\.js|bn\.js$)/;

/** Packages that open connections; a call of one is a use as well. */
const NETWORK_PACKAGE = /^(undici|axios|got|node-fetch|ws|superagent|request)$/;

const opensOrEncrypts = (spec) => CRYPTO_PACKAGE.test(spec) || NETWORK_PACKAGE.test(spec);

// ---------------------------------------------------------------------------
// Reading one file
// ---------------------------------------------------------------------------

function unwrap(node) {
  let current = node;
  while (
    current &&
    (ts.isParenthesizedExpression(current) ||
      ts.isAsExpression(current) ||
      ts.isNonNullExpression(current) ||
      ts.isTypeAssertionExpression(current) ||
      (ts.isSatisfiesExpression && ts.isSatisfiesExpression(current)) ||
      ts.isAwaitExpression(current))
  ) {
    current = current.expression;
  }
  return current;
}

function isFunctionLike(node) {
  return (
    ts.isFunctionDeclaration(node) ||
    ts.isFunctionExpression(node) ||
    ts.isArrowFunction(node) ||
    ts.isMethodDeclaration(node) ||
    ts.isConstructorDeclaration(node) ||
    ts.isGetAccessorDeclaration(node) ||
    ts.isSetAccessorDeclaration(node)
  );
}

/** The module a `require('x')` or `import('x')` expression loads, or null. */
function loadedModule(node) {
  const expr = unwrap(node);
  if (!expr || !ts.isCallExpression(expr) || expr.arguments.length < 1) return null;
  const isRequire = ts.isIdentifier(expr.expression) && expr.expression.text === 'require';
  const isImport = expr.expression.kind === ts.SyntaxKind.ImportKeyword;
  const arg = expr.arguments[0];
  if ((isRequire || isImport) && ts.isStringLiteralLike(arg)) return arg.text;
  return null;
}

function memberName(node) {
  if (ts.isPropertyAccessExpression(node)) return node.name.text;
  if (ts.isElementAccessExpression(node) && ts.isStringLiteralLike(node.argumentExpression)) {
    return node.argumentExpression.text;
  }
  return null;
}

/** Whether an identifier stands for a value, and is not the name of a property or a declaration. */
function isReference(node) {
  const parent = node.parent;
  if (!parent) return true;
  if (ts.isPropertyAccessExpression(parent)) return parent.expression === node;
  if (ts.isShorthandPropertyAssignment(parent)) return true;
  if (ts.isBindingElement(parent)) return parent.initializer === node;
  return parent.name !== node;
}

/** The names the global object goes by. */
const GLOBAL_OBJECTS = new Set(['globalThis', 'global', 'self', 'window']);

class FileScan {
  constructor(file, text) {
    this.file = file;
    const kind = /\.[cm]?js$/.test(file) ? ts.ScriptKind.JS : ts.ScriptKind.TS;
    this.source = ts.createSourceFile(file, text, ts.ScriptTarget.Latest, true, kind);
    this.text = text;
    /** identifiers bound to the platform crypto module */
    this.namespaces = new Set();
    /** identifiers bound to its `subtle` object */
    this.subtles = new Set();
    /** identifier -> { fn, via } for a crypto function reachable by a bare name */
    this.functions = new Map();
    /** property name -> { fn, via } for a crypto function kept in a property */
    this.properties = new Map();
    /** the declarations that only give a crypto function another name */
    this.aliasNodes = new Set();
    /** identifier -> repository path, for `import * as x from './local'` */
    this.localNamespaces = new Map();
    /** [local name, imported name, specifier] of named imports of local modules */
    this.localImports = [];
    /** exported name -> local name */
    this.exported = new Map();
    /** identifier -> package, for a name imported from a crypto package */
    this.packageBindings = new Map();
    this.modules = new Set();
    /** identifier -> module, for a name bound to a module that opens connections */
    this.transports = new Map();
    this.importsPlatform = false;
    this.collectStatic();
  }

  collectStatic() {
    const visit = (node) => {
      if (ts.isImportDeclaration(node) && ts.isStringLiteralLike(node.moduleSpecifier)) {
        const spec = node.moduleSpecifier.text;
        this.modules.add(spec);
        const clause = node.importClause;
        const platform = PLATFORM_MODULES.has(spec);
        const transport = transportModule(spec);
        if (platform) this.importsPlatform = true;
        if (clause && !clause.isTypeOnly && opensOrEncrypts(spec)) {
          if (clause.name) this.packageBindings.set(clause.name.text, spec);
          const bindings = clause.namedBindings;
          if (bindings && ts.isNamespaceImport(bindings)) this.packageBindings.set(bindings.name.text, spec);
          else if (bindings) for (const element of bindings.elements) this.packageBindings.set(element.name.text, spec);
        }
        if (clause && !clause.isTypeOnly) {
          if (clause.name && platform) this.namespaces.add(clause.name.text);
          if (clause.name && transport) this.transports.set(clause.name.text, transport);
          const bindings = clause.namedBindings;
          if (bindings && ts.isNamespaceImport(bindings)) {
            if (platform) this.namespaces.add(bindings.name.text);
            else if (transport) this.transports.set(bindings.name.text, transport);
            else if (spec.startsWith('.')) this.localNamespaces.set(bindings.name.text, spec);
          } else if (bindings && ts.isNamedImports(bindings)) {
            for (const element of bindings.elements) {
              const imported = (element.propertyName ?? element.name).text;
              if (platform) this.bindMember(element.name.text, imported);
              else if (transport) this.bindTransport(element.name.text, transport, imported);
              else if (spec.startsWith('.')) this.localImports.push([element.name.text, imported, spec]);
            }
          }
        }
      } else if (ts.isImportTypeNode(node) && ts.isLiteralTypeNode(node.argument) && ts.isStringLiteralLike(node.argument.literal)) {
        this.modules.add(node.argument.literal.text);
      } else if (ts.isCallExpression(node)) {
        const spec = loadedModule(node);
        if (spec) this.modules.add(spec);
      } else if (
        ts.isExportDeclaration(node) && node.exportClause && ts.isNamedExports(node.exportClause) &&
        node.moduleSpecifier && ts.isStringLiteralLike(node.moduleSpecifier) && PLATFORM_MODULES.has(node.moduleSpecifier.text)
      ) {
        // `export { scrypt as kdf } from 'crypto'`: the name is followed into its importers.
        for (const element of node.exportClause.elements) {
          const local = `export:${element.name.text}`;
          if (this.bindMember(local, (element.propertyName ?? element.name).text)) this.exported.set(element.name.text, local);
        }
      } else if (ts.isExportDeclaration(node) && node.exportClause && ts.isNamedExports(node.exportClause) && !node.moduleSpecifier) {
        for (const element of node.exportClause.elements) {
          this.exported.set(element.name.text, (element.propertyName ?? element.name).text);
        }
      } else if (ts.isVariableStatement(node) && node.modifiers?.some((m) => m.kind === ts.SyntaxKind.ExportKeyword)) {
        for (const declaration of node.declarationList.declarations) {
          if (ts.isIdentifier(declaration.name)) this.exported.set(declaration.name.text, declaration.name.text);
        }
      }
      ts.forEachChild(node, visit);
    };
    visit(this.source);
    // The global Web Crypto object, where no import gives `crypto` another meaning.
    if (!this.namespaces.has('crypto') && !this.functions.has('crypto')) this.globalCrypto = true;
  }

  /** `name` is the member `member` of the platform module. */
  bindMember(name, member) {
    if (member === 'webcrypto') return this.addTo(this.namespaces, name);
    if (member === 'subtle') return this.addTo(this.subtles, name);
    if (NOT_A_USE.has(member)) return false;
    if (this.functions.has(name)) return false;
    this.functions.set(name, { fn: member, via: null });
    return true;
  }

  /** `name` is the member `member` of a module that opens connections. */
  bindTransport(name, module, member) {
    const fn = `${module}.${member}`;
    if (!own(PLATFORM, fn) || this.functions.has(name)) return false;
    this.functions.set(name, { fn, via: null });
    return true;
  }

  /**
   * Whether a test names a connection function without calling it. A test does
   * so to put a stand-in there and read what it was given; nothing connects.
   */
  standsIn(node) {
    return groupOf(this.file) === TEST && !(node.parent && ts.isCallExpression(node.parent) && node.parent.expression === node);
  }

  /** The module that opens connections an expression names, or null. */
  transportNamed(node) {
    const expr = unwrap(node);
    if (!expr) return null;
    if (ts.isIdentifier(expr)) return this.transports.get(expr.text) ?? null;
    return transportModule(loadedModule(expr));
  }

  addTo(set, name) {
    if (set.has(name)) return false;
    set.add(name);
    return true;
  }

  isNamespace(node) {
    const expr = unwrap(node);
    if (!expr) return false;
    if (ts.isIdentifier(expr)) {
      if (this.namespaces.has(expr.text)) return true;
      return expr.text === 'crypto' && this.globalCrypto === true && !this.declaresCrypto();
    }
    const spec = loadedModule(expr);
    if (spec && PLATFORM_MODULES.has(spec)) return true;
    const member = memberName(expr);
    if (member === 'webcrypto') return this.isNamespace(expr.expression);
    if (member === 'crypto') {
      const owner = unwrap(expr.expression);
      return ts.isIdentifier(owner) && GLOBAL_OBJECTS.has(owner.text);
    }
    return false;
  }

  /** Whether the file itself declares a variable or parameter named `crypto`. */
  declaresCrypto() {
    return this.declares('crypto', (init) => this.isNamespaceInitializer(init));
  }

  /**
   * Whether the file gives `name` a meaning of its own: a variable, parameter,
   * function or import of that name, unless `isSame` says its initializer is
   * the thing the name means without it.
   */
  declares(name, isSame = () => false) {
    this.declared ??= new Map();
    if (!this.declared.has(name)) {
      let declared = false;
      const visit = (node) => {
        if (declared) return;
        const names =
          ts.isVariableDeclaration(node) || ts.isParameter(node) || ts.isBindingElement(node) ||
          ts.isFunctionDeclaration(node) || ts.isImportSpecifier(node) || ts.isImportClause(node);
        if (names && node.name && ts.isIdentifier(node.name) && node.name.text === name) {
          if (!node.initializer || !isSame(node.initializer)) declared = true;
        }
        ts.forEachChild(node, visit);
      };
      visit(this.source);
      this.declared.set(name, declared);
    }
    return this.declared.get(name);
  }

  isNamespaceInitializer(init) {
    const spec = loadedModule(init);
    return spec !== null && PLATFORM_MODULES.has(spec);
  }

  isSubtle(node) {
    const expr = unwrap(node);
    if (!expr) return false;
    if (ts.isIdentifier(expr)) return this.subtles.has(expr.text);
    return memberName(expr) === 'subtle' && this.isNamespace(expr.expression);
  }

  /**
   * The crypto function an expression names without calling it: `crypto.scrypt`,
   * `subtle.digest`, a bound name, or one of those with `.bind(...)`. Null for
   * any other expression.
   */
  functionNamed(node) {
    const expr = unwrap(node);
    if (!expr) return null;
    if (ts.isIdentifier(expr)) {
      const bound = this.functions.get(expr.text);
      if (!bound) {
        return GLOBAL_FUNCTIONS.has(expr.text) && isReference(expr) && !this.standsIn(expr) && !this.declares(expr.text) ? { fn: expr.text, via: null } : null;
      }
      const how = bound.via && bound.via !== expr.text ? `${expr.text}, made with ${bound.via}` : expr.text;
      return { fn: bound.fn, via: expr.text === bound.fn.split('.').pop() && !bound.via ? null : how, alias: expr.text };
    }
    const member = memberName(expr);
    if (member !== null) {
      if (this.isNamespace(expr.expression)) return NOT_A_USE.has(member) ? null : { fn: member, via: null };
      if (this.isSubtle(expr.expression)) return { fn: `subtle.${member}`, via: null };
      const owner = unwrap(expr.expression);
      const transport = this.transportNamed(owner);
      if (transport !== null) return own(PLATFORM, `${transport}.${member}`) ? { fn: `${transport}.${member}`, via: null } : null;
      if (ts.isIdentifier(owner) && owner.text === 'Math' && member === 'random') return { fn: 'Math.random', via: null };
      if (ts.isIdentifier(owner) && GLOBAL_OBJECTS.has(owner.text) && GLOBAL_FUNCTIONS.has(member) && !this.standsIn(expr)) return { fn: member, via: null };
      if (ts.isIdentifier(owner) && this.localNamespaces.has(owner.text)) {
        const target = this.resolveLocal?.(this.localNamespaces.get(owner.text));
        const local = target?.exported.get(member);
        const bound = local ? target.functions.get(local) : undefined;
        if (bound) return { fn: bound.fn, via: bound.via ?? member, alias: `${owner.text}.${member}` };
      }
    }
    return null;
  }

  /**
   * The crypto functions an expression mentions without calling them, not
   * looking inside function bodies: `promisify(crypto.scrypt)` mentions scrypt.
   */
  mentions(node, found = []) {
    const visit = (current, calleeOf) => {
      if (isFunctionLike(current)) return;
      const named = this.functionNamed(current);
      if (named && unwrap(current) === current) {
        if (!calleeOf) found.push({ ...named, node: current });
        return;
      }
      if (ts.isCallExpression(current) || ts.isNewExpression(current)) {
        const callee = this.calleeOf(current);
        if (callee) {
          // A call is a use of its own; its arguments are read on.
          for (const arg of current.arguments ?? []) visit(arg, false);
          return;
        }
      }
      ts.forEachChild(current, (child) => visit(child, false));
    };
    visit(node, false);
    return found;
  }

  /** The crypto function a call calls, or null. */
  calleeOf(call) {
    const callee = unwrap(call.expression);
    if (!callee) return null;
    const direct = this.functionNamed(callee);
    if (direct) return direct;
    const member = memberName(callee);
    if (member === 'call' || member === 'apply') {
      const target = this.functionNamed(callee.expression);
      if (target) return { ...target, via: target.via ?? `.${member}` };
    }
    if (member !== null && this.properties.has(member)) {
      const kept = this.properties.get(member);
      return { fn: kept.fn, via: kept.via ? `the property ${member}, made with ${kept.via}` : `the property ${member}` };
    }
    // `promisify(crypto.scrypt)(...)`, `crypto.scrypt.bind(crypto)(...)`
    if (ts.isCallExpression(callee)) {
      const inner = this.mentionsInCall(callee);
      if (inner) return { ...inner, via: inner.via ?? this.textOf(callee.expression) };
    }
    return null;
  }

  mentionsInCall(call) {
    if (this.calleeOf(call)) return null;
    const callee = unwrap(call.expression);
    if (memberName(callee) === 'bind') {
      const target = this.functionNamed(callee.expression);
      if (target) return target;
    }
    for (const arg of call.arguments) {
      const named = this.functionNamed(arg);
      if (named) return named;
    }
    return null;
  }

  textOf(node) {
    return node.getText(this.source).replace(/\s+/g, ' ');
  }

  /** One round of following bindings; true when a new name was bound. */
  bindRound() {
    let changed = false;
    for (const [local, imported, spec] of this.localImports) {
      if (this.functions.has(local)) continue;
      const target = this.resolveLocal?.(spec);
      const name = target?.exported.get(imported);
      const bound = name ? target.functions.get(name) : undefined;
      if (bound) {
        this.functions.set(local, { fn: bound.fn, via: bound.via ?? imported });
        changed = true;
      }
    }
    const bind = (nameNode, init) => {
      if (!init) return;
      const value = unwrap(init);
      const loaded = loadedModule(value);
      if (loaded !== null && opensOrEncrypts(loaded)) {
        const names = ts.isIdentifier(nameNode)
          ? [nameNode.text]
          : ts.isObjectBindingPattern(nameNode)
            ? nameNode.elements.filter((element) => ts.isIdentifier(element.name)).map((element) => element.name.text)
            : [];
        for (const name of names) {
          if (!this.packageBindings.has(name)) {
            this.packageBindings.set(name, loaded);
            changed = true;
          }
        }
        return;
      }
      if (ts.isIdentifier(nameNode)) {
        const name = nameNode.text;
        if (this.isNamespace(value) && !(ts.isIdentifier(value) && value.text === name)) {
          if (this.addTo(this.namespaces, name)) changed = true;
          return;
        }
        if (this.isSubtle(value)) {
          if (this.addTo(this.subtles, name)) changed = true;
          return;
        }
        const transport = this.transportNamed(value);
        if (transport !== null) {
          if (!this.transports.has(name)) {
            this.transports.set(name, transport);
            changed = true;
          }
          return;
        }
        if (isFunctionLike(value) || this.functions.has(name)) return;
        if (ts.isCallExpression(value) && this.calleeOf(value)) return;
        const mentioned = this.mentions(value)[0];
        if (mentioned) {
          const via = ts.isCallExpression(value) ? this.textOf(value.expression) : null;
          if (this.onlyRenames(value, mentioned)) this.aliasNodes.add(nameNode);
          this.functions.set(name, { fn: mentioned.fn, via: mentioned.via ?? via });
          changed = true;
        }
      } else if (ts.isObjectBindingPattern(nameNode)) {
        const fromNamespace = this.isNamespace(value);
        const fromSubtle = this.isSubtle(value);
        const transport = this.transportNamed(value);
        if (!fromNamespace && !fromSubtle && transport === null) return;
        for (const element of nameNode.elements) {
          if (!ts.isIdentifier(element.name)) continue;
          const property = element.propertyName ?? element.name;
          const member = ts.isIdentifier(property) || ts.isStringLiteralLike(property) ? property.text : null;
          if (member === null) continue;
          if (transport !== null) {
            if (this.bindTransport(element.name.text, transport, member)) changed = true;
          } else if (fromSubtle) {
            if (!this.functions.has(element.name.text)) {
              this.functions.set(element.name.text, { fn: `subtle.${member}`, via: null });
              changed = true;
            }
          } else if (this.bindMember(element.name.text, member)) {
            changed = true;
          }
        }
      }
    };
    const keep = (holder, nameNode, init) => {
      const name =
        ts.isIdentifier(nameNode) || ts.isStringLiteralLike(nameNode) || ts.isPrivateIdentifier(nameNode) ? nameNode.text : null;
      const value = init ? unwrap(init) : undefined;
      if (name === null || !value || isFunctionLike(value) || this.properties.has(name)) return;
      if ((ts.isCallExpression(value) || ts.isNewExpression(value)) && this.calleeOf(value)) return;
      const mentioned = this.mentions(value)[0];
      if (!mentioned) return;
      const via = ts.isCallExpression(value) ? this.textOf(value.expression) : null;
      if (this.onlyRenames(value, mentioned)) this.aliasNodes.add(holder);
      this.properties.set(name, { fn: mentioned.fn, via: mentioned.via ?? via });
      changed = true;
    };
    const visit = (node) => {
      if (ts.isVariableDeclaration(node)) bind(node.name, node.initializer);
      else if (ts.isBinaryExpression(node) && node.operatorToken.kind === ts.SyntaxKind.EqualsToken) {
        const left = unwrap(node.left);
        if (ts.isIdentifier(left)) bind(left, node.right);
        else if (ts.isPropertyAccessExpression(left)) keep(node, left.name, node.right);
        else if (ts.isElementAccessExpression(left)) keep(node, left.argumentExpression, node.right);
      } else if (ts.isPropertyDeclaration(node) || ts.isPropertyAssignment(node)) {
        keep(node, node.name, node.initializer);
      }
      ts.forEachChild(node, visit);
    };
    visit(this.source);
    return changed;
  }

  /**
   * Whether an initializer holds the function itself, bound or promisified.
   * Any other expression may call the function there, so its line is listed
   * as a use as well as followed.
   */
  onlyRenames(value, mentioned) {
    if (mentioned.node === value) return true;
    if (!ts.isCallExpression(value) || this.mentionsInCall(value) === null) return false;
    return /(^|\.)promisify$/.test(this.textOf(value.expression)) || memberName(unwrap(value.expression)) === 'bind';
  }

  // -------------------------------------------------------------------------

  position(node) {
    const { line, character } = this.source.getLineAndCharacterOfPosition(node.getStart(this.source));
    return { line: line + 1, column: character + 1 };
  }

  /** The nearest named function, method or class around a node. */
  symbolOf(node) {
    for (let current = node.parent; current; current = current.parent) {
      if ((ts.isFunctionDeclaration(current) || ts.isMethodDeclaration(current)) && current.name) {
        const own = current.name.getText(this.source);
        const owner = ts.isMethodDeclaration(current) && ts.isClassLike(current.parent) && current.parent.name
          ? `${current.parent.name.text}.` : '';
        return owner + own;
      }
      if (ts.isConstructorDeclaration(current) && ts.isClassLike(current.parent) && current.parent.name) {
        return `${current.parent.name.text}.constructor`;
      }
      if ((ts.isArrowFunction(current) || ts.isFunctionExpression(current)) && current.parent) {
        const holder = current.parent;
        if (ts.isVariableDeclaration(holder) && ts.isIdentifier(holder.name)) return holder.name.text;
        if (ts.isPropertyAssignment(holder) || ts.isPropertyDeclaration(holder)) return holder.name.getText(this.source);
      }
      if (ts.isPropertyDeclaration(current) && ts.isClassLike(current.parent) && current.parent.name) {
        return `${current.parent.name.text}.${current.name.getText(this.source)}`;
      }
      if (ts.isVariableDeclaration(current) && ts.isIdentifier(current.name) && ts.isSourceFile(current.parent?.parent?.parent ?? current)) {
        return current.name.text;
      }
    }
    return '(module)';
  }

  /** A literal the code states, the value of a constant of this file, or the expression. */
  valueOf(node, depth = 0) {
    const expr = unwrap(node);
    if (!expr) return { known: false, text: '' };
    if (ts.isStringLiteralLike(expr)) return { known: true, value: expr.text };
    if (ts.isNumericLiteral(expr)) return { known: true, value: Number(expr.text.replace(/_/g, '')) };
    if (expr.kind === ts.SyntaxKind.NullKeyword) return { known: true, value: null };
    if (ts.isIdentifier(expr) && expr.text === 'undefined') return { known: true, value: null };
    if (ts.isIdentifier(expr) && depth < 4) {
      const init = this.constantInitializer(expr.text);
      if (init) {
        const resolved = this.valueOf(init, depth + 1);
        if (resolved.known) return resolved;
      }
    }
    return { known: false, text: this.textOf(expr) };
  }

  constantInitializer(name) {
    if (!this.constants) {
      this.constants = new Map();
      for (const statement of this.source.statements) {
        if (!ts.isVariableStatement(statement)) continue;
        if (!(statement.declarationList.flags & ts.NodeFlags.Const)) continue;
        for (const declaration of statement.declarationList.declarations) {
          if (ts.isIdentifier(declaration.name) && declaration.initializer) {
            this.constants.set(declaration.name.text, declaration.initializer);
          }
        }
      }
    }
    return this.constants.get(name);
  }

  shown(value) {
    return value.known ? value.value : `\`${value.text}\``;
  }

  optionsOf(node, names) {
    const out = {};
    const expr = node ? unwrap(node) : undefined;
    if (!expr) return out;
    if (!ts.isObjectLiteralExpression(expr)) {
      out.options = `\`${this.textOf(expr)}\``;
      return out;
    }
    for (const property of expr.properties) {
      if (!ts.isPropertyAssignment(property)) continue;
      const key = property.name.getText(this.source);
      if (names.includes(key)) out[key] = this.shown(this.valueOf(property.initializer));
    }
    return out;
  }

  // -------------------------------------------------------------------------

  /** The algorithm and parameters a call into the platform module states. */
  describePlatform(fn, args) {
    const arg = (index) => (args[index] ? this.valueOf(args[index]) : { known: true, value: null });
    const base = fn.replace(/Sync$/, '');
    const parameters = {};
    let algorithm = null;
    switch (base) {
      case 'createHash':
      case 'hash':
      case 'createHmac': {
        const digest = arg(0);
        const name = digest.known ? digestName(digest.value) : `\`${digest.text}\``;
        algorithm = base === 'createHmac' ? `HMAC-${name}` : name;
        if (digest.known) Object.assign(parameters, digestParameters(digest.value));
        break;
      }
      case 'createCipheriv':
      case 'createDecipheriv': {
        const cipher = arg(0);
        if (cipher.known) {
          const parsed = cipherParameters(cipher.value);
          algorithm = parsed.algorithm;
          Object.assign(parameters, parsed.parameters);
        } else {
          algorithm = `\`${cipher.text}\``;
        }
        Object.assign(parameters, this.optionsOf(args[3], ['authTagLength']));
        break;
      }
      case 'createSign':
      case 'createVerify': {
        const name = arg(0);
        algorithm = name.known ? String(name.value) : `\`${name.text}\``;
        break;
      }
      case 'sign':
      case 'verify': {
        const digest = arg(0);
        if (!digest.known) parameters.digest = `\`${digest.text}\``;
        else if (digest.value !== null) parameters.digest = digestName(digest.value);
        break;
      }
      case 'scrypt': {
        algorithm = 'scrypt';
        parameters.keyBytes = this.shown(arg(2));
        Object.assign(parameters, this.optionsOf(args[3], ['N', 'r', 'p', 'cost', 'blockSize', 'parallelization']));
        break;
      }
      case 'pbkdf2': {
        const digest = arg(4);
        algorithm = `PBKDF2-HMAC-${digest.known ? digestName(digest.value) : `\`${digest.text}\``}`;
        parameters.iterations = this.shown(arg(2));
        parameters.keyBytes = this.shown(arg(3));
        break;
      }
      case 'hkdf': {
        const digest = arg(0);
        algorithm = `HKDF-${digest.known ? digestName(digest.value) : `\`${digest.text}\``}`;
        parameters.keyBytes = this.shown(arg(4));
        break;
      }
      case 'argon2': {
        algorithm = String(this.shown(arg(0)));
        Object.assign(parameters, this.optionsOf(args[1], ['memory', 'passes', 'parallelism', 'tagLength']));
        break;
      }
      case 'generateKeyPair':
      case 'generateKey': {
        const type = arg(0);
        algorithm = type.known ? keyTypeName(type.value) : `\`${type.text}\``;
        if (type.known && /^(ed|x)(25519|448)$/i.test(String(type.value))) parameters.curve = keyTypeName(type.value);
        Object.assign(parameters, this.optionsOf(args[1], ['modulusLength', 'namedCurve', 'length']));
        break;
      }
      case 'randomBytes': {
        algorithm = 'platform random generator';
        parameters.bytes = this.shown(arg(0));
        break;
      }
      case 'randomFill':
      case 'randomInt':
      case 'randomUUID':
      case 'getRandomValues':
        algorithm = 'platform random generator';
        break;
      case 'Math.random':
        algorithm = 'non-cryptographic generator';
        break;
      case 'timingSafeEqual':
        algorithm = 'constant-time comparison';
        break;
      case 'createECDH': {
        algorithm = 'ECDH';
        parameters.curve = this.shown(arg(0));
        break;
      }
      case 'publicEncrypt':
      case 'privateDecrypt':
      case 'privateEncrypt':
      case 'publicDecrypt':
        algorithm = 'RSA';
        break;
      default:
        if (own(PLATFORM, fn)?.[0].endsWith('transport')) {
          algorithm = transportAlgorithm(fn);
          const set = {};
          for (const option of args) Object.assign(set, this.transportOptions(option));
          if (!algorithm.startsWith('none')) {
            if (Object.keys(set).length > 0) Object.assign(parameters, set);
            else parameters.protocolAndSuites = 'not set in the code';
          }
        }
        if (fn.startsWith('subtle.')) {
          const index = fn === 'subtle.importKey' || fn === 'subtle.unwrapKey' ? 2 : 0;
          const spec = args[index] ? unwrap(args[index]) : undefined;
          if (spec && ts.isObjectLiteralExpression(spec)) {
            const read = this.optionsOf(spec, ['name', 'hash', 'length', 'namedCurve', 'iterations', 'modulusLength']);
            if (read.name !== undefined) algorithm = String(read.name);
            delete read.name;
            Object.assign(parameters, read);
          } else if (spec) {
            algorithm = String(this.shown(this.valueOf(spec)));
          }
        }
    }
    return { algorithm, parameters };
  }

  /** The process-wide TLS setting an assignment writes, or null. */
  tlsSetting(node) {
    const target = unwrap(node);
    const member = memberName(target);
    if (member === null) return null;
    if (member.startsWith('NODE_TLS_')) return member;
    return member.startsWith('DEFAULT_') && this.transportNamed(target.expression) === 'tls' ? `tls.${member}` : null;
  }

  /** The TLS settings an options object of a connection states. */
  transportOptions(node) {
    const expr = node ? unwrap(node) : undefined;
    if (!expr || !ts.isObjectLiteralExpression(expr)) return {};
    return this.optionsOf(expr, TLS_OPTIONS);
  }

  /** Every use in this file, in source order. */
  uses() {
    const found = [];
    const add = (node, use) => {
      found.push({ file: this.file, ...this.position(node), symbol: this.symbolOf(node), ...use });
    };
    const aliasDeclarations = this.aliasNodes;

    const platformUse = (node, named, args, form) => {
      const row = own(PLATFORM, named.fn);
      const { algorithm, parameters } = this.describePlatform(named.fn, args);
      add(node, {
        source: row && row[0].endsWith('transport') ? 'platform network module' : named.fn === 'Math.random' ? 'JavaScript language' : 'platform crypto module',
        api: named.fn,
        call: form === 'mention' ? `${named.fn} (named, not called here)` : named.via ? `${named.fn} through ${named.via}` : named.fn,
        operation: row ? row[0] : NOT_CLASSIFIED,
        primitive: row ? row[1] : 'unknown',
        functions: row ? row[2] : ['unknown'],
        algorithm,
        parameters,
      });
    };

    const nobleLoaded = [...this.modules].some((spec) => spec.startsWith(NOBLE_PQ));
    const visit = (node) => {
      if (ts.isCallExpression(node) || ts.isNewExpression(node)) {
        const named = this.calleeOf(node);
        if (named) {
          platformUse(node, named, node.arguments ?? [], 'call');
          for (const arg of node.arguments ?? []) visit(arg);
          // A chain such as createHash(..).update(..) is read through its receiver.
          return;
        }
        const callee = unwrap(node.expression);
        const member = callee ? memberName(callee) : null;
        if (callee && member === null && this.packageOf(callee)) this.packageUse(add, node, callee);
        if (member !== null) {
          const receiver = this.textOf(callee.expression);
          if (nobleLoaded && own(NOBLE_METHODS, member)) {
            const algorithm = this.nobleAlgorithm(callee.expression);
            const [operation, functions] = NOBLE_METHODS[member];
            add(node, {
              source: NOBLE_PQ,
              api: `${algorithm ? algorithm.object : 'unknown'}.${member}`,
              call: `${receiver}.${member}`,
              operation,
              primitive: algorithm ? algorithm.primitive : 'unknown',
              functions,
              algorithm: algorithm ? algorithm.name : NOT_CLASSIFIED,
              parameters: algorithm ? { parameterSet: algorithm.name } : {},
              family: 'post-quantum',
            });
          } else if (this.packageOf(callee)) {
            this.packageUse(add, node, callee);
          }
        }
      } else if (ts.isBinaryExpression(node) && this.tlsSetting(node.left) !== null) {
        const name = this.tlsSetting(node.left);
        add(node, {
          source: 'platform network module', api: name, call: `${this.textOf(node.left)} (set here)`, operation: 'set transport',
          primitive: 'other', functions: ['other'], algorithm: 'TLS as this setting changes it',
          parameters: { value: this.shown(this.valueOf(node.right)) },
        });
      } else if (!isFunctionLike(node)) {
        const named = this.functionNamed(node);
        if (named && unwrap(node) === node) {
          const parent = node.parent;
          const isCallee = parent && (ts.isCallExpression(parent) || ts.isNewExpression(parent)) && parent.expression === node;
          const declares = this.declaringAlias(node, aliasDeclarations);
          const isName =
            parent &&
            (parent.name === node ||
              (ts.isBindingElement(parent)) ||
              ts.isImportSpecifier(parent) ||
              ts.isExportSpecifier(parent) ||
              (ts.isPropertyAccessExpression(parent) && parent.name === node) ||
              (ts.isBinaryExpression(parent) && parent.left === node) ||
              ts.isTypeQueryNode(parent) ||
              ts.isShorthandPropertyAssignment(parent) === false && ts.isPropertyAssignment(parent) && parent.name === node);
          if (!isCallee && !declares && !isName && !this.inType(node)) {
            platformUse(node, named, [], 'mention');
            return;
          }
        }
      }
      ts.forEachChild(node, visit);
    };
    visit(this.source);
    return found;
  }

  /** The crypto package a callee expression starts from, or undefined. */
  packageOf(callee) {
    let root = unwrap(callee);
    while (root && (ts.isPropertyAccessExpression(root) || ts.isElementAccessExpression(root) || ts.isCallExpression(root))) {
      root = unwrap(root.expression);
    }
    return root && ts.isIdentifier(root) ? this.packageBindings.get(root.text) : undefined;
  }

  packageUse(add, node, callee) {
    const text = this.textOf(callee);
    const algorithm = this.nobleAlgorithm(callee);
    add(node, {
      source: this.packageOf(callee),
      api: text,
      call: text,
      operation: NOT_CLASSIFIED,
      primitive: 'unknown',
      functions: ['unknown'],
      algorithm: algorithm ? algorithm.name : NOT_CLASSIFIED,
      parameters: {},
    });
  }

  inType(node) {
    for (let current = node.parent; current; current = current.parent) {
      if (ts.isTypeNode(current)) return true;
      if (ts.isStatement(current)) return false;
    }
    return false;
  }

  /** Whether a mention sits in the initializer that makes a name an alias. */
  declaringAlias(node, aliasDeclarations) {
    for (let current = node.parent; current; current = current.parent) {
      if (isFunctionLike(current)) return false;
      if (aliasDeclarations.has(current)) return true;
      if (ts.isVariableDeclaration(current)) return aliasDeclarations.has(current.name) || ts.isObjectBindingPattern(current.name);
      if (ts.isBinaryExpression(current) && current.operatorToken.kind === ts.SyntaxKind.EqualsToken && aliasDeclarations.has(unwrap(current.left))) return true;
      if (ts.isStatement(current)) return false;
    }
    return false;
  }

  /** The @noble/post-quantum algorithm object a receiver expression leads to. */
  nobleAlgorithm(receiver) {
    const read = (text) => {
      const match = NOBLE_ALGORITHM.exec(text);
      if (!match) return null;
      const kinds = { ml_dsa: ['ML-DSA', 'signature'], ml_kem: ['ML-KEM', 'kem'], slh_dsa: ['SLH-DSA', 'signature'] };
      const [label, primitive] = kinds[match[1]];
      return { object: match[0], name: `${label}-${match[2].replace(/_/g, '-').toUpperCase()}`, primitive };
    };
    const text = this.textOf(receiver);
    const direct = read(text);
    if (direct) return direct;
    let root = unwrap(receiver);
    while (root && (ts.isCallExpression(root) || ts.isPropertyAccessExpression(root))) root = unwrap(root.expression);
    if (!root || !ts.isIdentifier(root)) return null;
    let declared = null;
    const visit = (node) => {
      if (declared) return;
      if ((ts.isFunctionDeclaration(node) || ts.isVariableDeclaration(node)) && node.name && ts.isIdentifier(node.name) && node.name.text === root.text) {
        const body = ts.isFunctionDeclaration(node) ? node.body : node.initializer;
        if (body) declared = read(body.getText(this.source).replace(/\/\/.*$/gm, ''));
      }
      ts.forEachChild(node, visit);
    };
    visit(this.source);
    return declared;
  }
}

/** The options of a connection that choose its TLS protocol, suites or checks. */
const TLS_OPTIONS = [
  'minVersion', 'maxVersion', 'secureProtocol', 'ciphers', 'ecdhCurve', 'sigalgs', 'rejectUnauthorized',
  'ca', 'agent', 'dispatcher', 'secureContext', 'checkServerIdentity', 'honorCipherOrder',
];

/** What protects a connection opened with a function of the runtime. */
function transportAlgorithm(fn) {
  if (fn === 'fetch') return 'TLS chosen by the runtime, only when the address is https';
  if (fn === 'WebSocket') return 'TLS chosen by the runtime, only when the address is wss';
  if (/^(http|net)\./.test(fn)) return 'none: a connection with no TLS';
  if (fn === 'http2.connect') return 'TLS chosen by the runtime, only when the address is https';
  return 'TLS chosen by the runtime';
}

const DIGESTS = {
  sha1: ['SHA-1', 160], 'sha-1': ['SHA-1', 160], sha224: ['SHA-224', 224], sha256: ['SHA-256', 256],
  'sha-256': ['SHA-256', 256], sha384: ['SHA-384', 384], 'sha-384': ['SHA-384', 384], sha512: ['SHA-512', 512],
  'sha-512': ['SHA-512', 512], md5: ['MD5', 128], 'sha3-256': ['SHA3-256', 256], 'sha3-512': ['SHA3-512', 512],
};

function digestName(value) {
  const known = own(DIGESTS, String(value).toLowerCase());
  return known ? known[0] : String(value);
}

function digestParameters(value) {
  const known = own(DIGESTS, String(value).toLowerCase());
  return known ? { digestBits: known[1] } : {};
}

function cipherParameters(value) {
  const match = /^([a-z0-9]+?)-?(128|192|256)?-([a-z0-9]+)$/i.exec(String(value));
  if (!match) return { algorithm: String(value), parameters: {} };
  const parameters = {};
  if (match[2]) parameters.keyBits = Number(match[2]);
  parameters.mode = match[3].toUpperCase();
  return { algorithm: String(value).toUpperCase(), parameters };
}

function keyTypeName(value) {
  const names = { ed25519: 'Ed25519', ed448: 'Ed448', x25519: 'X25519', x448: 'X448', rsa: 'RSA', 'rsa-pss': 'RSA-PSS', ec: 'EC', dsa: 'DSA', dh: 'DH', hmac: 'HMAC', aes: 'AES' };
  return own(names, String(value).toLowerCase()) ?? String(value);
}

// ---------------------------------------------------------------------------
// Python
// ---------------------------------------------------------------------------

/** The uses in the Python files under `root`, read by scripts/crypto_uses.py. */
function scanPython(root) {
  const files = listFiles(root, /\.pyi?$/);
  if (files.length === 0) return [];
  const failures = [];
  for (const python of [process.env.PYTHON, 'python3', 'python'].filter(Boolean)) {
    const result = spawnSync(python, ['-I', path.join(HERE, 'crypto_uses.py')], {
      input: JSON.stringify({ root, files }),
      encoding: 'utf8',
      maxBuffer: 64 * 1024 * 1024,
    });
    if (result.status === 0) return JSON.parse(result.stdout);
    failures.push(`${python}: ${result.error ? result.error.message : result.stderr.trim()}`);
  }
  throw new Error(
    `The Python files need a Python 3.9 or later on PATH, or named in the PYTHON environment variable.\n  ${failures.join('\n  ')}`,
  );
}

// ---------------------------------------------------------------------------
// Settings: what the lockfile and the release sign and check
// ---------------------------------------------------------------------------

/** What a workflow step or a shell line does with cryptography, by what it names. */
const SETTINGS = [
  { find: /\bnpm publish\b.*--provenance\b/, api: 'npm publish --provenance', operation: 'sign', library: 'npm', version: 'the npm of the release runner; not pinned here' },
  { find: /\buses:\s*pypa\/gh-action-pypi-publish@(\S+)/, api: 'pypa/gh-action-pypi-publish', operation: 'sign', library: 'pypa/gh-action-pypi-publish' },
  { find: /\buses:\s*(?:actions\/attest[\w-]*|sigstore\/[\w-]+|slsa-framework\/\S+?)@(\S+)/, api: 'attestation action', operation: 'sign', library: 'the action named in the step' },
  { find: /(?:^|[\s|;(])(?:cosign|gpg2?|minisign|signify|ssh-keygen|openssl)\s/, api: 'signing or key command', operation: NOT_CLASSIFIED, library: 'the command named in the step' },
  { find: /\b(?:sha(\d+)sum|shasum)\b/, api: 'checksum command', operation: 'hash', library: 'the shell of the runner' },
];

const OUTSIDE = 'chosen by the publishing client, not named in this repository';

function setting(file, line, column, symbol, api, use) {
  return {
    file, line, column, symbol, api, call: api, group: SETTING, source: 'setting', primitive: 'signature',
    functions: [use.operation === 'sign' ? 'sign' : use.operation === 'verify' ? 'verify' : 'other'],
    algorithm: OUTSIDE, parameters: {}, ...use,
  };
}

function scanSettings(root) {
  const found = [];
  const position = (text, index) => {
    const before = text.slice(0, index).split('\n');
    return [before.length, before[before.length - 1].length + 1];
  };

  const manifest = readText(root, 'package.json');
  if (manifest !== null && JSON.parse(manifest).publishConfig?.provenance === true) {
    const [line, column] = position(manifest, manifest.search(/"provenance"\s*:\s*true/));
    found.push(setting('package.json', line, column, 'publishConfig', 'provenance', {
      operation: 'sign', library: 'npm', version: 'the npm that publishes; not pinned here',
    }));
  }

  for (const file of listFiles(root, /^(package-lock|npm-shrinkwrap)\.json$/)) {
    const text = readText(root, file);
    const seen = new Set();
    for (const match of text.matchAll(/"integrity"\s*:\s*"([a-z0-9]+)-/g)) {
      if (seen.has(match[1])) continue;
      seen.add(match[1]);
      const [line, column] = position(text, match.index);
      found.push(setting(file, line, column, 'packages', `integrity ${match[1]}`, {
        operation: 'verify', primitive: 'hash', library: 'npm', version: 'the npm that installs; not pinned here',
        algorithm: digestName(match[1]), parameters: { ...digestParameters(match[1]) },
      }));
    }
  }

  const steps = listFiles(root, /\.(sh|bash)$/);
  const workflows = path.join(root, '.github', 'workflows');
  if (fs.existsSync(workflows)) {
    for (const name of fs.readdirSync(workflows).sort()) if (/\.ya?ml$/.test(name)) steps.push(`.github/workflows/${name}`);
  }
  for (const file of steps) {
    let step = '(file)';
    readText(root, file).split('\n').forEach((text, index) => {
      const named = /^\s*-?\s*name:\s*(.+?)\s*$/.exec(text);
      if (named) step = named[1].replace(/^(['"])(.*)\1$/, '$2');
      if (named || /^\s*#/.test(text)) return;
      const code = text.replace(/\s#.*$/, '');
      for (const row of SETTINGS) {
        const match = row.find.exec(code);
        if (!match) continue;
        const digest = row.operation === 'hash';
        found.push(setting(file, index + 1, match.index + 1, step, row.api, {
          operation: row.operation, library: row.library, version: row.version ?? match[1] ?? NOT_VERIFIED,
          ...(digest ? { primitive: 'hash', algorithm: match[1] ? digestName(`sha${match[1]}`) : NOT_CLASSIFIED } : {}),
        }));
      }
    });
  }
  return found;
}

// ---------------------------------------------------------------------------
// Detection rules about the keys of other people
// ---------------------------------------------------------------------------

function scanRules(root) {
  const found = [];
  for (const file of listFiles(root, /^patterns\.json$/)) {
    const text = readText(root, file);
    const lines = text.split('\n');
    for (const rule of JSON.parse(text).patterns ?? []) {
      if (rule.class !== 'CREDENTIAL') continue;
      const line = lines.findIndex((l) => l.includes(`"id": ${JSON.stringify(rule.id)}`)) + 1;
      found.push({
        file, line, column: lines[line - 1].indexOf('"id"') + 1, symbol: rule.id, api: 'pattern', call: 'a regular expression',
        group: RULE, source: 'pattern pack', library: 'the pattern pack', version: JSON.parse(text).packVersion,
        operation: 'detect', primitive: 'other', functions: ['other'], algorithm: 'none: a pattern, no cryptography', parameters: {},
      });
    }
  }
  return found;
}

// ---------------------------------------------------------------------------
// The libraries: their versions, and what the pinned version offers
// ---------------------------------------------------------------------------

/** The packages of the lockfile whose purpose is cryptography. */
function lockedPackages(root) {
  const locked = readJson(root, 'package-lock.json')?.packages ?? {};
  return Object.entries(locked)
    .map(([where, entry]) => ({ where, name: where.split('node_modules/').pop(), entry }))
    .filter(({ where, name }) => where !== '' && CRYPTO_PACKAGE.test(name))
    .map(({ where, name, entry }) => ({
      where, name, version: entry.version, installedFor: entry.dev || entry.devOptional ? 'development only' : 'the published package',
      integrity: digestName(String(entry.integrity ?? NOT_VERIFIED).split('-')[0]),
    }))
    .sort((a, b) => (a.where < b.where ? -1 : 1));
}

/** The names a type declaration exports that belong to a post-quantum or hybrid scheme. */
const OFFERED = /export declare (?:const|function) ((?:ml_dsa|ml_kem|slh_dsa|falcon)\w*|(?:QSF|KitchenSink|XWing|MLKEM)\w*|combineSigners|combineKEMS)\b/g;

/**
 * What a library offers that is post-quantum or hybrid, read from the type
 * declarations of the version the lockfile pins. Any other library has no
 * file in the lockfile's tree, so nothing is said of it.
 */
function offers(root, library) {
  const pinned = readJson(root, 'package-lock.json')?.packages?.[`node_modules/${library}`]?.version;
  const dir = path.join(root, 'node_modules', library);
  if (pinned === undefined || !fs.existsSync(path.join(dir, 'package.json'))) return NOT_VERIFIED;
  if (JSON.parse(fs.readFileSync(path.join(dir, 'package.json'), 'utf8')).version !== pinned) return NOT_VERIFIED;
  const files = [];
  for (const name of fs.readdirSync(dir).sort()) {
    if (!name.endsWith('.d.ts')) continue;
    const names = [...fs.readFileSync(path.join(dir, name), 'utf8').matchAll(OFFERED)].map((match) => match[1]);
    if (names.length > 0) files.push(`${name}: ${names.join(', ')}`);
  }
  return files.length > 0 ? files.join('; ') : `none named in the type declarations of ${pinned}`;
}

/** The library that provides a use, and its version as this repository states it. */
function provider(root, use) {
  if (use.library !== undefined && use.version !== undefined) return { library: use.library, version: use.version };
  if (use.source === 'Python standard library') {
    const stated = /^requires-python\s*=\s*"([^"]+)"/m.exec(readText(root, 'python/pyproject.toml') ?? '');
    return { library: `Python ${use.library}`, version: stated ? `the Python that runs it, ${stated[1]} (python/pyproject.toml)` : NOT_VERIFIED };
  }
  if (/^(platform |JavaScript )/.test(use.source)) {
    const engine = readJson(root, 'package.json')?.engines?.node;
    const module = use.source === 'platform crypto module' ? 'crypto' : use.api.includes('.') ? use.api.split('.')[0] : use.api;
    return { library: `Node.js ${module}`, version: engine ? `the Node.js that runs it, ${engine} (package.json)` : 'the Node.js that runs it; package.json states none' };
  }
  const version = readJson(root, 'package-lock.json')?.packages?.[`node_modules/${use.source}`]?.version;
  return { library: use.source, version: version ? `${version} (package-lock.json)` : NOT_VERIFIED };
}

// ---------------------------------------------------------------------------
// The whole repository
// ---------------------------------------------------------------------------

function resolveSpecifier(fromFile, spec, scans) {
  const base = path.posix.normalize(path.posix.join(path.posix.dirname(fromFile), spec));
  const stem = base.replace(/\.[cm]?js$/, '');
  for (const candidate of [base, `${stem}.ts`, `${stem}.mts`, `${stem}.mjs`, `${stem}.js`, `${base}/index.ts`]) {
    if (scans.has(candidate)) return scans.get(candidate);
  }
  return undefined;
}

/** The uses under `root`, without the recorded facts. */
export function scan(root = REPO_ROOT) {
  const scans = new Map();
  for (const file of listFiles(root, /\.(ts|tsx|mts|cts|js|jsx|mjs|cjs)$/)) {
    scans.set(file, new FileScan(file, fs.readFileSync(path.join(root, file), 'utf8')));
  }
  for (const [file, fileScan] of scans) {
    fileScan.resolveLocal = (spec) => resolveSpecifier(file, spec, scans);
  }
  for (let round = 0; round < 8; round++) {
    let changed = false;
    for (const fileScan of scans.values()) if (fileScan.bindRound()) changed = true;
    if (!changed) break;
  }
  const uses = [];
  for (const fileScan of scans.values()) uses.push(...fileScan.uses());
  uses.push(...scanPython(root), ...scanSettings(root), ...scanRules(root));
  for (const use of uses) use.group ??= groupOf(use.file);
  return uses.sort((a, b) =>
    a.file < b.file ? -1 : a.file > b.file ? 1 : a.line - b.line || a.column - b.column,
  );
}

const POST_QUANTUM = /\b(ML-DSA|ML-KEM|SLH-DSA)\b/;

/** How long what a use protects must stay trusted, longest first. */
const LASTS = ['no end date', 'years', 'a release', 'a session', 'one call'];

/** What stands in for a hand-written record where the group says it all. */
const GROUP_RECORDS = {
  [TEST]: {
    protects: 'nothing outside a test run', kept: false, why: 'a test run keeps nothing',
    lasts: 'one call', until: 'the end of the test run', replacedBy: 'Change it together with the code it tests.',
  },
  [RULE]: {
    protects: "a key of someone else, found in text and masked", kept: false, why: 'the rule matches text and makes no data',
    lasts: 'one call', until: 'the end of the scan', replacedBy: 'Nothing to replace: the rule follows the format of the key it looks for.',
  },
};

const isTransport = (use) => /transport$/.test(use.operation);

/** The family a use is counted under. */
function familyOf(use) {
  if (use.operation === 'detect') return 'none';
  if (isTransport(use)) return 'transport';
  if (use.kind === 'hybrid') return 'hybrid';
  if (use.kind === 'post-quantum') return 'post-quantum';
  if (use.algorithm === OUTSIDE) return 'signature, algorithm not named here';
  if (use.primitive === 'hash') return 'hash';
  if (use.operation === 'encrypt' || use.operation === 'decrypt') return use.primitive === 'pke' ? 'classical public-key encryption' : 'symmetric';
  if (use.operation === 'mac') return 'message authentication';
  if (use.operation === 'derive key') return 'key derivation';
  if (use.operation === 'random') return 'random';
  if (use.operation === 'compare') return 'comparison';
  if (/^(agree|encapsulate|decapsulate) key$/.test(use.operation) || /^X(25519|448)$/.test(use.algorithm)) return 'classical key agreement';
  if (use.operation === NOT_CLASSIFIED) return NOT_CLASSIFIED;
  return 'classical signature';
}

/** The families counted at the top even when no use belongs to one. */
const ALWAYS_COUNTED = ['classical signature', 'post-quantum', 'hybrid', 'symmetric', 'hash', 'key derivation', 'transport'];

/** Whether the code names one algorithm for the use and offers no choice of another. */
function isFixed(use) {
  if (isTransport(use) || ['random', 'compare', 'detect', NOT_CLASSIFIED].includes(use.operation)) return false;
  return use.algorithm !== OUTSIDE && !String(use.algorithm).includes('`');
}

/** The uses under `root`, each with its recorded facts. */
export function inventory(root = REPO_ROOT) {
  const uses = scan(root);
  const records = readJson(root, USES_PATH) ?? {};
  const matched = new Set();
  const offered = new Map();
  for (const use of uses) {
    const key = `${use.symbol}/${use.api}`;
    const stated = records[use.file]?.[key];
    if (stated) matched.add(`${use.file} ${key}`);
    const record = stated || GROUP_RECORDS[use.group] ? { ...GROUP_RECORDS[use.group], ...stated } : undefined;
    use.key = key;
    if (use.algorithm === null) {
      use.algorithm = record?.keyAlgorithm ? record.keyAlgorithm : 'set by the key';
      if (record?.keyAlgorithm) use.parameters = { ...use.parameters, algorithmFrom: 'the key; the call names none' };
    }
    if (record?.address) use.parameters = { ...use.parameters, defaultAddress: record.address };
    Object.assign(use, provider(root, use));
    if (!offered.has(use.library)) offered.set(use.library, offers(root, use.library));
    use.offers = use.group === RULE ? 'not applicable' : offered.get(use.library);
    use.protects = record?.protects ?? NOT_RECORDED;
    use.lasts = record?.lasts ?? NOT_RECORDED;
    use.until = record?.until ?? NOT_RECORDED;
    use.replacedBy = record?.replacedBy ?? NOT_RECORDED;
    if (!record) {
      use.namedIn = NOT_RECORDED;
      use.replaceable = NOT_RECORDED;
    } else if (use.algorithm === OUTSIDE) {
      use.namedIn = record.why ?? NOT_VERIFIED;
      use.replaceable = 'not here';
    } else if (record.namedIn) {
      use.namedIn = `named in ${record.namedIn}`;
      use.replaceable = 'yes';
    } else if (use.operation === 'random') {
      use.namedIn = 'random bytes read the same whichever generator made them';
      use.replaceable = 'yes';
    } else if (use.operation === 'compare') {
      use.namedIn = 'a comparison produces no data';
      use.replaceable = 'yes';
    } else if (record.kept === false) {
      use.namedIn = record.why ?? 'nothing made here is read back after the process ends';
      use.replaceable = 'yes';
    } else {
      use.namedIn = record.why ?? 'the data does not name the algorithm';
      use.replaceable = 'no';
    }
    use.kind =
      record?.kind ??
      (use.operation === 'detect' || String(use.algorithm).startsWith('none:')
        ? 'none'
        : use.algorithm === OUTSIDE || isTransport(use)
          ? NOT_VERIFIED
          : POST_QUANTUM.test(use.algorithm)
            ? 'post-quantum'
            : 'classical only');
    use.family = familyOf(use);
    use.fixed = isFixed(use);
  }
  const stale = [];
  for (const [file, byKey] of Object.entries(records)) {
    if (file.startsWith('//')) continue;
    for (const key of Object.keys(byKey)) if (!matched.has(`${file} ${key}`)) stale.push(`${file} ${key}`);
  }
  return { uses, stale };
}

const OWN_GROUPS = [SHIPPED, SCRIPT, SETTING];
const APART_GROUPS = [TEST, RULE, VENDORED];

const inGroups = (uses, groups) => uses.filter((use) => groups.includes(use.group));

/** The counts at the top of the page, over the uses that are not listed apart. */
export function summarize(uses) {
  const own = inGroups(uses, OWN_GROUPS);
  const families = new Map(ALWAYS_COUNTED.map((family) => [family, 0]));
  for (const use of own) families.set(use.family, (families.get(use.family) ?? 0) + 1);
  const things = new Map();
  for (const use of own) {
    if (!LASTS.includes(use.lasts)) continue;
    const thing = things.get(use.protects) ?? { protects: use.protects, lasts: use.lasts, until: use.until, uses: [] };
    if (LASTS.indexOf(use.lasts) < LASTS.indexOf(thing.lasts)) Object.assign(thing, { lasts: use.lasts, until: use.until });
    thing.uses.push(use);
    things.set(use.protects, thing);
  }
  return {
    own: own.length,
    groups: Object.fromEntries([...OWN_GROUPS, ...APART_GROUPS].map((group) => [group, inGroups(uses, [group]).length])),
    families: Object.fromEntries(families),
    fixed: own.filter((use) => use.fixed).length,
    noWayOut: own.filter((use) => use.fixed && use.replaceable === 'no').length,
    breaksOldRecords: own.filter((use) => use.replaceable === 'no').length,
    chosenOutside: own.filter((use) => use.replaceable === 'not here').length,
    longest: [...things.values()].sort((a, b) => LASTS.indexOf(a.lasts) - LASTS.indexOf(b.lasts)).slice(0, 3),
  };
}

function parametersText(parameters) {
  return Object.entries(parameters)
    .map(([name, value]) => `${name}=${value}`)
    .join(', ');
}

/**
 * The function a use sits in, as it is shown. The names of some tests run past
 * 39 characters, and a credential scanner reads a run that long as a secret.
 * The line is what finds the use; the records are keyed by the whole name.
 */
const shownSymbol = (use) => use.symbol.replace(/\w{40,}/g, (name) => `${name.slice(0, 36)}...`);

const refOf = (use) => `crypto:${use.file}:${use.line}:${use.column}`;

function cryptoProperties(use) {
  if (isTransport(use)) {
    return { assetType: 'protocol', protocolProperties: { type: use.algorithm.startsWith('TLS') ? 'tls' : 'other' } };
  }
  const algorithmProperties = {
    primitive: use.primitive,
    executionEnvironment: 'software-plain-ram',
    implementationPlatform: 'generic',
    cryptoFunctions: use.functions,
  };
  const size = use.parameters.keyBits ?? use.parameters.digestBits ?? use.parameters.parameterSet;
  if (size !== undefined) algorithmProperties.parameterSetIdentifier = String(size);
  const curve = use.parameters.curve ?? use.parameters.namedCurve;
  if (curve !== undefined) algorithmProperties.curve = String(curve);
  if (use.parameters.mode !== undefined) {
    const mode = String(use.parameters.mode).toLowerCase();
    algorithmProperties.mode = ['cbc', 'ecb', 'ccm', 'gcm', 'cfb', 'ofb', 'ctr'].includes(mode) ? mode : 'other';
    if (mode === 'gcm' || mode === 'ccm') algorithmProperties.primitive = 'ae';
  }
  return { assetType: 'algorithm', algorithmProperties };
}

/**
 * The CycloneDX document for a list of uses, the locked packages and a
 * package.json. It names the package and not its version: it describes the
 * source it is committed with, and a release that changes the version alone
 * changes no use.
 */
export function buildCbom(uses, packages, manifest) {
  const rootRef = `pkg:npm/${manifest.name}`;
  const components = uses.map((use) => ({
    type: use.group === RULE ? 'data' : 'cryptographic-asset',
    'bom-ref': refOf(use),
    name: use.algorithm,
    ...(use.group === RULE ? {} : { cryptoProperties: cryptoProperties(use) }),
    evidence: {
      occurrences: [
        { location: use.file, line: use.line, offset: use.column, symbol: shownSymbol(use), additionalContext: use.call },
      ],
    },
    properties: [
      ['listed-as', use.group],
      ['operation', use.operation],
      ['source', use.source],
      ['parameters', parametersText(use.parameters)],
      ['library', use.library],
      ['library-version', use.version],
      ['library-offers', use.offers],
      ['protects', use.protects],
      ['trusted-for', use.lasts],
      ['trusted-until', use.until],
      ['kind', use.kind],
      ['family', use.family],
      ['fixed-in-code', use.fixed ? 'yes' : 'no'],
      ['algorithm-named-in', use.namedIn],
      ['replaceable', use.replaceable],
      ['replacement', use.replacedBy],
    ].map(([name, value]) => ({ name: `aicomply:${name}`, value: String(value) })),
  }));
  const libraries = packages.map((entry) => ({
    type: 'library',
    'bom-ref': `lock:${entry.where}`,
    name: entry.name,
    version: entry.version,
    purl: `pkg:npm/${entry.name.replace(/^@/, '%40')}@${entry.version}`,
    properties: [{ name: 'aicomply:installed-for', value: entry.installedFor }],
  }));
  const summary = summarize(uses);
  const facts = [
    ['uses', summary.own],
    ...Object.entries(summary.groups).map(([group, count]) => [`listed-as:${group}`, count]),
    ...Object.entries(summary.families).map(([family, count]) => [`family:${family}`, count]),
    ['fixed-in-code', summary.fixed],
    ['fixed-in-code-with-no-way-out', summary.noWayOut],
    ['replacement-breaks-old-records', summary.breaksOldRecords],
    ['chosen-outside-this-repository', summary.chosenOutside],
  ];
  return {
    $schema: `http://cyclonedx.org/schema/bom-${SPEC_VERSION}.schema.json`,
    bomFormat: 'CycloneDX',
    specVersion: SPEC_VERSION,
    version: 1,
    metadata: {
      component: { type: 'application', 'bom-ref': rootRef, name: manifest.name, purl: rootRef },
      properties: facts.map(([name, value]) => ({ name: `aicomply:summary:${name}`, value: String(value) })),
    },
    components: [...components, ...libraries],
    dependencies: [{ ref: rootRef, dependsOn: [...components, ...libraries].map((component) => component['bom-ref']) }],
  };
}

function cell(text) {
  return String(text).replace(/\|/g, '\\|').replace(/\s+/g, ' ');
}

const plural = (count, one, many = `${one}s`) => `${count} ${count === 1 ? one : many}`;

function tableOf(uses) {
  const lines = [
    '| Where | Operation | Algorithm and parameters | Provided by | Protects | Trusted for | Kind | Replaceable | How it would be replaced |',
    '| --- | --- | --- | --- | --- | --- | --- | --- | --- |',
  ];
  for (const use of uses) {
    const parameters = parametersText(use.parameters);
    const cells = [
      `\`${use.file}:${use.line}\` in \`${shownSymbol(use)}\``,
      use.operation,
      `${use.algorithm}${parameters ? ` (${parameters})` : ''}; called as \`${use.call}\``,
      `${use.library}, ${use.version}`,
      use.protects,
      use.lasts === NOT_RECORDED ? NOT_RECORDED : `${use.lasts}: ${use.until}`,
      use.kind,
      use.replaceable === NOT_RECORDED ? NOT_RECORDED : `${use.replaceable}: ${use.namedIn}`,
      use.replacedBy,
    ];
    lines.push(`| ${cells.map(cell).join(' | ')} |`);
  }
  return lines;
}

/** The page for a reader, made from the same uses as the CycloneDX document. */
export function buildTable(uses, packages) {
  const summary = summarize(uses);
  const where = (use) => `\`${use.file}:${use.line}\``;
  const offering = new Map();
  for (const use of inGroups(uses, OWN_GROUPS)) offering.set(use.library, use.offers);
  const lines = [
    '# Cryptography inventory',
    '',
    '<!-- Generated by scripts/generate-cbom.mjs. Do not edit: run `node scripts/generate-cbom.mjs`. -->',
    '',
    'This page lists every place this repository hashes, signs, verifies, encrypts, decrypts, derives a',
    'key, makes random bytes or opens a connection, in the TypeScript package, the Python package, the',
    'scripts around them and the settings that sign a release. It is written by',
    '`node scripts/generate-cbom.mjs`, which reads the source and the lockfile, and `npm test` fails when',
    'the page or the list behind it is out of date. The same list, in CycloneDX form with cryptographic',
    'properties, is [`cbom.cdx.json`](../cbom.cdx.json) at the root of the repository.',
    '',
    'The page states what this code calls. It makes no statement about the strength of an algorithm or',
    'about any standard or regulation.',
    '',
    '## Summary',
    '',
    `${plural(summary.own, 'use')}: ${OWN_GROUPS.map((group) => `${summary.groups[group]} in ${{ [SHIPPED]: 'shipped code', [SCRIPT]: 'repository scripts', [SETTING]: 'settings' }[group]}`).join(', ')}.`,
    `Listed apart and not counted below: ${plural(summary.groups[TEST], 'use')} in tests, ${plural(summary.groups[RULE], 'detection rule')}, ${plural(summary.groups[VENDORED], 'use')} in vendored code.`,
    '',
    '| Family | Uses |',
    '| --- | --- |',
    ...Object.entries(summary.families).map(([family, count]) => `| ${family} | ${count} |`),
    '',
    `- **One algorithm fixed in the code:** ${summary.fixed}. Of these, ${summary.noWayOut} with no way out: the data is kept and does not name the algorithm.`,
    `- **Cannot be replaced without breaking old records:** ${summary.breaksOldRecords}.`,
    `- **Algorithm chosen outside this repository:** ${summary.chosenOutside}.`,
    '',
    'What must stay trusted the longest:',
    '',
    ...summary.longest.map((thing, index) =>
      `${index + 1}. ${thing.protects} (${thing.lasts}: ${thing.until}): ${thing.uses.map(where).join(', ')}`),
    '',
    '## How to read the tables',
    '',
    '- **Where**: the file and line of the call, and the function it sits in.',
    '- **Operation** and **Algorithm and parameters**: read from the call. A value in backticks is an',
    '  expression the code computes at run time. `algorithmFrom=the key` means the call names no',
    '  algorithm and the key decides it.',
    '- **Provided by**: the library and the version this repository states for it.',
    '- **Protects** and **Trusted for**: what the result is used for, and how long that must hold.',
    '- **Kind**: `classical only`, `post-quantum`, `hybrid` when a classical and a post-quantum',
    '  algorithm are used together over the same data, `none` when there is no cryptography, and',
    '  `not verified` when something outside this repository chooses.',
    '- **Replaceable**: `yes` when the data the call produces names the algorithm, so a reader of old',
    '  data can tell which algorithm made it, or when nothing the call makes is read back later.',
    '  `no` when stored or sent data depends on the algorithm and does not name it. `not here` when',
    '  the algorithm is chosen outside this repository. The reason is in the same cell.',
    '',
    'Protects, Trusted for, Replaceable and How it would be replaced are recorded by hand in',
    '`scripts/crypto-uses.json`, one record for each function that holds a call, because they are facts',
    'about the data and not about the call. A call with no record shows `not recorded`, and `npm test`',
    'fails on it. Tests and detection rules share one record for each group.',
    '',
    `## The ${plural(summary.own, 'use')}`,
    '',
    ...tableOf(inGroups(uses, OWN_GROUPS)),
    '',
    '## What the pinned libraries offer',
    '',
    'The post-quantum and hybrid names in the type declarations of the version `package-lock.json` pins.',
    '`not verified` means the library has no file in the tree of the lockfile to read.',
    '',
    '| Library | Offers |',
    '| --- | --- |',
    ...[...offering].sort(([a], [b]) => (a < b ? -1 : 1)).map(([library, text]) => `| ${cell(library)} | ${cell(text)} |`),
    '',
    'Packages in `package-lock.json` whose purpose is cryptography:',
    '',
    '| Package | Version | Installed for | Pinned by |',
    '| --- | --- | --- | --- |',
    ...packages.map((entry) => `| \`${entry.where.replace(/^node_modules\//, '')}\` | ${entry.version} | ${entry.installedFor} | ${entry.integrity} |`),
    '',
  ];
  const titles = {
    [TEST]: ['Listed apart: tests', 'Uses in tests and their helpers. None runs in the published packages. A test that puts a stand-in in the place of `fetch` connects to nothing and is not a use.'],
    [RULE]: ['Listed apart: detection rules', 'Patterns that look for the keys of other people in text. They hold no key and do no cryptography. The Python package carries a copy of the same file.'],
    [VENDORED]: ['Listed apart: vendored code', 'Uses in code copied from another project.'],
  };
  for (const group of APART_GROUPS) {
    const [title, text] = titles[group];
    const listed = inGroups(uses, [group]);
    lines.push(`## ${title}`, '', text, '', ...(listed.length > 0 ? tableOf(listed) : ['None.']), '');
  }
  return lines.join('\n');
}

/** The bytes of both files for the repository under `root`. */
export function generate(root = REPO_ROOT) {
  const { uses, stale } = inventory(root);
  const manifest = readJson(root, 'package.json');
  const packages = lockedPackages(root);
  return {
    uses,
    stale,
    files: {
      [CBOM_PATH]: `${JSON.stringify(buildCbom(uses, packages, manifest), null, 2)}\n`,
      [TABLE_PATH]: buildTable(uses, packages),
    },
  };
}

/** Says which uses the committed list lacks, still holds, or states otherwise. */
function reportDrift(root, uses, expected) {
  let listed = [];
  try {
    listed = JSON.parse(fs.readFileSync(path.join(root, CBOM_PATH), 'utf8')).components.filter((c) => c.evidence);
  } catch {
    // A missing or unreadable file lists nothing; every use is then reported.
  }
  const at = (component) => {
    const { location, line, offset } = component.evidence.occurrences[0];
    return `${location}:${line}:${offset}`;
  };
  const committed = new Map(listed.map((component) => [at(component), JSON.stringify(component)]));
  const current = new Map(JSON.parse(expected).components.filter((c) => c.evidence).map((c) => [at(c), JSON.stringify(c)]));
  for (const use of uses) {
    const place = `${use.file}:${use.line}:${use.column}`;
    const said = `${use.file}:${use.line} ${use.operation}, ${use.algorithm} (${use.call})`;
    if (!committed.has(place)) process.stderr.write(`  not in the inventory: ${said}\n`);
    else if (committed.get(place) !== current.get(place)) process.stderr.write(`  listed otherwise in the inventory: ${said}\n`);
  }
  for (const place of committed.keys()) {
    if (!current.has(place)) process.stderr.write(`  no longer in the source: ${place}\n`);
  }
}

function main(argv) {
  const rootFlag = argv.indexOf('--root');
  const root = rootFlag >= 0 ? path.resolve(argv[rootFlag + 1] ?? '') : REPO_ROOT;
  const { uses, stale, files } = generate(root);
  if (argv.includes('--json')) {
    process.stdout.write(`${JSON.stringify(uses, null, 2)}\n`);
    return 0;
  }
  if (stale.length > 0) {
    process.stderr.write(
      `${USES_PATH} holds records that match no cryptographic use in the source:\n` +
        stale.map((entry) => `  ${entry}\n`).join('') +
        'Remove each, or rename it to the function that now holds the call.\n',
    );
    return 2;
  }
  if (argv.includes('--check')) {
    let failed = false;
    for (const [name, expected] of Object.entries(files)) {
      const committed = readText(root, name);
      if (committed === expected) continue;
      failed = true;
      process.stderr.write(`${name} is ${committed === null ? 'missing' : 'out of date'}.\n`);
    }
    if (!failed) return 0;
    reportDrift(root, uses, files[CBOM_PATH]);
    process.stderr.write(`Run: ${REGENERATE_COMMAND}\n`);
    return 1;
  }
  for (const [name, content] of Object.entries(files)) {
    fs.mkdirSync(path.dirname(path.join(root, name)), { recursive: true });
    fs.writeFileSync(path.join(root, name), content);
  }
  process.stdout.write(`Wrote ${CBOM_PATH} and ${TABLE_PATH}: ${plural(uses.length, 'entry', 'entries')}.\n`);
  for (const use of uses.filter((u) => u.protects === NOT_RECORDED)) {
    process.stdout.write(`  no record in ${USES_PATH}: "${use.file}" -> "${use.key}" (line ${use.line})\n`);
  }
  return 0;
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  // exitCode and not exit(): a long `--json` is still being written to a pipe.
  try {
    process.exitCode = main(process.argv.slice(2));
  } catch (error) {
    process.stderr.write(`${error.message}\n`);
    process.exitCode = 3;
  }
}
