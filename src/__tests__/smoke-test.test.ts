// The release smoke test, scripts/smoke-test.mjs, starts every program with an
// argument list and no shell, so it does the same in any checkout directory.
// The script is not run here, because it installs from the package registry.
// This suite reads its text instead: the one place a program is started, the
// calls that reach it, the arguments given to npm, and the one place a shell
// is asked for. It also runs the check of the filename `npm pack --json`
// prints, scripts/smoke-test-paths.mjs, in a child Node process, since that
// module is an ES module and this suite is not.
import { spawnSync } from 'node:child_process';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { pathToFileURL } from 'node:url';

const REPO_ROOT = path.resolve(__dirname, '..', '..');
const SCRIPT = path.join(REPO_ROOT, 'scripts', 'smoke-test.mjs');
const PATHS_MODULE = path.join(REPO_ROOT, 'scripts', 'smoke-test-paths.mjs');

const TEXT = fs.readFileSync(SCRIPT, 'utf8');
// The text without its comment lines, so that a comment may name what the code
// must not hold.
const CODE = TEXT.split('\n')
  .filter((line) => !line.trimStart().startsWith('//'))
  .join('\n');

const QUOTES = ["'", '"', '`'];
const OPENERS = ['(', '[', '{'];
const CLOSERS = [')', ']', '}'];

// The arguments of every call of `name` in `code`, each as the text between
// its top-level commas. The definition `function name(` is not a call. Quoted
// text is skipped whole, so a bracket or comma inside it does not count.
function callsOf(code: string, name: string): string[][] {
  const calls: string[][] = [];
  const opening = new RegExp(`(?<![\\w.$])${name}\\(`, 'g');
  let found: RegExpExecArray | null;
  while ((found = opening.exec(code)) !== null) {
    if (/function\s+$/.test(code.slice(0, found.index))) continue;
    const args: string[] = [];
    let current = '';
    let depth = 0;
    let quote = '';
    let i = found.index + found[0].length;
    for (; i < code.length; i++) {
      const ch = code[i];
      if (quote !== '') {
        current += ch;
        if (ch === '\\') current += code[++i];
        else if (ch === quote) quote = '';
        continue;
      }
      if (QUOTES.includes(ch)) quote = ch;
      else if (OPENERS.includes(ch)) depth++;
      else if (CLOSERS.includes(ch)) {
        if (depth === 0) break;
        depth--;
      } else if (ch === ',' && depth === 0) {
        args.push(current.trim());
        current = '';
        continue;
      }
      current += ch;
    }
    if (i === code.length) throw new Error(`the call of ${name} at offset ${found.index} is not closed`);
    if (current.trim() !== '') args.push(current.trim());
    calls.push(args);
  }
  return calls;
}

// The elements of the array literal `text`, or null when it is not one.
function elementsOf(text: string): string[] | null {
  if (!text.startsWith('[') || !text.endsWith(']')) return null;
  return callsOf(`list(${text.slice(1, -1)})`, 'list')[0];
}

// The body of `function name(` in `code`, up to the brace that closes it at
// the start of a line.
function functionBody(code: string, name: string): string {
  const start = code.indexOf(`function ${name}(`);
  const end = code.indexOf('\n}\n', start);
  if (start === -1 || end === -1) throw new Error(`function ${name} was not found`);
  return code.slice(start, end);
}

const SINGLE_QUOTED = /^'[^'\\`$\s]*'$/;

describe('scripts/smoke-test.mjs starts each program with an argument list and no shell', () => {
  it('the helpers of this suite read calls and their arguments', () => {
    const sample = "function f(a) {}\nf('a, b', [1, (2)], `x ${y}`);\ng.f(1);\nf(one);";
    expect(callsOf(sample, 'f')).toEqual([["'a, b'", '[1, (2)]', '`x ${y}`'], ['one']]);
    expect(elementsOf("['a', b, 'c d']")).toEqual(["'a'", 'b', "'c d'"]);
    expect(elementsOf('args')).toBeNull();
  });

  it('holds no execSync and imports only execFileSync from child_process', () => {
    expect(TEXT).not.toContain('execSync');
    const imports = [...CODE.matchAll(/import\s*\{([^}]*)\}\s*from\s*'(?:node:)?child_process'/g)].map((m) =>
      m[1].split(',').map((n) => n.trim()).filter((n) => n !== ''),
    );
    expect(imports).toEqual([['execFileSync']]);
    expect(CODE).not.toMatch(/\brequire\s*\(/);
    expect(CODE).not.toMatch(/\bimport\s*\(/);
  });

  it('starts a program in one place only, with a program and an argument list', () => {
    const starts = callsOf(CODE, 'execFileSync');
    expect(starts).toHaveLength(1);
    expect(starts[0].slice(0, 2)).toEqual(['program', 'args']);
    expect(starts[0]).toHaveLength(3);
    expect(functionBody(CODE, 'run')).toContain('execFileSync(program, args,');
  });

  it('no call passes a whole command as one string', () => {
    const calls = callsOf(CODE, 'run');
    // tar, the consumer script, and the two ways npm is started.
    expect(calls.map((args) => args[0]).sort()).toEqual(
      ["'tar'", 'process.execPath', 'process.execPath', "windows ? 'npm.cmd' : 'npm'"].sort(),
    );
    for (const args of calls) {
      // The program is a name: no template, and no quoted text holding a space.
      expect(args[0]).not.toContain('`');
      for (const literal of args[0].match(/'[^']*'|"[^"]*"/g) ?? []) expect(literal).not.toMatch(/\s/);
      // The arguments are a list, written out or handed on by the npm starter.
      expect(args.length).toBeGreaterThanOrEqual(2);
      expect(args[1] === 'args' || elementsOf(args[1]) !== null).toBe(true);
    }
    expect(calls.map((args) => args[1])).toEqual(
      expect.arrayContaining(["['-tzf', tarballPath]", "['smoke.mjs']"]),
    );
  });

  it('sets shell only in the npm starter, and only for Windows', () => {
    expect((CODE.match(/\bshell\b[^,;\n}]*/g) ?? []).map((use) => use.trim())).toEqual(['shell: windows']);
    const starter = functionBody(CODE, 'runNpm');
    expect(starter).toContain('shell: windows }');
    expect(starter).toContain("const windows = process.platform === 'win32';");
    expect(starter).toContain("run(windows ? 'npm.cmd' : 'npm', args, { ...opts, shell: windows }");
    // The npm that is running the script is started through the runtime, with no shell.
    expect(starter).toContain('process.env.npm_execpath');
    expect(starter).toContain("basename(execpath) === 'npm-cli.js' && existsSync(execpath)");
    expect(starter).toContain('run(process.execPath, [execpath, ...args], opts');
  });

  it('gives npm argument lists made of string literals only', () => {
    const lists = callsOf(CODE, 'runNpm').map((args) => elementsOf(args[0]));
    for (const list of lists) {
      expect(list).not.toBeNull();
      for (const element of list ?? []) expect(element).toMatch(SINGLE_QUOTED);
    }
    expect(lists).toEqual([
      ["'pack'", "'--json'"],
      ["'install'", "'--no-save'", "'--no-audit'", "'--no-fund'", "'./package.tgz'"],
    ]);
    // npm is reached through the starter only.
    expect(CODE.match(/'npm(?:\.cmd)?'/g)).toEqual(["'npm'", "'npm.cmd'", "'npm'"]);
  });

  it('packs in the package root, and installs the copied tarball in the consumer directory', () => {
    const [pack, install] = callsOf(CODE, 'runNpm');
    expect(pack[1]).toBe('{ cwd: pkgRoot }');
    expect(install[1]).toBe('{ cwd: tmpDir }');
    expect(CODE).toContain("copyFileSync(tarballPath, join(tmpDir, 'package.tgz'));");
  });

  it('checks the answer of npm pack before the filename is used', () => {
    const entry = CODE.indexOf('onlyPackEntry(JSON.parse(packOutput))');
    const checked = CODE.indexOf('tarballPath = tarballPathIn(pkgRoot, tarballName);');
    expect(entry).toBeGreaterThan(-1);
    expect(checked).toBeGreaterThan(entry);
    // Every other use of the path follows the check, and nothing else sets it.
    expect(CODE.match(/\btarballPath\s*=[^=]/g)).toHaveLength(1);
    const uses = [...CODE.matchAll(/\btarballPath\b/g)].map((m) => m.index).filter((at) => at > CODE.indexOf('try {'));
    expect(Math.min(...uses)).toBe(checked);
  });
});

type Outcome = { value: unknown } | { error: string };

// What the exported function `name` of scripts/smoke-test-paths.mjs does with
// each argument list of `cases`: the value it returns, or the message of the
// error it throws. Also what importing the module printed, which is nothing.
function outcomesOf(name: string, cases: unknown[][]): { outcomes: Outcome[]; exported: string[]; printed: string } {
  const source = [
    "import { readFileSync } from 'node:fs';",
    `import * as paths from ${JSON.stringify(pathToFileURL(PATHS_MODULE).href)};`,
    "const { name, cases } = JSON.parse(readFileSync(0, 'utf8'));",
    'const outcomes = cases.map((args) => {',
    '  try {',
    '    return { value: paths[name](...args) };',
    '  } catch (err) {',
    '    return { error: String(err.message) };',
    '  }',
    '});',
    "process.stdout.write('\\u0000' + JSON.stringify({ outcomes, exported: Object.keys(paths).sort() }));",
  ].join('\n');
  const run = spawnSync(process.execPath, ['--input-type=module', '--eval', source], {
    input: JSON.stringify({ name, cases }),
    encoding: 'utf8',
  });
  if (run.status !== 0) throw new Error(`${name} exited ${run.status}: ${run.stderr}`);
  const [printed, answer] = run.stdout.split('\u0000');
  return { ...JSON.parse(answer), printed: printed + run.stderr };
}

describe('scripts/smoke-test-paths.mjs checks the answer of npm pack --json', () => {
  const root = path.join(os.tmpdir(), 'smoke-test-root');

  it('exports the two checks and does nothing else when imported', () => {
    const { exported, printed } = outcomesOf('tarballPathIn', []);
    expect(exported).toEqual(['onlyPackEntry', 'tarballPathIn']);
    expect(printed).toBe('');
    const code = fs
      .readFileSync(PATHS_MODULE, 'utf8')
      .split('\n')
      .filter((line) => !line.trimStart().startsWith('//'))
      .join('\n');
    // Its top level holds the import of `path` and the two exported functions.
    const topLevel = code.split('\n').filter((line) => line !== '' && !/^[\s}]/.test(line));
    expect(topLevel).toEqual([
      "import { basename, dirname, resolve } from 'node:path';",
      'export function onlyPackEntry(answer) {',
      'export function tarballPathIn(pkgRoot, filename) {',
    ]);
  });

  it('returns the path of a file named directly in the package root', () => {
    const { outcomes } = outcomesOf('tarballPathIn', [
      [root, 'name-1.0.0.tgz'],
      [root, 'opena2a-aicomply-2.3.0.tgz'],
      [root + path.sep, 'name-1.0.0.tgz'],
    ]);
    expect(outcomes).toEqual([
      { value: path.join(root, 'name-1.0.0.tgz') },
      { value: path.join(root, 'opena2a-aicomply-2.3.0.tgz') },
      { value: path.join(root, 'name-1.0.0.tgz') },
    ]);
  });

  it('throws for a filename that is empty or not a string', () => {
    const cases = [[root, ''], [root, null], [root, 42], [root, ['name-1.0.0.tgz']], [root, {}], [root, true], [root]];
    const { outcomes } = outcomesOf('tarballPathIn', cases);
    expect(outcomes).toEqual(cases.map(() => ({ error: 'npm pack --json gave no tarball filename' })));
  });

  it('throws for a filename with a directory part, a separator of either kind, or an absolute path', () => {
    const names = [
      '../x.tgz',
      'a/b.tgz',
      'a\\b.tgz',
      '..\\x.tgz',
      './x.tgz',
      '.\\x.tgz',
      '/x.tgz',
      path.join(root, 'x.tgz'),
      path.resolve(os.tmpdir(), 'x.tgz'),
      'C:\\x.tgz',
      'C:/x.tgz',
      '\\\\host\\share\\x.tgz',
      'x.tgz/',
      '.',
      '..',
      'x\u0000.tgz',
    ];
    const { outcomes } = outcomesOf(
      'tarballPathIn',
      names.map((name) => [root, name]),
    );
    expect(outcomes).toEqual(
      names.map((name) => ({
        error: `npm pack --json gave the tarball filename ${JSON.stringify(name)}, which does not name a file directly in the package root`,
      })),
    );
  });

  it('returns the one entry of the answer, and throws for any other answer', () => {
    const entry = { filename: 'name-1.0.0.tgz', size: 1, entryCount: 1 };
    const refused = [null, {}, 'name-1.0.0.tgz', [], [entry, entry], [null], ['name-1.0.0.tgz'], [7]];
    const { outcomes } = outcomesOf('onlyPackEntry', [[[entry]], ...refused.map((answer) => [answer])]);
    expect(outcomes).toEqual([
      { value: entry },
      ...refused.map(() => ({ error: 'npm pack --json did not describe exactly one package' })),
    ]);
  });
});
