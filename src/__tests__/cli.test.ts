/**
 * CLI behavior tests. The CLI is the zero-integration try-path; these assert the
 * contract a consumer (or a CI gate) relies on: exit codes, masking, and output
 * shape. Detection accuracy itself is covered by the regex/dual-layer suites.
 */

import { constants as bufferConstants } from 'buffer';
import { execFileSync, spawn, spawnSync } from 'child_process';
import { createHash } from 'crypto';
import fs, { chmodSync, closeSync, mkdirSync, mkdtempSync, openSync, readFileSync, writeFileSync, rmSync } from 'fs';
import { EventEmitter } from 'events';
import { createServer, type Server } from 'net';
import { devNull, tmpdir } from 'os';
import { join } from 'path';
import { PassThrough, Readable } from 'stream';
import { serialize } from 'v8';
import { UTF8_CHUNK_BYTES, decodeInput, decodeName, filesGlob, locate, pathOf, run } from '../cli';
import { classifyWithRegex } from '../classifier/regex';
import { PACK_PATH, PACK_SHA256, PACK_VERSION, PATTERN_TYPES } from '../classifier/regex/pack';
import { PATTERNS, type PatternDefinition } from '../classifier/regex/patterns';
import { terminalLine, terminalText } from '../show-string';
import { packageVersion } from '../version';
import TERMINAL_GOLDEN from './fixtures/terminal-text.json';

/**
 * Records what is written to stdout and stderr. A write's callback is called
 * on the next tick, as a stream calls it once the chunk has been handled: the
 * CLI waits for one on stdout before it writes its stderr notes.
 */
function capture(): { out: string[]; err: string[]; restore: () => void } {
  const out: string[] = [];
  const err: string[] = [];
  const record = (chunks: string[]) => (c: unknown, ...rest: unknown[]) => {
    chunks.push(String(c));
    const done = rest.find((r): r is () => void => typeof r === 'function');
    if (done) process.nextTick(done);
    return true;
  };
  const outSpy = jest.spyOn(process.stdout, 'write').mockImplementation(record(out));
  const errSpy = jest.spyOn(process.stderr, 'write').mockImplementation(record(err));
  return { out, err, restore: () => { outSpy.mockRestore(); errSpy.mockRestore(); } };
}

const realFstatSync = fs.fstatSync;
const realReadFileSync = fs.readFileSync;
const realStatSync = fs.statSync;
const realReaddirSync = fs.readdirSync;

/** fstat of descriptor 0 returns the stats of `path` until the mocks are restored. */
function stdinIs(path: string): void {
  jest
    .spyOn(fs, 'fstatSync')
    .mockImplementation(((fd: number, options?: fs.StatOptions) =>
      fd === 0 ? fs.statSync(path) : realFstatSync(fd, options)) as typeof fs.fstatSync);
}

const realWriteSync = fs.writeSync;

/**
 * A write to descriptor 0 gives what it gives on a stdin that is open for
 * reading only, EBADF, or with `takes` what it gives on one that is open for
 * writing too, the number of bytes; the mocks are restored after each test.
 * The CLI makes such a write, of 0 bytes, to tell a closed stdin.
 */
function stdinTakesAWrite(takes: boolean): void {
  jest.spyOn(fs, 'writeSync').mockImplementation(((fd: number, ...rest: unknown[]) => {
    if (fd !== 0) return (realWriteSync as (...args: unknown[]) => number)(fd, ...rest);
    if (takes) return 0;
    throw Object.assign(new Error('EBADF: bad file descriptor, write'), { code: 'EBADF' });
  }) as typeof fs.writeSync);
}

/** What the line about inputs of 0 bytes ends with: what to pass, a command to run and where the help is. */
const NO_INPUT_NEXT =
  "Pass a file with content, as in 'aicomply scan ./file.txt', or pipe content to 'aicomply scan'. Try 'aicomply --help'.";

/** What every input object of --json says about the package and the pattern pack. */
const IDENTITY = {
  aicomplyVersion: packageVersion(),
  pack: { version: PACK_VERSION, sha256: PACK_SHA256 },
};

let dir: string;
beforeAll(() => { dir = mkdtempSync(join(tmpdir(), 'aicomply-cli-')); });
afterAll(() => { rmSync(dir, { recursive: true, force: true }); });
// A scan of files named without `-` reads fstat of descriptor 0, so each test
// starts with /dev/null there rather than the stdin the test runner was given.
// A scan of stdin asks whether descriptor 0 is closed, with fstat and a write
// of 0 bytes, so each test starts with a descriptor that refuses the write, as
// `< /dev/null` does.
beforeEach(() => {
  stdinIs(devNull);
  stdinTakesAWrite(false);
});
afterEach(() => jest.restoreAllMocks());

function fixture(name: string, content: string): string {
  const p = join(dir, name);
  writeFileSync(p, content, 'utf8');
  return p;
}

/** Serve `data` as stdin from a pipe, not a terminal; afterEach restores it. */
function pipeStdin(data: string | Buffer): void {
  const stream = Readable.from(data.length === 0 ? [] : [Buffer.from(data)]);
  jest.spyOn(process, 'stdin', 'get').mockReturnValue(stream as unknown as typeof process.stdin);
}

/**
 * Serve `size` bytes as stdin: `head`, then `fill` again and again, the last
 * copy cut to fit. The same `fill` buffer is served each time, so the test
 * holds the bytes once, in the buffer the CLI joins the chunks into;
 * afterEach restores stdin.
 */
function pipeRepeated(head: Buffer, fill: Buffer, size: number): void {
  function* chunks(): Generator<Buffer> {
    if (head.length > 0) yield head;
    for (let left = size - head.length; left > 0; left -= fill.length) {
      yield left >= fill.length ? fill : fill.subarray(0, left);
    }
  }
  const stream = Readable.from(chunks());
  jest.spyOn(process, 'stdin', 'get').mockReturnValue(stream as unknown as typeof process.stdin);
}

describe('aicomply CLI', () => {
  // The Guard preview caveat used to print ONLY when the Guard was inactive,
  // so it was shown when it was harmless and hidden the moment the Guard
  // started deciding verdicts. With a measured ~70% benign false-positive
  // rate, an unqualified `confidence 1.00` on plain English is the opposite
  // of empowering. Both directions are pinned here.
  function guardResult(classifier: 'guard' | 'regex') {
    return {
      verdict: 'VIOLATION' as const,
      violations: [{
        type: 'tool_misuse',
        value: 'some benign sentence',
        start: 0,
        end: 20,
        confidence: 1.0,
        classifier,
        view: 'normalized' as const,
      }],
      // Guard is ACTIVE in both cases. Only the finding's layer differs, so
      // the control cannot pass merely because the Guard was absent.
      classifierResults: { guard: { verdict: 'VIOLATION', violations: [] } },
    } as unknown as import('../types').ComplyResult;
  }

  it('discloses the preview caveat when a guard-layer finding is present', async () => {
    const { renderHuman } = await import('../cli');
    const cap = capture();
    try {
      renderHuman([{ label: 'x.txt', content: 'c' } as never], [guardResult('guard')]);
    } finally {
      cap.restore();
    }
    const text = cap.out.join('');
    expect(text).toMatch(/Semantic Guard layer: active \(preview\)/);
    expect(text).toMatch(/over-flags/);
    expect(text).toMatch(/advisory, not production gating/);
  });

  it('does not print the active caveat when every finding is regex-layer', async () => {
    // Control: the caveat must attach to guard findings, not to any violation.
    // Without this, the fix would spam the disclaimer on pure regex output.
    const { renderHuman } = await import('../cli');
    const cap = capture();
    try {
      renderHuman([{ label: 'x.txt', content: 'c' } as never], [guardResult('regex')]);
    } finally {
      cap.restore();
    }
    expect(cap.out.join('')).not.toMatch(/Semantic Guard layer: active/);
  });

  it('--version prints version and exits 0', async () => {
    const cap = capture();
    const code = await run(['--version']);
    cap.restore();
    expect(code).toBe(0);
    expect(cap.out.join('')).toMatch(/^\d+\.\d+\.\d+/);
  });

  // Drift guard: --version must match package.json (a CLI reporting the wrong
  // version was caught at release 2.2.1).
  it('--version matches package.json version', async () => {
    const pkg = require('../../package.json') as { version: string };
    const cap = capture();
    await run(['--version']);
    cap.restore();
    expect(cap.out.join('').trim()).toBe(pkg.version);
  });

  // package.json is the one version source: `npm version` bumps only that file,
  // so --version must follow it rather than a literal in the CLI source.
  it('--version reports the version package.json holds at run time', async () => {
    const realRead = fs.readFileSync;
    const readSpy = jest
      .spyOn(fs, 'readFileSync')
      .mockImplementation(((path: fs.PathOrFileDescriptor, options?: unknown) =>
        typeof path === 'string' && path.endsWith('package.json')
          ? JSON.stringify({ name: '@opena2a/aicomply', version: '9.8.7' })
          : realRead(path, options as BufferEncoding)) as typeof fs.readFileSync);
    const cap = capture();
    try {
      await run(['--version']);
    } finally {
      cap.restore();
      readSpy.mockRestore();
    }
    expect(cap.out.join('').trim()).toBe('9.8.7');
  });

  it('--help exits 0 and documents the scan command', async () => {
    const cap = capture();
    const code = await run(['--help']);
    cap.restore();
    expect(code).toBe(0);
    expect(cap.out.join('')).toContain('aicomply scan');
  });

  it('scan --help exits 0 and shows scan-specific help, not the generic banner', async () => {
    const cap = capture();
    const code = await run(['scan', '--help']);
    cap.restore();
    expect(code).toBe(0);
    const out = cap.out.join('');
    // The scan help must lead with a scan-scoped synopsis, not the top-level
    // "aicomply -- inline content classifier..." banner.
    expect(out.trimStart().startsWith('aicomply scan')).toBe(true);
    expect(out).toContain('--json');
    expect(out).toContain('--quiet');
    // Scan reads from files or stdin; the scan help must say so.
    expect(out.toLowerCase()).toContain('stdin');
  });

  it('top-level --help leads with the generic banner, not the scan synopsis', async () => {
    const cap = capture();
    await run(['--help']);
    cap.restore();
    const out = cap.out.join('');
    expect(out.trimStart().startsWith('aicomply --')).toBe(true);
  });

  // `aicomply help` was rejected as an unknown command.
  it.each([
    { argv: ['help'], same: ['--help'] },
    { argv: ['help', 'help'], same: ['--help'] },
    { argv: ['help', '--help'], same: ['--help'] },
    { argv: ['help', 'scan'], same: ['scan', '--help'] },
  ])('$argv prints what $same prints and exits 0', async ({ argv, same }) => {
    const outcome = async (args: string[]) => {
      const cap = capture();
      const code = await run(args);
      cap.restore();
      return { code, out: cap.out.join(''), err: cap.err.join('') };
    };
    const expected = await outcome(same);
    expect(expected).toMatchObject({ code: 0, err: '' });
    expect(await outcome(argv)).toEqual(expected);
  });

  it('help with an unknown command exits 2 and names that command', async () => {
    const cap = capture();
    const code = await run(['help', 'frobnicate']);
    cap.restore();
    expect({ code, out: cap.out.join(''), err: cap.err.join('') }).toEqual({
      code: 2,
      out: '',
      err: "aicomply: unknown command 'frobnicate'. Try 'aicomply --help'.\n",
    });
  });

  // `aicomply help scan extra` printed the help of scan and exited 0.
  it.each([
    { argv: ['help', 'scan', 'extra'], says: "unexpected argument 'extra' after 'help scan'" },
    { argv: ['help', 'scan', 'extra', 'more'], says: "unexpected argument 'extra' after 'help scan'" },
    { argv: ['help', 'scan', 'extra', '--help'], says: "unexpected argument 'extra' after 'help scan'" },
    { argv: ['help', 'scan', 'scan'], says: "unexpected argument 'scan' after 'help scan'" },
    { argv: ['help', 'help', 'extra'], says: "unexpected argument 'extra' after 'help help'" },
    { argv: ['help', 'frobnicate', 'extra'], says: "unknown command 'frobnicate'" },
  ])('$argv exits 2 and says $says', async ({ argv, says }) => {
    const cap = capture();
    const code = await run(argv);
    cap.restore();
    expect({ code, out: cap.out.join(''), err: cap.err.join('') }).toEqual({
      code: 2,
      out: '',
      err: `aicomply: ${says}. Try 'aicomply --help'.\n`,
    });
  });

  // `aicomply --help bogus`, `aicomply scan --help extra` and
  // `aicomply --version extra` left the argument out and exited 0.
  it.each([
    { argv: ['--help', 'bogus'], says: "unknown command 'bogus'" },
    { argv: ['bogus', '--help'], says: "unknown command 'bogus'" },
    { argv: ['-h', 'bogus'], says: "unknown command 'bogus'" },
    { argv: ['bogus', 'extra', '--help'], says: "unknown command 'bogus'" },
    { argv: ['--version', 'extra'], says: "unknown command 'extra'" },
    { argv: ['bogus', '--version'], says: "unknown command 'bogus'" },
    { argv: ['bogus', '-V'], says: "unknown command 'bogus'" },
    { argv: ['help', 'bogus', '--version'], says: "unknown command 'bogus'" },
    { argv: ['scan', '--help', 'extra'], says: "unexpected argument 'extra' with --help" },
    { argv: ['scan', 'extra', '--help'], says: "unexpected argument 'extra' with --help" },
    { argv: ['--help', 'scan', 'extra', 'more'], says: "unexpected argument 'extra' with --help" },
    { argv: ['scan', '-h', '-'], says: "unexpected argument '-' with --help" },
    { argv: ['scan', '--help', '--', '--json'], says: "unexpected argument '--json' with --help" },
    { argv: ['scan', '--version', 'extra'], says: "unexpected argument 'extra' with --version" },
    { argv: ['scan', 'extra', '-V'], says: "unexpected argument 'extra' with --version" },
    { argv: ['scan', '--help', '--version', 'extra'], says: "unexpected argument 'extra' with --version" },
    { argv: ['scan', '--help', 'a\nb'], says: "unexpected argument 'a\\nb' with --help" },
  ])('$argv exits 2 and says $says', async ({ argv, says }) => {
    const cap = capture();
    const code = await run(argv);
    cap.restore();
    expect({ code, out: cap.out.join(''), err: cap.err.join('') }).toEqual({
      code: 2,
      out: '',
      err: `aicomply: ${says}. Try 'aicomply --help'.\n`,
    });
  });

  // An option is not such an argument, and neither is the one command.
  it.each([
    { argv: ['--help', '--json'], same: ['--help'] },
    { argv: ['--help', 'scan'], same: ['scan', '--help'] },
    { argv: ['scan', '-q', '--help'], same: ['scan', '--help'] },
    { argv: ['help', 'scan', '--help'], same: ['scan', '--help'] },
    { argv: ['help', 'scan', '--json'], same: ['scan', '--help'] },
    { argv: ['-V'], same: ['--version'] },
    { argv: ['scan', '--version'], same: ['--version'] },
    { argv: ['--version', '--help'], same: ['--version'] },
    { argv: ['help', '--version'], same: ['--version'] },
    { argv: ['help', 'scan', '--version'], same: ['--version'] },
  ])('$argv still prints what $same prints and exits 0', async ({ argv, same }) => {
    const outcome = async (args: string[]) => {
      const cap = capture();
      const code = await run(args);
      cap.restore();
      return { code, out: cap.out.join(''), err: cap.err.join('') };
    };
    const expected = await outcome(same);
    expect(expected).toMatchObject({ code: 0, err: '' });
    expect(expected.out).not.toBe('');
    expect(await outcome(argv)).toEqual(expected);
  });

  it('scan help scans a file called help', async () => {
    fixture('help', 'SSN 078-05-1120\n');
    const cwd = process.cwd();
    const cap = capture();
    let code: number;
    try {
      process.chdir(dir);
      code = await run(['scan', '--json', 'help']);
    } finally {
      process.chdir(cwd);
      cap.restore();
    }
    expect(code).toBe(1);
    expect(JSON.parse(cap.out.join(''))).toMatchObject([{ source: 'help', verdict: 'VIOLATION' }]);
  });

  it('no command exits 2 (usage)', async () => {
    const cap = capture();
    const code = await run([]);
    cap.restore();
    expect(code).toBe(2);
  });

  // `aicomply --json` printed the help on stdout and exited 2 with nothing on
  // stderr: a script got neither JSON nor a message.
  it.each([
    { argv: ['--json'], given: '--json', example: '--json' },
    { argv: ['--quiet'], given: '--quiet', example: '--quiet' },
    { argv: ['-q'], given: '--quiet', example: '--quiet' },
    { argv: ['--json', '--quiet'], given: '--json and --quiet', example: '--json' },
    { argv: ['-q', '--json'], given: '--json and --quiet', example: '--json' },
    { argv: ['--json', '--'], given: '--json', example: '--json' },
  ])('$argv with no command exits 2 with one line on stderr and nothing on stdout', async ({ argv, given, example }) => {
    const cap = capture();
    const code = await run(argv);
    cap.restore();
    expect({ code, out: cap.out.join(''), err: cap.err.join('') }).toEqual({
      code: 2,
      out: '',
      err:
        `aicomply: no command given with ${given}; the one command is scan, ` +
        `as in 'aicomply scan ${example}'. Try 'aicomply --help'.\n`,
    });
  });

  // No option asks for another output there, so the help is still the answer.
  it.each([{ argv: [] }, { argv: ['--'] }])('$argv still prints the help and exits 2', async ({ argv }) => {
    const outcome = async (args: string[]) => {
      const cap = capture();
      const code = await run(args);
      cap.restore();
      return { code, out: cap.out.join(''), err: cap.err.join('') };
    };
    const help = await outcome(['--help']);
    expect(help.out).not.toBe('');
    expect(await outcome(argv)).toEqual({ ...help, code: 2 });
  });

  it('unknown command exits 2 with guidance', async () => {
    const cap = capture();
    const code = await run(['frobnicate']);
    cap.restore();
    expect(code).toBe(2);
    expect(cap.err.join('')).toContain("unknown command 'frobnicate'");
  });

  // `aicomply clean.txt` and `aicomply --json -` named the input as an unknown
  // command and did not say that scan was the command left out.
  describe('an input in the place of the command', () => {
    let work: string;
    const outcome = async (argv: string[]) => {
      const cwd = process.cwd();
      const cap = capture();
      try {
        process.chdir(work);
        return { code: await run(argv), out: cap.out.join(''), err: cap.err.join('') };
      } finally {
        process.chdir(cwd);
        cap.restore();
      }
    };
    // Names with a character outside ASCII: the first six read the same in a
    // shell as they are written, the last four hold a character that is not seen
    // as what it is (a no-break space, an ideographic space, a zero-width joiner,
    // a right-to-left override).
    const OUTSIDE_ASCII = [
      'é.txt',
      'e\u0301.txt',
      '-é.txt',
      '日本語.txt',
      '📊.txt',
      '«a»—b….txt',
      'a\u00a0b.txt',
      'a\u3000b.txt',
      'a\u200db.txt',
      'a\u202eb.txt',
    ];
    // Names with a character that the Unicode tables call a letter, a mark or a
    // symbol and that shows as blank or as nothing: the Hangul filler, the
    // Braille blank, the combining grapheme joiner, a Hangul choseong filler, a
    // variation selector after a heart, the halfwidth Hangul filler and the
    // object replacement character.
    const UNSEEN = [
      'a\u3164b.txt',
      'a\u2800b.txt',
      'a\u034fb.txt',
      'a\u115fb.txt',
      '\u2764\ufe0f.txt',
      'a\uffa0b.txt',
      'a\ufffcb.txt',
    ];
    beforeAll(() => {
      work = mkdtempSync(join(dir, 'no-scan-'));
      for (const name of ['clean.txt', '-notes.txt', 'my notes.txt', '\u2764.txt', ...OUTSIDE_ASCII, ...UNSEEN]) {
        writeFileSync(join(work, name), 'hello\n');
      }
      mkdirSync(join(work, 'reports'));
    });

    it.each([
      { argv: ['clean.txt'], word: 'clean.txt', example: 'aicomply scan clean.txt' },
      { argv: ['--json', 'clean.txt'], word: 'clean.txt', example: 'aicomply scan clean.txt' },
      { argv: ['clean.txt', 'other.txt', '-q'], word: 'clean.txt', example: 'aicomply scan clean.txt' },
      { argv: ['./clean.txt'], word: './clean.txt', example: 'aicomply scan ./clean.txt' },
      { argv: ['clean.txt', '--help'], word: 'clean.txt', example: 'aicomply scan clean.txt' },
      { argv: ['-'], word: '-', example: 'aicomply scan -' },
      { argv: ['--json', '-'], word: '-', example: 'aicomply scan -' },
      { argv: ['--', '-'], word: '-', example: 'aicomply scan -' },
      // After --, where a name that starts with - is an input.
      { argv: ['--', '-notes.txt'], word: '-notes.txt', example: 'aicomply scan -- -notes.txt' },
      // A shell would read this name as two words, so the line does not print it as one.
      { argv: ['my notes.txt'], word: 'my notes.txt', example: 'aicomply scan <file>' },
      // A character outside ASCII has no meaning to a shell: a letter, with its
      // mark or as one character, a digit, a punctuation sign or a symbol is printed.
      { argv: ['é.txt'], word: 'é.txt', example: 'aicomply scan é.txt' },
      { argv: ['--json', 'é.txt'], word: 'é.txt', example: 'aicomply scan é.txt' },
      { argv: ['./é.txt'], word: './é.txt', example: 'aicomply scan ./é.txt' },
      { argv: ['e\u0301.txt'], word: 'e\u0301.txt', example: 'aicomply scan e\u0301.txt' },
      { argv: ['--', '-é.txt'], word: '-é.txt', example: 'aicomply scan -- -é.txt' },
      { argv: ['日本語.txt'], word: '日本語.txt', example: 'aicomply scan 日本語.txt' },
      { argv: ['📊.txt'], word: '📊.txt', example: 'aicomply scan 📊.txt' },
      { argv: ['«a»—b….txt'], word: '«a»—b….txt', example: 'aicomply scan «a»—b….txt' },
      // One that is not seen as what it is, a space or a format character, is not.
      { argv: ['a\u00a0b.txt'], word: 'a\u00a0b.txt', example: 'aicomply scan <file>' },
      { argv: ['a\u3000b.txt'], word: 'a\u3000b.txt', example: 'aicomply scan <file>' },
      { argv: ['a\u200db.txt'], word: 'a\u200db.txt', example: 'aicomply scan <file>' },
      { argv: ['a\u202eb.txt'], word: 'a\\u202eb.txt', example: 'aicomply scan <file>' },
      // Nor is one that the tables call a letter, a mark or a symbol and that
      // shows as blank or as nothing: the name would look as if it held a
      // space, or nothing, in its place.
      ...UNSEEN.map((name) => ({ argv: [name], word: name, example: 'aicomply scan <file>' })),
      { argv: ['--json', 'a\u3164b.txt'], word: 'a\u3164b.txt', example: 'aicomply scan <file>' },
      { argv: ['./a\u2800b.txt'], word: './a\u2800b.txt', example: 'aicomply scan <file>' },
      // The heart with no variation selector after it is a symbol that is seen.
      { argv: ['\u2764.txt'], word: '\u2764.txt', example: 'aicomply scan \u2764.txt' },
    ])('$argv exits 2 and names scan as the command to add', async ({ argv, word, example }) => {
      expect(await outcome(argv)).toEqual({
        code: 2,
        out: '',
        err: `aicomply: unknown command '${word}'; the one command is scan, as in '${example}'. Try 'aicomply --help'.\n`,
      });
    });

    it('names the path of a file in another directory', async () => {
      const file = join(work, 'clean.txt');
      const example = /^[A-Za-z0-9_./+:@%,=-]+$/.test(file) ? `aicomply scan ${file}` : 'aicomply scan <file>';
      expect((await outcome([file])).err).toBe(
        `aicomply: unknown command '${file}'; the one command is scan, as in '${example}'. Try 'aicomply --help'.\n`,
      );
    });

    // No input there: a word that names no file, a directory, which scan does
    // not read, and the topic of help, which was not given to be scanned.
    it.each([
      { argv: ['missing.txt'], word: 'missing.txt' },
      { argv: ['frobnicate'], word: 'frobnicate' },
      { argv: ['reports'], word: 'reports' },
      { argv: ['help', 'clean.txt'], word: 'clean.txt' },
      { argv: ['help', '-'], word: '-' },
      { argv: ['a\0b'], word: 'a\\u0000b' },
    ])('$argv is still an unknown command with no command to add', async ({ argv, word }) => {
      expect(await outcome(argv)).toEqual({
        code: 2,
        out: '',
        err: `aicomply: unknown command '${word}'. Try 'aicomply --help'.\n`,
      });
    });

    // Each character a display leaves out by default, by the tables of the
    // Node.js that runs this, that is not a format character or a code point
    // with no character, and the four blanks that are none of those. The Python
    // CLI lists the same ones (NOT_SEEN in python/tests/test_cli.py).
    it('prints no name with a character that is a letter, a mark or a symbol and is not seen', async () => {
      const unseen: number[] = [0x2800, 0xfffc, 0x16fe4, 0x1d159];
      for (let cp = 0x80; cp <= 0x10ffff; cp++) {
        if (cp >= 0xd800 && cp <= 0xdfff) continue;
        const ch = String.fromCodePoint(cp);
        if (/\p{Default_Ignorable_Code_Point}/u.test(ch) && !/[\p{Z}\p{C}]/u.test(ch)) unseen.push(cp);
      }
      const listed = [0x034f, 0x115f, 0x1160, 0x17b4, 0x17b5, 0x180b, 0x180c, 0x180d, 0x180f, 0x3164, 0xffa0];
      for (let cp = 0xfe00; cp <= 0xfe0f; cp++) listed.push(cp);
      for (let cp = 0xe0100; cp <= 0xe01ef; cp++) listed.push(cp);
      expect(unseen.slice(4).sort((a, b) => a - b)).toEqual(listed.sort((a, b) => a - b));
      const printed: string[] = [];
      for (const cp of unseen) {
        const name = `a${String.fromCodePoint(cp)}b.txt`;
        writeFileSync(join(work, name), 'hello\n');
        const { code, err } = await outcome([name]);
        if (code !== 2 || !err.endsWith("as in 'aicomply scan <file>'. Try 'aicomply --help'.\n")) {
          printed.push(`U+${cp.toString(16)}: ${err}`);
        }
      }
      expect(printed).toEqual([]);
    });

    // The characters beside them in the tables are seen, and are still printed: a
    // combining mark, Hangul letters, Khmer vowel signs, a Braille pattern with a
    // dot, a halfwidth Hangul letter, the replacement character.
    it.each([0x034e, 0x0350, 0x1100, 0x1161, 0x17b6, 0x2801, 0x3165, 0x3163, 0xffa1, 0xfffd, 0x1d15a])(
      'prints a name with the character %i, which is beside one that is not seen',
      async (cp) => {
        const name = `a${String.fromCodePoint(cp)}b.txt`;
        writeFileSync(join(work, name), 'hello\n');
        expect((await outcome([name])).err).toBe(
          `aicomply: unknown command '${name}'; the one command is scan, as in 'aicomply scan ${name}'. Try 'aicomply --help'.\n`,
        );
      },
    );

    it('scans a file whose name has a letter outside ASCII once scan is added, as the line says', async () => {
      const { code, out } = await outcome(['scan', '--json', 'é.txt']);
      expect(code).toBe(0);
      expect(JSON.parse(out)).toMatchObject([{ source: 'é.txt', verdict: 'CLEAN' }]);
    });

    it('scans the input once scan is added, as the line says', async () => {
      const { code, out } = await outcome(['scan', '--json', 'clean.txt']);
      expect(code).toBe(0);
      expect(JSON.parse(out)).toMatchObject([{ source: 'clean.txt', verdict: 'CLEAN' }]);
    });
  });

  it('unknown option exits 2 and points to --help, as an unknown command does', async () => {
    const cap = capture();
    const code = await run(['scan', '--bogus', join(dir, 'card.txt')]);
    cap.restore();
    expect({ code, out: cap.out.join(''), err: cap.err.join('') }).toEqual({
      code: 2,
      out: '',
      err: "aicomply: unknown option '--bogus'. Try 'aicomply --help'.\n",
    });
  });

  it('missing file exits 2', async () => {
    const cap = capture();
    const code = await run(['scan', join(dir, 'does-not-exist.txt')]);
    cap.restore();
    expect(code).toBe(2);
  });

  // A file the user may not read got the missing-file message, "check the
  // path", though the path exists. Mode 000 does not stop root from reading
  // it, and on Windows chmod changes only the write permission.
  const unreadableIt = process.platform === 'win32' || process.getuid?.() === 0 ? it.skip : it;
  unreadableIt('says permission denied for a file it may not read', async () => {
    const f = fixture('no-read.txt', 'SSN 078-05-1120\n');
    chmodSync(f, 0o000);
    try {
      const cap = capture();
      const code = await run(['scan', f]);
      cap.restore();
      expect({ code, out: cap.out.join(''), err: cap.err.join('') }).toEqual({
        code: 2,
        out: '',
        err: `aicomply: cannot read '${f}': permission denied\n`,
      });
    } finally {
      chmodSync(f, 0o644);
    }
  });

  // A file too large to read or to decode got the missing-file message, "check
  // the path", though the path exists. The files are extended with
  // truncateSync, not written.
  it('says a file of 2 GiB or more is larger than the CLI reads', async () => {
    for (const size of [2 ** 31, 3 * 2 ** 30]) {
      const f = join(dir, `large-${size}.bin`);
      writeFileSync(f, '');
      fs.truncateSync(f, size);
      try {
        const cap = capture();
        const code = await run(['scan', f]);
        cap.restore();
        expect({ size, code, out: cap.out.join(''), err: cap.err.join('') }).toEqual({
          size,
          code: 2,
          out: '',
          err: `aicomply: cannot read '${f}': it is 2 GiB or larger, and this CLI reads files under 2 GiB\n`,
        });
      } finally {
        rmSync(f, { force: true });
      }
    }
  });

  // Node 22 throws from toString('utf8') for a large input whose text fits in
  // one string; the throw is simulated here, so the test holds on any Node.
  it('decodes a large UTF-8 input in chunks when toString throws', () => {
    const emoji = Buffer.from('\u{1F600}');
    const data = Buffer.concat([Buffer.from('a'), Buffer.alloc(UTF8_CHUNK_BYTES * 2, emoji), Buffer.from(' 123-45-6789\n')]);
    const real = Buffer.prototype.toString;
    const spy = jest.spyOn(Buffer.prototype, 'toString').mockImplementation(function (this: Buffer, ...a: any[]) {
      if (this.length > UTF8_CHUNK_BYTES) throw new Error('too large');
      return real.apply(this, a as any);
    });
    let text: string;
    try {
      text = decodeInput(data);
    } finally {
      spy.mockRestore();
    }
    expect(text).toBe(real.call(data, 'utf8'));
    expect(text.endsWith('\u{1F600} 123-45-6789\n')).toBe(true);
  });

  it('says a file whose text is longer than the longest string is too large to decode', async () => {
    // Zero bytes carry no byte order mark, so the file is decoded as UTF-8,
    // one character for each byte.
    const size = bufferConstants.MAX_STRING_LENGTH + 1;
    const f = join(dir, 'longer-than-a-string.bin');
    writeFileSync(f, '');
    fs.truncateSync(f, size);
    try {
      const cap = capture();
      const code = await run(['scan', f]);
      cap.restore();
      expect({ code, out: cap.out.join(''), err: cap.err.join('') }).toEqual({
        code: 2,
        out: '',
        err: `aicomply: cannot scan '${f}': at ${size} bytes it is too large to decode as one input\n`,
      });
    } finally {
      rmSync(f, { force: true });
    }
  });

  // stdin had no catch around its decode, so the runtime's error reached the
  // bin wrapper: "Cannot create a string longer than 0x1fffffe8 characters".
  it('says a stdin whose text is longer than the longest string is too large to decode', async () => {
    // Zero bytes carry no byte order mark, so stdin is decoded as UTF-8, one
    // character for each byte.
    const size = bufferConstants.MAX_STRING_LENGTH + 1;
    pipeRepeated(Buffer.alloc(0), Buffer.alloc(2 ** 20), size);
    const cap = capture();
    const code = await run(['scan']);
    cap.restore();
    expect({ code, out: cap.out.join(''), err: cap.err.join('') }).toEqual({
      code: 2,
      out: '',
      err: `aicomply: cannot scan (stdin): at ${size} bytes it is too large to decode as one input\n`,
    });
  });

  it('says a UTF-16 stdin longer than the decoder takes is too large to decode, with nothing on stdout for --json', async () => {
    // On Node 26.12 the UTF-16 TextDecoder throws from 268435456 bytes on,
    // counted after the byte order mark. The bytes after the mark spell "a"
    // (61 00): FF FE followed by 00 00 would be the UTF-32LE mark.
    const mark = Buffer.from([0xff, 0xfe]);
    const size = mark.length + 268435456;
    pipeRepeated(mark, Buffer.from('a'.repeat(2 ** 19), 'utf16le'), size);
    const cap = capture();
    const code = await run(['scan', '--json']);
    cap.restore();
    expect({ code, out: cap.out.join(''), err: cap.err.join('') }).toEqual({
      code: 2,
      out: '',
      err: `aicomply: cannot scan (stdin): at ${size} bytes it is too large to decode as one input\n`,
    });
  });

  // The UTF-32 decoder made one string for each code point and joined them at
  // the end. On 629145600 bytes of U+1F600, the start of this input, it ran
  // out of heap: the process aborted with exit code 134 and nothing from the
  // CLI.
  it('says a UTF-32 stdin whose text is longer than the longest string is too large to decode', async () => {
    // U+1F600 is two UTF-16 code units, so one copy more than half the length
    // of the longest string is longer than the longest string.
    const mark = Buffer.from([0xff, 0xfe, 0, 0]);
    const size = mark.length + 4 * (Math.floor(bufferConstants.MAX_STRING_LENGTH / 2) + 1);
    pipeRepeated(mark, Buffer.alloc(2 ** 20, Buffer.from([0x00, 0xf6, 0x01, 0x00])), size);
    const cap = capture();
    const code = await run(['scan']);
    cap.restore();
    expect({ code, out: cap.out.join(''), err: cap.err.join('') }).toEqual({
      code: 2,
      out: '',
      err: `aicomply: cannot scan (stdin): at ${size} bytes it is too large to decode as one input\n`,
    });
  }, 60_000);

  // On this input the decoder that kept one string for each code point in an
  // array threw "Invalid array length", so the CLI said a text that fits in
  // one string was too large to decode.
  it('decodes UTF-32 text of more code points than an array holds', () => {
    const count = 157286399;
    const data = Buffer.alloc(4 + 4 * count, Buffer.from([0x61, 0, 0, 0]));
    data.set([0xff, 0xfe, 0, 0]);
    const text = decodeInput(data);
    // Compared as a boolean: a failing toBe would print both strings.
    expect({ length: text.length, same: text === 'a'.repeat(count) }).toEqual({ length: count, same: true });
  }, 60_000);

  // A directory used to get the missing-file message, "check the path",
  // though the path exists.
  it('says a directory argument is a directory and prints the glob for the files in it', async () => {
    const d = join(dir, 'adir');
    mkdirSync(d);
    writeFileSync(join(d, 'clean.txt'), 'The weather is nice today.', 'utf8');
    // The temporary path holds no character the glob would quote.
    expect(d).toMatch(/^[A-Za-z0-9_@%+=:,./-]+$/);
    for (const arg of [d, `${d}/`]) {
      const cap = capture();
      const code = await run(['scan', arg]);
      cap.restore();
      expect({ arg, code, err: cap.err.join('') }).toEqual({
        arg,
        code: 2,
        err:
          `aicomply: '${arg}' is a directory, and directories are not scanned. Name the files in it:\n` +
          `  aicomply scan ${d}/*.txt\n`,
      });
    }

    // The printed glob, expanded by a shell, names the file in the directory,
    // and scanning it exits 0.
    const files = execFileSync('/bin/sh', ['-c', `printf '%s\\n' ${filesGlob(d, '*.txt')}`], { encoding: 'utf8' })
      .split('\n')
      .filter(Boolean);
    expect(files).toEqual([join(d, 'clean.txt')]);
    const cap = capture();
    const code = await run(['scan', ...files]);
    cap.restore();
    expect(code).toBe(0);
  });

  // The command named *.txt whatever the directory held, so with no .txt file
  // in it the command failed with "check the path". It then named *.txt when one
  // file had such a name, so it left the others out without a word. The Python
  // CLI tests check the same directories.
  describe('the command for a directory names files that are in it', () => {
    const TEXT = 'The weather is nice today.';
    const LEFT_OUT = ', and each file whose name starts with a dot, which the command leaves out';

    /** A new directory of these files, and of a directory for each name that ends with /. */
    function holding(...names: string[]): string {
      const d = mkdtempSync(join(dir, 'holding-'));
      for (const name of names) {
        if (name.endsWith('/')) mkdirSync(join(d, name));
        else writeFileSync(join(d, name), TEXT);
      }
      return d;
    }

    async function scan(...args: string[]): Promise<{ code: number; out: string; err: string }> {
      const cap = capture();
      const code = await run(['scan', ...args]);
      cap.restore();
      return { code, out: cap.out.join(''), err: cap.err.join('') };
    }

    it.each([
      ['a file of another extension', ['a.md'], '*', ['a.md'], ''],
      ['files of several extensions', ['a.md', 'b.log', 'README'], '*', ['README', 'a.md', 'b.log'], ''],
      ['only .txt files', ['a.txt', 'b.txt'], '*.txt', ['a.txt', 'b.txt'], ''],
      ['a .txt file among others', ['a.md', 'b.txt'], '*', ['a.md', 'b.txt'], ''],
      ['a .txt file and a directory', ['b.txt', 'sub/'], '*', ['b.txt', 'sub'], ''],
      ['a directory called x.txt', ['a.md', 'x.txt/'], '*', ['a.md', 'x.txt'], ''],
      ['a .txt file and a directory called x.txt', ['b.txt', 'x.txt/'], '*.txt', ['b.txt', 'x.txt'], ''],
      ['a .txt name that starts with a dot', ['.b.txt', 'a.md'], '*', ['a.md'], LEFT_OUT],
      ['a .txt file and a name that starts with a dot', ['.env', 'b.txt'], '*.txt', ['b.txt'], LEFT_OUT],
      ['a directory whose name starts with a dot', ['.git/', 'b.txt'], '*.txt', ['b.txt'], ''],
    ])('with %s', async (_title, names, pattern, matched, leftOut) => {
      const d = holding(...names);
      const { code, out, err } = await scan(d);
      expect({ code, out, err }).toEqual({
        code: 2,
        out: '',
        err:
          `aicomply: '${d}' is a directory, and directories are not scanned. Name the files in it${leftOut}:\n` +
          `  aicomply scan ${d}/${pattern}\n`,
      });
      // The printed command, expanded by a shell, scans the files.
      const words = (err.split('\n')[1] as string).trim().replace(/^aicomply scan /, '');
      const files = execFileSync('/bin/sh', ['-c', `printf '%s\\n' ${words}`], { encoding: 'utf8' })
        .split('\n')
        .filter(Boolean);
      expect(files.sort()).toEqual(matched.map((name) => join(d, name)).sort());
      const followed = await scan(...files);
      const directories = matched.filter((name) => names.includes(`${name}/`));
      expect(followed.code).toBe(directories.length > 0 ? 2 : 0);
      for (const name of matched) {
        const verdict = directories.includes(name) ? 'UNREADABLE' : 'CLEAN     ';
        expect(followed.out).toContain(`  ${verdict} ${join(d, name)}   `);
      }
    });

    // The command matched the pipe, and running it waited with no output. mkfifo
    // is POSIX-only.
    const pipeIt = process.platform === 'win32' ? it.skip : it;
    const ENDLESS = 'and leave out each pipe and device in it: reading one can wait without end';

    pipeIt.each([
      ['a .txt file, another file and a pipe', ['a.txt', 'b.md'], 'p'],
      ['a file and a pipe', ['b.md'], 'p'],
      ['a .txt file and a pipe called p.txt', ['a.txt'], 'p.txt'],
      ['a .txt file, a directory and a pipe', ['a.txt', 'sub/'], 'p'],
      ['a file, a name that starts with a dot and a pipe', ['.env', 'b.md'], 'p'],
    ])('and prints no command that would read a pipe, with %s', async (_title, names, pipe) => {
      const d = holding(...names);
      execFileSync('mkfifo', [join(d, pipe)]);
      expect(await scan(d)).toEqual({
        code: 2,
        out: '',
        err: `aicomply: '${d}' is a directory, and directories are not scanned. Name each file to scan, ${ENDLESS}.\n`,
      });
      // The reason beside another input, in the report and in --json, says it too.
      const reason = `a directory, and directories are not scanned; name each file to scan, ${ENDLESS}`;
      const clean = join(holding('clean.txt'), 'clean.txt');
      expect((await scan(clean, d)).out).toContain(`  UNREADABLE ${d}   ${reason}\n`);
      expect(JSON.parse((await scan(clean, d, '--json')).out)[1]).toMatchObject({ source: d, error: reason });
    });

    pipeIt('and prints no command that would read a pipe or a device through a link', async () => {
      const pipes = holding();
      execFileSync('mkfifo', [join(pipes, 'p')]);
      for (const target of [join(pipes, 'p'), '/dev/zero']) {
        const d = holding('a.txt', 'b.md');
        fs.symlinkSync(target, join(d, 'linked'));
        expect((await scan(d)).err).toContain(`Name each file to scan, ${ENDLESS}.\n`);
      }
    });

    pipeIt('and prints the command when it does not match the pipe', async () => {
      const d = holding('a.txt');
      execFileSync('mkfifo', [join(d, 'p'), join(d, '.p')]);
      expect((await scan(d)).err).toContain(`Name the files in it:\n  aicomply scan ${d}/*.txt\n`);
      const hidden = holding('a.txt', 'b.md');
      execFileSync('mkfifo', [join(hidden, '.p')]);
      expect((await scan(hidden)).err).toContain(`Name the files in it:\n  aicomply scan ${hidden}/*\n`);
      // With no file in it there is none to name beside the pipe.
      const pipes = holding();
      execFileSync('mkfifo', [join(pipes, 'p')]);
      expect((await scan(pipes)).err).toContain('Name each file to scan.\n');
    });

    // The name of the directory kept it from being looked into, so the message
    // said nothing of the pipe. There is no command to leave the pipe out, so it
    // is named beside only .txt files too.
    pipeIt.each([
      ['a file and a pipe', ['a.md'], 'pp', true],
      ['a .txt file and a pipe', ['a.txt'], 'pp', true],
      ['a .txt file and a pipe called p.txt', ['a.txt'], 'p.txt', true],
      ['a file and a pipe whose name starts with a dot', ['a.md'], '.p', false],
      ['a pipe and no file', [], 'pp', false],
    ])('and says to leave a pipe out when its own name has a character that is not seen, with %s', async (_title, names, pipe, said) => {
      const d = join(holding(), 'pin\u3164v');
      fs.renameSync(holding(...names), d);
      execFileSync('mkfifo', [join(d, pipe)]);
      const why =
        `${said ? `, ${ENDLESS}` : ''}; no command is printed, as the directory's name has ` +
        'a character that is not seen as what it is: U+3164';
      const alone = `aicomply: '${d}' is a directory, and directories are not scanned. Name each file to scan${why}.\n`;
      expect(await scan(d)).toEqual({ code: 2, out: '', err: alone });
      const reason = `a directory, and directories are not scanned; name each file to scan${why}`;
      const clean = join(holding('clean.txt'), 'clean.txt');
      expect((await scan(clean, d)).out).toContain(`  UNREADABLE ${d}   ${reason}\n`);
      expect(JSON.parse((await scan(clean, d, '--json')).out)[1]).toMatchObject({ source: d, error: reason });
      expect((await scan(clean, d, '--quiet')).err).toBe(alone);
    });

    it('and reports what a file beside a .txt file holds, and names the one it leaves out', async () => {
      const d = holding('b.txt', '.env');
      writeFileSync(join(d, 'a.md'), 'SSN 078-05-1120\n');
      const { err } = await scan(d);
      const words = (err.split('\n')[1] as string).trim().replace(/^aicomply scan /, '');
      const files = execFileSync('/bin/sh', ['-c', `printf '%s\\n' ${words}`], { encoding: 'utf8' }).trim().split('\n');
      const followed = await scan(...files);
      expect(followed.code).toBe(1);
      expect(followed.out).toContain(`  VIOLATION  ${join(d, 'a.md')}   1 finding\n`);
      // The reason beside another input, in the report and in --json, says it too.
      const reason = `a directory, and directories are not scanned; name the files in it${LEFT_OUT}: aicomply scan ${d}/*`;
      const clean = join(d, 'b.txt');
      expect((await scan(clean, d)).out).toContain(`  UNREADABLE ${d}   ${reason}\n`);
      expect(JSON.parse((await scan(clean, d, '--json')).out)[1]).toMatchObject({ source: d, error: reason });
    });

    it.each([
      ['nothing', []],
      ['only a directory', ['sub/']],
      ['only a name that starts with a dot', ['.env']],
    ])('and with %s in it no command is printed', async (_title, names) => {
      const d = holding(...names);
      expect(await scan(d)).toEqual({
        code: 2,
        out: '',
        err: `aicomply: '${d}' is a directory, and directories are not scanned. Name each file to scan.\n`,
      });
      const clean = fixture('beside-a-directory.txt', TEXT);
      const reason = 'a directory, and directories are not scanned; name each file to scan';
      const report = await scan(clean, d);
      expect(report.code).toBe(2);
      expect(report.out).toContain(`  UNREADABLE ${d}   ${reason}\n`);
      expect(JSON.parse((await scan(clean, d, '--json')).out)[1]).toMatchObject({ source: d, error: reason });
    });

    const linkIt = process.platform === 'win32' ? it.skip : it;
    linkIt('counts a link to a file as a file, and a broken one or one to a directory as none', async () => {
      const d = holding('sub/');
      fs.symlinkSync('missing', join(d, 'broken.txt'));
      fs.symlinkSync('sub', join(d, 'linked.txt'));
      expect((await scan(d)).err).toContain('Name each file to scan.');
      fs.symlinkSync(join(holding('a.md'), 'a.md'), join(d, 'file.md'));
      expect((await scan(d)).err).toContain(`  aicomply scan ${d}/*\n`);

      const texts = holding('b.txt');
      fs.symlinkSync('missing', join(texts, 'broken.md'));
      fs.symlinkSync('missing', join(texts, '.broken'));
      expect((await scan(texts)).err).toContain(`Name the files in it:\n  aicomply scan ${texts}/*.txt\n`);
      fs.symlinkSync('b.txt', join(texts, '.linked'));
      expect((await scan(texts)).err).toContain(`Name the files in it${LEFT_OUT}:\n  aicomply scan ${texts}/*.txt\n`);
      fs.symlinkSync(d, join(texts, 'linked'));
      expect((await scan(texts)).err).toContain(`Name the files in it${LEFT_OUT}:\n  aicomply scan ${texts}/*\n`);
    });

    unreadableIt('prints no command for a directory it may not list', async () => {
      const d = holding('a.txt');
      chmodSync(d, 0o000);
      try {
        expect((await scan(d)).err).toBe(
          `aicomply: '${d}' is a directory, and directories are not scanned. Name each file to scan.\n`,
        );
      } finally {
        chmodSync(d, 0o755);
      }
    });
  });

  // The read's own EISDIR names the directory, so the message does not rest on
  // the stat that follows it.
  it('says a directory is a directory when the read fails with EISDIR and the stat fails', async () => {
    const d = join(dir, 'eisdir');
    mkdirSync(d);
    writeFileSync(join(d, 'clean.txt'), 'nothing sensitive here\n');
    const stat = jest.spyOn(fs, 'statSync').mockImplementation(() => {
      throw Object.assign(new Error('ENOENT'), { code: 'ENOENT' });
    });
    const cap = capture();
    const code = await run(['scan', d]);
    cap.restore();
    stat.mockRestore();
    expect({ code, err: cap.err.join('') }).toEqual({
      code: 2,
      err:
        `aicomply: '${d}' is a directory, and directories are not scanned. Name the files in it:\n` +
        `  aicomply scan ${d}/*.txt\n`,
    });
  });

  // A missing path still gets the missing-file message.
  it('says a missing path cannot be read', async () => {
    const missing = join(dir, 'no-such-dir');
    const cap = capture();
    const code = await run(['scan', missing]);
    cap.restore();
    expect({ code, err: cap.err.join('') }).toEqual({
      code: 2,
      err: `aicomply: cannot read '${missing}' (check the path). Try 'aicomply --help'.\n`,
    });
  });

  // A path that could not be read ended the run, so the files beside it were
  // not reported: a gate over a batch that held one deleted file saw no
  // finding in the others. The Python CLI tests check the same batches.
  describe('a batch with an input that cannot be read', () => {
    it('reports the other files, lists the unreadable one, and exits on the findings', async () => {
      const clean = fixture('batch-clean.txt', 'nothing sensitive here\n');
      const dirty = fixture('batch-dirty.txt', 'SSN 078-05-1120\n');
      const missing = join(dir, 'batch-missing.txt');
      const cap = capture();
      const code = await run(['scan', clean, missing, dirty]);
      cap.restore();
      const out = cap.out.join('');
      expect({ code, err: cap.err.join('') }).toEqual({ code: 1, err: '' });
      expect(out).toContain(`  CLEAN      ${clean}   `);
      expect(out).toContain(`  UNREADABLE ${missing}   cannot read (check the path)\n\n`);
      expect(out).toContain(`  VIOLATION  ${dirty}   1 finding\n`);
      expect(out.indexOf(clean)).toBeLessThan(out.indexOf(missing));
      expect(out.indexOf(missing)).toBeLessThan(out.indexOf(dirty));
      expect(out).toContain(
        'Verdict: VIOLATION  ·  1 finding across 2 inputs; 1 input could not be read. ' +
          'Block, redact, or log before this content reaches an LLM.\n',
      );
    });

    it('exits 2 with no findings, as the scan reached no verdict on the unreadable input', async () => {
      const clean = fixture('batch-clean-only.txt', 'nothing sensitive here\n');
      const missing = join(dir, 'batch-missing.txt');
      const d = join(dir, 'batch-dir');
      mkdirSync(d, { recursive: true });
      writeFileSync(join(d, 'clean.txt'), 'nothing sensitive here\n');
      const cap = capture();
      const code = await run(['scan', clean, missing, d]);
      cap.restore();
      const out = cap.out.join('');
      expect({ code, err: cap.err.join('') }).toEqual({ code: 2, err: '' });
      expect(out).toContain(`  CLEAN      ${clean}   `);
      expect(out).toContain(
        `  UNREADABLE ${d}   a directory, and directories are not scanned; ` +
          `name the files in it: aicomply scan ${d}/*.txt\n`,
      );
      expect(out).toContain(
        'Verdict: INCOMPLETE  ·  no findings, but 2 inputs could not be read. ' +
          'Scan the UNREADABLE inputs once they can be read.\n',
      );
    });

    it('lists the unreadable input in --json with its reason', async () => {
      const dirty = fixture('batch-dirty.txt', 'SSN 078-05-1120\n');
      const missing = join(dir, 'batch-missing.txt');
      const cap = capture();
      const code = await run(['scan', missing, dirty, '--json']);
      cap.restore();
      expect(code).toBe(1);
      const payload = JSON.parse(cap.out.join(''));
      expect(payload).toHaveLength(2);
      expect(payload[0]).toEqual({
        source: missing,
        bytes: null,
        verdict: 'UNREADABLE',
        error: 'cannot read (check the path)',
        guardActive: false,
        layers: [],
        ...IDENTITY,
        findings: [],
      });
      expect(payload[1]).toMatchObject({ source: dirty, verdict: 'VIOLATION' });
    });

    it('--quiet prints INCOMPLETE for clean inputs and names the unreadable one on stderr', async () => {
      const clean = fixture('batch-clean-only.txt', 'nothing sensitive here\n');
      const dirty = fixture('batch-dirty.txt', 'SSN 078-05-1120\n');
      const missing = join(dir, 'batch-missing.txt');
      const notRead = `aicomply: cannot read '${missing}' (check the path). Try 'aicomply --help'.\n`;
      for (const [files, verdict, exit] of [
        [[clean, missing], 'INCOMPLETE', 2],
        [[clean, missing, dirty], 'VIOLATION', 1],
      ] as const) {
        const cap = capture();
        const code = await run(['scan', ...files, '-q']);
        cap.restore();
        expect({ code, out: cap.out.join(''), err: cap.err.join('') }).toEqual({
          code: exit,
          out: `${verdict}\n`,
          err: notRead,
        });
      }
    });

    it('ends on a usage error that names each input when none could be scanned', async () => {
      const empty = fixture('batch-empty.txt', '');
      const missing = join(dir, 'batch-missing.txt');
      const other = join(dir, 'batch-missing-too.txt');
      const cases: Array<[string[], string]> = [
        [
          [missing, other],
          `aicomply: cannot read '${missing}' (check the path). Try 'aicomply --help'.\n` +
            `aicomply: cannot read '${other}' (check the path). Try 'aicomply --help'.\n`,
        ],
        [
          [missing, empty],
          `aicomply: cannot read '${missing}' (check the path). Try 'aicomply --help'.\n` +
            `aicomply: no input: ${empty} is 0 bytes. ${NO_INPUT_NEXT}\n`,
        ],
      ];
      for (const [files, err] of cases) {
        const cap = capture();
        const code = await run(['scan', ...files, '--json']);
        cap.restore();
        expect({ code, out: cap.out.join(''), err: cap.err.join('') }).toEqual({ code: 2, out: '', err });
      }
    });
  });

  // A name with a line break or another control character took several lines of
  // the report. The expected text is in a golden file that the Python CLI's
  // tests read too, so the two tools print the same text for the same name.
  describe('a name from the command line on the terminal', () => {
    // On Windows no file can be created with a control character in its name.
    const createIt = process.platform === 'win32' ? it.skip : it;
    const CONTROL_NAME = TERMINAL_GOLDEN.runs[0].name;
    const RAW = /[\u0000-\u0009\u000b-\u001f\u007f-\u009f\u061c\u200e\u200f\u2028-\u202e\u2066-\u2069]/;

    /**
     * Runs the CLI in a new directory that holds ok.txt and `name` in `state`.
     * A directory holds a .txt file, so the command printed for it names *.txt.
     */
    async function runWith(name: string, state: string, args: string[]) {
      const cwd = process.cwd();
      const work = mkdtempSync(join(dir, 'names-'));
      writeFileSync(join(work, 'ok.txt'), 'nothing sensitive here\n');
      const content = { clean: 'nothing here\n', flagged: 'SSN 078-05-1120\n', binary: 'a\u0000b\n', empty: '' }[state];
      if (state === 'directory') {
        mkdirSync(join(work, name));
        writeFileSync(join(work, name, 'in.txt'), 'nothing here\n');
      } else if (content !== undefined) writeFileSync(join(work, name), content);
      const cap = capture();
      process.chdir(work);
      try {
        const code = await run(args.map((arg) => (arg === '{name}' ? name : arg)));
        return { code, out: cap.out.join(''), err: cap.err.join('') };
      } finally {
        process.chdir(cwd);
        cap.restore();
      }
    }

    for (const golden of TERMINAL_GOLDEN.runs) {
      const { title, name, state, args, code, line, stderr } = golden;
      (state === 'missing' ? it : createIt)(`prints the golden text for ${title}`, async () => {
        const got = await runWith(name, state, args);
        expect({ code: got.code, err: got.err }).toEqual({ code, err: stderr });
        if (line === null) expect(got.out).toBe('');
        else expect(got.out.split('\n')).toContain(line);
        expect(got.out + got.err).not.toMatch(RAW);
        // An ordinary name in the same state gives the same exit code and as many lines.
        const ordinary = await runWith('plain.txt', state, args);
        expect(ordinary.code).toBe(code);
        expect(got.out.split('\n')).toHaveLength(ordinary.out.split('\n').length);
        expect(got.err.split('\n')).toHaveLength(ordinary.err.split('\n').length);
      });
    }

    for (const state of ['missing', 'clean', 'empty', 'directory']) {
      (state === 'missing' ? it : createIt)(`--json carries the exact name of an input that is ${state}`, async () => {
        const got = await runWith(CONTROL_NAME, state, ['scan', 'ok.txt', '{name}', '--json']);
        const payload = JSON.parse(got.out);
        expect(payload.map((entry: { source: string }) => entry.source)).toEqual(['ok.txt', CONTROL_NAME]);
        // The command in it is the one the report prints, on one line.
        if (state === 'directory') expect(payload[1].error).toContain(`aicomply scan ${filesGlob(CONTROL_NAME, '*.txt')}`);
        expect(got.code).toBe(state === 'missing' || state === 'directory' ? 2 : 0);
      });
    }

    // The command held the escaped name in single quotes, 'nl\nx'/*, which a
    // shell reads as a backslash and an n: the command named no file. Each
    // shell of this machine runs the command, as a user who pastes it does.
    describe('the command for a directory whose name is escaped finds the directory', () => {
      const shells = ['/bin/sh', '/bin/dash', '/bin/bash', '/bin/zsh', '/bin/ksh'].filter((shell) => fs.existsSync(shell));
      const cases: Array<[string, string]> = [
        ['nl\nx', `"$(printf 'nl\\nx/')"*`],
        ['tab\tx', `"$(printf 'tab\\tx/')"*`],
        ['ends\n', `"$(printf 'ends\\n/')"*`],
        ['-dash\n', `"$(printf './-dash\\n/')"*`],
        ['it\'s 100%\n\\n "$HOME" `x`!)', `"$(printf 'it\\047s 100%%\\n\\\\n "$HOME" \`x\`\\041)/')"*`],
        ['\u00e9\u001b[2K\u202e7\u2028*', `"$(printf '\u00e9\\033[2K\\342\\200\\2567\\342\\200\\250*/')"*`],
      ];
      for (const [name, glob] of cases) {
        createIt(`${JSON.stringify(name)}`, async () => {
          const work = mkdtempSync(join(dir, 'escaped-'));
          mkdirSync(join(work, name));
          writeFileSync(join(work, name, 'a.md'), 'SSN 078-05-1120\n');
          const cwd = process.cwd();
          process.chdir(work);
          try {
            const arg = name.startsWith('-') ? ['--', name] : [name];
            const cap = capture();
            const code = await run(['scan', ...arg]);
            cap.restore();
            expect({ code, out: cap.out.join(''), err: cap.err.join('') }).toEqual({
              code: 2,
              out: '',
              err:
                `aicomply: '${terminalText(name)}' is a directory, and directories are not scanned. Name the files in it:\n` +
                `  aicomply scan ${glob}\n`,
            });
            const words = cap.err.join('').split('\n')[1].replace(/^ {2}aicomply scan /, '');
            const file = `${name.startsWith('-') ? './' : ''}${name}/a.md`;
            for (const shell of shells) {
              const files = execFileSync(shell, ['-c', `printf '%s\\0' ${words}`], { encoding: 'utf8' });
              expect({ shell, files }).toEqual({ shell, files: `${file}\0` });
            }
            const scan = capture();
            const scanned = await run(['scan', file, '-q']);
            scan.restore();
            expect({ scanned, out: scan.out.join(''), err: scan.err.join('') }).toEqual({
              scanned: 1,
              out: 'VIOLATION\n',
              err: '',
            });
          } finally {
            process.chdir(cwd);
          }
        });
      }
    });

    // The command for a directory held the name of the directory with a
    // character that is not seen in it, such as the Hangul filler, though the
    // example of an unknown command leaves such a name out: the Hangul filler,
    // the Braille blank, the combining grapheme joiner, a variation selector
    // after a heart, a no-break space, an ideographic space and a zero-width
    // joiner. The message then showed the name as it is and gave no reason, so
    // it names each such character by its code point, once and in the order of
    // the name; a line break is shown escaped and is not one of them. The Python
    // CLI tests check the same names.
    const ONE = "; no command is printed, as the directory's name has a character that is not seen as what it is: ";
    const MORE = "; no command is printed, as the directory's name has characters that are not seen as what they are: ";
    const NOT_SEEN: Array<[string, string]> = [
      ['in\u3164v', `${ONE}U+3164`],
      ['a\u2800b', `${ONE}U+2800`],
      ['a\u034fb', `${ONE}U+034F`],
      ['\u2764\ufe0f', `${ONE}U+FE0F`],
      ['a\u00a0b', `${ONE}U+00A0`],
      ['a\u3000b', `${ONE}U+3000`],
      ['a\u200db', `${ONE}U+200D`],
      ['a\u{e0100}b', `${ONE}U+E0100`],
      ['a\u3164b\u3164', `${ONE}U+3164`],
      ['\u2764\ufe0f\u200d\u{1f525}', `${MORE}U+FE0F, U+200D`],
      ['a\nb\u3164', `${ONE}U+3164`],
    ];
    const code = (name: string) => [...name].map((ch) => `U+${ch.codePointAt(0)!.toString(16).toUpperCase().padStart(4, '0')}`).join(' ');
    it.each(NOT_SEEN.map(([name, why]) => [code(name), name, why]))(
      'prints no command for a directory whose name has a character that is not seen, and says why (%s)',
      async (_code, name, why) => {
        const shown = name.replace('\n', '\\n');
        const alone = `aicomply: '${shown}' is a directory, and directories are not scanned. Name each file to scan${why}.\n`;
        expect(await runWith(name, 'directory', ['scan', '{name}'])).toEqual({ code: 2, out: '', err: alone });
        const reason = `a directory, and directories are not scanned; name each file to scan${why}`;
        const report = await runWith(name, 'directory', ['scan', 'ok.txt', '{name}']);
        expect({ code: report.code, err: report.err }).toEqual({ code: 2, err: '' });
        expect(report.out.split('\n')).toContain(`  UNREADABLE ${shown}   ${reason}`);
        const json = await runWith(name, 'directory', ['scan', 'ok.txt', '{name}', '--json']);
        expect(JSON.parse(json.out)[1]).toMatchObject({ source: name, error: reason });
        const quiet = await runWith(name, 'directory', ['scan', 'ok.txt', '{name}', '--quiet']);
        expect({ code: quiet.code, err: quiet.err }).toEqual({ code: 2, err: alone });
      },
    );

    // A character outside ASCII that is seen, and a space inside the quotes,
    // stay in the command: a heart with no variation selector after it among them.
    it.each(['r\u00e9sum\u00e9', '\u65e5\u672c\u8a9e', '\u2764', 'two words', "it's"])(
      'prints the command for a directory whose name is seen as it is (%s)',
      async (name) => {
        const got = await runWith(name, 'directory', ['scan', '{name}']);
        expect(got).toEqual({
          code: 2,
          out: '',
          err:
            `aicomply: '${name}' is a directory, and directories are not scanned. Name the files in it:\n` +
            `  aicomply scan ${filesGlob(name, '*.txt')}\n`,
        });
        expect(filesGlob(name, '*.txt')).toBe(`'${name.replace(/'/g, `'"'"'`)}'/*.txt`);
      },
    );

    unreadableIt('escapes the name of a file it may not read', async () => {
      const f = fixture('no\nread.txt', 'x\n');
      chmodSync(f, 0o000);
      try {
        const cap = capture();
        const code = await run(['scan', f]);
        cap.restore();
        expect({ code, err: cap.err.join('') }).toEqual({
          code: 2,
          err: `aicomply: cannot read '${join(dir, 'no')}\\nread.txt': permission denied\n`,
        });
      } finally {
        chmodSync(f, 0o644);
      }
    });

    createIt('escapes the name of a file too large to decode', async () => {
      const f = fixture('large\nfile.bin', '');
      fs.truncateSync(f, bufferConstants.MAX_STRING_LENGTH + 1);
      try {
        const cap = capture();
        const code = await run(['scan', f]);
        cap.restore();
        expect(code).toBe(2);
        expect(cap.err.join('')).toMatch(/^aicomply: cannot scan '.*large\\nfile\.bin': at \d+ bytes it is too large to decode as one input\n$/);
      } finally {
        rmSync(f, { force: true });
      }
    });

    it('returns the golden text for each string', () => {
      for (const { value, shown } of TERMINAL_GOLDEN.strings) {
        expect({ value, shown: terminalText(value) }).toEqual({ value, shown });
      }
    });

    // A name that is the text \udce9.txt and a name with the byte E9 were both
    // written \udce9.txt, as were the text a\nb and a name with a line break.
    it('writes no two strings alike', () => {
      const parts = ['\\', 'n', 'u', 'dce9', '\n', '\udce9', 'x'];
      let values = [''];
      for (let length = 0; length < 5; length++) values = values.flatMap((value) => ['', ...parts].map((part) => value + part));
      const names = new Map<string, string>();
      const alike: string[][] = [];
      for (const value of new Set(values)) {
        const shown = terminalText(value);
        const other = names.get(shown);
        if (other !== undefined) alike.push([JSON.stringify(other), JSON.stringify(value)]);
        names.set(shown, value);
      }
      expect(alike).toEqual([]);
      expect(names.size).toBeGreaterThan(5000);
    });

    it('leaves each backslash of a message or a command as it is', () => {
      expect(terminalLine("aicomply scan 'a\\nb'/*.txt")).toBe("aicomply scan 'a\\nb'/*.txt");
      expect(terminalLine("open 'C:\\new\\u0041\n'")).toBe("open 'C:\\new\\u0041\\n'");
      for (const { value, shown } of TERMINAL_GOLDEN.strings) {
        if (!value.includes('\\')) expect({ value, shown: terminalLine(value) }).toEqual({ value, shown });
      }
    });

    it('escapes exactly the characters of its set, and never cuts a value', () => {
      const short: Record<number, string> = { 8: '\\b', 9: '\\t', 10: '\\n', 12: '\\f', 13: '\\r' };
      const ranges = [
        [0, 0x1f], [0x7f, 0x9f], [0x61c, 0x61c], [0x200e, 0x200f],
        [0x2028, 0x202e], [0x2066, 0x2069], [0xd800, 0xdfff],
      ];
      const wrong: string[] = [];
      for (let unit = 0; unit <= 0xffff; unit++) {
        const hex = unit.toString(16).padStart(4, '0');
        const escaped = ranges.some(([first, last]) => unit >= first && unit <= last);
        const character = String.fromCharCode(unit);
        const expected = escaped ? (short[unit] ?? `\\u${hex}`) : character;
        if (terminalText(character) !== expected) wrong.push(hex);
      }
      expect(wrong).toEqual([]);
      expect(terminalText('i'.repeat(1000))).toBe('i'.repeat(1000));
    });
  });

  // A stream error on stdin was handled as the end of the stream: the bytes
  // received before it were scanned as the whole input, so a stream that
  // broke part-way could be reported CLEAN. stdin is now listed as UNREADABLE,
  // as a named file that cannot be read is. The Python CLI tests check the
  // same runs, with the same reason and message.
  describe('stdin whose read ends with an error', () => {
    const REASON = 'cannot read: the read ended with an error';
    const MESSAGE = 'cannot read (stdin): the read ended with an error';
    const CLEAN_TEXT = 'nothing sensitive here\n';
    const FLAGGED_TEXT = 'SSN 078-05-1120\n';
    // The read fails after some clean text, and before the first byte.
    const BEFORE: Array<[string, string]> = [
      ['after some clean text', CLEAN_TEXT],
      ['before the first byte', ''],
    ];
    const INCOMPLETE_LINE =
      'Verdict: INCOMPLETE  ·  no findings, but 1 input could not be read. ' +
      'Scan the UNREADABLE input once it can be read.\n';

    /** Serve `before` as stdin, then fail the read; afterEach restores stdin. */
    function failStdin(before: string): void {
      function* chunks(): Generator<Buffer> {
        if (before.length > 0) yield Buffer.from(before);
        throw new Error('read EIO');
      }
      const stream = Readable.from(chunks());
      jest.spyOn(process, 'stdin', 'get').mockReturnValue(stream as unknown as typeof process.stdin);
    }

    it.each(BEFORE)('ends on a usage error when stdin is the only input and fails %s', async (_name, before) => {
      for (const mode of [[], ['--json'], ['--quiet']]) {
        failStdin(before);
        const cap = capture();
        const code = await run(['scan', ...mode]);
        cap.restore();
        const err = cap.err.join('');
        expect({ mode, code, out: cap.out.join(''), err }).toEqual({
          mode,
          code: 2,
          out: '',
          err: `aicomply: ${MESSAGE}\n`,
        });
        expect(err).not.toContain('CLEAN');
      }
    });

    it.each(BEFORE)('lists stdin as UNREADABLE beside a clean file when it fails %s', async (_name, before) => {
      const clean = fixture('broken-stdin-clean.txt', CLEAN_TEXT);
      failStdin(before);
      const cap = capture();
      const code = await run(['scan', clean, '-']);
      cap.restore();
      const out = cap.out.join('');
      expect({ code, err: cap.err.join('') }).toEqual({ code: 2, err: '' });
      expect(out).toContain(`  CLEAN      ${clean}   `);
      expect(out).toContain(`  UNREADABLE (stdin)   ${REASON}\n\n`);
      expect(out).toContain(INCOMPLETE_LINE);
      expect(out).not.toContain('EMPTY');
    });

    it.each(BEFORE)('exits 1 beside a flagged file when it fails %s', async (_name, before) => {
      const dirty = fixture('broken-stdin-dirty.txt', FLAGGED_TEXT);
      failStdin(before);
      const cap = capture();
      const code = await run(['scan', dirty, '-']);
      cap.restore();
      const out = cap.out.join('');
      expect({ code, err: cap.err.join('') }).toEqual({ code: 1, err: '' });
      expect(out).toContain(`  VIOLATION  ${dirty}   1 finding\n`);
      expect(out).toContain(`  UNREADABLE (stdin)   ${REASON}\n\n`);
      expect(out).toContain(
        'Verdict: VIOLATION  ·  1 finding across 1 input; 1 input could not be read. ' +
          'Block, redact, or log before this content reaches an LLM.\n',
      );
    });

    it.each(BEFORE)('gives --json the reason and no byte count when it fails %s', async (_name, before) => {
      const clean = fixture('broken-stdin-clean.txt', CLEAN_TEXT);
      failStdin(before);
      const cap = capture();
      const code = await run(['scan', clean, '-', '--json']);
      cap.restore();
      expect({ code, err: cap.err.join('') }).toEqual({ code: 2, err: '' });
      const payload = JSON.parse(cap.out.join(''));
      expect(payload).toHaveLength(2);
      expect(payload[0]).toMatchObject({ source: clean, verdict: 'CLEAN' });
      expect(payload[1]).toEqual({
        source: '(stdin)',
        bytes: null,
        verdict: 'UNREADABLE',
        error: REASON,
        guardActive: false,
        layers: [],
        ...IDENTITY,
        findings: [],
      });
    });

    it.each(BEFORE)('--quiet prints INCOMPLETE and names stdin on stderr when it fails %s', async (_name, before) => {
      const clean = fixture('broken-stdin-clean.txt', CLEAN_TEXT);
      const dirty = fixture('broken-stdin-dirty.txt', FLAGGED_TEXT);
      for (const [file, verdict, exit] of [
        [clean, 'INCOMPLETE', 2],
        [dirty, 'VIOLATION', 1],
      ] as const) {
        failStdin(before);
        const cap = capture();
        const code = await run(['scan', file, '-', '-q']);
        cap.restore();
        expect({ code, out: cap.out.join(''), err: cap.err.join('') }).toEqual({
          code: exit,
          out: `${verdict}\n`,
          err: `aicomply: ${MESSAGE}\n`,
        });
      }
    });

    it('names stdin and the file of 0 bytes when no input could be scanned', async () => {
      const empty = fixture('broken-stdin-empty.txt', '');
      failStdin(CLEAN_TEXT);
      const cap = capture();
      const code = await run(['scan', empty, '-']);
      cap.restore();
      expect({ code, out: cap.out.join(''), err: cap.err.join('') }).toEqual({
        code: 2,
        out: '',
        err: `aicomply: ${MESSAGE}\naicomply: no input: ${empty} is 0 bytes. ${NO_INPUT_NEXT}\n`,
      });
    });

    it('does not classify text that would be flagged when the read fails after it', async () => {
      failStdin(FLAGGED_TEXT);
      let cap = capture();
      let code = await run(['scan']);
      cap.restore();
      expect({ code, out: cap.out.join(''), err: cap.err.join('') }).toEqual({
        code: 2,
        out: '',
        err: `aicomply: ${MESSAGE}\n`,
      });

      const clean = fixture('broken-stdin-clean.txt', CLEAN_TEXT);
      failStdin(FLAGGED_TEXT);
      cap = capture();
      code = await run(['scan', clean, '-']);
      cap.restore();
      const out = cap.out.join('');
      expect({ code, err: cap.err.join('') }).toEqual({ code: 2, err: '' });
      expect(out).toContain(`  UNREADABLE (stdin)   ${REASON}\n\n`);
      expect(out).toContain(INCOMPLETE_LINE);
      expect(out).not.toContain('VIOLATION');
      expect(out).not.toContain('SSN');
      expect(out).not.toContain('1 finding');

      failStdin(FLAGGED_TEXT);
      cap = capture();
      code = await run(['scan', clean, '-', '--json']);
      cap.restore();
      expect(code).toBe(2);
      expect(JSON.parse(cap.out.join(''))[1]).toMatchObject({
        source: '(stdin)',
        bytes: null,
        verdict: 'UNREADABLE',
        findings: [],
      });
    });

    it('keeps the read failed when the stream delivers bytes or ends after the error', async () => {
      const clean = fixture('broken-stdin-clean.txt', CLEAN_TEXT);
      // A stand-in that emits once the CLI has attached its listeners, which
      // it does in one go: clean text, the error, flagged text, then the end.
      const stream = new EventEmitter();
      stream.once('newListener', () => {
        setImmediate(() => {
          stream.emit('data', Buffer.from(CLEAN_TEXT));
          stream.emit('error', new Error('read EIO'));
          stream.emit('data', Buffer.from(FLAGGED_TEXT));
          stream.emit('end');
          stream.emit('error', new Error('read EIO'));
        });
      });
      jest.spyOn(process, 'stdin', 'get').mockReturnValue(stream as unknown as typeof process.stdin);
      const cap = capture();
      const code = await run(['scan', clean, '-']);
      cap.restore();
      const out = cap.out.join('');
      expect({ code, err: cap.err.join('') }).toEqual({ code: 2, err: '' });
      expect(out).toContain(`  UNREADABLE (stdin)   ${REASON}\n\n`);
      expect(out).toContain(INCOMPLETE_LINE);
      expect(out).not.toContain('VIOLATION');
    });

    it('reads a stream that ends in the normal way as a complete input', async () => {
      const clean = fixture('broken-stdin-clean.txt', CLEAN_TEXT);
      pipeStdin(CLEAN_TEXT);
      let cap = capture();
      let code = await run(['scan', clean, '-']);
      cap.restore();
      let out = cap.out.join('');
      expect({ code, err: cap.err.join('') }).toEqual({ code: 0, err: '' });
      expect(out).toContain('  CLEAN      (stdin)   ');
      expect(out).not.toContain('UNREADABLE');

      pipeStdin(FLAGGED_TEXT);
      cap = capture();
      code = await run(['scan', clean, '-']);
      cap.restore();
      out = cap.out.join('');
      expect({ code, err: cap.err.join('') }).toEqual({ code: 1, err: '' });
      expect(out).toContain('  VIOLATION  (stdin)   1 finding\n');
    });
  });

  // The glob is pasted into a shell, so the shell has to read the directory's
  // name back out of it.
  it('writes the glob for a directory as one shell word that names the directory', () => {
    const cases: Array<[string, string]> = [
      ['adir', 'adir'],
      ['adir//', 'adir'],
      ["it's a dir", "it's a dir"],
      ['$HOME and `x`', '$HOME and `x`'],
      ['-dash dir', './-dash dir'],
      ['two\nlines', 'two\nlines'],
      ['tab\tdir//', 'tab\tdir'],
      ['ends\n', 'ends\n'],
    ];
    for (const [name, read] of cases) {
      // set -f stops the shell expanding the glob, so it prints the word itself.
      const word = execFileSync('/bin/sh', ['-c', `set -f; printf '%s\\n' ${filesGlob(name, '*.txt')}`], {
        encoding: 'utf8',
      });
      expect({ name, word }).toEqual({ name, word: `${read}/*.txt\n` });
    }
    expect(filesGlob('/', '*.txt')).toBe('/*.txt');
    expect(filesGlob('/', '*')).toBe('/*');
    expect(filesGlob('two words/', '*')).toBe("'two words'/*");
  });

  // `--` ends the options (POSIX utility syntax guideline 10), so a file whose
  // name starts with - can be scanned. It used to be an unknown option.
  describe('-- ends the options', () => {
    function inDir<T>(fn: () => Promise<T>): Promise<T> {
      const cwd = process.cwd();
      process.chdir(dir);
      return fn().finally(() => process.chdir(cwd));
    }

    it('scans the file named after --', async () => {
      const f = fixture('after-dashes.txt', 'The weather is nice today.');
      const cap = capture();
      const code = await run(['scan', '--', f]);
      cap.restore();
      expect({ code, err: cap.err.join('') }).toEqual({ code: 0, err: '' });
      expect(cap.out.join('')).toContain(`CLEAN      ${f}`);
    });

    it('exits 0 on a clean file named after -- whose name starts with -', async () => {
      fixture('-clean.txt', 'The weather is nice today.');
      const cap = capture();
      const code = await inDir(() => run(['scan', '--', '-clean.txt']));
      cap.restore();
      expect({ code, err: cap.err.join('') }).toEqual({ code: 0, err: '' });
      expect(cap.out.join('')).toMatch(/^ {2}CLEAN {6}-clean\.txt /m);
    });

    it('reads each argument after -- as a file, even one that starts with -', async () => {
      fixture('-dash.txt', 'The weather is nice today.');
      fixture('--json', 'SSN 078-05-1120');
      const cap = capture();
      const code = await inDir(() => run(['scan', '--', '-dash.txt', '--json']));
      cap.restore();
      expect({ code, err: cap.err.join('') }).toEqual({ code: 1, err: '' });
      // Human output, so the --json after -- was a file and not the option.
      const out = cap.out.join('');
      expect(out).toMatch(/^ {2}CLEAN {6}-dash\.txt /m);
      expect(out).toMatch(/^ {2}VIOLATION {2}--json /m);
    });

    it('keeps the options given before --', async () => {
      fixture('-dash.txt', 'The weather is nice today.');
      const cap = capture();
      const code = await inDir(() => run(['scan', '--json', '--', '-dash.txt']));
      cap.restore();
      expect(code).toBe(0);
      expect(JSON.parse(cap.out.join(''))).toMatchObject([{ source: '-dash.txt', verdict: 'CLEAN' }]);
    });

    it('reads a second -- as a file name', async () => {
      const cap = capture();
      const code = await inDir(() => run(['scan', '--', '--']));
      cap.restore();
      expect({ code, err: cap.err.join('') }).toEqual({
        code: 2,
        err: "aicomply: cannot read '--' (check the path). Try 'aicomply --help'.\n",
      });
    });

    // The help's example `aicomply scan src/*.txt -q` puts the option last, so
    // `aicomply scan -- -notes.txt -q` is a first try; it said "check the path"
    // about -q.
    it('says an option name after -- is an input and to put it before --', async () => {
      // Not `dir`: a test above leaves a file called --json in it.
      const sub = mkdtempSync(join(dir, 'options-after-dashes-'));
      writeFileSync(join(sub, '-notes.txt'), 'SSN 078-05-1120\n', 'utf8');
      const cwd = process.cwd();
      process.chdir(sub);
      try {
        for (const option of ['-q', '--quiet', '--json', '-h', '--help', '-V', '--version']) {
          const cap = capture();
          const code = await run(['scan', '--', '-notes.txt', option]);
          cap.restore();
          expect({ option, code, out: cap.out.join(''), err: cap.err.join('') }).toEqual({
            option,
            code: 2,
            out: '',
            err: `aicomply: cannot read '${option}': after -- every argument is an input; put ${option} before --\n`,
          });
        }
      } finally {
        process.chdir(cwd);
      }
    });

    it('without --, still reads an argument that starts with - as an option', async () => {
      fixture('-dash.txt', 'The weather is nice today.');
      const cap = capture();
      const code = await inDir(() => run(['scan', '-dash.txt']));
      cap.restore();
      expect({ code, err: cap.err.join('') }).toEqual({
        code: 2,
        err: "aicomply: unknown option '-dash.txt'. Try 'aicomply --help'.\n",
      });
    });

    it('is documented in --help and scan --help', async () => {
      for (const argv of [['--help'], ['scan', '--help']]) {
        const cap = capture();
        await run(argv);
        cap.restore();
        expect(cap.out.join('')).toContain(
          '  --            Ends the options; each later argument is an input, so a file\n' +
            '                name can start with - (aicomply scan -- -notes.txt)\n',
        );
      }
    });

    // A lone - after -- is stdin, as it is for cat and grep; the help said
    // every argument after -- is an input and did not say how to name a file
    // called -.
    it('reads a lone - after -- as stdin', async () => {
      pipeStdin('SSN 078-05-1120\n');
      const cap = capture();
      const code = await inDir(() => run(['scan', '--json', '--', '-']));
      cap.restore();
      expect({ code, err: cap.err.join('') }).toEqual({ code: 1, err: '' });
      expect(JSON.parse(cap.out.join(''))).toMatchObject([{ source: '(stdin)', verdict: 'VIOLATION' }]);
    });

    it('scans a file called - named as ./-', async () => {
      fixture('-', 'SSN 078-05-1120\n');
      const cap = capture();
      const code = await inDir(() => run(['scan', '--json', './-']));
      cap.restore();
      expect({ code, err: cap.err.join('') }).toEqual({ code: 1, err: '' });
      expect(JSON.parse(cap.out.join(''))).toMatchObject([{ source: './-', verdict: 'VIOLATION' }]);
    });

    it('says in --help and scan --help that a lone - after -- is stdin', async () => {
      for (const argv of [['--help'], ['scan', '--help']]) {
        const cap = capture();
        await run(argv);
        cap.restore();
        expect(cap.out.join('')).toContain(
          '                name can start with - (aicomply scan -- -notes.txt)\n' +
            '                A lone - is still stdin after --; name a file called - as ./-\n',
        );
      }
    });
  });

  // --quiet, -q and --help, -h had a space after the comma; --version,-V did not.
  it('puts a space after the comma of each option with a short form in --help', async () => {
    const cap = capture();
    await run(['--help']);
    cap.restore();
    const out = cap.out.join('');
    expect(out).toContain('  --version, -V Print version\n');
    expect(out).not.toContain(',-');
  });

  it('clean content exits 0', async () => {
    const f = fixture('clean.txt', 'The weather is nice today.');
    const cap = capture();
    const code = await run(['scan', f]);
    cap.restore();
    expect(code).toBe(0);
    expect(cap.out.join('')).toContain('CLEAN');
  });

  // CLEAN states what the layers that ran found. It is also the verdict for an
  // input the README lists as not detected, so it must never read as a
  // statement that the content is safe.
  it('words a CLEAN verdict as what was checked', async () => {
    const f = fixture('clean-verdict.txt', 'The weather is nice today.');
    const cap = capture();
    const code = await run(['scan', f]);
    cap.restore();
    expect(code).toBe(0);
    expect(cap.out.join('').trimEnd().split('\n').pop()).toBe(
      'Verdict: CLEAN  ·  no findings from the layers that ran.',
    );
  });

  it('does not call an SSN split by a soft hyphen safe', async () => {
    const f = fixture('soft-hyphen.txt', 'SSN 12­3-45-6789\n');
    const cap = capture();
    await run(['scan', f]);
    cap.restore();
    const verdictLine = cap.out.join('').trimEnd().split('\n').pop() ?? '';
    expect(verdictLine.startsWith('Verdict: ')).toBe(true);
    expect(verdictLine).not.toMatch(/safe/i);
  });

  // The pattern pack has no class for an email address, a phone number, a
  // postal address, a date or a name, so content holding only those is CLEAN.
  // The per-input line names what was checked, not "no PII".
  it('words a CLEAN input as the pattern classes checked, not as no PII', async () => {
    const email = ['jane.doe', 'example.com'].join('@');
    const phone = '(303) 555-0142';
    const f = fixture('contact.txt', `Reach me at ${email} or ${phone}\n`);
    const cap = capture();
    const code = await run(['scan', f]);
    cap.restore();
    expect(code).toBe(0);
    const line = cap.out.join('').split('\n').find((l) => l.includes(f)) ?? '';
    expect(line).toContain('CLEAN');
    expect(line).not.toContain('PII');
    expect(line).toContain(` ${PATTERN_TYPES.length} pattern classes `);
    expect(line).not.toMatch(/\bsafe\b/i);
  });

  it('--help and scan --help name the pattern classes and link what is not detected', async () => {
    for (const argv of [['--help'], ['scan', '--help']]) {
      const cap = capture();
      await run(argv);
      cap.restore();
      const out = cap.out.join('');
      expect(out).toContain('docs/detection.md');
      expect(out).not.toContain('Detects PII,');
      expect(out).not.toContain('(PII, credentials, regulated data)');
    }
    // The per-input CLEAN line says `aicomply --help` lists the classes.
    const cap = capture();
    await run(['--help']);
    cap.restore();
    const out = cap.out.join('');
    for (const type of PATTERN_TYPES) {
      expect({ type, listed: new RegExp(`^  ${type} +\\S`, 'm').test(out) }).toEqual({ type, listed: true });
    }
    expect(out).toMatch(/e-?mail addresses/i);
    expect(out).toMatch(/phone numbers/i);
  });

  it('--help and scan --help describe exit code 0 as what was checked', async () => {
    for (const argv of [['--help'], ['scan', '--help']]) {
      const cap = capture();
      await run(argv);
      cap.restore();
      const out = cap.out.join('');
      expect(out).toContain('  0  CLEAN          no findings from the layers that ran\n');
      expect(out).not.toMatch(/\bsafe\b/i);
    }
  });

  it('PII content exits 1 and masks the value (never prints the full secret)', async () => {
    const f = fixture('pii.txt', 'My SSN is 123-45-6789 please update.');
    const cap = capture();
    const code = await run(['scan', f]);
    cap.restore();
    const text = cap.out.join('');
    expect(code).toBe(1);
    expect(text).toContain('SSN');
    expect(text).toContain('•'); // masked
    expect(text).not.toContain('123-45-6789'); // full value never leaks
  });

  it('--json emits structured findings with maskedValue', async () => {
    const f = fixture('cred.txt', 'aws key AKIAIOSFODNN7EXAMPLE here');
    const cap = capture();
    const code = await run(['scan', f, '--json']);
    cap.restore();
    expect(code).toBe(1);
    const payload = JSON.parse(cap.out.join(''));
    expect(Array.isArray(payload)).toBe(true);
    expect(payload[0].verdict).toBe('VIOLATION');
    expect(payload[0].findings[0]).toHaveProperty('maskedValue');
    expect(payload[0].findings[0].maskedValue).not.toContain('AKIAIOSFODNN7EXAMPLE');
    expect(payload[0].findings[0].view).toBe('normalized');
  });

  it('--json prints a null view for a finding that has none', async () => {
    // A Guard finding does not come from a content view. The JSON used to
    // default it to 'normalized', claiming a canonicalization that never ran.
    const { renderJson } = await import('../cli');
    const guard = guardResult('guard');
    delete (guard.violations[0] as { view?: unknown }).view;
    const cap = capture();
    try {
      renderJson([{ label: 'x.txt', content: 'c' } as never], [guard]);
    } finally {
      cap.restore();
    }
    const payload = JSON.parse(cap.out.join(''));
    expect(payload[0].findings[0]).toHaveProperty('view', null);
  });

  describe('the pattern, the package version and the pack in --json', () => {
    type JsonFinding = { type: string; patternId: unknown; view: string | null; classifier: string };
    type JsonInput = { source: string; verdict: string; findings: JsonFinding[] } & Record<string, unknown>;

    /** One line for each of the 8 pattern classes, with a second credential rule. */
    const VALUES = [
      '078-05-1120',
      '4111111111111111',
      'AKIAIOSFODNN7EXAMPLE',
      'CUI//SP-PRVCY',
      'DE89370400440532013000',
      'AB1234567',
      'A12345678',
      '1234567893',
      'Ab3dEf6hIj9kLm2nOp5q',
    ];
    const MIXED =
      `SSN ${VALUES[0]}\ncard ${VALUES[1]}\naws key ${VALUES[2]}\n${VALUES[3]}\n` +
      `IBAN: ${VALUES[4]}\nPassport: ${VALUES[5]}\nMRN: ${VALUES[6]}\nNPI: ${VALUES[7]}\n` +
      `api_key = ${VALUES[8]}\n`;

    async function scanJson(args: string[]): Promise<{ text: string; payload: JsonInput[] }> {
      const cap = capture();
      try {
        await run(['scan', ...args, '--json']);
      } finally {
        cap.restore();
      }
      const text = cap.out.join('');
      return { text, payload: JSON.parse(text) as JsonInput[] };
    }

    /** Fails for a finding of a pattern match that names no pattern of the pack, or one of another class. */
    function expectPackPattern(finding: JsonFinding): void {
      const pattern = PATTERNS.find((p) => p.id === finding.patternId);
      expect({ patternId: finding.patternId, inPack: pattern !== undefined }).toEqual({
        patternId: expect.any(String),
        inPack: true,
      });
      expect(pattern?.type).toBe(finding.type);
    }

    it('names on each finding of a pattern match the pack pattern that matched', async () => {
      const f = fixture('pattern-ids.txt', MIXED);
      const { text, payload } = await scanJson([f]);
      expect(Array.isArray(payload)).toBe(true);
      const matches = payload[0].findings.filter((x) => x.view !== null);
      for (const finding of matches) expectPackPattern(finding);
      expect(matches.map((x) => [x.type, x.patternId]).sort()).toEqual([
        ['CREDENTIAL', 'aws-access-key-id'],
        ['CREDENTIAL', 'generic-key-assignment'],
        ['CUI', 'cui-marking'],
        ['IBAN', 'iban'],
        ['MRN', 'mrn'],
        ['NPI', 'npi'],
        ['PAN', 'pan'],
        ['PASSPORT', 'passport'],
        ['SSN', 'ssn'],
      ]);
      // The id names the pattern; the value stays masked, with no part of it printed.
      for (const value of VALUES) expect(text).not.toContain(value);
      expect(new Set(payload[0].findings.map((x) => (x as unknown as { maskedValue: string }).maskedValue))).toEqual(
        new Set(['•••']),
      );
    });

    it('names the pattern on a finding that surfaced in a decoded view', async () => {
      const encoded = Buffer.from('My SSN is 078-05-1120').toString('base64');
      const { payload } = await scanJson([fixture('pattern-id-b64.txt', `note\n${encoded}\n`)]);
      expect(payload[0].findings.filter((x) => x.view !== null)).toMatchObject([
        { type: 'SSN', patternId: 'ssn', view: 'decoded-base64' },
      ]);
    });

    it('prints a null patternId for a finding that is not a pattern match', async () => {
      const { renderJson } = await import('../cli');
      const guard = guardResult('guard');
      delete (guard.violations[0] as { view?: unknown }).view;
      const cap = capture();
      try {
        renderJson([{ label: 'x.txt', content: 'c', bytes: 1 }], [guard]);
      } finally {
        cap.restore();
      }
      expect(JSON.parse(cap.out.join(''))[0].findings[0]).toHaveProperty('patternId', null);
    });

    it('the check on a finding fails for a missing patternId and for an id that is not in the pack', () => {
      const finding = { type: 'SSN', view: 'normalized', classifier: 'regex' };
      expect(() => expectPackPattern({ ...finding, patternId: 'ssn' })).not.toThrow();
      expect(() => expectPackPattern({ ...finding, patternId: undefined })).toThrow();
      expect(() => expectPackPattern({ ...finding, patternId: null })).toThrow();
      expect(() => expectPackPattern({ ...finding, patternId: 'ssn-v2' })).toThrow();
      expect(() => expectPackPattern({ ...finding, patternId: 'pan' })).toThrow();
    });

    it('names the package version and the pack on every input object, scanned, empty or unreadable', async () => {
      const dirty = fixture('identity-dirty.txt', 'SSN 078-05-1120\n');
      const clean = fixture('identity-clean.txt', 'nothing sensitive here\n');
      const empty = fixture('identity-empty.txt', '');
      const missing = join(dir, 'identity-missing.txt');
      const { payload } = await scanJson([dirty, clean, empty, missing]);
      expect(Array.isArray(payload)).toBe(true);
      expect(payload.map((x) => x.verdict)).toEqual(['VIOLATION', 'CLEAN', 'EMPTY', 'UNREADABLE']);

      // Read here from the files themselves, apart from the loader's constants.
      const packBytes = readFileSync(PACK_PATH);
      const sha256 = createHash('sha256').update(packBytes).digest('hex');
      const { packVersion } = JSON.parse(packBytes.toString('utf8')) as { packVersion: string };
      const { version } = JSON.parse(readFileSync(join(__dirname, '..', '..', 'package.json'), 'utf8')) as {
        version: string;
      };
      expect(sha256).toMatch(/^[0-9a-f]{64}$/);
      for (const input of payload) {
        expect(input.aicomplyVersion).toBe(version);
        expect(input.pack).toEqual({ version: packVersion, sha256 });
      }
    });
  });

  it('prints no characters of a detected value', async () => {
    // A 7-character passport or record number used to print 6 of its 7
    // characters (A123•••56) and an SSN 5 of its 9 digits (123-•••89).
    const f = fixture('short.txt', 'Passport: A123456\nMRN: 1234567\nSSN 123-45-6789\n');
    const cap = capture();
    const code = await run(['scan', f]);
    cap.restore();
    const text = cap.out.join('');
    expect(code).toBe(1);
    expect(text).toMatch(/ {4}PASSPORT {5}••• {16}confidence/);
    expect(text).toMatch(/ {4}MRN {10}••• {16}confidence/);
    expect(text).toMatch(/ {4}SSN {10}••• {16}confidence/);
    for (const fragment of ['A123', '56 ', '1234', '67 ', '123-', '89 ']) {
      expect(text).not.toContain(fragment);
    }

    const capJson = capture();
    await run(['scan', f, '--json']);
    capJson.restore();
    const payload = JSON.parse(capJson.out.join(''));
    const masked = Object.fromEntries(
      payload[0].findings.map((x: { type: string; maskedValue: string }) => [x.type, x.maskedValue]),
    );
    expect(masked).toEqual({ PASSPORT: '•••', MRN: '•••', SSN: '•••' });
  });

  it('the comment on MASKED_VALUE states what the library redaction shows', () => {
    // It said the library's redacted value keeps 6 of a 7-character passport
    // number's characters; the library masks all 7.
    const source = readFileSync(join(__dirname, '..', 'cli.ts'), 'utf8');
    const at = source.indexOf('\nconst MASKED_VALUE ');
    const doc = source
      .slice(source.lastIndexOf('/**', at) + 3, source.lastIndexOf('*/', at))
      .replace(/^\s*\* ?/gm, '')
      .replace(/\s+/g, ' ');
    expect(doc).not.toMatch(/\bkeeps \d+ of its characters\b/);
    expect(doc).toContain('still shows the last 2 or 4 characters of a value longer than 8 characters');
    expect(doc).toContain('`start`/`end` can span a keyword such as "Passport:"');

    const shown = (content: string) =>
      classifyWithRegex(content).violations.map((v) => [v.value, content.slice(v.start, v.end)]);
    expect(shown('Passport: A123456')).toEqual([['*******', 'Passport: A123456']]);
    expect(shown('Passport: A12345678')).toEqual([['...78', 'Passport: A12345678']]);
    expect(shown('card 4111111111111111')).toEqual([['...1111', '4111111111111111']]);
  });

  describe('a line assigning a Google API key on stdin', () => {
    // Assembled at run time, so this file holds no key-shaped text.
    const key = `${['AI', 'za'].join('')}Sy${'x'.repeat(33)}`;
    const line = `GOOGLE_MAPS_KEY=${key}\n`;

    it('scan -q prints VIOLATION and exits 1', async () => {
      pipeStdin(line);
      const cap = capture();
      const code = await run(['scan', '-q']);
      cap.restore();
      expect({ code, out: cap.out.join(''), err: cap.err.join('') }).toEqual({ code: 1, out: 'VIOLATION\n', err: '' });
    });

    it('scan --json prints one CREDENTIAL finding with the value masked', async () => {
      pipeStdin(line);
      const cap = capture();
      const code = await run(['scan', '--json']);
      cap.restore();
      const out = cap.out.join('');
      expect(code).toBe(1);
      expect(out).not.toContain(key);
      const [input] = JSON.parse(out);
      expect(input).toMatchObject({ source: '(stdin)', verdict: 'VIOLATION' });
      expect(input.findings).toHaveLength(1);
      expect(input.findings[0]).toMatchObject({ type: 'CREDENTIAL', confidence: 0.98, line: 1, column: 17 });
      expect(input.findings[0].maskedValue).not.toContain('x');
    });

    it('the report prints one CREDENTIAL row and not the value', async () => {
      pipeStdin(line);
      const cap = capture();
      const code = await run(['scan']);
      cap.restore();
      const out = cap.out.join('');
      expect(code).toBe(1);
      expect(out).not.toContain(key);
      expect(out.split('\n').filter((row) => row.trimStart().startsWith('CREDENTIAL'))).toHaveLength(1);
      expect(out).not.toContain('safe to forward');
    });
  });

  describe('a line assigning a Slack bot token on stdin', () => {
    // FAKE placeholder, assembled at run time from fragments, so this file
    // holds no token-shaped text: xoxb, a 12-digit id, a 13-digit id and 24 letters.
    const token = [['xo', 'xb'].join(''), '1'.repeat(12), '2'.repeat(13), `FAKE${'x'.repeat(20)}`].join('-');
    const line = `SLACK=${token}\n`;

    it('scan -q prints VIOLATION and exits 1', async () => {
      pipeStdin(line);
      const cap = capture();
      const code = await run(['scan', '-q']);
      cap.restore();
      expect({ code, out: cap.out.join(''), err: cap.err.join('') }).toEqual({ code: 1, out: 'VIOLATION\n', err: '' });
    });

    it('scan --json prints one CREDENTIAL finding with the value masked', async () => {
      pipeStdin(line);
      const cap = capture();
      const code = await run(['scan', '--json']);
      cap.restore();
      const out = cap.out.join('');
      expect(code).toBe(1);
      expect(out).not.toContain(token);
      expect(out).not.toContain('FAKE');
      const [input] = JSON.parse(out);
      expect(input).toMatchObject({ source: '(stdin)', verdict: 'VIOLATION' });
      expect(input.findings).toHaveLength(1);
      expect(input.findings[0]).toMatchObject({ type: 'CREDENTIAL', confidence: 0.98, line: 1, column: 7 });
      expect(input.findings[0].maskedValue).not.toMatch(/[x12]/);
    });

    it('the report prints one CREDENTIAL row and not the value', async () => {
      pipeStdin(line);
      const cap = capture();
      const code = await run(['scan']);
      cap.restore();
      const out = cap.out.join('');
      expect(code).toBe(1);
      expect(out).not.toContain(token);
      expect(out).not.toContain('FAKE');
      expect(out.split('\n').filter((row) => row.trimStart().startsWith('CREDENTIAL'))).toHaveLength(1);
      expect(out).not.toContain('safe to forward');
    });
  });

  it('--quiet prints only the verdict word', async () => {
    const f = fixture('pii2.txt', 'SSN 078-05-1120');
    const cap = capture();
    const code = await run(['scan', f, '--quiet']);
    cap.restore();
    expect(code).toBe(1);
    expect(cap.out.join('').trim()).toBe('VIOLATION');
  });

  // --json printed its report and dropped --quiet without a word.
  it('prints the --json report with --quiet, and a stderr line says --json takes precedence', async () => {
    const f = fixture('json-quiet.txt', 'SSN 078-05-1120\n');
    for (const flags of [['--json', '--quiet'], ['-q', '--json']]) {
      const cap = capture();
      const code = await run(['scan', f, ...flags]);
      cap.restore();
      expect({ flags, code, err: cap.err.join('') }).toEqual({
        flags,
        code: 1,
        err: 'aicomply: --json takes precedence over --quiet; drop --json to print only the verdict line\n',
      });
      expect(JSON.parse(cap.out.join(''))).toMatchObject([{ source: f, verdict: 'VIOLATION' }]);
    }

    const help = capture();
    await run(['scan', '--help']);
    help.restore();
    expect(help.out.join('')).toContain(
      '  --quiet, -q   Print only the verdict line (CLEAN / INCOMPLETE / VIOLATION / DENY);\n' +
        '                --json takes precedence when both are given\n',
    );
  });

  it('multi-file scan surfaces the worst verdict and exits 1 if any input is dirty', async () => {
    const clean = fixture('a.txt', 'nothing here');
    const dirty = fixture('b.txt', 'card 4111111111111111');
    const cap = capture();
    const code = await run(['scan', clean, dirty, '--quiet']);
    cap.restore();
    expect(code).toBe(1);
    expect(cap.out.join('').trim()).toBe('VIOLATION');
  });

  // With files named and no `-` among them, stdin is not scanned. The CLI
  // learns what stdin holds from fstat of descriptor 0, never by reading it,
  // so each test reports a real path's stats for descriptor 0: a FIFO (a shell
  // pipe), a socket (a Node child's pipe), /dev/null, or a regular file.
  describe('stdin when files are named without -', () => {
    const NOT_READ = 'aicomply: stdin not read because files were named; add - to scan it too\n';
    // mkfifo and a Unix socket path are POSIX-only.
    const posixIt = process.platform === 'win32' ? it.skip : it;
    let fifo: string;
    let socketPath: string;
    let server: Server | undefined;

    beforeAll(async () => {
      if (process.platform === 'win32') return;
      fifo = join(dir, 'stdin.fifo');
      execFileSync('mkfifo', [fifo]);
      socketPath = join(dir, 'stdin.sock');
      const listening = createServer();
      await new Promise<void>((resolve) => listening.listen(socketPath, resolve));
      server = listening;
    });
    afterAll(async () => {
      if (server) await new Promise<void>((resolve) => server?.close(() => resolve()));
    });

    posixIt.each([['human', []], ['--json', ['--json']], ['--quiet', ['--quiet']]])(
      'does not open a pipe and says so in one stderr line (%s output)',
      async (_mode, flags) => {
        const clean = fixture('named-clean.txt', 'The weather is nice today.');
        stdinIs(fifo);
        const stdinGet = jest.spyOn(process, 'stdin', 'get');
        const cap = capture();
        const code = await run(['scan', clean, ...(flags as string[])]);
        cap.restore();
        expect(code).toBe(0);
        expect(cap.err.join('')).toBe(NOT_READ);
        expect(stdinGet).not.toHaveBeenCalled();
      },
    );

    posixIt('keeps the exit code of the files with a socket on stdin', async () => {
      const dirty = fixture('named-dirty.txt', 'SSN 078-05-1120\n');
      stdinIs(socketPath);
      const stdinGet = jest.spyOn(process, 'stdin', 'get');
      const cap = capture();
      const code = await run(['scan', dirty, '--quiet']);
      cap.restore();
      expect(code).toBe(1);
      expect(cap.out.join('')).toBe('VIOLATION\n');
      expect(cap.err.join('')).toBe(NOT_READ);
      expect(stdinGet).not.toHaveBeenCalled();
    });

    // A run whose named files are all 0 bytes ends with no input before any
    // report, and the pipe it left unread can hold the content meant for it.
    posixIt.each([['human', []], ['--json', ['--json']], ['--quiet', ['--quiet']]])(
      'adds the line after no input when every named file is 0 bytes (%s output)',
      async (_mode, flags) => {
        const empty = fixture('named-empty.txt', '');
        stdinIs(fifo);
        const stdinGet = jest.spyOn(process, 'stdin', 'get');
        const cap = capture();
        const code = await run(['scan', empty, ...(flags as string[])]);
        cap.restore();
        expect({ code, out: cap.out.join('') }).toEqual({ code: 2, out: '' });
        expect(cap.err.join('')).toBe(`aicomply: no input: ${empty} is 0 bytes. ${NO_INPUT_NEXT}\n${NOT_READ}`);
        expect(stdinGet).not.toHaveBeenCalled();
      },
    );

    posixIt('names each file of 0 bytes, then the line, with a socket on stdin', async () => {
      const a = fixture('named-empty-a.txt', '');
      const b = fixture('named-empty-b.txt', '');
      stdinIs(socketPath);
      const stdinGet = jest.spyOn(process, 'stdin', 'get');
      const cap = capture();
      const code = await run(['scan', a, b, '--quiet']);
      cap.restore();
      expect({ code, out: cap.out.join('') }).toEqual({ code: 2, out: '' });
      expect(cap.err.join('')).toBe(
        `aicomply: no input: ${a} is 0 bytes, ${b} is 0 bytes. ${NO_INPUT_NEXT}\n${NOT_READ}`,
      );
      expect(stdinGet).not.toHaveBeenCalled();
    });

    it.each([
      ['/dev/null', () => devNull],
      ['an empty file', () => fixture('stdin-empty.txt', '')],
    ])('gives only no input when every named file is 0 bytes and stdin is %s', async (_name, path) => {
      const empty = fixture('named-empty.txt', '');
      stdinIs(path());
      const cap = capture();
      const code = await run(['scan', empty]);
      cap.restore();
      expect(code).toBe(2);
      expect(cap.err.join('')).toBe(`aicomply: no input: ${empty} is 0 bytes. ${NO_INPUT_NEXT}\n`);
    });

    it('refuses a file with content on stdin and names the combined form', async () => {
      const clean = fixture('named-clean.txt', 'The weather is nice today.');
      stdinIs(fixture('stdin-content.txt', 'SSN 078-05-1120\n'));
      const stdinGet = jest.spyOn(process, 'stdin', 'get');
      for (const flags of [[], ['--json'], ['--quiet']]) {
        const cap = capture();
        const code = await run(['scan', clean, ...flags]);
        cap.restore();
        expect({ flags, code, out: cap.out.join('') }).toEqual({ flags, code: 2, out: '' });
        expect(cap.err.join('')).toContain('\n  aicomply scan - <files>\n');
      }
      expect(stdinGet).not.toHaveBeenCalled();
    });

    it.each([
      ['/dev/null', () => devNull],
      ['an empty file', () => fixture('stdin-empty.txt', '')],
    ])('prints nothing about stdin when it is %s', async (_name, path) => {
      const clean = fixture('named-clean.txt', 'The weather is nice today.');
      stdinIs(path());
      const cap = capture();
      const code = await run(['scan', clean]);
      cap.restore();
      expect(code).toBe(0);
      expect(cap.err.join('')).toBe('');
    });

    it('reads stdin as before when - is among the files', async () => {
      const clean = fixture('named-clean.txt', 'The weather is nice today.');
      stdinIs(fixture('stdin-content.txt', 'SSN 078-05-1120\n'));
      const piped = new PassThrough();
      piped.end('SSN 078-05-1120\n');
      jest.spyOn(process, 'stdin', 'get').mockReturnValue(piped as unknown as typeof process.stdin);
      const cap = capture();
      const code = await run(['scan', '-', clean, '--quiet']);
      cap.restore();
      expect(code).toBe(1);
      expect(cap.out.join('')).toBe('VIOLATION\n');
      expect(cap.err.join('')).toBe('');
    });
  });

  // comply() runs no layer on empty content and returns CLEAN, so a stdin that
  // was never connected, or an empty file, must not pass the gate as CLEAN.
  describe('input of 0 bytes', () => {
    const MODES = [[], ['--json'], ['--quiet']];

    it('exits 2 with no input on stderr and nothing on stdout when stdin delivers 0 bytes', async () => {
      for (const mode of MODES) {
        pipeStdin('');
        const cap = capture();
        const code = await run(['scan', ...mode]);
        cap.restore();
        expect({ mode, code, out: cap.out.join(''), err: cap.err.join('') }).toEqual({
          mode,
          code: 2,
          out: '',
          err: `aicomply: no input: (stdin) delivered 0 bytes. ${NO_INPUT_NEXT}\n`,
        });
      }
    });

    it('exits 2 with no input on stderr and nothing on stdout for a file of 0 bytes', async () => {
      const f = fixture('empty.txt', '');
      for (const mode of MODES) {
        const cap = capture();
        const code = await run(['scan', f, ...mode]);
        cap.restore();
        expect({ mode, code, out: cap.out.join(''), err: cap.err.join('') }).toEqual({
          mode,
          code: 2,
          out: '',
          err: `aicomply: no input: ${f} is 0 bytes. ${NO_INPUT_NEXT}\n`,
        });
      }
    });

    it('names each input when none of them carried a byte', async () => {
      const a = fixture('empty-a.txt', '');
      const b = fixture('empty-b.txt', '');
      pipeStdin('');
      const cap = capture();
      const code = await run(['scan', a, '-', b]);
      cap.restore();
      expect(code).toBe(2);
      expect(cap.out.join('')).toBe('');
      expect(cap.err.join('')).toBe(
        `aicomply: no input: ${a} is 0 bytes, ${b} is 0 bytes, (stdin) delivered 0 bytes. ${NO_INPUT_NEXT}\n`,
      );
    });

    it('scans an input of whitespace only, and --json gives its bytes and layers', async () => {
      pipeStdin('\n');
      const cap = capture();
      const code = await run(['scan', '--json']);
      cap.restore();
      expect(code).toBe(0);
      expect(cap.err.join('')).toBe('');
      const [entry] = JSON.parse(cap.out.join(''));
      expect(Object.keys(entry)).toEqual([
        'source', 'bytes', 'verdict', 'guardActive', 'layers', 'aicomplyVersion', 'pack', 'findings',
      ]);
      expect(entry).toEqual({
        source: '(stdin)',
        bytes: 1,
        verdict: 'CLEAN',
        guardActive: false,
        layers: ['normalize', 'regex'],
        ...IDENTITY,
        findings: [],
      });
    });

    it('reports an input of 0 bytes beside others, and the scanned inputs decide the exit', async () => {
      const empty = fixture('empty-beside.txt', '');
      const clean = fixture('clean-beside.txt', 'nothing here');
      const dirty = fixture('dirty-beside.txt', 'card 4111111111111111');

      const cap = capture();
      const code = await run(['scan', empty, clean]);
      cap.restore();
      expect(code).toBe(0);
      const lines = cap.out.join('').trimEnd().split('\n');
      expect(lines).toContain(`  EMPTY      ${empty}   0 bytes, nothing to classify`);
      expect(lines.pop()).toBe('Verdict: CLEAN  ·  no findings from the layers that ran.');

      const capJson = capture();
      const jsonCode = await run(['scan', empty, clean, '--json']);
      capJson.restore();
      expect(jsonCode).toBe(0);
      const [emptyEntry, cleanEntry] = JSON.parse(capJson.out.join(''));
      expect(emptyEntry).toMatchObject({ source: empty, bytes: 0, layers: [], findings: [] });
      expect(cleanEntry).toMatchObject({
        source: clean,
        bytes: 'nothing here'.length,
        layers: ['normalize', 'regex'],
      });

      const capQuiet = capture();
      const dirtyCode = await run(['scan', empty, dirty, '--quiet']);
      capQuiet.restore();
      expect(dirtyCode).toBe(1);
      expect(capQuiet.out.join('')).toBe('VIOLATION\n');
    });

    // The report lists an input of 0 bytes as EMPTY, and --json gives it the
    // same word. --json gave it "CLEAN", a verdict no layer reached, and then
    // null.
    it('gives an input of 0 bytes beside others the verdict EMPTY in --json, the word the report prints', async () => {
      const empty = fixture('empty-json.txt', '');
      const dirty = fixture('dirty-json.txt', 'SSN 078-05-1120\n');
      const cap = capture();
      const code = await run(['scan', '--json', empty, dirty]);
      cap.restore();
      expect({ code, err: cap.err.join('') }).toEqual({ code: 1, err: '' });
      const [emptyEntry, dirtyEntry] = JSON.parse(cap.out.join(''));
      expect(emptyEntry).toEqual({
        source: empty,
        bytes: 0,
        verdict: 'EMPTY',
        guardActive: false,
        layers: [],
        ...IDENTITY,
        findings: [],
      });
      expect(dirtyEntry).toMatchObject({ source: dirty, verdict: 'VIOLATION' });

      const capText = capture();
      const textCode = await run(['scan', empty, dirty]);
      capText.restore();
      expect(textCode).toBe(1);
      const emptyLine = capText.out.join('').split('\n').find((line) => line.includes(empty));
      expect(emptyLine?.trim().split(' ')[0]).toBe(emptyEntry.verdict);

      const capHelp = capture();
      await run(['scan', '--help']);
      capHelp.restore();
      expect(capHelp.out.join('')).toContain(
        'listed as EMPTY, "0 bytes, nothing to classify" (--json: "bytes": 0,\n"verdict": "EMPTY", "layers": [])',
      );
    });

    it('--help and scan --help give the exit code for no input and for no verdict', async () => {
      for (const argv of [['--help'], ['scan', '--help']]) {
        const cap = capture();
        await run(argv);
        cap.restore();
        expect(cap.out.join('')).toContain(
          'EXIT CODES\n' +
            '  0  CLEAN          no findings from the layers that ran\n' +
            '  1  VIOLATION/DENY findings present (usable as a CI gate)\n' +
            '  2  usage error, no input, or no verdict (an input that cannot be read or is INCOMPLETE)\n' +
            '     no input: stdin is a terminal or every input is 0 bytes\n',
        );
      }
    });
  });

  // The value is masked, so a finding's location is the only thing a user can
  // search for in a long log or a staged diff. Line and column are 1-based
  // positions in the original content of the input.
  // Text that starts with a UTF-32 or UTF-16 byte order mark is decoded in
  // that encoding without the mark. Decoded as UTF-8 it reached the patterns
  // with NUL characters between its letters and was reported CLEAN. The UTF-8
  // mark is dropped too: kept, it was column 1, so the SSN was at column 15
  // where an editor shows 14. The Python CLI tests check the same inputs.
  describe('input with a byte order mark', () => {
    const text = 'Customer SSN 078-05-1120 on file\n';
    const utf16be = (s: string) => Buffer.from(s, 'utf16le').swap16();
    const utf32 = (s: string, le: boolean) => {
      const cps = [...s].map((c) => c.codePointAt(0) as number);
      const b = Buffer.alloc(cps.length * 4);
      cps.forEach((cp, i) => (le ? b.writeUInt32LE(cp, i * 4) : b.writeUInt32BE(cp, i * 4)));
      return b;
    };
    const INPUTS: Array<[string, Buffer]> = [
      ['utf-8', Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), Buffer.from(text, 'utf8')])],
      ['utf-16-le', Buffer.concat([Buffer.from([0xff, 0xfe]), Buffer.from(text, 'utf16le')])],
      ['utf-16-be', Buffer.concat([Buffer.from([0xfe, 0xff]), utf16be(text)])],
      ['utf-32-le', Buffer.concat([Buffer.from([0xff, 0xfe, 0, 0]), utf32(text, true)])],
      ['utf-32-be', Buffer.concat([Buffer.from([0, 0, 0xfe, 0xff]), utf32(text, false)])],
    ];

    it('decodeInput drops the mark and returns the text', () => {
      for (const [name, data] of INPUTS) {
        expect({ name, text: decodeInput(data) }).toEqual({ name, text });
      }
    });

    it.each(INPUTS)('reports the SSN in a %s file and on stdin', async (name, data) => {
      const p = join(dir, `${name}.txt`);
      writeFileSync(p, data);
      for (const [source, args] of [[p, [p]], ['(stdin)', []]] as Array<[string, string[]]>) {
        if (args.length === 0) pipeStdin(data);
        const cap = capture();
        const code = await run(['scan', ...args, '--json']);
        cap.restore();
        expect(cap.err.join('')).toBe('');
        expect(code).toBe(1);
        const [entry] = JSON.parse(cap.out.join(''));
        expect(entry).toMatchObject({ source, bytes: data.length, verdict: 'VIOLATION' });
        expect(entry.findings.map((f: { type: string; line: number; column: number }) => [f.type, f.line, f.column]))
          .toEqual([['SSN', 1, 14]]);
      }
    });

    // UTF-32LE: a surrogate unit, a unit above U+10FFFF and 2 bytes left over;
    // UTF-16BE: a lone high surrogate and 1 byte left over. Each becomes one
    // U+FFFD, as in the Python CLI.
    it('turns units that do not decode into one U+FFFD each', () => {
      const ssn = 'SSN 078-05-1120 ';
      const u32 = Buffer.concat([
        Buffer.from([0xff, 0xfe, 0, 0, 0x00, 0xd8, 0, 0, 0xff, 0xff, 0x11, 0]),
        utf32(ssn, true),
        Buffer.from([0x5a, 0]),
      ]);
      const u16 = Buffer.concat([Buffer.from([0xfe, 0xff, 0xd8, 0x00]), utf16be(ssn), Buffer.from([0x5a])]);
      expect(decodeInput(u32)).toBe(`��${ssn}�`);
      expect(decodeInput(u16)).toBe(`�${ssn}�`);
    });

    // UTF-32 text whose code points are all at most U+00FF is read back one
    // byte for each character, and other text as UTF-16LE. v8.serialize tags
    // a string held in one byte for each character 0x22 and one held in two
    // bytes 0x63, after its 2-byte header and any 0x00 padding.
    const held = (s: string): number => {
      const bytes = serialize(s);
      let i = 2;
      while (bytes[i] === 0) i += 1;
      return bytes[i];
    };

    it('decodes code points on each side of U+00FF and U+FFFF to the text, held as UTF-8 input of it is', () => {
      const texts = ['SSN \u{0}\u{7f}\u{80}\u{ff}', 'SSN \u{ff}\u{100}', 'SSN \u{d7ff}\u{e000}\u{ffff}\u{10000}\u{1f600}\u{10ffff}'];
      const utf8 = texts.map((t) => held(decodeInput(Buffer.from(t, 'utf8'))));
      expect(utf8).toEqual([0x22, 0x63, 0x63]);
      texts.forEach((t, n) => {
        for (const le of [true, false]) {
          const mark = Buffer.from(le ? [0xff, 0xfe, 0, 0] : [0, 0, 0xfe, 0xff]);
          const text = decodeInput(Buffer.concat([mark, utf32(t, le)]));
          expect({ t, le, text, held: held(text) }).toEqual({ t, le, text: t, held: utf8[n] });
        }
      });
    });

    // Read back as UTF-16LE, 1031912 of these characters are held in one
    // byte for each, as the latin1 readback holds them, and 1031913 or
    // 2000000 in two bytes for each, on Node 26.12 and 24.17. Decoded from
    // UTF-8, the 2000000 are held in two bytes for each too, so the tag is
    // checked, not compared with the UTF-8 input's.
    it('decodes 2000000 UTF-32 characters, each at most U+00FF, to a string held in one byte for each', () => {
      const t = 'SSN \u{0}\u{7f}\u{80}\u{ff}'.repeat(250000);
      for (const le of [true, false]) {
        const mark = Buffer.from(le ? [0xff, 0xfe, 0, 0] : [0, 0, 0xfe, 0xff]);
        const text = decodeInput(Buffer.concat([mark, utf32(t, le)]));
        // Compared, not printed: the text is 2000000 characters.
        expect({ le, length: text.length, same: text === t, held: held(text) })
          .toEqual({ le, length: t.length, same: true, held: 0x22 });
      }
    });

    it('drops one UTF-8 mark at the start and keeps decoding other input as UTF-8', () => {
      expect(decodeInput(Buffer.from('\u{FEFF}SSN', 'utf8'))).toBe('SSN');
      expect(decodeInput(Buffer.from('\u{FEFF}\u{FEFF}SSN', 'utf8'))).toBe('\u{FEFF}SSN');
      expect(decodeInput(Buffer.from('SSN\u{FEFF}', 'utf8'))).toBe('SSN\u{FEFF}');
      expect(decodeInput(Buffer.from([0xef, 0xbb]))).toBe('�');
      expect(decodeInput(Buffer.from([0x62, 0xff, 0xfe]))).toBe('b��');
    });
  });

  describe('finding location', () => {
    const line3 ='ticket: SSN 078-05-1120 on file';
    const content = `line one\nline two\n${line3}\n`;
    const column = line3.indexOf('078-05-1120') + 1;

    it('locate: a match at index 0 is line 1 col 1', () => {
      expect(locate('078-05-1120', 0)).toEqual({ line: 1, column: 1 });
    });

    it('locate: a match after two newlines is on line 3', () => {
      const start = content.indexOf('078-05-1120');
      expect(locate(content, start)).toEqual({ line: 3, column });
    });

    it('locate: only \\n ends a line, so \\r stays on the previous line', () => {
      const crlf = `line one\r\nline two\r\n${line3}\r\n`;
      expect(locate(crlf, crlf.indexOf('078-05-1120'))).toEqual({ line: 3, column });
      // A match on the \r itself is the last character of line 1.
      expect(locate(crlf, crlf.indexOf('\r'))).toEqual({ line: 1, column: 'line one'.length + 1 });
    });

    // The column counts code points, as the Python CLI does. A character
    // outside the Basic Multilingual Plane is two UTF-16 code units of a JS
    // string and one code point.
    const emoji = '\u{1F600}';

    it('locate: a character outside the BMP before the match is one column', () => {
      const text = `${emoji}${emoji} SSN 078-05-1120`;
      expect(locate(text, text.indexOf('078-05-1120'))).toEqual({ line: 1, column: 8 });
    });

    it('locate: a character outside the BMP on an earlier line leaves the column alone', () => {
      const text = `${emoji}${emoji}\nSSN 078-05-1120`;
      expect(locate(text, text.indexOf('078-05-1120'))).toEqual({ line: 2, column: 5 });
    });

    it('locate: a lone surrogate is one code point', () => {
      // A lone high surrogate, then one that pairs with the low surrogate after it.
      const text = `\uD83D${emoji} SSN 078-05-1120`;
      expect(locate(text, text.indexOf('078-05-1120'))).toEqual({ line: 1, column: 8 });
    });

    it('locate: counts code points when a pair or the line start falls at a 4096-unit sample boundary', () => {
      // The column a reader counts: the code points between the line start and the match.
      const expected = (text: string, start: number) => {
        const lineStart = text.lastIndexOf('\n', start - 1) + 1;
        const line = text.slice(0, start).split('\n').length;
        return { line, column: [...text.slice(lineStart, start)].length + 1 };
      };
      try {
        for (const pad of [4093, 4094, 4095, 4096, 8190, 8191]) {
          for (const text of [
            `${'a'.repeat(pad)}${emoji}${emoji} SSN 078-05-1120`,
            `${emoji.repeat(pad)} SSN 078-05-1120`,
            `${'a'.repeat(pad)}\n${emoji}x${emoji} SSN 078-05-1120`,
            `${emoji.repeat(pad)}\n${emoji}${emoji} SSN 078-05-1120`,
            `${'a'.repeat(pad)}\uD83D${emoji} SSN 078-05-1120`,
          ]) {
            const start = text.indexOf('078-05-1120');
            expect(locate(text, start)).toEqual(expected(text, start));
            // An offset that falls inside a pair counts its high surrogate as
            // one column, as the locator always has.
            const inside = text.indexOf(emoji, text.lastIndexOf('\n') + 1) + 1;
            const atPair = expected(text, inside - 1);
            expect(locate(text, inside)).toEqual({ line: atPair.line, column: atPair.column + 1 });
          }
        }
      } finally {
        locate('', 0);
      }
    });

    // The locator held the index of each surrogate pair in one array and threw
    // "Invalid array length" on this text. It now samples the count of pairs
    // every 4096 code units, so this also counts pairs across samples.
    it('locate: 134217729 characters outside the BMP before the match are one column each', () => {
      const count = 134217729;
      const text = `${emoji.repeat(count)} SSN 078-05-1120`;
      try {
        expect(locate(text, 2 * count + 5)).toEqual({ line: 1, column: count + 6 });
      } finally {
        // The locator keeps the offsets of the last content it was given until
        // it is given another.
        locate('', 0);
      }
    }, 60_000);

    it('prints the column in code points when a character outside the BMP precedes the match', async () => {
      const f = fixture('located-emoji.txt', `${emoji}${emoji} SSN 078-05-1120\n`);
      const capJson = capture();
      await run(['scan', f, '--json']);
      capJson.restore();
      const finding = JSON.parse(capJson.out.join(''))[0].findings[0];
      expect(finding).toMatchObject({ type: 'SSN', line: 1, column: 8 });

      const cap = capture();
      await run(['scan', f]);
      cap.restore();
      const findingLine = cap.out.join('').split('\n').find((l) => l.startsWith('    SSN '));
      expect(findingLine?.endsWith('layer regex  line 1 col 8')).toBe(true);
    });

    it('locate: no original position gives no location', () => {
      expect(locate(content, undefined)).toBeUndefined();
    });

    it('ends the finding line with the line and column of the match', async () => {
      const f = fixture('located.txt', content);
      const cap = capture();
      const code = await run(['scan', f]);
      cap.restore();
      expect(code).toBe(1);
      const findingLine = cap.out.join('').split('\n').find((l) => l.startsWith('    SSN '));
      expect(findingLine).toMatch(/^ {4}SSN {10}••• {16}confidence /);
      expect(findingLine?.endsWith(`layer regex  line 3 col ${column}`)).toBe(true);
    });

    it('--json gives each finding a line and column after view', async () => {
      const f = fixture('located-json.txt', content);
      const cap = capture();
      await run(['scan', f, '--json']);
      cap.restore();
      const finding = JSON.parse(cap.out.join(''))[0].findings[0];
      expect(finding).toMatchObject({ type: 'SSN', view: 'normalized', line: 3, column });
      expect(Object.keys(finding)).toEqual([
        'type', 'patternId', 'maskedValue', 'confidence', 'classifier', 'view', 'line', 'column',
      ]);
    });

    it('locates a decoded-base64 finding at its encoded token', async () => {
      const encoded = Buffer.from('My SSN is 078-05-1120').toString('base64');
      const f = fixture('located-b64.txt', `note\n${encoded}\n`);
      const cap = capture();
      await run(['scan', f, '--json']);
      cap.restore();
      const finding = JSON.parse(cap.out.join(''))[0].findings[0];
      expect(finding).toMatchObject({ type: 'SSN', view: 'decoded-base64', line: 2, column: 1 });
    });

    it('prints no location for a finding without original positions', async () => {
      const { renderHuman, renderJson } = await import('../cli');
      const guard = guardResult('guard');
      delete (guard.violations[0] as { view?: unknown }).view;
      const sources = [{ label: 'x.txt', content: 'line one\nline two\n', bytes: 18 }];

      const cap = capture();
      try {
        renderHuman(sources, [guard]);
      } finally {
        cap.restore();
      }
      const findingLine = cap.out.join('').split('\n').find((l) => l.startsWith('    tool_misuse '));
      expect(findingLine?.endsWith('layer guard')).toBe(true);

      const capJson = capture();
      try {
        renderJson(sources, [guard]);
      } finally {
        capJson.restore();
      }
      const finding = JSON.parse(capJson.out.join(''))[0].findings[0];
      expect(finding).toHaveProperty('line', null);
      expect(finding).toHaveProperty('column', null);
    });
  });

  // The human output printed the findings of an input in the order comply()
  // gives them, highest confidence first: lines 3, 2, 7, 4, 6, 5 and 1 of the
  // file below. A finding line also has room for a type of 12 characters,
  // which a Guard class such as exfiltration_pattern (20) overflowed.
  describe('finding order and the type column', () => {
    const findingLines = (out: string) => out.split('\n').filter((l) => /^ {4}\S/.test(l));

    it('prints the findings of an input by line, then by column', async () => {
      const f = fixture(
        'seven.txt',
        [
          'Record: Passport-SW232303697.',
          'Record: SSN 078-05-1120.',
          'Record: CUI//BASIC.',
          'Record: MRN-L704K9.',
          'Record: NPI: 6928576605.',
          'Record: DE53083497798682044097.',
          'Record: card 4111 1111 1111 1111, SSN 219-09-9999.',
        ].join('\n') + '\n',
      );
      const cap = capture();
      const code = await run(['scan', f]);
      cap.restore();
      expect(code).toBe(1);
      const printed = findingLines(cap.out.join('')).map((l) => {
        const [, type, line, col] = /^ {4}(\S+) .* line (\d+) col (\d+)$/.exec(l) ?? [];
        return [type, Number(line), Number(col)];
      });
      expect(printed).toEqual([
        ['PASSPORT', 1, 18],
        ['SSN', 2, 13],
        ['CUI', 3, 9],
        ['MRN', 4, 13],
        ['NPI', 5, 14],
        ['IBAN', 6, 9],
        ['PAN', 7, 14],
        ['SSN', 7, 39],
      ]);
    });

    function result(violations: Array<Record<string, unknown>>) {
      return {
        verdict: 'VIOLATION' as const,
        violations,
        classifierResults: { regex: { verdict: 'VIOLATION', violations: [] }, guard: { verdict: 'VIOLATION', violations: [] } },
      } as unknown as import('../types').ComplyResult;
    }
    const content = 'line one\nSSN 078-05-1120\n';
    const ssn = {
      type: 'SSN',
      value: '078-...20',
      start: 13,
      end: 24,
      confidence: 0.95,
      classifier: 'regex',
      view: 'normalized',
      originalStart: 13,
      originalEnd: 24,
    };
    const guard = (type: string) => ({
      type,
      value: type,
      start: 0,
      end: content.length,
      confidence: 0.9,
      classifier: 'guard',
    });

    it('prints a finding without a location after the located ones', async () => {
      const { renderHuman } = await import('../cli');
      const cap = capture();
      try {
        renderHuman([{ label: 'x.txt', content, bytes: content.length }], [result([guard('tool_misuse'), ssn])]);
      } finally {
        cap.restore();
      }
      const lines = findingLines(cap.out.join(''));
      expect(lines.map((l) => l.trim().split(' ')[0])).toEqual(['SSN', 'tool_misuse']);
      expect(lines[0].endsWith('layer regex  line 2 col 5')).toBe(true);
      expect(lines[1].endsWith('layer guard')).toBe(true);
    });

    it('widens the type column to the longest type printed', async () => {
      const { renderHuman } = await import('../cli');
      const cap = capture();
      try {
        renderHuman(
          [{ label: 'x.txt', content, bytes: content.length }],
          [result([ssn, guard('exfiltration_pattern'), guard('prompt_injection')])],
        );
      } finally {
        cap.restore();
      }
      const lines = findingLines(cap.out.join(''));
      expect(lines).toHaveLength(3);
      expect(lines[0]).toMatch(/^ {4}SSN {18}••• /);
      expect(lines[1]).toMatch(/^ {4}exfiltration_pattern ••• /);
      expect(lines[2]).toMatch(/^ {4}prompt_injection {5}••• /);
    });

    // A file of 50,000 SSN lines printed 50,009 lines: one per finding.
    const ssnLines = (n: number) => 'My SSN is 123-45-6789\n'.repeat(n);
    const typeAndLine = (l: string) => /^ {4}(\S+) .* line (\d+) col \d+$/.exec(l)?.slice(1);

    it('lists the first 50 findings of an input and counts the rest by type, most first', async () => {
      // After the first 50 come 2 SSNs, then 3 card numbers.
      const f = fixture('fifty-five.txt', ssnLines(52) + 'card 4111111111111111\n'.repeat(3));
      const cap = capture();
      const code = await run(['scan', f]);
      cap.restore();
      expect(code).toBe(1);
      const out = cap.out.join('');
      expect(out).toContain(`  VIOLATION  ${f}   55 findings\n`);
      const lines = findingLines(out);
      expect(lines).toHaveLength(51);
      expect(lines.slice(0, 50).map(typeAndLine)).toEqual(
        Array.from({ length: 50 }, (_, i) => ['SSN', String(i + 1)]),
      );
      expect(lines[50]).toBe('    ... 5 more (PAN 3, SSN 2); use --json for all');
      expect(out.trimEnd().split('\n').pop()).toMatch(/^Verdict: VIOLATION {2}· {2}55 findings across 1 input\. /);

      const capJson = capture();
      await run(['scan', f, '--json']);
      capJson.restore();
      expect(JSON.parse(capJson.out.join(''))[0].findings).toHaveLength(55);
    });

    it('names the types of equal count in the order they first appear after the first 50', async () => {
      const f = fixture('fifty-four.txt', ssnLines(52) + 'card 4111111111111111\n'.repeat(2));
      const cap = capture();
      await run(['scan', f]);
      cap.restore();
      expect(findingLines(cap.out.join('')).pop()).toBe('    ... 4 more (SSN 2, PAN 2); use --json for all');
    });

    it('lists all findings of an input of 50, and the first 50 of each input of several', async () => {
      const fifty = fixture('fifty.txt', ssnLines(50));
      const more = fixture('fifty-one.txt', ssnLines(51));
      const cap = capture();
      await run(['scan', fifty, more]);
      cap.restore();
      const lines = findingLines(cap.out.join(''));
      expect(lines).toHaveLength(101);
      expect(lines.slice(0, 50).map(typeAndLine)).toEqual(
        Array.from({ length: 50 }, (_, i) => ['SSN', String(i + 1)]),
      );
      expect(lines.slice(50, 100).map(typeAndLine)).toEqual(
        Array.from({ length: 50 }, (_, i) => ['SSN', String(i + 1)]),
      );
      expect(lines[100]).toBe('    ... 1 more (SSN 1); use --json for all');
    });

    it('says in scan --help how many findings of an input the report lists', async () => {
      const cap = capture();
      await run(['scan', '--help']);
      cap.restore();
      expect(cap.out.join('')).toContain(
        'The report lists the first 50 findings of each input and counts the rest by\n' +
          'type; --json lists every finding.\n',
      );
    });
  });

  // The bin wrapper exits the process, so it runs only when cli.ts is the main
  // module. These tests start the source in a child process, with a preloaded
  // hook that transpiles each .ts file as it is required: a checkout has no
  // dist/ until it is built, and a local dist/ can be stale.
  const CLI = join(__dirname, '..', 'cli.ts');
  const HOOK = `const { readFileSync } = require('fs');
const ts = require(${JSON.stringify(require.resolve('typescript'))});
require.extensions['.ts'] = (module, filename) => {
  const { outputText } = ts.transpileModule(readFileSync(filename, 'utf8'), {
    fileName: filename,
    compilerOptions: {
      module: ts.ModuleKind.CommonJS,
      target: ts.ScriptTarget.ES2022,
      esModuleInterop: true,
    },
  });
  module._compile(outputText, filename);
};
`;
  // Warnings from the Node.js runtime would land on the stderr these tests read.
  const ENV = { ...process.env, NODE_NO_WARNINGS: '1' };

  // Node puts U+FFFD in place of the bytes of an argument that are not valid
  // UTF-8, so an existing file with such a name was not found and the message
  // said "check the path". The bytes are in /proc/self/cmdline on Linux. macOS
  // refuses to create such a name, so the file system is simulated here: a path
  // given as bytes leads to a stand-in file. The last test runs the CLI on a
  // real one, on Linux.
  describe('a name that is not valid UTF-8', () => {
    const E9 = Buffer.from('\xe9.txt', 'latin1');
    const E8 = Buffer.from('\xe8.txt', 'latin1');
    /** What Node gives for both names. */
    const SHOWN = '\ufffd.txt';
    const PIPE = 'cat <file> | aicomply scan -';
    const CHANGED =
      'no file has this name; \ufffd can stand for bytes that are not valid UTF-8, which were lost before aicomply got the name. If the file exists, pipe it:';
    let work: string;
    beforeEach(() => { work = mkdtempSync(join(dir, 'not-utf8-')); });

    /**
     * Runs the CLI in `work` with the arguments `given`, as Node decodes them.
     * `files` are the files with a name in bytes, a directory where the content
     * is undefined. `cmdline` is what /proc/self/cmdline holds, by default the
     * arguments as they were given; null is a system without it.
     * `pipe` is the name of a named pipe in each directory.
     */
    async function scanBytes(
      given: Array<string | Buffer>,
      files: Array<[Buffer, string | undefined]>,
      cmdline?: Buffer | null,
      pipe?: string,
    ) {
      const args = given.map((arg) => Buffer.from(arg as string));
      const line = cmdline === undefined
        ? Buffer.concat(['/usr/bin/node', '/usr/bin/aicomply', ...args].flatMap((arg) => [Buffer.from(arg as string), Buffer.from([0])]))
        : cmdline;
      const standIns = new Map<string, string>();
      files.forEach(([name, content], i) => {
        const path = join(dir, `${work.slice(-6)}-stand-in-${i}`);
        if (content === undefined) {
          mkdirSync(path);
          writeFileSync(join(path, 'in.txt'), 'hello\n');
          if (pipe !== undefined) execFileSync('mkfifo', [join(path, pipe)]);
        } else writeFileSync(path, content);
        standIns.set(name.toString('hex'), path);
      });
      const at = <T>(path: T): T | string =>
        Buffer.isBuffer(path) ? standIns.get(path.toString('hex')) ?? join(work, 'no-such-name') : path;
      jest.spyOn(fs, 'readFileSync').mockImplementation(((path: fs.PathOrFileDescriptor, options?: any) => {
        if (path !== '/proc/self/cmdline') return realReadFileSync(at(path), options);
        if (line === null) throw Object.assign(new Error('ENOENT'), { code: 'ENOENT' });
        return line;
      }) as typeof fs.readFileSync);
      jest.spyOn(fs, 'statSync').mockImplementation(((path: fs.PathLike, options?: any) => realStatSync(at(path), options)) as typeof fs.statSync);
      jest.spyOn(fs, 'readdirSync').mockImplementation(((path: fs.PathLike, options?: any) => realReaddirSync(at(path), options)) as typeof fs.readdirSync);
      const cwd = process.cwd();
      const cap = capture();
      process.chdir(work);
      try {
        return { code: await run(args.map((arg) => arg.toString('utf8'))), out: cap.out.join(''), err: cap.err.join('') };
      } finally {
        process.chdir(cwd);
        cap.restore();
      }
    }

    it('scans the file of the release walk', async () => {
      const { code, out, err } = await scanBytes(['scan', E9], [[E9, 'hi\n']]);
      expect({ code, err }).toEqual({ code: 0, err: '' });
      expect(out).toContain('  CLEAN      \\udce9.txt   no finding in the ');
    });

    // The file whose name is the text \udce9.txt was listed with the same name.
    it('tells the file of the release walk from the one whose name is that text', async () => {
      const text = '\\udce9.txt';
      writeFileSync(join(work, text), 'SSN 078-05-1120\n');
      const { code, out, err } = await scanBytes(['scan', text, E9], [[E9, 'hi\n']]);
      expect({ code, err }).toEqual({ code: 1, err: '' });
      const lines = out.split('\n');
      expect(lines).toContain('  VIOLATION  \\\\udce9.txt   1 finding');
      expect(lines.filter((line) => line.startsWith('  CLEAN '))).toEqual([
        expect.stringMatching(/^  CLEAN      \\udce9\.txt   no finding in the /),
      ]);
      const json = await scanBytes(['scan', '--json', text, E9], [[E9, 'hi\n']]);
      expect(JSON.parse(json.out).map((entry: { source: string }) => entry.source)).toEqual([text, '\udce9.txt']);
    });

    it('reports a finding in it, with the name Python gives it in --json', async () => {
      const { code, out, err } = await scanBytes(['scan', '--json', E9], [[E9, 'SSN 078-05-1120\n']]);
      expect({ code, err }).toEqual({ code: 1, err: '' });
      expect(out).toContain('"source": "\\udce9.txt"');
      expect(JSON.parse(out)).toMatchObject([{ source: '\udce9.txt', verdict: 'VIOLATION' }]);
    });

    it('scans each of two files whose names Node gives alike, and not the one named with U+FFFD', async () => {
      writeFileSync(join(work, SHOWN), 'SSN 078-05-1120\n');
      const files: Array<[Buffer, string]> = [[E9, 'hi\n'], [E8, 'SSN 078-05-1120\n']];
      const { code, out } = await scanBytes(['scan', '--json', E9, E8, ''], files);
      expect(code).toBe(1);
      expect(JSON.parse(out)).toMatchObject([
        { source: '\udce9.txt', verdict: 'CLEAN' },
        { source: '\udce8.txt', verdict: 'VIOLATION' },
        { source: '', verdict: 'UNREADABLE' },
      ]);
      expect((await scanBytes(['scan', '-q', SHOWN], [])).code).toBe(1);
    });

    it('says to check the path when no file has the bytes of the name', async () => {
      expect(await scanBytes(['scan', E9], [[E8, 'hi\n']])).toEqual({
        code: 2,
        out: '',
        err: "aicomply: cannot read '\\udce9.txt' (check the path). Try 'aicomply --help'.\n",
      });
    });

    // npx passes on the name as Node gave it, so the bytes are in no command line.
    it.each<[string, string | Buffer, Buffer | null | undefined]>([
      ['npx passed the name on', SHOWN, undefined],
      ['the system has no /proc/self/cmdline', E9, null],
      ['the command line is not that of the arguments', E9, Buffer.from('some title\0')],
      ['the command line is shorter than the arguments', E9, Buffer.concat([E9, Buffer.from([0])])],
    ])('says how to scan the file when its name was lost: %s', async (_why, name, cmdline) => {
      expect(await scanBytes(['scan', name], [[E9, 'hi\n']], cmdline)).toEqual({
        code: 2,
        out: '',
        err: `aicomply: cannot read '${SHOWN}': ${CHANGED}\n  ${PIPE}\n`,
      });
    });

    it('gives that reason beside another input, in the report, --json and --quiet', async () => {
      writeFileSync(join(work, 'ok.txt'), 'hi\n');
      const reason = `cannot read: ${CHANGED} ${PIPE}`;
      const report = await scanBytes(['scan', 'ok.txt', SHOWN], []);
      expect(report.code).toBe(2);
      expect(report.out.split('\n')).toContain(`  UNREADABLE ${SHOWN}   ${reason}`);
      expect(JSON.parse((await scanBytes(['scan', 'ok.txt', SHOWN, '--json'], [])).out)[1]).toMatchObject({ source: SHOWN, error: reason });
      expect((await scanBytes(['scan', 'ok.txt', SHOWN, '-q'], [])).err).toBe(`aicomply: cannot read '${SHOWN}': ${CHANGED}\n  ${PIPE}\n`);
    });

    it('says a directory is one, with no command that would not name it', async () => {
      const name = Buffer.from('\xe9', 'latin1');
      expect(await scanBytes(['scan', name], [[name, undefined]])).toEqual({
        code: 2,
        out: '',
        err: "aicomply: '\\udce9' is a directory, and directories are not scanned. Name each file to scan.\n",
      });
    });

    // mkfifo is POSIX-only.
    (process.platform === 'win32' ? it.skip : it)('says to leave out a pipe that such a directory holds', async () => {
      const name = Buffer.from('\xe9', 'latin1');
      expect(await scanBytes(['scan', name], [[name, undefined]], undefined, 'p')).toEqual({
        code: 2,
        out: '',
        err:
          "aicomply: '\\udce9' is a directory, and directories are not scanned. Name each file to scan, " +
          'and leave out each pipe and device in it: reading one can wait without end.\n',
      });
    });

    it('names scan as the command to add when the file is in its place', async () => {
      expect(await scanBytes([E9], [[E9, 'hi\n']])).toEqual({
        code: 2,
        out: '',
        err: "aicomply: unknown command '\\udce9.txt'; the one command is scan, as in 'aicomply scan <file>'. Try 'aicomply --help'.\n",
      });
    });

    // Each name is what Python's bytes.decode('utf-8', 'surrogateescape') gives.
    it.each([
      ['e92e747874', '\udce9.txt'],
      ['61e28241', 'a\udce2\udc82A'],
      ['eda080', '\udced\udca0\udc80'],
      ['c0af', '\udcc0\udcaf'],
      ['f09f93', '\udcf0\udc9f\udc93'],
      ['efbfbdff', '\ufffd\udcff'],
      ['c3a9e697a5f09f938a80', 'é日📊\udc80'],
      ['f5808080', '\udcf5\udc80\udc80\udc80'],
      ['', ''],
    ])('reads the bytes %s as Python does, and gives them back as the path', (hex, name) => {
      const bytes = Buffer.from(hex, 'hex');
      expect(decodeName(bytes)).toBe(name);
      expect(Buffer.from(pathOf(name) as string).toString('hex')).toBe(hex);
    });

    (process.platform === 'linux' ? it : it.skip)('runs the command of the release walk', () => {
      const hook = fixture('not-utf8-transpile-hook.js', HOOK);
      const script = 'echo hi > "$(printf "\\351.txt")"; exec "$@" scan "$(printf "\\351.txt")" </dev/null';
      const { status, stdout, stderr } = spawnSync('/bin/sh', ['-c', script, 'sh', process.execPath, '-r', hook, CLI], {
        cwd: work,
        env: ENV,
        encoding: 'utf8',
      });
      expect({ status, stderr }).toEqual({ status: 0, stderr: '' });
      expect(stdout).toContain('  CLEAN      \\udce9.txt   ');
    });
  });

  describe('output through a pipe', () => {
    // 3,000 findings take --json far past a 64 KiB pipe buffer. The report
    // lists at most 50 findings of an input, so for the report the same lines
    // are split into 60 files of 50.
    const tickets = Array.from({ length: 3000 }, (_, i) => `ticket ${i + 1}: SSN 078-05-1120 on file\n`);
    const content = tickets.join('');
    let hook: string;
    let log: string;
    let logs: string[];

    beforeAll(() => {
      hook = fixture('transpile-hook.js', HOOK);
      log = fixture('many.log', content);
      logs = Array.from({ length: 60 }, (_, k) =>
        fixture(`many-${k + 1}.log`, tickets.slice(k * 50, (k + 1) * 50).join('')),
      );
    });

    function start(args: string[]) {
      return spawn(process.execPath, ['-r', hook, CLI, ...args], {
        env: ENV,
        stdio: ['ignore', 'pipe', 'pipe'],
      });
    }

    /**
     * Starts the CLI as `: | aicomply <args> 2>&1` does: its stdout and stderr
     * are one pipe, and its stdin is a pipe that carries no bytes, so a scan
     * of named files adds the "stdin not read" note. The child's stderr pipe
     * gets only what the shell itself writes.
     */
    function startOnOnePipe(args: string[]) {
      return spawn('/bin/sh', ['-c', ': | exec "$@" 2>&1', 'sh', process.execPath, '-r', hook, CLI, ...args], {
        env: ENV,
        stdio: ['ignore', 'pipe', 'pipe'],
      });
    }

    /** The child's exit code and stderr, once it has exited and its pipes have closed. */
    function finished(child: ReturnType<typeof start>): Promise<{ code: number | null; stderr: string }> {
      let stderr = '';
      child.stderr.setEncoding('utf8').on('data', (c: string) => (stderr += c));
      return new Promise((resolve, reject) => {
        child.on('error', reject);
        child.on('close', (code) => resolve({ code, stderr }));
      });
    }

    /**
     * What the CLI writes when its stdout is a regular file. Without `input`,
     * stdin is /dev/null, as start() gives it: a pipe on stdin beside a named
     * file adds the CLI's "stdin not read" line to stderr.
     */
    function outputToFile(args: string[], input?: string): Buffer {
      const path = join(dir, 'stdout.txt');
      const fd = openSync(path, 'w');
      try {
        const child = spawnSync(process.execPath, ['-r', hook, CLI, ...args], {
          env: ENV,
          input,
          stdio: [input === undefined ? 'ignore' : 'pipe', fd, 'pipe'],
        });
        expect({ status: child.status, stderr: child.stderr.toString() }).toEqual({ status: 1, stderr: '' });
      } finally {
        closeSync(fd);
      }
      return readFileSync(path);
    }

    /**
     * Runs the CLI with stdout as a pipe that is left unread until the child
     * exits or `holdMs` passes, whichever comes first. A CLI that exits with
     * output still queued loses what the pipe did not hold, however small each
     * of its writes is. `launch` starts the child, start() unless given.
     */
    async function cliIntoHeldPipe(
      args: string[],
      holdMs: number,
      launch: typeof start = start,
    ): Promise<{ code: number | null; stderr: string; stdout: Buffer }> {
      const child = launch(args);
      const done = finished(child);
      const chunks: Buffer[] = [];
      let reading = false;
      const read = () => {
        if (reading) return;
        reading = true;
        clearTimeout(timer);
        child.stdout.on('data', (c: Buffer) => chunks.push(c));
      };
      const timer = setTimeout(read, holdMs);
      child.on('exit', read);
      return { ...(await done), stdout: Buffer.concat(chunks) };
    }

    it('--json from stdin to a pipe is byte for byte the output written to a file', () => {
      // `cat transcript.log | npx @opena2a/aicomply scan --json`, as the README shows it.
      const expected = outputToFile(['scan', '--json'], content);
      const piped = spawnSync(process.execPath, ['-r', hook, CLI, 'scan', '--json'], {
        env: ENV,
        input: content,
        maxBuffer: 16 * 1024 * 1024,
      });
      expect({ status: piped.status, stderr: piped.stderr.toString() }).toEqual({ status: 1, stderr: '' });
      expect(piped.stdout.length).toBe(expected.length);
      expect(piped.stdout.equals(expected)).toBe(true);
      expect(JSON.parse(piped.stdout.toString('utf8'))[0].findings).toHaveLength(3000);
    }, 60_000);

    it('human-readable output to a pipe keeps its last lines when the reader lags behind', async () => {
      const expected = outputToFile(['scan', ...logs]);
      expect(expected.length).toBeGreaterThan(64 * 1024);
      const piped = await cliIntoHeldPipe(['scan', ...logs], 2000);
      expect({ code: piped.code, stderr: piped.stderr }).toEqual({ code: 1, stderr: '' });
      expect(piped.stdout.length).toBe(expected.length);
      expect(piped.stdout.equals(expected)).toBe(true);
      expect(piped.stdout.toString('utf8').trimEnd().split('\n').pop()).toMatch(
        /^Verdict: VIOLATION {2}· {2}3000 findings across 60 inputs\. /,
      );
    }, 60_000);

    it('writes the message of an unexpected error with its control characters escaped', () => {
      const failing = fixture(
        'failing-stdin.js',
        `Object.defineProperty(process, 'stdin', { get() { throw new Error("cannot open 'a\\nb\\u001b[2K'"); } });`,
      );
      const child = spawnSync(process.execPath, ['-r', hook, '-r', failing, CLI, 'scan', '-'], {
        env: ENV,
        encoding: 'utf8',
      });
      expect({ status: child.status, stdout: child.stdout, stderr: child.stderr }).toEqual({
        status: 2,
        stdout: '',
        stderr: "aicomply: cannot open 'a\\nb\\u001b[2K'\n",
      });
    }, 60_000);

    it('exits with the verdict code and no error output when the reader closes the pipe early', async () => {
      // Like `aicomply scan many.log --json | head -c 1`.
      const child = start(['scan', log, '--json']);
      const done = finished(child);
      child.stdout.once('data', () => child.stdout.destroy());
      expect(await done).toEqual({ code: 1, stderr: '' });
    }, 60_000);

    describe('stderr notes when stdout and stderr share the pipe', () => {
      const QUIET_NOTE = 'aicomply: --json takes precedence over --quiet; drop --json to print only the verdict line\n';
      const NOT_READ_NOTE = 'aicomply: stdin not read because files were named; add - to scan it too\n';
      // The shell's `2>&1` and `: |` are POSIX.
      const posixIt = process.platform === 'win32' ? it.skip : it;

      // `: | aicomply scan --json -q many.log 2>&1 | (sleep 2; cat)`: both
      // notes were written while most of the report was still queued for the
      // pipe, and landed inside it, in the middle of the JSON.
      posixIt('follow the whole --json report when the reader lags behind', async () => {
        const report = outputToFile(['scan', '--json', log]).toString('utf8');
        const piped = await cliIntoHeldPipe(['scan', '--json', '-q', log], 2000, startOnOnePipe);
        const out = piped.stdout.toString('utf8');
        expect({ code: piped.code, stderr: piped.stderr }).toEqual({ code: 1, stderr: '' });
        expect(out.slice(report.length)).toBe(QUIET_NOTE + NOT_READ_NOTE);
        expect(out.slice(0, report.length) === report).toBe(true);
      }, 60_000);

      posixIt('follow the whole human-readable report when the reader lags behind', async () => {
        const report = outputToFile(['scan', ...logs]).toString('utf8');
        const piped = await cliIntoHeldPipe(['scan', ...logs], 2000, startOnOnePipe);
        const out = piped.stdout.toString('utf8');
        expect({ code: piped.code, stderr: piped.stderr }).toEqual({ code: 1, stderr: '' });
        expect(out.slice(report.length)).toBe(NOT_READ_NOTE);
        expect(out.slice(0, report.length) === report).toBe(true);
      }, 60_000);

      // The CLI waits for the report to be written before the note, and a
      // write to a pipe whose reader has gone fails with EPIPE.
      it('are written and the verdict code kept when the reader closes the stdout pipe early', async () => {
        // Like `aicomply scan many.log --json -q | head -c 1`.
        const child = start(['scan', log, '--json', '-q']);
        const done = finished(child);
        child.stdout.once('data', () => child.stdout.destroy());
        expect(await done).toEqual({ code: 1, stderr: QUIET_NOTE });
      }, 60_000);
    });
  });

  // Node has no stream for a directory: its process.stdin ends at once without
  // a read, so `aicomply scan - ok.txt < dir` listed stdin as EMPTY and exited
  // 0. Only a real descriptor shows it, so the CLI runs in a child process.
  // Windows cannot open a directory as a descriptor.
  (process.platform === 'win32' ? describe.skip : describe)('a directory on stdin', () => {
    const REASON = 'cannot read: the read ended with an error';
    const MESSAGE = 'aicomply: cannot read (stdin): the read ended with an error\n';
    let hook: string;
    let clean: string;
    let dirty: string;

    beforeAll(() => {
      hook = fixture('directory-stdin-hook.js', HOOK);
      clean = fixture('directory-stdin-clean.txt', 'nothing sensitive here\n');
      dirty = fixture('directory-stdin-dirty.txt', 'SSN 078-05-1120\n');
    });

    /** Runs the CLI as `aicomply <args> < path` does. */
    function scanWithStdin(path: string, args: string[]) {
      const fd = openSync(path, 'r');
      try {
        const child = spawnSync(process.execPath, ['-r', hook, CLI, ...args], {
          env: ENV,
          encoding: 'utf8',
          stdio: [fd, 'pipe', 'pipe'],
        });
        return { code: child.status, out: child.stdout, err: child.stderr };
      } finally {
        closeSync(fd);
      }
    }

    it('is UNREADABLE in the report beside a clean file, and the run exits 2', () => {
      const { code, out, err } = scanWithStdin(dir, ['scan', '-', clean]);
      expect({ code, err }).toEqual({ code: 2, err: '' });
      expect(out).toContain(`  UNREADABLE (stdin)   ${REASON}\n\n`);
      expect(out).toContain('Verdict: INCOMPLETE  ·  no findings, but 1 input could not be read. ');
      expect(out).not.toContain('EMPTY');
    }, 60_000);

    it('is UNREADABLE in --json, with the reason and no byte count', () => {
      const { code, out, err } = scanWithStdin(dir, ['scan', '-', clean, '--json']);
      expect({ code, err }).toEqual({ code: 2, err: '' });
      expect(JSON.parse(out)).toMatchObject([
        { source: clean, verdict: 'CLEAN' },
        { source: '(stdin)', bytes: null, verdict: 'UNREADABLE', error: REASON },
      ]);
    }, 60_000);

    it('is named on stderr with --quiet, and a flagged file still decides the exit', () => {
      expect(scanWithStdin(dir, ['scan', '-', clean, '-q'])).toEqual({ code: 2, out: 'INCOMPLETE\n', err: MESSAGE });
      expect(scanWithStdin(dir, ['scan', '-', dirty, '-q'])).toEqual({ code: 1, out: 'VIOLATION\n', err: MESSAGE });
    }, 60_000);

    it('ends on a usage error that says the read failed when it is the only input', () => {
      expect(scanWithStdin(dir, ['scan'])).toEqual({ code: 2, out: '', err: MESSAGE });
    }, 60_000);

    it('leaves a regular file and /dev/null on stdin read as before', () => {
      expect(scanWithStdin(dirty, ['scan', '-', clean, '-q'])).toEqual({ code: 1, out: 'VIOLATION\n', err: '' });
      expect(scanWithStdin(devNull, ['scan', '-', clean, '-q'])).toEqual({ code: 0, out: 'CLEAN\n', err: '' });
    }, 60_000);
  });

  // `aicomply scan - ok.txt -q <&-` printed CLEAN and exited 0 with nothing on
  // stderr: Node opens /dev/null on a closed descriptor 0, so the read gave 0
  // bytes and stdin was listed as EMPTY, which does not decide the verdict.
  // The Python CLI tests check the same runs, with the same reason and message.
  describe('stdin that is closed', () => {
    const REASON = 'cannot read: it is closed';
    const MESSAGE = 'cannot read (stdin): it is closed';
    const CLEAN_TEXT = 'nothing sensitive here\n';
    const FLAGGED_TEXT = 'SSN 078-05-1120\n';
    // `<&-` and /dev/null are POSIX-only.
    const posixIt = process.platform === 'win32' ? it.skip : it;
    let hook: string;
    let clean: string;
    let dirty: string;

    beforeAll(() => {
      hook = fixture('closed-stdin-hook.js', HOOK);
      clean = fixture('closed-stdin-clean.txt', CLEAN_TEXT);
      dirty = fixture('closed-stdin-dirty.txt', FLAGGED_TEXT);
    });

    /**
     * Runs the CLI as `aicomply <args> <redirect>` does, the redirection being
     * the shell's own: `<&-` starts it with descriptor 0 closed. The arguments
     * reach the CLI as the shell's positional parameters, not as its text.
     */
    function cli(args: string[], redirect: '<&-' | '</dev/null' | '0<>/dev/null') {
      const child = spawnSync(
        '/bin/sh',
        ['-c', `exec "$@" ${redirect}`, 'sh', process.execPath, '-r', hook, CLI, ...args],
        { env: ENV, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] },
      );
      return { code: child.status, out: child.stdout, err: child.stderr };
    }

    posixIt('--quiet prints INCOMPLETE beside a clean file, names stdin on stderr and exits 2', () => {
      expect(cli(['scan', '-', clean, '-q'], '<&-')).toEqual({
        code: 2,
        out: 'INCOMPLETE\n',
        err: `aicomply: ${MESSAGE}\n`,
      });
    });

    posixIt('exits 1 beside a flagged file, and still names stdin on stderr', () => {
      expect(cli(['scan', '-', dirty, '-q'], '<&-')).toEqual({
        code: 1,
        out: 'VIOLATION\n',
        err: `aicomply: ${MESSAGE}\n`,
      });
    });

    posixIt('lists stdin as UNREADABLE in the report, not as EMPTY', () => {
      const { code, out, err } = cli(['scan', '-', clean], '<&-');
      expect({ code, err }).toEqual({ code: 2, err: '' });
      expect(out).toContain(`  CLEAN      ${clean}   `);
      expect(out).toContain(`  UNREADABLE (stdin)   ${REASON}\n\n`);
      expect(out).toContain(
        'Verdict: INCOMPLETE  ·  no findings, but 1 input could not be read. ' +
          'Scan the UNREADABLE input once it can be read.\n',
      );
      expect(out).not.toContain('EMPTY');
    });

    posixIt('gives --json the reason and no byte count', () => {
      const { code, out, err } = cli(['scan', '-', clean, '--json'], '<&-');
      expect({ code, err }).toEqual({ code: 2, err: '' });
      const payload = JSON.parse(out);
      expect(payload).toHaveLength(2);
      expect(payload[0]).toMatchObject({ source: clean, verdict: 'CLEAN' });
      expect(payload[1]).toEqual({
        source: '(stdin)',
        bytes: null,
        verdict: 'UNREADABLE',
        error: REASON,
        guardActive: false,
        layers: [],
        ...IDENTITY,
        findings: [],
      });
    });

    posixIt.each([['named with -', ['-']], ['the input when no file is named', []]])(
      'ends on a usage error when it is the only input, %s',
      (_name, files) => {
        for (const mode of [[], ['--json'], ['--quiet']]) {
          expect({ mode, ...cli(['scan', ...files, ...mode], '<&-') }).toEqual({
            mode,
            code: 2,
            out: '',
            err: `aicomply: ${MESSAGE}\n`,
          });
        }
      },
    );

    posixIt('names a file of 0 bytes beside it when no input could be scanned', () => {
      const empty = fixture('closed-stdin-empty.txt', '');
      expect(cli(['scan', '-', empty], '<&-')).toEqual({
        code: 2,
        out: '',
        err: `aicomply: ${MESSAGE}\naicomply: no input: ${empty} is 0 bytes. ${NO_INPUT_NEXT}\n`,
      });
    });

    posixIt('is not looked for when files are named without -', () => {
      expect(cli(['scan', clean, '-q'], '<&-')).toEqual({ code: 0, out: 'CLEAN\n', err: '' });
    });

    posixIt('is not what stdin from /dev/null is: that is an input of 0 bytes', () => {
      expect(cli(['scan', '-', clean, '-q'], '</dev/null')).toEqual({ code: 0, out: 'CLEAN\n', err: '' });
      const report = cli(['scan', '-', clean], '</dev/null');
      expect({ code: report.code, err: report.err }).toEqual({ code: 0, err: '' });
      expect(report.out).toContain('  EMPTY      (stdin)   0 bytes, nothing to classify\n');
      expect(report.out).not.toContain('UNREADABLE');
      expect(cli(['scan', '-'], '</dev/null')).toEqual({
        code: 2,
        out: '',
        err: `aicomply: no input: (stdin) delivered 0 bytes. ${NO_INPUT_NEXT}\n`,
      });
    });

    // Node opens /dev/null for reading and writing on a closed descriptor 0,
    // so a caller's own descriptor of that kind is the same to the CLI.
    posixIt('is what /dev/null opened for reading and writing as stdin is reported as', () => {
      expect(cli(['scan', '-', clean, '-q'], '0<>/dev/null')).toEqual({
        code: 2,
        out: 'INCOMPLETE\n',
        err: `aicomply: ${MESSAGE}\n`,
      });
    });

    // In the test process: descriptor 0 is the null device and takes a write,
    // as the one Node opens in place of a closed stdin does.
    it('is known by the null device that takes a write, and then stdin is not read', async () => {
      stdinTakesAWrite(true);
      const stdinGet = jest.spyOn(process, 'stdin', 'get');
      const cap = capture();
      const code = await run(['scan', clean, '-', '-q']);
      cap.restore();
      expect({ code, out: cap.out.join(''), err: cap.err.join('') }).toEqual({
        code: 2,
        out: 'INCOMPLETE\n',
        err: `aicomply: ${MESSAGE}\n`,
      });
      expect(stdinGet).not.toHaveBeenCalled();
    });

    posixIt('is not a pipe, a file or a terminal that takes a write', async () => {
      // A descriptor that is not the null device is never written to.
      stdinIs(clean);
      stdinTakesAWrite(true);
      const write = fs.writeSync as jest.MockedFunction<typeof fs.writeSync>;
      pipeStdin(CLEAN_TEXT);
      const cap = capture();
      const code = await run(['scan', '-', '-q']);
      cap.restore();
      expect({ code, out: cap.out.join(''), err: cap.err.join('') }).toEqual({ code: 0, out: 'CLEAN\n', err: '' });
      expect(write.mock.calls.filter(([fd]) => fd === 0)).toEqual([]);
    });
  });

  describe('a pattern the regex engine cannot run on the input', () => {
    /** Make pack pattern `id` throw from its regex, as the engine does when it cannot run it. */
    function failPattern(id: string): void {
      const pattern = PATTERNS.find((p) => p.id === id) as PatternDefinition;
      jest.spyOn(pattern.regex, 'exec').mockImplementation(() => {
        throw new RangeError('Maximum call stack size exceeded');
      });
    }

    async function scan(args: string[]): Promise<{ code: number; out: string; err: string }> {
      const cap = capture();
      try {
        const code = await run(['scan', ...args]);
        return { code, out: cap.out.join(''), err: cap.err.join('') };
      } finally {
        cap.restore();
      }
    }

    /**
     * Make pack pattern `id` throw from its regex on a text that holds
     * `marker`, as the engine does when it cannot run it, and run as before on
     * any other text, so one input of several is not evaluated in full.
     */
    function failPatternOn(id: string, marker: string): void {
      const pattern = PATTERNS.find((p) => p.id === id) as PatternDefinition;
      jest.spyOn(pattern.regex, 'exec').mockImplementation((text: string) => {
        if (text.includes(marker)) throw new RangeError('Maximum call stack size exceeded');
        return RegExp.prototype.exec.call(pattern.regex, text);
      });
    }

    /**
     * The report's words for an input not evaluated in full, as both CLIs'
     * tests read them: the lines that name the patterns, the row trailers and
     * the overall lines.
     */
    const GOLDEN = JSON.parse(readFileSync(join(__dirname, 'fixtures', 'not-evaluated-lines.json'), 'utf8')) as {
      notEvaluatedLines: { ids: string[]; lines: string[] }[];
      incompleteTrailers: { patterns: number; trailer: string }[];
      flaggedTrailers: { findings: number; patterns: number; trailer: string }[];
      incompleteVerdictLines: { notEvaluatedInputs: number; line: string }[];
      flaggedVerdictLines: { verdict: string; findings: number; inputs: number; notEvaluatedInputs: number; line: string }[];
    };

    /** The golden entry named by `fields`; a test that names no entry fails here. */
    function golden<T>(entries: T[], fields: Partial<T>): T {
      const entry = entries.find((e) => Object.entries(fields).every(([k, v]) => e[k as keyof T] === v));
      if (entry === undefined) throw new Error(`no golden entry for ${JSON.stringify(fields)}`);
      return entry;
    }

    /** The golden lines that name `ids`, without their newlines. */
    function namesLines(ids: string[]): string[] {
      const entry = GOLDEN.notEvaluatedLines.find((e) => e.ids.join() === ids.join());
      if (entry === undefined) throw new Error(`no golden entry for ${ids.join()}`);
      return entry.lines;
    }

    const incompleteTrailer = (patterns: number) => golden(GOLDEN.incompleteTrailers, { patterns }).trailer;
    const flaggedTrailer = (findings: number, patterns: number) =>
      golden(GOLDEN.flaggedTrailers, { findings, patterns }).trailer;
    const incompleteVerdictLine = (notEvaluatedInputs: number) =>
      golden(GOLDEN.incompleteVerdictLines, { notEvaluatedInputs }).line;
    const flaggedVerdictLine = (verdict: string, findings: number, inputs: number, notEvaluatedInputs: number) =>
      golden(GOLDEN.flaggedVerdictLines, { verdict, findings, inputs, notEvaluatedInputs }).line;

    /** The lines of the report between the row of input `label` and the blank line after it. */
    function linesUnderRow(out: string, label: string): string[] {
      const lines = out.split('\n');
      const row = lines.findIndex((line) => /^ {2}\S+ +/.test(line) && line.includes(` ${label}   `));
      if (row === -1) throw new Error(`no row for ${label}`);
      return lines.slice(row + 1, lines.indexOf('', row));
    }

    /** The finding rows of a report: a type, then the masked value. */
    const findingRows = (out: string) => out.split('\n').filter((line) => /^ {4}\S+ +••• +confidence /.test(line));

    /** The report's last line, without its newline. */
    function lastLine(out: string): string {
      expect(out.endsWith('\n')).toBe(true);
      return out.slice(0, -1).split('\n').pop() as string;
    }

    const NOTE = namesLines(['bearer-token']).map((line) => `${line}\n`).join('');

    // An input with no finding that was not evaluated in full has no verdict:
    // it is INCOMPLETE, never CLEAN, and the run exits 2 unless another input
    // is flagged. Its row counts the patterns that did not run, and the line
    // under it names them.
    const INCOMPLETE_LINE = (label: string) => `  INCOMPLETE ${label}   ${incompleteTrailer(1)}\n${NOTE}`;

    it('--quiet prints INCOMPLETE and exits 2 when no other pattern matches', async () => {
      failPattern('bearer-token');
      const f = fixture('unevaluated-plain.txt', 'nothing sensitive in this line\n');
      expect(await scan([f, '--quiet'])).toEqual({ code: 2, out: 'INCOMPLETE\n', err: '' });
    });

    it('the report gives INCOMPLETE and names the pattern when no other pattern matches', async () => {
      failPattern('bearer-token');
      const f = fixture('unevaluated-plain.txt', 'nothing sensitive in this line\n');
      const { code, out, err } = await scan([f]);
      expect({ code, err }).toEqual({ code: 2, err: '' });
      expect(out).toContain(INCOMPLETE_LINE(f));
      // The pattern that did not run is not a finding, so it is not listed as one.
      expect(out).not.toContain('PATTERN_NOT_EVALUATED');
      expect(lastLine(out)).toBe(incompleteVerdictLine(1));
      expect(out).not.toContain('CLEAN  ·');
      expect(out).not.toContain('Verdict: VIOLATION');
    });

    it('--json gives INCOMPLETE and lists the pattern in notEvaluated when no other pattern matches', async () => {
      failPattern('bearer-token');
      const f = fixture('unevaluated-plain.txt', 'nothing sensitive in this line\n');
      const { code, out, err } = await scan([f, '--json']);
      expect({ code, err }).toEqual({ code: 2, err: '' });
      const [source] = JSON.parse(out);
      expect(source).toMatchObject({ verdict: 'INCOMPLETE', notEvaluated: ['bearer-token'] });
      expect(source).not.toHaveProperty('unevaluatedPatterns');
      expect(source.findings).toEqual([
        {
          type: 'PATTERN_NOT_EVALUATED:bearer-token',
          // Not a match of the pattern, so no pattern id; the type names it.
          patternId: null,
          maskedValue: '•••',
          confidence: 1,
          classifier: 'regex',
          view: null,
          line: null,
          column: null,
        },
      ]);
    });

    it('keeps the findings of the other patterns in every output form', async () => {
      failPattern('bearer-token');
      const f = fixture('unevaluated-flagged.txt', 'Customer SSN 078-05-1120 on file\nMRN: A1234567\n');

      expect(await scan([f, '--quiet'])).toEqual({ code: 1, out: 'VIOLATION\n', err: '' });

      const report = await scan([f]);
      expect(report.code).toBe(1);
      // The row counts the two findings and, apart, the pattern that did not
      // run; the line after the finding rows names it.
      expect(report.out).toContain(`  VIOLATION  ${f}   ${flaggedTrailer(2, 1)}\n`);
      expect(report.out).toMatch(/\n {4}SSN +••• .* line 1 col 14\n/);
      expect(report.out).toMatch(/\n {4}MRN +••• .* line 2 col 6\n/);
      expect(report.out).not.toContain('PATTERN_NOT_EVALUATED');
      expect(linesUnderRow(report.out, f)).toEqual([
        expect.stringMatching(/^ {4}SSN +••• /),
        expect.stringMatching(/^ {4}MRN +••• /),
        ...namesLines(['bearer-token']),
      ]);

      const json = await scan([f, '--json']);
      expect(json.code).toBe(1);
      const [source] = JSON.parse(json.out);
      expect(source).toMatchObject({ verdict: 'VIOLATION', notEvaluated: ['bearer-token'] });
      expect(source.findings.map((x: { type: string }) => x.type).sort()).toEqual([
        'MRN',
        'PATTERN_NOT_EVALUATED:bearer-token',
        'SSN',
      ]);
    });

    it('--json has no notEvaluated for an input every pattern ran on', async () => {
      const f = fixture('unevaluated-none.txt', 'Customer SSN 078-05-1120 on file\n');
      const { code, out } = await scan([f, '--json']);
      expect(code).toBe(1);
      expect(JSON.parse(out)[0]).not.toHaveProperty('notEvaluated');
      expect(JSON.parse(out)[0]).not.toHaveProperty('unevaluatedPatterns');
    });

    describe('beside other inputs', () => {
      const MARKER = 'markerthepatterncannotrunon';
      let clean: string;
      let marked: string;
      let other: string;
      let flagged: string;
      let empty: string;
      let mixed: string;
      let markedToo: string;
      let flaggedTwice: string;

      beforeAll(() => {
        clean = fixture('incomplete-clean.txt', 'nothing sensitive in this line\n');
        marked = fixture('incomplete-marked.txt', `this line holds the ${MARKER}\n`);
        other = fixture('incomplete-other.txt', 'nothing sensitive here either\n');
        flagged = fixture('incomplete-flagged.txt', 'Customer SSN 078-05-1120 on file\n');
        empty = fixture('incomplete-empty.txt', '');
        mixed = fixture('incomplete-mixed.txt', `Customer SSN 078-05-1120 on file, ${MARKER}\n`);
        markedToo = fixture('incomplete-marked-too.txt', `another line with the ${MARKER}\n`);
        flaggedTwice = fixture('incomplete-flagged-twice.txt', 'Customer SSN 078-05-1120 on file\nMRN: A1234567\n');
      });

      const CLEAN_LINE = (label: string) =>
        `  CLEAN      ${label}   no finding in the ${PATTERN_TYPES.length} pattern classes (aicomply --help lists them)\n`;

      it('one input not evaluated in full and the others CLEAN: INCOMPLETE and exit 2 in every output form', async () => {
        failPatternOn('bearer-token', MARKER);
        const files = [clean, marked, other];

        expect(await scan([...files, '--quiet'])).toEqual({ code: 2, out: 'INCOMPLETE\n', err: '' });

        const report = await scan(files);
        expect({ code: report.code, err: report.err }).toEqual({ code: 2, err: '' });
        expect(report.out).toContain(CLEAN_LINE(clean));
        expect(report.out).toContain(INCOMPLETE_LINE(marked));
        expect(report.out).toContain(CLEAN_LINE(other));
        expect(lastLine(report.out)).toBe(incompleteVerdictLine(1));

        const json = await scan([...files, '--json']);
        expect({ code: json.code, err: json.err }).toEqual({ code: 2, err: '' });
        const payload = JSON.parse(json.out);
        expect(payload.map((s: { source: string; verdict: string }) => [s.source, s.verdict])).toEqual([
          [clean, 'CLEAN'],
          [marked, 'INCOMPLETE'],
          [other, 'CLEAN'],
        ]);
        expect(payload[1].notEvaluated).toEqual(['bearer-token']);
        expect(payload[0]).not.toHaveProperty('notEvaluated');
        expect(payload[2]).not.toHaveProperty('notEvaluated');
      });

      it('a flagged input decides the exit beside an INCOMPLETE one: exit 1 in every output form', async () => {
        failPatternOn('bearer-token', MARKER);
        const files = [clean, marked, flagged];

        expect(await scan([...files, '--quiet'])).toEqual({ code: 1, out: 'VIOLATION\n', err: '' });

        const report = await scan(files);
        expect({ code: report.code, err: report.err }).toEqual({ code: 1, err: '' });
        expect(report.out).toContain(INCOMPLETE_LINE(marked));
        expect(report.out).toContain(`  VIOLATION  ${flagged}   1 finding\n`);
        // The total counts the findings of the flagged inputs only, and the
        // line gives the number of inputs not evaluated in full.
        expect(lastLine(report.out)).toBe(flaggedVerdictLine('VIOLATION', 1, 3, 1));

        const json = await scan([...files, '--json']);
        expect({ code: json.code, err: json.err }).toEqual({ code: 1, err: '' });
        const payload = JSON.parse(json.out);
        expect(payload.map((s: { source: string; verdict: string }) => [s.source, s.verdict])).toEqual([
          [clean, 'CLEAN'],
          [marked, 'INCOMPLETE'],
          [flagged, 'VIOLATION'],
        ]);
        expect(payload[1].notEvaluated).toEqual(['bearer-token']);
      });

      it('an input of 0 bytes beside an INCOMPLETE one decides nothing: INCOMPLETE and exit 2', async () => {
        failPatternOn('bearer-token', MARKER);
        expect(await scan([empty, marked, '--quiet'])).toEqual({ code: 2, out: 'INCOMPLETE\n', err: '' });

        const report = await scan([empty, marked]);
        expect({ code: report.code, err: report.err }).toEqual({ code: 2, err: '' });
        expect(report.out).toContain(`  EMPTY      ${empty}   0 bytes, nothing to classify\n`);
        expect(report.out).toContain(INCOMPLETE_LINE(marked));
      });

      it('beside an EMPTY and a CLEAN input, the INCOMPLETE row counts the pattern, one line names it, and the overall line gives the next step', async () => {
        failPatternOn('bearer-token', MARKER);
        const report = await scan([empty, clean, marked]);
        expect({ code: report.code, err: report.err }).toEqual({ code: 2, err: '' });

        const lines = report.out.split('\n');
        const row = lines.indexOf(`  INCOMPLETE ${marked}   ${incompleteTrailer(1)}`);
        expect(row).toBeGreaterThan(-1);
        expect(lines.slice(row + 1, row + 3)).toEqual([...namesLines(['bearer-token']), '']);
        expect(lines.filter((line) => line.includes('PATTERN_NOT_EVALUATED'))).toEqual([]);
        expect(lastLine(report.out)).toBe(incompleteVerdictLine(1));
        // The EMPTY row is the one printed when every pattern runs.
        expect(lines).toContain(`  EMPTY      ${empty}   0 bytes, nothing to classify`);
      });

      it('a flagged input not evaluated in full: its row counts the finding and the pattern, one finding row at the 12-column type width, and the overall line counts both inputs not evaluated in full', async () => {
        failPatternOn('bearer-token', MARKER);
        const report = await scan([empty, mixed, marked]);
        expect({ code: report.code, err: report.err }).toEqual({ code: 1, err: '' });

        expect(report.out).toContain(`  VIOLATION  ${mixed}   ${flaggedTrailer(1, 1)}\n`);
        const rows = findingRows(report.out);
        expect(rows).toHaveLength(1);
        expect(rows[0].startsWith(`    ${'SSN'.padEnd(12)} ••• `)).toBe(true);
        expect(linesUnderRow(report.out, mixed)).toEqual([rows[0], ...namesLines(['bearer-token'])]);
        expect(report.out).not.toContain('PATTERN_NOT_EVALUATED');
        expect(lastLine(report.out)).toBe(flaggedVerdictLine('VIOLATION', 1, 3, 2));
      });

      it('every pack pattern fails: the names block is the golden pack entry, 6 lines of at most 80 columns', async () => {
        for (const p of PATTERNS) failPatternOn(p.id, MARKER);
        const report = await scan([marked]);
        expect({ code: report.code, err: report.err }).toEqual({ code: 2, err: '' });
        const block = linesUnderRow(report.out, marked);
        // The golden entry that lists every pack pattern, in pack order.
        expect(block).toEqual(namesLines(PATTERNS.map((p) => p.id)));
        expect(block).toHaveLength(6);
        for (const line of block) expect([...line].length).toBeLessThanOrEqual(80);
      });

      it.each(GOLDEN.notEvaluatedLines.map((e) => [e.ids.length, e] as const))(
        'with %i pattern(s) not evaluated, the lines under the row are the golden lines',
        async (_count, entry) => {
          for (const id of entry.ids) failPatternOn(id, MARKER);
          const report = await scan([marked]);
          expect({ code: report.code, err: report.err }).toEqual({ code: 2, err: '' });
          expect(linesUnderRow(report.out, marked)).toEqual(entry.lines);
          for (const line of entry.lines) expect([...line].length).toBeLessThanOrEqual(80);
        },
      );

      it('two inputs not evaluated in full and none flagged: the overall line counts both', async () => {
        failPatternOn('bearer-token', MARKER);
        failPatternOn('iban', MARKER);
        const report = await scan([marked, markedToo]);
        expect({ code: report.code, err: report.err }).toEqual({ code: 2, err: '' });
        expect(report.out).toContain(`  INCOMPLETE ${markedToo}   ${incompleteTrailer(2)}\n`);
        expect(lastLine(report.out)).toBe(incompleteVerdictLine(2));
      });

      it('a run in which no pattern fails prints the report unchanged, byte for byte', async () => {
        const report = await scan([empty, clean, flaggedTwice]);
        expect({ code: report.code, err: report.err }).toEqual({ code: 1, err: '' });
        // With every pattern evaluated, no row counts a pattern not evaluated,
        // no line names one, and the overall line has no such count.
        expect(report.out).toBe(
          '\n' +
            `  EMPTY      ${empty}   0 bytes, nothing to classify\n\n` +
            `  CLEAN      ${clean}   no finding in the ${PATTERN_TYPES.length} pattern classes (aicomply --help lists them)\n\n` +
            `  VIOLATION  ${flaggedTwice}   2 findings\n` +
            '    SSN          •••                confidence 0.95  layer regex  line 1 col 14\n' +
            '    MRN          •••                confidence 0.90  layer regex  line 2 col 6\n\n' +
            '  Semantic Guard layer: inactive (preview; no nanomind-daemon on http://127.0.0.1:47200).\n' +
            '  It targets prompt-injection / exfiltration the regex layer cannot see, but the\n' +
            '  current model over-flags benign text - preview only, not for production gating.\n' +
            '  Try it: npm i @nanomind/daemon && npx nanomind-daemon start\n\n' +
            'Verdict: VIOLATION  ·  2 findings across 3 inputs. Block, redact, or log before this content reaches an LLM.\n',
        );
      });
    });
  });

  describe('input of many megabytes', () => {
    // A scan of a 77 MB file ended with "JavaScript heap out of memory" and
    // exit 134: normalization held an array entry, and in the compact view an
    // object, for each character. Before the change, the scan below ran out
    // of heap with a 512 MB limit.
    let hook: string;
    let large: string;

    beforeAll(() => {
      hook = fixture('transpile-hook.js', HOOK);
      large = fixture(
        'large.txt',
        'filler line with nothing sensitive in it at all\n'.repeat(333_333) +
          'Customer SSN 078-05-1120 on file\n',
      );
    });

    it('reports the finding in a 16 MB file with a 128 MB heap limit', () => {
      expect(fs.statSync(large).size).toBe(16_000_017);
      const child = spawnSync(
        process.execPath,
        ['--max-old-space-size=128', '-r', hook, CLI, 'scan', large, '--quiet'],
        { env: ENV, stdio: ['ignore', 'pipe', 'pipe'] },
      );
      expect({
        status: child.status,
        stdout: child.stdout.toString(),
        stderr: child.stderr.toString(),
      }).toEqual({ status: 1, stdout: 'VIOLATION\n', stderr: '' });
    }, 60_000);

    // On Node 26.12 the search for Base64 candidates threw "Maximum call stack
    // size exceeded" on a run of 5592394 copies of the letter a, so this input
    // ended with that message, nothing on stdout and exit code 2.
    it('scans 157286399 bytes of the letter a from stdin', async () => {
      pipeRepeated(Buffer.alloc(0), Buffer.alloc(2 ** 20, 'a'), 157286399);
      const cap = capture();
      const code = await run(['scan', '--quiet']);
      cap.restore();
      expect({ code, out: cap.out.join(''), err: cap.err.join('') }).toEqual({
        code: 0,
        out: 'CLEAN\n',
        err: '',
      });
    }, 60_000);

    // The compact stage of the normalizer held one array entry for each
    // whitespace run it removed and threw "Invalid array length" on this
    // input, so the scan exited 2 with that message.
    it('scans a stdin of 134217728 copies of "1 " followed by "1"', async () => {
      const count = 134217728;
      pipeRepeated(Buffer.alloc(0), Buffer.alloc(2 ** 20, '1 '), 2 * count + 1);
      const cap = capture();
      const code = await run(['scan', '--quiet']);
      cap.restore();
      expect({ code, out: cap.out.join(''), err: cap.err.join('') }).toEqual({
        code: 0,
        out: 'CLEAN\n',
        err: '',
      });
    }, 120_000);

    // The NFKC stage of the normalizer held two array entries for each of
    // these code points and threw "Invalid array length", so the scan exited 2
    // with that message. Past that stage, JSON.stringify of the Guard request
    // aborted the process with exit code 134.
    it('scans a stdin of 157286399 copies of U+1F600', () => {
      const count = 157286399;
      const input = Buffer.alloc(4 * count, Buffer.from('\u{1F600}', 'utf8'));
      const child = spawnSync(process.execPath, ['-r', hook, CLI, 'scan', '--quiet'], {
        env: ENV,
        input,
        stdio: ['pipe', 'pipe', 'pipe'],
      });
      expect({
        status: child.status,
        stdout: child.stdout.toString(),
        stderr: child.stderr.toString(),
      }).toEqual({ status: 0, stdout: 'CLEAN\n', stderr: '' });
    }, 120_000);

    /**
     * `aicomply scan --json` of `input` on stdin, in a child process: its exit
     * code and stderr, and the verdict and findings of the report.
     */
    function scanStdinJson(input: Buffer) {
      const child = spawnSync(process.execPath, ['-r', hook, CLI, 'scan', '--json'], {
        env: ENV,
        input,
        stdio: ['pipe', 'pipe', 'pipe'],
      });
      const stdout = child.stdout.toString();
      const report = stdout === '' ? undefined : JSON.parse(stdout)[0];
      return {
        status: child.status,
        stderr: child.stderr.toString(),
        verdict: report?.verdict,
        findings: report?.findings.map((f: { type: string; view: string; line: number; column: number }) => ({
          type: f.type,
          view: f.view,
          line: f.line,
          column: f.column,
        })),
      };
    }

    // The zero-width stage of the normalizer held one array entry for each
    // character it strips and threw "Invalid array length", so the scan exited
    // 2 with that message. On Node 26.12 an array holds at most 134217728
    // entries.
    it('scans a stdin of 134217729 copies of U+200B followed by an SSN', () => {
      const count = 134217729;
      const input = Buffer.concat([
        Buffer.alloc(3 * count, Buffer.from('\u{200B}', 'utf8')),
        Buffer.from('Customer SSN 078-05-1120 on file\n'),
      ]);
      expect(scanStdinJson(input)).toEqual({
        status: 1,
        stderr: '',
        verdict: 'VIOLATION',
        findings: [{ type: 'SSN', view: 'normalized', line: 1, column: count + 14 }],
      });
    }, 120_000);

    // The compact stage held one array entry for each whitespace run it
    // strips, and the scan exited 2 with the same message.
    it('scans a stdin of 134217728 copies of "1 " followed by an SSN spaced out', () => {
      const count = 134217728;
      const input = Buffer.concat([Buffer.alloc(2 * count, '1 '), Buffer.from('1 SSN 078 - 05 - 1120\n')]);
      expect(scanStdinJson(input)).toEqual({
        status: 1,
        stderr: '',
        verdict: 'VIOLATION',
        // Found in the view with the spaces between digits and dashes removed.
        findings: [{ type: 'SSN', view: 'compact', line: 1, column: 2 * count + 7 }],
      });
    }, 120_000);

    // The finding locator held the index of each newline in one array, and the
    // scan exited 2 with the same message.
    it('scans a stdin of 134217729 newlines followed by an SSN', () => {
      const count = 134217729;
      const input = Buffer.concat([Buffer.alloc(count, '\n'), Buffer.from('Customer SSN 078-05-1120 on file\n')]);
      expect(scanStdinJson(input)).toEqual({
        status: 1,
        stderr: '',
        verdict: 'VIOLATION',
        findings: [{ type: 'SSN', view: 'normalized', line: count + 1, column: 14 }],
      });
    }, 120_000);

    // The finding locator held the index of each surrogate pair in one array,
    // and `scan` and `scan --json` exited 2 with the same message while
    // `scan --quiet` printed VIOLATION. It now samples the count of pairs.
    it('reports the finding after 134217729 copies of U+1F600 and a newline, in every output form', () => {
      const count = 134217729;
      const input = Buffer.concat([
        Buffer.alloc(4 * count, Buffer.from('\u{1F600}', 'utf8')),
        Buffer.from('\nCustomer SSN 078-05-1120 on file\n'),
      ]);
      const scan = (args: string[]) => {
        const child = spawnSync(process.execPath, ['-r', hook, CLI, 'scan', ...args], {
          env: ENV,
          input,
          stdio: ['pipe', 'pipe', 'pipe'],
        });
        return { status: child.status, stdout: child.stdout.toString(), stderr: child.stderr.toString() };
      };

      expect(scan(['--quiet'])).toEqual({ status: 1, stdout: 'VIOLATION\n', stderr: '' });

      const report = scan([]);
      expect({ status: report.status, stderr: report.stderr }).toEqual({ status: 1, stderr: '' });
      expect(report.stdout).toContain('  VIOLATION  (stdin)   1 finding\n');
      expect(report.stdout).toMatch(/\n {4}SSN +••• .* line 2 col 14\n/);

      expect(scanStdinJson(input)).toEqual({
        status: 1,
        stderr: '',
        verdict: 'VIOLATION',
        findings: [{ type: 'SSN', view: 'normalized', line: 2, column: 14 }],
      });
    }, 180_000);

    // Each token repeat of the pack stops at its upper bound, so the token is
    // one finding and the scan goes on to the line after it.
    it('reports both findings of a file whose token runs far past the bound, in every output form', async () => {
      const f = fixture('long-token.txt', `Bearer ${'a'.repeat(2 ** 23)}\nCustomer SSN 078-05-1120 on file\n`);
      const scan = async (args: string[]) => {
        const cap = capture();
        try {
          const code = await run(['scan', f, ...args]);
          return { code, out: cap.out.join(''), err: cap.err.join('') };
        } finally {
          cap.restore();
        }
      };

      expect(await scan(['--quiet'])).toEqual({ code: 1, out: 'VIOLATION\n', err: '' });

      const report = await scan([]);
      expect({ code: report.code, err: report.err }).toEqual({ code: 1, err: '' });
      expect(report.out).toContain(`  VIOLATION  ${f}   2 findings\n`);
      expect(report.out).toMatch(/\n {4}CREDENTIAL +••• .* line 1 col 8\n {4}SSN +••• .* line 2 col 14\n/);

      const json = await scan(['--json']);
      expect({ code: json.code, err: json.err }).toEqual({ code: 1, err: '' });
      const [source] = JSON.parse(json.out);
      expect(source.verdict).toBe('VIOLATION');
      expect(source).not.toHaveProperty('notEvaluated');
      const byLine = source.findings
        .map((x: { type: string; line: number }) => [x.type, x.line])
        .sort((a: [string, number], b: [string, number]) => a[1] - b[1]);
      expect(byLine).toEqual([
        ['CREDENTIAL', 1],
        ['SSN', 2],
      ]);
    }, 60_000);

    // In 2.2.3 the Base64 candidate search and the bearer-token pattern each
    // ended with {20,}, a counted repeat with no upper bound, and on Node 26.12
    // each threw "Maximum call stack size exceeded" on this input. The search
    // runs first, so the scan ended with that message, nothing on stdout and
    // exit code 2.
    it('reports Bearer and 10000000 copies of the letter a from stdin', async () => {
      pipeRepeated(Buffer.from('Bearer '), Buffer.alloc(2 ** 20, 'a'), 10_000_007);
      const cap = capture();
      const code = await run(['scan', '--quiet']);
      cap.restore();
      expect({ code, out: cap.out.join(''), err: cap.err.join('') }).toEqual({
        code: 1,
        out: 'VIOLATION\n',
        err: '',
      });
    }, 60_000);
  });

  // The README's line for a git hook or a CI step that scans the staged
  // changes, run as written in a scratch git repository: as an executable
  // /bin/sh script, the form a hook takes and whose exit status git reads,
  // and under `bash --noprofile --norc -eo pipefail -c`, the shell a GitHub
  // Actions step runs. `npx @opena2a/aicomply` runs this tree's CLI, except
  // where a stand-in stops with an error as a scan can. The line passes on 0
  // only: 0 when nothing is staged or the staged change is CLEAN, 1 when it is
  // flagged, and 2 when the scan stops with an error before its verdict.
  describe('the README staged-diff gate line', () => {
    const posixIt = process.platform === 'win32' ? it.skip : it;
    const GATE = readFileSync(join(__dirname, '..', '..', 'README.md'), 'utf8')
      .split('\n')
      .find((line) => line.startsWith('git diff --cached'));
    let gitEnv: NodeJS.ProcessEnv;
    let script: string;

    beforeAll(() => {
      const hook = fixture('gate-transpile-hook.js', HOOK);
      const bin = join(dir, 'gate-bin');
      mkdirSync(bin);
      const quoted = (s: string) => `'${s.replace(/'/g, `'\\''`)}'`;
      // Stands in for npx: runs this tree's CLI for @opena2a/aicomply, and
      // nothing else.
      writeFileSync(
        join(bin, 'npx'),
        '#!/bin/sh\n' +
          '[ "$1" = "@opena2a/aicomply" ] || { echo "npx stand-in: $1 is not @opena2a/aicomply" >&2; exit 127; }\n' +
          'shift\n' +
          `exec ${quoted(process.execPath)} -r ${quoted(hook)} ${quoted(CLI)} "$@"\n`,
      );
      chmodSync(join(bin, 'npx'), 0o755);
      // git reads no global or system configuration, so a setting of the
      // machine the test runs on does not change what the diff prints.
      gitEnv = { ...ENV, PATH: `${bin}:${process.env.PATH}`, GIT_CONFIG_GLOBAL: devNull, GIT_CONFIG_NOSYSTEM: '1' };
      script = join(dir, 'gate.sh');
      writeFileSync(script, `#!/bin/sh\n${GATE}\n`);
      chmodSync(script, 0o755);
    });

    /** A scratch git repository; `staged`, when given, is staged as notes.txt. */
    function repository(name: string, staged?: string): string {
      const repo = join(dir, name);
      mkdirSync(repo);
      const git = (args: string[]) => execFileSync('git', args, { cwd: repo, env: gitEnv, stdio: 'pipe' });
      git(['init', '-q']);
      if (staged !== undefined) {
        writeFileSync(join(repo, 'notes.txt'), staged);
        git(['add', 'notes.txt']);
      }
      return repo;
    }

    /** The exit status, stdout and stderr of the line in `repo`, in each shell form. */
    function gate(repo: string, env: NodeJS.ProcessEnv = gitEnv): Record<'sh' | 'bash', [number | null, string, string]> {
      const sh = spawnSync(script, [], { cwd: repo, env, encoding: 'utf8' });
      const bash = spawnSync('bash', ['--noprofile', '--norc', '-eo', 'pipefail', '-c', String(GATE)], {
        cwd: repo,
        env,
        encoding: 'utf8',
      });
      return { sh: [sh.status, sh.stdout, sh.stderr], bash: [bash.status, bash.stdout, bash.stderr] };
    }

    it('is the line that skips the scan when nothing is staged and exits with its code otherwise', () => {
      expect(GATE).toBe('git diff --cached --quiet || git diff --cached | npx @opena2a/aicomply scan -q');
    });

    posixIt('exits 0 without scanning when nothing is staged', () => {
      expect(gate(repository('gate-nothing-staged'))).toEqual({ sh: [0, '', ''], bash: [0, '', ''] });
    }, 60_000);

    posixIt('exits 0 when the staged change is CLEAN', () => {
      expect(gate(repository('gate-clean', 'nothing sensitive in this line\n'))).toEqual({
        sh: [0, 'CLEAN\n', ''],
        bash: [0, 'CLEAN\n', ''],
      });
    }, 60_000);

    posixIt('exits 1 when the staged change is flagged', () => {
      expect(gate(repository('gate-flagged', 'Customer SSN 078-05-1120 on file\n'))).toEqual({
        sh: [1, 'VIOLATION\n', ''],
        bash: [1, 'VIOLATION\n', ''],
      });
    }, 60_000);

    // A scan that stops with an error before it reaches a verdict exits 2, as
    // 2.2.3 did with "Maximum call stack size exceeded" on `Bearer ` followed
    // by 10000000 copies of the letter a. With something staged the line runs
    // the scan, so it exits 2 and does not pass. The stand-in for npx reads
    // the diff, prints that error and exits 2.
    posixIt('exits 2 when something is staged and the scan stops with an error', () => {
      const bin = join(dir, 'gate-bin-error');
      mkdirSync(bin);
      writeFileSync(
        join(bin, 'npx'),
        '#!/bin/sh\n' +
          '[ "$*" = "@opena2a/aicomply scan -q" ] || { echo "npx stand-in: unexpected arguments: $*" >&2; exit 127; }\n' +
          'cat > /dev/null\n' +
          'echo "aicomply: Maximum call stack size exceeded" >&2\n' +
          'exit 2\n',
      );
      chmodSync(join(bin, 'npx'), 0o755);
      const env = { ...gitEnv, PATH: `${bin}:${process.env.PATH}` };
      const error = 'aicomply: Maximum call stack size exceeded\n';
      expect(gate(repository('gate-scan-error', 'nothing sensitive in this line\n'), env)).toEqual({
        sh: [2, '', error],
        bash: [2, '', error],
      });
    }, 60_000);

    // A CI step checks out commits and stages nothing, so there the line takes
    // its `git diff --cached --quiet` branch and never runs the scan, whatever
    // the commits hold. The README tells a CI step to pipe the diff of the
    // commits it checks to the scan instead. The scan of the committed file
    // shows that the clone holds content the scan flags.
    posixIt('exits 0 without scanning in a fresh clone whose head commit adds a file the scan flags', () => {
      const origin = repository('gate-ci-origin', 'Customer SSN 078-05-1120 on file\n');
      const git = (cwd: string, args: string[]) =>
        execFileSync('git', args, { cwd, env: gitEnv, stdio: 'pipe', encoding: 'utf8' });
      git(origin, ['-c', 'user.name=t', '-c', 'user.email=t@example.invalid', 'commit', '-q', '-m', 'flagged']);
      const clone = join(dir, 'gate-ci-clone');
      git(dir, ['clone', '-q', origin, clone]);
      expect(git(clone, ['diff', '--cached', '--name-only'])).toBe('');
      expect(gate(clone)).toEqual({ sh: [0, '', ''], bash: [0, '', ''] });
      const scanned = spawnSync('npx', ['@opena2a/aicomply', 'scan', '-q', 'notes.txt'], {
        cwd: clone,
        env: gitEnv,
        encoding: 'utf8',
        stdio: ['ignore', 'pipe', 'pipe'],
      });
      expect([scanned.status, scanned.stdout, scanned.stderr]).toEqual([1, 'VIOLATION\n', '']);
    }, 60_000);
  });

  // A binary input is decoded as text and scanned as any other input is. Its
  // line in the report says so, so a CLEAN beside a PNG or an archive does not
  // read as a statement about what the file holds in a compressed form.
  describe('a binary input', () => {
    async function scan(args: string[]): Promise<{ code: number; out: string; err: string }> {
      const cap = capture();
      try {
        const code = await run(['scan', ...args]);
        return { code, out: cap.out.join(''), err: cap.err.join('') };
      } finally {
        cap.restore();
      }
    }

    function binaryFixture(name: string, text: string): string {
      const p = join(dir, name);
      writeFileSync(p, Buffer.concat([Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x00, 0x00, 0x00, 0x0d]), Buffer.from(text)]));
      return p;
    }

    it('is noted on its CLEAN input line', async () => {
      const file = binaryFixture('binary-clean.bin', ' nothing sensitive\n');
      const { code, out } = await scan([file]);
      expect(code).toBe(0);
      expect(out).toContain(
        `  CLEAN      ${file}   binary, scanned as text; no finding in the ${PATTERN_TYPES.length} pattern classes (aicomply --help lists them)\n`,
      );
    });

    it('is noted on its flagged input line, and its findings are still reported', async () => {
      const file = binaryFixture('binary-flagged.bin', ' Customer SSN 078-05-1120 on file\n');
      const { code, out } = await scan([file]);
      expect(code).toBe(1);
      expect(out).toContain(`  VIOLATION  ${file}   binary, scanned as text; 1 finding\n    SSN `);
    });

    it('is noted on stdin', async () => {
      pipeStdin(Buffer.from('a\0b Customer SSN 078-05-1120 on file\n'));
      const { code, out } = await scan([]);
      expect(code).toBe(1);
      expect(out).toContain('  VIOLATION  (stdin)   binary, scanned as text; 1 finding\n');
    });

    it('is not noted for text, nor for UTF-16 text whose zero bytes are part of its characters', async () => {
      const text = fixture('plain-text.txt', 'nothing sensitive\n');
      const utf16 = join(dir, 'plain-utf16.txt');
      writeFileSync(utf16, Buffer.concat([Buffer.from([0xff, 0xfe]), Buffer.from('nothing sensitive\n', 'utf16le')]));
      const { code, out } = await scan([text, utf16]);
      expect(code).toBe(0);
      expect(out).not.toContain('binary, scanned as text');
      expect(out).toContain(`  CLEAN      ${utf16}   no finding in the `);
    });
  });
});
