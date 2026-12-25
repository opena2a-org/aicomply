/**
 * Docs contract tests. A section of the tracked Markdown states what the
 * component does in its first sentence, so a "why this exists" heading or
 * phrase is rejected wherever it appears, including when a line wrap splits it.
 * The Markdown also gives one account of the semantic Guard: a claim that its
 * model has not shipped or that `comply()` is always regex-only is rejected.
 * A release named as the target of work still to come must be one the
 * package version has not yet reached.
 * The tracked Markdown also points readers only at a change record the
 * repository has: a CHANGELOG mention needs a tracked CHANGELOG file.
 * The 2.3.0 release notes lead with the exit-code change, repeat the README's
 * staged-diff gate line (neither shows a gate that tests the exit code for 1
 * alone), and end with the known issues, whose fleet entry
 * names the package that is not listed as the one without a fleet signal and
 * does not say the threshold does not apply against the production Registry.
 * Their list of the policy packs 2.3.0 rejects holds the message comply()
 * gives for one of them. They say for each 2.2.3 result whether the published
 * package was run or the source at the tag was read, name no other package,
 * and their examples for the normalize stage, the pattern rules, the socket
 * Guard client, the session vault and loadPolicyPack() give what they state.
 * What they say of the pattern pack is what the package ships: the count of
 * classes in the line of a CLEAN input, the PACK_VERSION it shipped with, the date-of-birth
 * class with the verdict of each example, and the --json fields that name the
 * package version, the pack and the pattern.
 */

import { execFileSync } from 'child_process';
import { mkdtempSync, readFileSync, realpathSync, rmSync, statSync } from 'fs';
import { tmpdir } from 'os';
import { basename, dirname, join } from 'path';
import { ClassificationSession } from '..';
import { PATTERN_TYPES } from '../classifier/regex/pack';
import { PATTERNS } from '../classifier/regex/patterns';
import { classifyDualLayer, comply, GuardClient, loadPolicyPack, scanPatterns, SessionVault } from '../index';
import type { PolicyPack } from '../types';

const ROOT = join(__dirname, '..', '..');
const WHY_THIS_EXISTS = /\bwhy\s+this\s+exists\b/gi;
const CHANGELOG = /\bchangelog\b/gi;
const RELEASES = 'https://github.com/opena2a-org/aicomply/releases';

/**
 * Claims that the Guard model has not shipped or that `comply()` is always
 * regex-only. The model has shipped and `@nanomind/daemon` serves it, so the
 * Guard is a preview that is on whenever a daemon is reachable.
 */
const STALE_GUARD_CLAIMS = [
  /\bno\s+NanoMind-Guard\s+binary\s+is\s+published\b/gi,
  /\bGuard\s+binary\s+depends\s+on\s+NanoMind\b/gi,
  /\bmodel\s+binary\s+depends\s+on\s+external\s+training\b/gi,
  /\buntil\s+(?:that|the\s+Guard|Guard)\s+ships\b/gi,
  /`comply\(\)`\s+is\s+regex-only\b/gi,
  /\bPhase\s+2b\s+training\b/gi,
];

/**
 * Every Markdown file git tracks under `root`, relative to it. When git
 * cannot list them, the error names the reason, such as a source archive
 * that is not a git checkout, in place of the raw `Command failed` text.
 */
function trackedMarkdown(root = ROOT, env: NodeJS.ProcessEnv = process.env): string[] {
  let listed: string;
  try {
    listed = execFileSync('git', ['ls-files', '-z', '--', '*.md'], {
      cwd: root,
      encoding: 'utf8',
      env,
      stdio: ['ignore', 'pipe', 'pipe'],
    });
  } catch (err) {
    throw new Error(gitFailure(root, err));
  }
  return listed.split('\0').filter(Boolean);
}

/**
 * Why `git ls-files` failed in `root`, and what to do about it. A `root` that
 * is not a directory fails to start git with the same ENOENT as a git that is
 * not on PATH, so it is checked first.
 */
function gitFailure(root: string, err: unknown): string {
  if (!statSync(root, { throwIfNoEntry: false })?.isDirectory()) {
    return `${root} is not a directory, so the docs test cannot list the Markdown git tracks. Pass the root of a git clone of the repository.`;
  }
  const e = err as NodeJS.ErrnoException & { stderr?: string };
  if (e.code === 'ENOENT') {
    return `git is not on PATH; the docs test needs it to list the Markdown git tracks in ${root}. Install git and run the test again.`;
  }
  const said = String(e.stderr || e.message).trim().split('\n')[0];
  if (/not a git repository/i.test(said)) {
    return `${root} is not a git checkout, so the docs test cannot list the Markdown git tracks (git: ${said}). Run the test from a git clone of the repository.`;
  }
  return (
    `git ls-files failed in ${root}, so the docs test cannot list the Markdown git tracks (git: ${said}). ` +
    `Run git ls-files in ${root} to see the whole error, fix what it reports and run the test again.`
  );
}

/** `file:line` for each match of `re` in `text`. */
function occurrences(re: RegExp, file: string, text: string): string[] {
  return [...text.matchAll(re)].map(
    (m) => `${file}:${text.slice(0, m.index).split('\n').length}`,
  );
}

/** `file:line` for each occurrence of the phrase in `text`. */
function whyThisExists(file: string, text: string): string[] {
  return occurrences(WHY_THIS_EXISTS, file, text);
}

/** `file:line` for each stale Guard claim in `text`, in pattern order. */
function staleGuardClaims(file: string, text: string): string[] {
  return STALE_GUARD_CLAIMS.flatMap((re) => occurrences(re, file, text));
}

/** A release named as the target of work still to come, such as "deferred to v1.1" or "Target: 1.1". */
const RELEASE_TARGET =
  /\b(?:deferred|planned|scheduled|slated|targeted)\s+(?:to|for|in)\s+v?(\d+\.\d+(?:\.\d+)?)\b|\btarget\s*:\s*v?(\d+\.\d+(?:\.\d+)?)\b/gi;

function versionParts(version: string): number[] {
  const [major = 0, minor = 0, patch = 0] = version.split('.').map(Number);
  return [major, minor, patch];
}

/** True when release `a` is at or before release `b`. */
function atOrBefore(a: string, b: string): boolean {
  const x = versionParts(a);
  const y = versionParts(b);
  for (let i = 0; i < 3; i += 1) {
    if (x[i] !== y[i]) return x[i] < y[i];
  }
  return true;
}

/**
 * `file:line (version)` for each release target in `text` that `current`
 * has already reached, so the promised work can no longer land there.
 */
function passedTargets(file: string, text: string, current: string): string[] {
  return [...text.matchAll(RELEASE_TARGET)]
    .filter((m) => atOrBefore(m[1] ?? m[2], current))
    .map((m) => `${file}:${text.slice(0, m.index).split('\n').length} (${m[1] ?? m[2]})`);
}

/** A pinned dependency entry for this package, such as `"@opena2a/aicomply": "1.0.0"`. */
const PINNED_VERSION = /"@opena2a\/aicomply"\s*:\s*"[~^]?(\d+\.\d+\.\d+)/g;

/**
 * `file:line (version)` for each pinned version in `text` from a major line
 * older than `current`, which the support policy in SECURITY.md no longer covers.
 */
function unsupportedPins(file: string, text: string, current: string): string[] {
  const [major] = versionParts(current);
  return [...text.matchAll(PINNED_VERSION)]
    .filter((m) => versionParts(m[1])[0] < major)
    .map((m) => `${file}:${text.slice(0, m.index).split('\n').length} (${m[1]})`);
}

/**
 * `file:line` for each CHANGELOG mention in `docs` (file name to text) when
 * `tracked` holds no CHANGELOG file, so a reader is never sent to a file
 * the repository and the published package do not carry.
 */
function changelogWithoutFile(tracked: string[], docs: Record<string, string>): string[] {
  if (tracked.some((file) => /^changelog(\.md)?$/i.test(basename(file)))) return [];
  return Object.entries(docs).flatMap(([file, text]) => occurrences(CHANGELOG, file, text));
}

describe('docs', () => {
  it('carries no "why this exists" heading or phrase in tracked Markdown', () => {
    const files = trackedMarkdown();
    expect(files).toContain('README.md');
    const offenders = files.flatMap((file) =>
      whyThisExists(file, readFileSync(join(ROOT, file), 'utf8')),
    );
    expect(offenders).toEqual([]);
  });

  it('mentions a CHANGELOG only when the repository tracks one, and SECURITY.md names the release notes', () => {
    const files = trackedMarkdown();
    const docs = Object.fromEntries(
      files.map((file) => [file, readFileSync(join(ROOT, file), 'utf8')]),
    );
    expect(changelogWithoutFile(files, docs)).toEqual([]);
    expect(docs['SECURITY.md']).toContain(RELEASES);
  });

  it('flags a CHANGELOG mention only when no CHANGELOG file is tracked', () => {
    const docs = { 'SECURITY.md': 'Notes.\n\nSee the CHANGELOG entries.\n' };
    expect(changelogWithoutFile(['SECURITY.md'], docs)).toEqual(['SECURITY.md:3']);
    expect(changelogWithoutFile(['SECURITY.md', 'CHANGELOG.md'], docs)).toEqual([]);
    expect(changelogWithoutFile(['SECURITY.md'], { 'SECURITY.md': 'See the release notes.\n' })).toEqual([]);
  });

  it('flags the phrase as a heading, in any case and across a line wrap', () => {
    expect(whyThisExists('a.md', '# Title\n\n## Why this exists\n')).toEqual(['a.md:3']);
    expect(whyThisExists('b.md', 'That is WHY THIS\nEXISTS here.')).toEqual(['b.md:1']);
    expect(whyThisExists('c.md', 'It says what it does.\n')).toEqual([]);
  });

  it('say in the README and in docs/sessions.md which registryCache session.comply() uses', () => {
    // The behaviour itself is tested in comply-registry.test.ts: a
    // registryCache on the first argument replaces the session's cache, and
    // one on the second argument is not looked up.
    const readme = readFileSync(join(ROOT, 'README.md'), 'utf8');
    expect(readme).toContain(
      "a `registryCache` passed on its first argument is used in place of the session's, " +
        'and a `registryCache` on its second argument is not used.',
    );
    const sessions = readFileSync(join(ROOT, 'docs', 'sessions.md'), 'utf8');
    expect(sessions).toContain(
      "a `registryCache` on the second argument is not used, and the session's cache is looked up instead.",
    );
  });

  it('does not say the Guard model has not shipped or that comply() is regex-only', () => {
    const files = trackedMarkdown();
    expect(files).toEqual(expect.arrayContaining(['README.md', 'SECURITY.md']));
    const offenders = files.flatMap((file) =>
      staleGuardClaims(file, readFileSync(join(ROOT, file), 'utf8')),
    );
    expect(offenders).toEqual([]);
  });

  it('names no release target that the package version has already passed', () => {
    const { version } = JSON.parse(readFileSync(join(ROOT, 'package.json'), 'utf8')) as {
      version: string;
    };
    const offenders = trackedMarkdown().flatMap((file) =>
      passedTargets(file, readFileSync(join(ROOT, file), 'utf8'), version),
    );
    expect(offenders).toEqual([]);
  });

  it('flags a stale Guard claim across a line wrap and leaves the preview account alone', () => {
    expect(
      staleGuardClaims('a.md', 'but no NanoMind-Guard binary is published yet.\nUntil then `comply()`\nis regex-only.'),
    ).toEqual(['a.md:1', 'a.md:2']);
    expect(staleGuardClaims('b.md', 'the real Guard binary depends on NanoMind\nPhase 2b training.')).toEqual([
      'b.md:1',
      'b.md:2',
    ]);
    expect(
      staleGuardClaims(
        'c.md',
        'The Guard is a preview. `comply()` runs regex-only whenever no daemon is reachable, until a recalibrated model ships.',
      ),
    ).toEqual([]);
  });

  it('flags a passed target in either phrasing and across a line wrap, not a later one', () => {
    expect(passedTargets('a.md', 'Not stripped - deferred to v1.1.\n', '2.2.3')).toEqual([
      'a.md:1 (1.1)',
    ]);
    expect(passedTargets('b.md', 'A backend.\nTarget:\n2.2 with an option.', '2.2.3')).toEqual([
      'b.md:2 (2.2)',
    ]);
    expect(passedTargets('c.md', 'Planned for 2.2.3.', '2.2.3')).toEqual(['c.md:1 (2.2.3)']);
    expect(passedTargets('d.md', 'Target: 2.3, deferred to v3.0.', '2.2.3')).toEqual([]);
    expect(passedTargets('e.md', 'Only Base64 is decoded in 1.0. It targets 1.1 users.', '2.2.3')).toEqual([]);
  });

  it('tells no reader to pin a version from a major line the package no longer supports', () => {
    const { version } = JSON.parse(readFileSync(join(ROOT, 'package.json'), 'utf8')) as {
      version: string;
    };
    const offenders = trackedMarkdown().flatMap((file) =>
      unsupportedPins(file, readFileSync(join(ROOT, file), 'utf8'), version),
    );
    expect(offenders).toEqual([]);
  });

  it('flags a pin from an older major line, with or without a range prefix, not a current one', () => {
    expect(unsupportedPins('a.md', 'Pin `"@opena2a/aicomply": "0.1.0"` (no caret).', '2.2.3')).toEqual([
      'a.md:1 (0.1.0)',
    ]);
    expect(unsupportedPins('b.md', 'Text.\n{ "@opena2a/aicomply": "^1.0.0" }', '2.2.3')).toEqual([
      'b.md:2 (1.0.0)',
    ]);
    expect(unsupportedPins('c.md', '"@opena2a/aicomply": "2.0.0"', '2.2.3')).toEqual([]);
    expect(unsupportedPins('d.md', 'Pin the exact version you tested.', '2.2.3')).toEqual([]);
  });

  it('names a tree that is not a git checkout in place of the raw git error', () => {
    const dir = realpathSync(mkdtempSync(join(tmpdir(), 'aicomply-docs-')));
    // Stop git at `dir` so a repository above the temporary directory is not found.
    const env: NodeJS.ProcessEnv = { ...process.env, GIT_CEILING_DIRECTORIES: dirname(dir) };
    delete env.GIT_DIR;
    delete env.GIT_WORK_TREE;
    try {
      expect(() => trackedMarkdown(dir, env)).toThrow(
        `${dir} is not a git checkout, so the docs test cannot list the Markdown git tracks`,
      );
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it('says git is not on PATH when git cannot be started', () => {
    const empty = realpathSync(mkdtempSync(join(tmpdir(), 'aicomply-docs-path-')));
    try {
      expect(() => trackedMarkdown(ROOT, { ...process.env, PATH: empty })).toThrow(
        `git is not on PATH; the docs test needs it to list the Markdown git tracks in ${ROOT}. Install git and run the test again.`,
      );
    } finally {
      rmSync(empty, { recursive: true, force: true });
    }
  });

  it('names a root that does not exist in place of git missing from PATH', () => {
    const dir = realpathSync(mkdtempSync(join(tmpdir(), 'aicomply-docs-')));
    const missing = join(dir, 'missing');
    try {
      expect(() => trackedMarkdown(missing)).toThrow(
        `${missing} is not a directory, so the docs test cannot list the Markdown git tracks. Pass the root of a git clone of the repository.`,
      );
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it('names any other git error and how to see all of it', () => {
    const err = Object.assign(new Error('Command failed: git ls-files'), {
      stderr: 'fatal: unable to read index\nmore detail\n',
    });
    expect(gitFailure(ROOT, err)).toBe(
      `git ls-files failed in ${ROOT}, so the docs test cannot list the Markdown git tracks (git: fatal: unable to read index). ` +
        `Run git ls-files in ${ROOT} to see the whole error, fix what it reports and run the test again.`,
    );
  });
});

describe('2.3.0 release notes', () => {
  const notes = () => readFileSync(join(ROOT, 'docs', 'releases', '2.3.0.md'), 'utf8');
  const headings = () => notes().split('\n').filter((line) => line.startsWith('## '));

  /** The text under a `## ` or `### ` heading, up to the next heading of its level or above. */
  function section(heading: string): string {
    const lines = notes().split('\n');
    const start = lines.indexOf(heading);
    if (start === -1) throw new Error(`the notes have no heading "${heading}"`);
    const level = heading.indexOf(' ');
    const end = lines.findIndex((line, i) => i > start && /^#+ /.test(line) && line.indexOf(' ') <= level);
    return lines.slice(start + 1, end === -1 ? undefined : end).join('\n');
  }

  /** The cells of each row of the tables in `text`, header rows left out. */
  function rows(text: string): string[][] {
    const lines = text.split('\n');
    const isDelimiter = (line = ''): boolean => /^\|[\s|-]+$/.test(line);
    return lines
      .filter((line, i) => line.startsWith('|') && !isDelimiter(line) && !isDelimiter(lines[i + 1]))
      .map((line) => line.split('|').slice(1, -1).map((cell) => cell.trim()));
  }

  /** The row of `text` whose first cell is `first`. */
  function row(text: string, first: string): string[] {
    const found = rows(text).filter((cells) => cells[0] === first);
    if (found.length !== 1) throw new Error(`${found.length} rows of the notes start with ${first}`);
    return found[0];
  }

  /** What `call` throws. */
  function thrownBy(call: () => unknown): Error {
    try {
      call();
    } catch (err) {
      return err as Error;
    }
    throw new Error('the call did not throw');
  }

  it('list the TypeError a session now throws for a number, with its message', async () => {
    // The Registry address refuses connections, so warming the cache stays local.
    const session = await ClassificationSession.create({ baseUrl: 'http://127.0.0.1:1' });
    const error = await session.comply(123 as unknown as string).then(
      () => undefined,
      (err: unknown) => err,
    );
    expect(error).toBeInstanceOf(TypeError);
    const start = notes().indexOf('## Library calls that now throw a TypeError');
    expect(start).toBeGreaterThan(-1);
    const end = notes().indexOf('\n## ', start + 1);
    const section = notes().slice(start, end === -1 ? undefined : end);
    expect(section).toContain('`session.comply(123)`');
    expect(section).toContain((error as TypeError).message);
  });

  it('name in their opening every Node.js version they give, the day of the runs and the commit', () => {
    const text = notes();
    const opening = text.slice(0, text.indexOf('\n## '));
    const versions = [...new Set([...text.matchAll(/Node\.js\s+(v\d+\.\d+\.\d+)/g)].map((m) => m[1]))];
    expect(versions.length).toBeGreaterThan(0);
    for (const version of versions) expect(opening).toMatch(new RegExp(`Node\\.js\\s+${version.replace(/\./g, '\\.')}`));
    expect(opening).toMatch(/on\s+\d{4}-\d{2}-\d{2}\s+under/);
    expect(opening).toMatch(/at\s+commit\s+`[0-9a-f]{7,40}`/);
  });

  const RUN = /\(run\b|\(2\.2\.3: run\)/;
  const READ = /read\s+from\s+the\s+source\s+at\s+the\s+`v2\.2\.3`\s+tag/;

  it('say in each table row whether its 2.2.3 result was run or read from the source', () => {
    const lines = notes().split('\n');
    let checked = 0;
    lines.forEach((line, i) => {
      if (!/^\|[\s|-]+$/.test(line)) return;
      const column = lines[i - 1].split('|').findIndex((cell) => cell.trim() === '2.2.3');
      if (column === -1) return;
      for (let k = i + 1; lines[k]?.startsWith('|'); k += 1) {
        const cell = lines[k].split('|')[column].trim();
        expect({ line: k + 1, cell, said: / \(run\)$/.test(cell) || READ.test(cell) }).toMatchObject({ said: true });
        checked += 1;
      }
    });
    expect(checked).toBeGreaterThan(80);
  });

  it('say in each paragraph and list item that gives a 2.2.3 result how it was obtained', () => {
    const text = notes();
    const blocks = text
      .slice(text.indexOf('\n## '))
      .replace(/^```[\s\S]*?^```$/gm, '')
      .split(/\n\n|\n(?=- )/)
      .map((block) => block.trim())
      .filter((block) => block.includes('2.2.3') && !/^[|#]/.test(block))
      // The span of README versions that gave a line is no result of a run.
      .filter((block) => block.replace(/from\s+2\.1\.0\s+to\s+2\.2\.3/g, '').includes('2.2.3'));
    expect(blocks.length).toBeGreaterThan(40);
    for (const block of blocks) {
      expect({ block, said: RUN.test(block) || READ.test(block) }).toEqual({ block, said: true });
    }
  });

  it('describe the npm package alone', () => {
    expect(notes()).not.toMatch(/python|pypi/i);
  });

  describe('the pattern pack', () => {
    const WORDS = ['zero', 'one', 'two', 'three', 'four', 'five', 'six', 'seven', 'eight', 'nine', 'ten', 'eleven', 'twelve'];
    const flat = (): string => notes().replace(/\s+/g, ' ');

    it('is given the count of classes the line of a CLEAN input prints, in digits and in words', () => {
      // The line cli.test.ts holds the CLI to.
      const line = `no finding in the ${PATTERN_TYPES.length} pattern classes (aicomply --help lists them)`;
      expect(notes()).toContain(`\`${line}\``);
      expect([...flat().matchAll(/\b(\d+) pattern classes\b/g)].map((m) => m[1])).toEqual([String(PATTERN_TYPES.length)]);
      const words = [...flat().matchAll(/`--help` lists the (\w+) classes\b/g)].map((m) => m[1]);
      expect(words).toEqual([WORDS[PATTERN_TYPES.length]]);
    });

    it('is given the PACK_VERSION 2.3.0 shipped with, wherever a version stands beside the name', () => {
      const versions = [...flat().matchAll(/`PACK_VERSION` (\d+\.\d+\.\d+)/g)].map((m) => m[1]);
      expect(versions.length).toBeGreaterThan(0);
      // The version the published 2.3.0 carries: a later pack does not change these notes.
      expect([...new Set(versions)]).toEqual(['1.2.0']);
    });

    it('has each class a pattern reports named in the notes when 2.2.3 did not report it', () => {
      // The classes the source at the v2.2.3 tag reports.
      const before = ['SSN', 'PAN', 'CREDENTIAL', 'CUI', 'IBAN', 'PASSPORT', 'MRN', 'NPI'];
      const added = PATTERN_TYPES.filter((type) => !before.includes(type));
      expect(added).toEqual(['DOB']);
      for (const type of added) expect(notes()).toContain(`\`${type}\``);
    });

    it('has the --json fields for the package version, the pack and the pattern named under CLI and Library', () => {
      const cli = section('## CLI');
      for (const field of ['aicomplyVersion', 'pack', 'patternId']) expect(cli).toContain(`\`${field}\``);
      expect(cli).toContain('`"patternId": null`');
      expect(section('## Library')).toContain('`patternId`');
    });
  });

  describe('dates of birth', () => {
    const HEADING = '## Dates of birth that 2.3.0 reports';
    const EXAMPLES: Array<[string, string, string]> = [
      ['`DOB: 1984-03-07`', 'DOB: 1984-03-07', 'VIOLATION'],
      ['`date_of_birth=1984-03-07`', 'date_of_birth=1984-03-07', 'VIOLATION'],
      ['`{"dob": "1984-03-07"}`', '{"dob": "1984-03-07"}', 'VIOLATION'],
      ['`born on 03/07/1984`', 'born on 03/07/1984', 'VIOLATION'],
      ['`She was born March 7th, 1984 in Leeds.`', 'She was born March 7th, 1984 in Leeds.', 'VIOLATION'],
      ['`D.O.B. 03/07/84`', 'D.O.B. 03/07/84', 'VIOLATION'],
      ['`DOB: 2090-01-01`', 'DOB: 2090-01-01', 'VIOLATION'],
      ['The line `name,dob` above the line `1984-03-07,Ann Lee`', 'name,dob\n1984-03-07,Ann Lee', 'VIOLATION'],
      ['The line `dob,name` above the line `1984-03-07,Ann Lee`', 'dob,name\n1984-03-07,Ann Lee', 'CLEAN'],
      ['`Release date: 2024-03-07`', 'Release date: 2024-03-07', 'CLEAN'],
      ['`birthday: 1984-03-07`', 'birthday: 1984-03-07', 'CLEAN'],
      ['`1984-03-07 is her date of birth.`', '1984-03-07 is her date of birth.', 'CLEAN'],
      ['`DOB: 1984-02-30`', 'DOB: 1984-02-30', 'CLEAN'],
    ];

    it.each(EXAMPLES)('give %s the verdict comply() gives', async (cell, content, verdict) => {
      const result = await comply({ content, useGuard: false });
      expect(result.verdict).toBe(verdict);
      expect(result.violations.map((v) => `${v.type} ${v.patternId}`)).toEqual(
        verdict === 'CLEAN' ? [] : ['DOB date-of-birth'],
      );
      expect(row(section(HEADING), cell)[2]).toBe(`\`${verdict}\`, exit ${verdict === 'CLEAN' ? 0 : 1}`);
    });

    it('list no example the test does not run', () => {
      expect(rows(section(HEADING)).map((cells) => cells[0])).toEqual(EXAMPLES.map(([cell]) => cell));
    });

    it('give the class, the pattern and the confidence of the pack rule', () => {
      const pattern = PATTERNS.find((p) => p.id === 'date-of-birth');
      expect(pattern).toBeDefined();
      const text = section(HEADING).replace(/\s+/g, ' ');
      expect(text).toContain(`The new \`date-of-birth\` pattern`);
      expect(text).toContain(`as a \`${pattern?.type}\` finding at confidence ${pattern?.confidence}`);
    });

    it('say that a gate which passed on such content now fails, and link the rule', () => {
      const text = section(HEADING).replace(/\s+/g, ' ');
      expect(text).toMatch(/gate[^.]*now (?:fails|exits `1`)/);
      expect(text).toContain('https://github.com/opena2a-org/aicomply/blob/main/docs/detection.md#dates-of-birth');
    });
  });

  describe('soft hyphens and short URL-encoded runs', () => {
    const HEADING = '## Soft hyphens and short URL-encoded runs that 2.3.0 reads';
    const EXAMPLES: Array<[string, string, string, string[]]> = [
      [
        '`123-45-6789` with a soft hyphen, U+00AD, after each of the first three digits',
        '1\u{00AD}2\u{00AD}3\u{00AD}-45-6789',
        'VIOLATION',
        ['SSN normalized'],
      ],
      ['`ssn=123%2D45%2D6789`', 'ssn=123%2D45%2D6789', 'VIOLATION', ['SSN decoded-url']],
      ['`a%20b%20c`', 'a%20b%20c', 'CLEAN', []],
    ];

    it.each(EXAMPLES)('give %s the verdict comply() gives', async (cell, content, verdict, found) => {
      const result = await comply({ content, useGuard: false });
      expect(result.verdict).toBe(verdict);
      expect(result.violations.map((v) => `${v.type} ${v.view}`)).toEqual(found);
      expect(row(section(HEADING), cell)[2]).toBe(`\`${verdict}\`, exit ${verdict === 'CLEAN' ? 0 : 1}`);
    });
  });

  describe('pattern rules', () => {
    const HEADING = '## Environment references and padded values that 2.3.0 reports';
    const cases = new Map(
      readFileSync(join(ROOT, 'pack', 'conformance', 'regressions.jsonl'), 'utf8')
        .split('\n')
        .filter((line) => line !== '')
        .map((line) => JSON.parse(line) as { id: string; input: string })
        .map(({ id, input }) => [id, input]),
    );

    /** Whether a finding of `input` is the match of rule `id`: its type, confidence and captured value. */
    function reportedUnder(id: string, input: string): boolean {
      const pattern = PATTERNS.find((p) => p.id === id);
      if (pattern === undefined) throw new Error(`the pack has no rule ${id}`);
      const captured = [...input.matchAll(new RegExp(pattern.regex.source, pattern.regex.flags))].map((m) => m[1]);
      return scanPatterns(input).some(
        (m) => m.type === pattern.type && m.confidence === pattern.confidence && captured.includes(m.value),
      );
    }

    it('are listed with every case added for them, each with the result the rule gives', () => {
      const listed = rows(section(HEADING));
      const unquote = (cell: string): string => cell.replace(/`/g, '');
      expect(listed.map((cells) => unquote(cells[1])).sort()).toEqual(
        [...cases.keys()].filter((id) => id.startsWith('regression-36-')).sort(),
      );
      for (const [rule, id, , , verdict] of listed.map((cells) => cells.map(unquote))) {
        const reported = reportedUnder(rule, cases.get(id) as string);
        expect({ id, verdict }).toEqual({ id, verdict: reported ? 'VIOLATION' : 'CLEAN' });
      }
    });

    it('have a matching and a non-matching example each', () => {
      const text = section(HEADING);
      const verdicts = (rule: string): Set<string> =>
        new Set(rows(text).filter((cells) => cells[0] === `\`${rule}\``).map((cells) => cells[4]));
      expect(verdicts('generic-key-assignment')).toEqual(new Set(['`VIOLATION`', '`CLEAN`']));
      expect(verdicts('bearer-token')).toEqual(new Set(['`VIOLATION`']));
      // The cases added hold no non-matching line for bearer-token; the text under the table gives one.
      const reference = 'Authorization: Bearer process.env.openai_api_key';
      expect(text).toContain(`\`${reference}\` is \`CLEAN\``);
      expect(reportedUnder('bearer-token', reference)).toBe(false);
      expect(scanPatterns(reference)).toEqual([]);
    });

    it('report a variable name with an acronym inside, as the notes say', () => {
      const input = 'api_key=process.env.openAIKey';
      expect(section(HEADING)).toContain(`\`${input}\``);
      expect(reportedUnder('generic-key-assignment', input)).toBe(true);
    });
  });

  describe('the socket Guard client', () => {
    const HEADING = '### The socket Guard client';

    it.each([
      ["`new GuardClient({ socketPath: '' })`", { socketPath: '' }],
      ['`new GuardClient({ timeoutMs: 0 })`', { timeoutMs: 0 }],
    ])('%s is refused with the message the notes quote', (cell, options) => {
      const error = thrownBy(() => new GuardClient(options));
      expect(error).toBeInstanceOf(TypeError);
      expect(row(section(HEADING), cell)[2]).toBe(`\`${error.message}\``);
    });

    it('has no path when its caller passes a socketPath of null', () => {
      const before = process.env.MOCK_GUARD_SOCKET;
      delete process.env.MOCK_GUARD_SOCKET;
      try {
        const client = new GuardClient({ socketPath: null as unknown as string });
        expect(row(section(HEADING), '`new GuardClient({ socketPath: null }).getSocketPath()`')[2]).toBe(
          `\`${client.getSocketPath()}\``,
        );
      } finally {
        if (before !== undefined) process.env.MOCK_GUARD_SOCKET = before;
      }
    });

    it('has no path, no Guard and no result when its caller names no path', async () => {
      const before = process.env.MOCK_GUARD_SOCKET;
      delete process.env.MOCK_GUARD_SOCKET;
      try {
        const client = new GuardClient();
        expect(row(section(HEADING), '`new GuardClient().getSocketPath()`')[2]).toBe(`\`${client.getSocketPath()}\``);
        expect(await client.isAvailable()).toBe(false);
        expect(await client.classify('hello')).toBeNull();
      } finally {
        if (before !== undefined) process.env.MOCK_GUARD_SOCKET = before;
      }
      expect(section(HEADING)).toContain('With no path, `isAvailable()` is `false` and `classify()` is `null`.');
    });

    it('is quoted as docs/semantic-guard.md words it', () => {
      const flat = (text: string): string => text.replace(/\s+/g, ' ');
      const quoted = /It "([^"]+)"/.exec(flat(section(HEADING)))?.[1];
      expect(quoted).toBeDefined();
      expect(flat(readFileSync(join(ROOT, 'docs', 'semantic-guard.md'), 'utf8'))).toContain(quoted);
    });
  });

  describe('the session vault', () => {
    const HEADING = '### The session vault';

    it('refuses to store after destroy() with the message the notes quote, and holds nothing', () => {
      const vault = new SessionVault();
      vault.destroy();
      const text = section(HEADING);
      const error = thrownBy(() => vault.store('b', 'text'));
      expect(row(text, "`store('b', 'text')`")[2]).toBe(`throws \`${error.message}\``);
      expect(row(text, '`size()`, after that `store()`')[2]).toBe(`\`${vault.size()}\``);
      expect(row(text, "`retrieve('b')`, after that `store()`")[2]).toBe(`\`${vault.retrieve('b')}\``);
      expect(row(text, "`delete('b')`, after that `store()`")[2]).toBe(`\`${vault.delete('b')}\``);
    });

    it.each([
      ['`new SessionVault(0)`, and `-1`, `1.5` or `NaN`', [[0], [-1], [1.5], [NaN]]],
      ["`new SessionVault(1000, NaN)`, and `-1` or `'50'`", [[1000, NaN], [1000, -1], [1000, '50']]],
    ])('%s are refused with the message the notes quote', (cell, calls) => {
      for (const [maxEntries, ttlMs] of calls as number[][]) {
        const error = thrownBy(() => new SessionVault(maxEntries, ttlMs));
        expect(error).toBeInstanceOf(TypeError);
        expect(row(section(HEADING), cell)[2]).toBe(`\`${error.message}\``);
      }
    });
  });

  // SECURITY.md says a minor keeps existing exports backwards-compatible.
  // 2.3.0 does not, so the three documents say so in the same words, and the
  // calls the notes list as answered are answered.
  describe('compatibility with 2.2.3', () => {
    const HEADING = '## An option given as `null` is read as not set';
    const CONTENT = 'My SSN is 123-45-6789.';
    const NULL = null as never;
    const flat = (text: string): string => text.replace(/\s+/g, ' ');
    const security = (): string => readFileSync(join(ROOT, 'SECURITY.md'), 'utf8');
    const shown = async (result: ReturnType<typeof comply>): Promise<string> => {
      const { verdict, violations } = await result;
      return `\`${verdict} [${violations.map((v) => v.type).join(', ')}]\``;
    };
    const session = (options?: Parameters<typeof ClassificationSession.create>[0]): Promise<ClassificationSession> =>
      ClassificationSession.create({ baseUrl: 'http://127.0.0.1:1', ...options });

    const ANSWERED: Array<[string, () => Promise<string>]> = [
      ['`comply({ content }, { policyPack: null })`', () => shown(comply({ content: CONTENT }, { policyPack: NULL }))],
      ['`classifyDualLayer(content, { policyPack: null })`', () => shown(classifyDualLayer(CONTENT, { policyPack: NULL }))],
      ['`comply({ content, guardOptions: null })`', () => shown(comply({ content: CONTENT, guardOptions: NULL }))],
      ['`comply({ content }, { guardOptions: null })`', () => shown(comply({ content: CONTENT }, { guardOptions: NULL }))],
      ['`classifyDualLayer(content, { guardOptions: null })`', () => shown(classifyDualLayer(CONTENT, { guardOptions: NULL }))],
      ['`comply({ content, sourcePackage: null })`', () => shown(comply({ content: CONTENT, sourcePackage: NULL }))],
      ['`comply({ content }, { sourcePackage: null })`', () => shown(comply({ content: CONTENT }, { sourcePackage: NULL }))],
      ['`classifyDualLayer(content, { sourcePackage: null })`', () => shown(classifyDualLayer(CONTENT, { sourcePackage: NULL }))],
      [
        '`session.comply({ content, guardOptions: null, sourcePackage: null })`, on a session from `ClassificationSession.create({ guardOptions: null })`',
        async () =>
          shown((await session({ guardOptions: NULL })).comply({ content: CONTENT, guardOptions: NULL, sourcePackage: NULL })),
      ],
      [
        '`session.comply({ content }, { policyPack: null, guardOptions: null, sourcePackage: null })`',
        async () =>
          shown((await session()).comply({ content: CONTENT }, { policyPack: NULL, guardOptions: NULL, sourcePackage: NULL })),
      ],
      ['`loadPolicyPack(null)`', async () => (loadPolicyPack(NULL) === loadPolicyPack() ? 'the default pack' : 'another pack')],
      [
        '`new GuardClient({ socketPath: null })`',
        async () => `no error, with ${new GuardClient({ socketPath: NULL }).getSocketPath() === undefined ? 'no path' : 'a path'}`,
      ],
      ['`new GuardClient({ timeoutMs: null })`', async () => (new GuardClient({ timeoutMs: NULL }) ? 'no error' : '')],
    ];

    it('list every call the table gives, and no other', () => {
      expect(rows(section(HEADING)).map((cells) => cells[0])).toEqual(ANSWERED.map(([cell]) => cell));
    });

    it.each(ANSWERED)('give %s the result the call has', async (cell, call) => {
      const before = process.env.MOCK_GUARD_SOCKET;
      delete process.env.MOCK_GUARD_SOCKET;
      try {
        expect(row(section(HEADING), cell)[2]).toBe(await call());
      } finally {
        if (before !== undefined) process.env.MOCK_GUARD_SOCKET = before;
      }
    });

    it('quote the TypeError of each place where null is still refused', async () => {
      const text = flat(section(HEADING));
      const refused: Array<Promise<unknown>> = [
        comply({ content: 'hello', sourcePackage: NULL, onRegistryUnknown: 'deny' }),
        comply({ content: CONTENT, policyPack: NULL }),
        comply({ content: NULL }),
      ];
      for (const call of refused) {
        const error = await call.then(() => undefined, (err: unknown) => err);
        expect(error).toBeInstanceOf(TypeError);
        expect(text).toContain(`\`${(error as Error).message}\``);
      }
      await expect(comply({ content: 'hello', useGuard: NULL })).rejects.toThrow(TypeError);
      await expect(comply({ content: 'hello', onRegistryUnknown: NULL })).rejects.toThrow(TypeError);
      expect(text).toContain('`useGuard: null` and `onRegistryUnknown: null`');
    });

    it('say before the first section that this minor is not backwards-compatible, in the words of SECURITY.md', () => {
      const intro = flat(notes().slice(0, notes().indexOf('\n## ')));
      expect(intro).toContain('2.3.0 is a minor release, and it is not backwards-compatible with 2.2.3.');
      const quoted = /says of a minor that "([^"]+)"/.exec(intro)?.[1];
      expect(quoted).toBeDefined();
      expect(security()).toContain(`${quoted}.`);
      expect(intro).toContain('https://github.com/opena2a-org/aicomply/blob/main/SECURITY.md#supported-versions');
      expect(security()).toMatch(/^## Supported versions$/m);
    });

    it('are named by SECURITY.md and STATUS.md as the migration note of a minor that breaks the minor rule', () => {
      const versions = flat(security().split(/^## /m).find((part) => part.startsWith('Supported versions')) as string);
      expect(versions).toContain('`2.3.0` is a minor that does not keep to the minor rule.');
      expect(versions).toContain('[release notes](./docs/releases/2.3.0.md) are its migration note');
      const status = readFileSync(join(ROOT, 'STATUS.md'), 'utf8');
      expect(status).toContain('2.3.0 departs from that: it is a minor with breaking changes');
      expect(status).toContain('[release notes](./docs/releases/2.3.0.md) are the migration note');
    });
  });

  it('quote the TypeError loadPolicyPack() throws for a name that is not built in', () => {
    const error = thrownBy(() => loadPolicyPack('hipaa'));
    expect(error).toBeInstanceOf(TypeError);
    expect(section('## Library')).toContain(`\`${error.message}\``);
  });

  it('say under CLI that a broken stdin is unreadable and that findings are listed by line', () => {
    const cli = section('## CLI').replace(/\s+/g, ' ');
    // The words cli.test.ts holds the CLI to.
    expect(cli).toContain('cannot read: the read ended with an error`');
    expect(cli).toContain('`aicomply: cannot read (stdin): the read ended with an error`');
    expect(cli).toContain('The report lists the findings of an input by line, then by column.');
  });

  it('give each known-issue check date as not checked since, and link contract AC-005 to SECURITY.md', () => {
    const known = notes().slice(notes().indexOf('## Known issues'));
    const checks = [...known.matchAll(/\(checked ([^)]*)\)/g)].map((m) => m[1]);
    expect(checks.length).toBeGreaterThan(0);
    for (const check of checks) expect(check).toMatch(/^\d{4}-\d{2}-\d{2}, not checked since$/);
    expect(notes()).not.toMatch(/contract AC-005\)/);
    expect(notes()).toContain(
      '[contract AC-005](https://github.com/opena2a-org/aicomply/blob/main/SECURITY.md#reference-ids)',
    );
    expect(readFileSync(join(ROOT, 'SECURITY.md'), 'utf8')).toMatch(/^## Reference IDs$/m);
  });

  it('open with the change of exit code for no input', () => {
    expect(headings()[0]).toBe('## Exit code change: no input exits 2');
  });

  it('show the staged-diff gate exactly as the README does', () => {
    const readme = readFileSync(join(ROOT, 'README.md'), 'utf8');
    const gate = readme.split('\n').find((line) => line.startsWith('git diff --cached'));
    expect(gate).toBeDefined();
    expect(notes().split('\n')).toContain(gate);
  });

  // A gate that tests the scan's exit code for 1 alone passes when the scan
  // reached no verdict, and run as a /bin/sh hook its own exit status is 0
  // when the change is flagged.
  it('show no gate that tests the exit code for 1 alone, nor does the README', () => {
    const readme = readFileSync(join(ROOT, 'README.md'), 'utf8');
    for (const text of [readme, notes()]) {
      expect(text).not.toMatch(/\$\?\s*-eq\s*1\b/);
    }
  });

  it('end with the known issues, naming the supply-chain lookup defect', () => {
    expect(headings()[headings().length - 1]).toBe('## Known issues');
    const known = notes().slice(notes().indexOf('## Known issues'));
    expect(known).toContain('https://github.com/opena2a-org/aicomply/issues/205');
    expect(known).toContain("onRegistryUnknown: 'deny'");
  });

  it('name the package the open part of #205 leaves without a fleet signal', () => {
    const known = notes().slice(notes().indexOf('## Known issues'));
    // The cache sends the fleet request with a name and type for each package
    // listed in sourcePackages or passed to addSourcePackages(), so the entry
    // names the package that is not listed as the one without a fleet signal,
    // and does not say the threshold does not apply against the production
    // Registry as a whole. The patterns allow a line wrap inside the phrase.
    expect(known).toMatch(/package\s+that\s+is\s+not\s+listed/);
    expect(known).toContain('`addSourcePackages()`');
    expect(known).not.toMatch(/threshold\s+does\s+not\s+apply\s+against/i);
  });

  it('list a policy pack that comply() rejects with the message comply() gives for it', async () => {
    // A rule id that is a number, which 2.2.3 applied as POLICY_DENY:5.
    const policyPack = {
      name: 'p',
      version: '1',
      rules: [{ id: 5, name: 'R', action: 'DENY', patterns: ['SSN'] }],
    } as unknown as PolicyPack;
    const error = await comply({ content: 'My SSN is 123-45-6789.', useGuard: false }, { policyPack }).then(
      () => undefined,
      (reason: unknown) => reason,
    );
    expect(error).toBeInstanceOf(TypeError);
    const text = notes();
    const start = text.indexOf('\n## Policy packs that 2.3.0 rejects\n');
    expect(start).not.toBe(-1);
    const end = text.indexOf('\n## ', start + 1);
    expect(text.slice(start, end === -1 ? undefined : end)).toContain((error as TypeError).message);
  });

  it('list the TypeError a non-string sourcePackage now throws, with its message', async () => {
    const error = await comply({ content: 'hello', useGuard: false, sourcePackage: 5 as unknown as string }).then(
      () => undefined,
      (reason: unknown) => reason,
    );
    expect(error).toBeInstanceOf(TypeError);
    const text = notes();
    const start = text.indexOf('\n## A `sourcePackage` that is not a string now throws a TypeError\n');
    expect(start).not.toBe(-1);
    const end = text.indexOf('\n## ', start + 1);
    const section = text.slice(start, end === -1 ? undefined : end);
    expect(section).toContain('sourcePackage must be a string (got number)');
    expect((error as TypeError).message).toContain('sourcePackage must be a string (got number)');
  });
});
