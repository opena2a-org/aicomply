/**
 * The bench: one command (`npm run accuracy:measure`, that is
 * `bench/measure.mjs` on the built package) runs every corpus under
 * `bench/corpus` and writes a record; `bench/baseline.json` is the committed
 * record, and the numbers in the public text are written from it by
 * `bench/docs.mjs`.
 *
 * These tests hold that the committed record is what the command measures,
 * that a second run differs only in its time, that a rule disabled in a copy
 * of the pack is reported as a fall in its class with a non-zero exit, and
 * that a number in the README that is not the record's fails the check.
 *
 * Each run is in a copy of the repository, so nothing here writes into it.
 */

import { spawnSync } from 'node:child_process';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';

const REPO_ROOT = path.join(__dirname, '..', '..');
const NO_BENIGN = 'no benign cases';
const PACK_COPIES = ['pack/patterns.json', 'python/src/aicomply/pack/patterns.json'];

const scratch: string[] = [];
afterAll(() => {
  for (const root of scratch) fs.rmSync(root, { recursive: true, force: true });
});

/** The Python the repository's checks run with, where there is one; else the command's own choice. */
function benchEnv(): NodeJS.ProcessEnv {
  const venv = path.join(REPO_ROOT, '.venv', process.platform === 'win32' ? 'Scripts' : 'bin', process.platform === 'win32' ? 'python.exe' : 'python');
  return fs.existsSync(venv) ? { ...process.env, AICOMPLY_BENCH_PYTHON: venv } : { ...process.env };
}

/** A copy of what the bench reads: the built package, the pack, the corpora, the Python source and the public text. */
function copyOfRepository(): string {
  const root = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'aicomply-bench-')));
  scratch.push(root);
  const skipped = new Set(['__pycache__', 'run', 'releases']);
  for (const entry of ['bench', 'pack', 'dist', 'docs', 'package.json', 'README.md', 'STATUS.md', 'SECURITY.md', 'python/src', 'python/bench', 'python/README.md']) {
    fs.cpSync(path.join(REPO_ROOT, entry), path.join(root, entry), {
      recursive: true,
      filter: (source) => !skipped.has(path.basename(source)),
    });
  }
  fs.symlinkSync(path.join(REPO_ROOT, 'node_modules'), path.join(root, 'node_modules'), 'dir');
  return root;
}

interface Run {
  status: number | null;
  stdout: string;
  stderr: string;
}

function node(root: string, script: string, args: string[] = []): Run {
  const result = spawnSync(process.execPath, [path.join(root, script), ...args], { cwd: root, encoding: 'utf8', env: benchEnv() });
  return { status: result.status, stdout: result.stdout, stderr: result.stderr };
}

type Json = Record<string, any>; // eslint-disable-line @typescript-eslint/no-explicit-any

const readJson = (file: string): Json => JSON.parse(fs.readFileSync(file, 'utf8')) as Json;
const runRecord = (root: string): Json => readJson(path.join(root, 'bench', 'run', 'record.json'));
const committed = (): Json => readJson(path.join(REPO_ROOT, 'bench', 'baseline.json'));

/** A record without what names the moment and the checkout it was measured in. */
function measured(record: Json, { withoutPython = false } = {}): Json {
  const copy = JSON.parse(JSON.stringify(record)) as Json;
  delete copy.time;
  delete copy.commit;
  delete copy.tree_dirty;
  if (withoutPython) {
    delete copy.layers.rules.runtimes.python;
    copy.cannot_say = copy.cannot_say.filter((line: string) => !line.startsWith('python runtime:'));
  }
  return copy;
}

function editPacks(root: string, edit: (pack: Json) => void): void {
  for (const file of PACK_COPIES) {
    const pack = readJson(path.join(root, file));
    edit(pack);
    fs.writeFileSync(path.join(root, file), JSON.stringify(pack, null, 2) + '\n');
  }
}

describe('the bench command', () => {
  let root: string;
  let first: Run;
  let firstRecord: Json;

  beforeAll(() => {
    expect(fs.existsSync(path.join(REPO_ROOT, 'dist', 'index.js'))).toBe(true);
    root = copyOfRepository();
    first = node(root, 'bench/measure.mjs');
    firstRecord = runRecord(root);
  });

  it('passes on the committed tree and measures what bench/baseline.json records', () => {
    expect({ status: first.status, stderr: first.stderr }).toEqual({ status: 0, stderr: '' });
    expect(first.stdout).toContain('no fall beyond the bound in bench/bounds.json.');
    // Where no Python starts, the record says so and the TypeScript runtime is still held to the record.
    const withoutPython = firstRecord.layers.rules.runtimes.python.ran !== true;
    expect(measured(firstRecord, { withoutPython })).toEqual(measured(committed(), { withoutPython }));
  });

  it('writes the same record on a second run, but for the time', () => {
    expect(node(root, 'bench/measure.mjs').status).toBe(0);
    const second = runRecord(root);
    expect(typeof second.time).toBe('string');
    expect({ ...second, time: '' }).toEqual({ ...firstRecord, time: '' });
  });

  it('records the tool version, the pack, the commit and a hash for every corpus file', () => {
    const record = committed();
    expect(record.tool).toEqual({ name: '@opena2a/aicomply', version: readJson(path.join(REPO_ROOT, 'package.json')).version });
    expect(record.pack.version).toBe(readJson(path.join(REPO_ROOT, 'pack', 'patterns.json')).packVersion);
    expect(record.pack.sha256).toMatch(/^[0-9a-f]{64}$/);
    expect(record.commit).toMatch(/^[0-9a-f]{40}$/);

    const files: string[] = [];
    const walk = (dir: string, prefix: string): void => {
      for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
        if (entry.isDirectory()) walk(path.join(dir, entry.name), `${prefix}${entry.name}/`);
        else if (entry.name.endsWith('.jsonl')) files.push(`${prefix}${entry.name}`);
      }
    };
    walk(path.join(REPO_ROOT, 'bench', 'corpus'), '');
    expect(Object.keys(record.corpora).sort()).toEqual(files.sort());
    for (const corpus of Object.values(record.corpora) as Json[]) {
      expect(corpus.sha256).toMatch(/^[0-9a-f]{64}$/);
      expect(corpus.positive + corpus.negative + corpus.benign).toBe(corpus.records);
    }
  });

  it('counts every record of a corpus once, per corpus and per class, in each runtime', () => {
    const record = committed();
    for (const runtime of Object.values(record.layers.rules.runtimes) as Json[]) {
      expect(runtime.ran).toBe(true);
      for (const [file, corpus] of Object.entries(record.corpora) as [string, Json][]) {
        const cells = Object.values(runtime.by_corpus[file]) as Json[];
        const sum = (key: string): number => cells.reduce((n, c) => n + c[key], 0);
        expect({ file, positive: sum('tp') + sum('fn'), negative: sum('fp') + sum('tn'), benign: sum('benign_cases') }).toEqual({
          file,
          positive: corpus.positive,
          negative: corpus.negative,
          benign: corpus.benign,
        });
      }
    }
  });

  it('keeps benign text in corpora of its own, apart from the positives and the hard negatives', () => {
    const corpora = Object.entries(committed().corpora) as [string, Json][];
    const benign = corpora.filter(([, c]) => c.benign > 0);
    expect(benign.length).toBeGreaterThan(0);
    for (const [file, c] of benign) {
      expect({ file, positive: c.positive, negative: c.negative }).toEqual({ file, positive: 0, negative: 0 });
    }
  });

  it('says "no benign cases" for a class with none, and never a zero', () => {
    const record = committed();
    const classes = record.layers.rules.runtimes.typescript.by_class as Record<string, Json>;
    const without = Object.entries(classes).filter(([, c]) => c.benign === NO_BENIGN);
    // The date-of-birth class is in the pack and has no corpus yet.
    expect(without.map(([klass]) => klass)).toContain('DOB');
    for (const [klass, c] of Object.entries(classes)) {
      if (c.benign === NO_BENIGN) expect({ klass, notes: c.notes }).toEqual({ klass, notes: expect.arrayContaining([NO_BENIGN]) });
      else expect(c.benign.cases).toBeGreaterThan(0);
    }
    expect(first.stdout).toMatch(/DOB\s+caught no cases, missed 0, hard negatives flagged no cases, no benign cases/);
    expect(fs.readFileSync(path.join(REPO_ROOT, 'docs', 'accuracy.md'), 'utf8')).toContain(
      '| DOB | no positive cases | no positive cases | no hard-negative cases | no benign cases |',
    );
  });

  it('writes beside the numbers what it cannot say: thin classes, synthetic text, the layers not run', () => {
    const record = committed();
    expect(record.layers['rules+semantic'].ran).toBe(false);
    expect(record.layers['rules+semantic'].reason).toMatch(/^not run: /);
    const said = record.cannot_say.join('\n');
    expect(said).toContain('synthetic');
    expect(said).toContain('rules+semantic: not run');
    expect(said).toContain(`fewer than ${record.bounds.min_cases} cases of a kind is too thin to measure: DOB: no positive cases`);
    expect(record.bounds).toEqual(readJson(path.join(REPO_ROOT, 'bench', 'bounds.json')));
  });

  it('measures a corpus file and a class added later with no change to the command', () => {
    const added = copyOfRepository();
    const cases = ['DOB: 1984-03-07', 'date of birth 7 March 1984', 'born on 03/07/1984'].map((text) => ({ class: 'DOB', label: 'positive', text, variant: 'canonical' }));
    fs.mkdirSync(path.join(added, 'bench', 'corpus', 'later'), { recursive: true });
    fs.writeFileSync(path.join(added, 'bench', 'corpus', 'later', 'dob.jsonl'), cases.map((c) => JSON.stringify(c)).join('\n') + '\n');

    const run = node(added, 'bench/measure.mjs');
    expect(run.status).toBe(0);
    const record = runRecord(added);
    expect(record.corpora['later/dob.jsonl']).toMatchObject({ records: 3, positive: 3, negative: 0, benign: 0 });
    expect(record.layers.rules.runtimes.typescript.by_class.DOB).toMatchObject({
      tp: 3,
      fn: 0,
      benign: NO_BENIGN,
      notes: [`fewer than ${record.bounds.min_cases} positive cases`, 'no hard-negative cases', NO_BENIGN],
    });
  });

  it('reports the fall in the class of a rule disabled in a copy of the pack and exits non-zero; restored, it passes', () => {
    const planted = copyOfRepository();
    const original = PACK_COPIES.map((file) => fs.readFileSync(path.join(planted, file)));
    editPacks(planted, (pack) => {
      const before = pack.patterns.length;
      pack.patterns = pack.patterns.filter((p: Json) => p.id !== 'iban');
      expect(pack.patterns.length).toBe(before - 1);
    });

    const failed = node(planted, 'bench/measure.mjs');
    expect(failed.status).toBe(1);
    expect(failed.stdout).toContain('FALLS beyond the bound in bench/bounds.json');
    expect(failed.stdout).toContain('typescript IBAN: caught 200/200 -> 0/200, -100.00pp, beyond the bound of 2.00pp');
    // No other class is reported as fallen.
    const falls = failed.stdout.split('FALLS beyond the bound')[1].split('\n').slice(1).filter((line) => line.trim().length > 0);
    expect(falls.filter((line) => !/^\s+(typescript|python) IBAN: /.test(line))).toEqual([]);

    PACK_COPIES.forEach((file, i) => fs.writeFileSync(path.join(planted, file), original[i]));
    const restored = node(planted, 'bench/measure.mjs');
    expect({ status: restored.status, stderr: restored.stderr }).toEqual({ status: 0, stderr: '' });
  });

  it('takes the bound from bench/bounds.json alone', () => {
    const loose = copyOfRepository();
    editPacks(loose, (pack) => {
      pack.patterns = pack.patterns.filter((p: Json) => p.id !== 'iban');
    });
    const bounds = readJson(path.join(loose, 'bench', 'bounds.json'));
    fs.writeFileSync(path.join(loose, 'bench', 'bounds.json'), JSON.stringify({ ...bounds, max_fall: 1 }));
    const run = node(loose, 'bench/measure.mjs');
    // A fall of the whole class is within a bound of 1; what is left is the measure that has no cases any more.
    expect(run.stdout).not.toContain('IBAN: caught');
    expect(run.stdout).toContain('IBAN: right among flagged was measured in the baseline and has no cases in this run');
  });
});

describe('the bench numbers in the public text', () => {
  it('are equal to the committed record', () => {
    const check = node(REPO_ROOT, 'bench/docs.mjs', ['--check']);
    expect({ status: check.status, stderr: check.stderr }).toEqual({ status: 0, stderr: '' });
  });

  it.each(['README.md', 'STATUS.md', 'SECURITY.md', 'docs/accuracy.md'])('fail the check when a number in %s is changed by one', (file) => {
    const root = copyOfRepository();
    expect(node(root, 'bench/docs.mjs', ['--check', '--root', root]).status).toBe(0);

    const text = fs.readFileSync(path.join(root, file), 'utf8');
    const start = text.indexOf('<!-- bench:');
    expect(start).toBeGreaterThan(-1);
    const number = /\d+/.exec(text.slice(start).split('\n').slice(1).join('\n'));
    expect(number).not.toBeNull();
    const at = text.indexOf(number![0], text.indexOf('\n', start));
    const changed = text.slice(0, at) + String(Number(number![0]) + 1) + text.slice(at + number![0].length);
    fs.writeFileSync(path.join(root, file), changed);

    const failed = node(root, 'bench/docs.mjs', ['--check', '--root', root]);
    expect(failed.status).toBe(1);
    expect(failed.stderr).toContain(`${file}: the bench:`);
    expect(failed.stderr).toContain('block is not what bench/baseline.json gives');

    // Written again from the record, the text is the committed text.
    expect(node(root, 'bench/docs.mjs', ['--write', '--root', root]).status).toBe(0);
    expect(fs.readFileSync(path.join(root, file), 'utf8')).toBe(text);
  });

  it('fail the check when a bench number stands outside a generated block, or a block is removed', () => {
    const root = copyOfRepository();
    const readme = fs.readFileSync(path.join(root, 'README.md'), 'utf8');
    fs.writeFileSync(path.join(root, 'README.md'), `${readme}\nMeasured on 3200 synthetic samples: recall 0.998.\n`);
    const stray = node(root, 'bench/docs.mjs', ['--check', '--root', root]);
    expect(stray.status).toBe(1);
    expect(stray.stderr).toContain('README.md:');
    expect(stray.stderr).toContain('a bench number outside a generated block');

    fs.writeFileSync(path.join(root, 'README.md'), readme.replace(/<!-- bench:summary:start -->[\s\S]*<!-- bench:summary:end -->\n/, ''));
    const removed = node(root, 'bench/docs.mjs', ['--check', '--root', root]);
    expect(removed.status).toBe(1);
    expect(removed.stderr).toContain('README.md: no <!-- bench:summary:start -->');
  });
});
