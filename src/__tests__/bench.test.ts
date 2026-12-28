/**
 * The bench: one command (`npm run accuracy:measure`, that is
 * `bench/measure.mjs` on the built package) runs every corpus under
 * `bench/corpus` and writes a record; `bench/baseline.json` is the committed
 * record, and the numbers in the public text are written from it by
 * `bench/docs.mjs`.
 *
 * These tests hold that the committed record is what the command measures,
 * whatever version the package has reached since (a release changes the version
 * and nothing that is measured), that a second run differs only in its time,
 * that a rule disabled in a copy
 * of the pack is reported as a fall in its class with a non-zero exit, that
 * a number in the README that is not the record's fails the check, that the
 * public text names the pack the package ships and no version of the tool
 * (the record holds the version of the commit it was measured on, which a
 * release leaves behind and no published package need pair with that pack),
 * and that
 * a layer or a runtime that did not run is recorded with what the command
 * met: a daemon that answers, one that does not, a Python that breaks, none.
 *
 * Each run is in a copy of the repository, so nothing here writes into it.
 */

import { spawn, spawnSync, type ChildProcess } from 'node:child_process';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';

const REPO_ROOT = path.join(__dirname, '..', '..');
const NO_BENIGN = 'no benign cases';
const SEMANTIC = 'rules+semantic';
const DAEMON_URL = 'AICOMPLY_BENCH_NANOMIND_URL';
const NO_FALL = 'no fall beyond the bound in bench/bounds.json.';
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

function node(root: string, script: string, args: string[] = [], env: NodeJS.ProcessEnv = {}): Run {
  const result = spawnSync(process.execPath, [path.join(root, script), ...args], { cwd: root, encoding: 'utf8', env: { ...benchEnv(), ...env } });
  return { status: result.status, stdout: result.stdout, stderr: result.stderr };
}

type Json = Record<string, any>;

const readJson = (file: string): Json => JSON.parse(fs.readFileSync(file, 'utf8')) as Json;
const runRecord = (root: string): Json => readJson(path.join(root, 'bench', 'run', 'record.json'));
const committed = (): Json => readJson(path.join(REPO_ROOT, 'bench', 'baseline.json'));

/** The version of the package under `root`. */
const packageVersion = (root: string): string => readJson(path.join(root, 'package.json')).version as string;

/** Below 0 where the version `a` is before `b`, 0 where they are the same. */
function compareVersions(a: string, b: string): number {
  const [x, y] = [a, b].map((version) => version.split('.').map(Number));
  return x[0] - y[0] || x[1] - y[1] || x[2] - y[2];
}

/** A record without what names the moment, the checkout and the versions it was measured in. */
function measured(record: Json, { withoutPython = false, withoutSemantic = false } = {}): Json {
  const copy = JSON.parse(JSON.stringify(record)) as Json;
  delete copy.time;
  delete copy.commit;
  delete copy.tree_dirty;
  delete copy.tool.version;
  for (const layer of Object.values(copy.layers) as Json[]) {
    for (const runtime of Object.values(layer.runtimes ?? {}) as Json[]) delete runtime.version;
  }
  if (withoutPython) {
    delete copy.layers.rules.runtimes.python;
    copy.cannot_say = copy.cannot_say.filter((line: string) => !line.startsWith('python runtime:'));
  }
  if (withoutSemantic) {
    delete copy.layers[SEMANTIC];
    copy.cannot_say = copy.cannot_say.filter((line: string) => !line.startsWith(`${SEMANTIC}:`));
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

// The bench measures the built package, and dist/ is not committed. The release
// of 2.3.2 ran this suite before its build step, failed here and published nothing.
describe('the workflows that run this suite', () => {
  it.each(['ci.yml', 'release.yml'])('%s builds the package before it runs the tests', (name) => {
    const workflow = fs.readFileSync(path.join(REPO_ROOT, '.github', 'workflows', name), 'utf8');
    const commands = [...workflow.matchAll(/^\s+(?:- )?run: (npm .*?)\s*$/gm)].map((match) => match[1]);
    expect(commands).toContain('npm test');
    expect(commands).toContain('npm run build');
    expect(commands.indexOf('npm run build')).toBeLessThan(commands.indexOf('npm test'));
  });
});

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
    const python = firstRecord.layers.rules.runtimes.python;
    const withoutPython = python.ran !== true;
    if (withoutPython) {
      // A machine with no Python: the committed record measured that runtime, so the command
      // says what is missing and fails; the TypeScript runtime is still held to the record.
      expect(python.state).toBe('not found');
      expect(first.status).toBe(1);
      expect(first.stdout).toContain('python runtime, rules layer: the baseline measured this runtime and this run did not');
      expect(first.stdout).not.toContain(NO_FALL);
    } else {
      expect({ status: first.status, stderr: first.stderr }).toEqual({ status: 0, stderr: '' });
      expect(first.stdout).toContain(NO_FALL);
    }
    // A machine where a daemon answers at the default address measures a layer more than the committed record.
    const withoutSemantic = firstRecord.layers[SEMANTIC].ran === true;
    expect(measured(firstRecord, { withoutPython, withoutSemantic })).toEqual(measured(committed(), { withoutPython, withoutSemantic }));
  });

  it('names the version of the package in the record of a run', () => {
    const version = packageVersion(root);
    expect(firstRecord.tool).toEqual({ name: '@opena2a/aicomply', version });
    expect(firstRecord.layers.rules.runtimes.typescript.version).toBe(version);
  });

  it('gives the same exit and the same counts after a release that changes the version alone', () => {
    const released = copyOfRepository();
    const manifest = readJson(path.join(released, 'package.json'));
    const [major, minor, patch] = manifest.version.split('.').map(Number);
    manifest.version = `${major}.${minor}.${patch + 1}`;
    fs.writeFileSync(path.join(released, 'package.json'), JSON.stringify(manifest, null, 2) + '\n');

    expect(node(released, 'bench/measure.mjs').status).toBe(first.status);
    const record = runRecord(released);
    expect(record.tool.version).toBe(manifest.version);
    expect(measured(record)).toEqual(measured(firstRecord));
  });

  it('writes the same record on a second run, but for the time', () => {
    expect(node(root, 'bench/measure.mjs').status).toBe(first.status);
    const second = runRecord(root);
    expect(typeof second.time).toBe('string');
    expect({ ...second, time: '' }).toEqual({ ...firstRecord, time: '' });
  });

  it('records the tool version, the pack, the commit and a hash for every corpus file', () => {
    const record = committed();
    // The version the run measured: this one, or an earlier one where a release came after the run.
    expect(record.tool).toEqual({ name: '@opena2a/aicomply', version: expect.stringMatching(/^\d+\.\d+\.\d+$/) });
    expect(compareVersions(record.tool.version, packageVersion(REPO_ROOT))).toBeLessThanOrEqual(0);
    expect(record.layers.rules.runtimes.typescript.version).toBe(record.tool.version);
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

// A stand-in for the NanoMind daemon, as a process of its own: the command is run with
// spawnSync, which answers nothing from this process. It answers GET /health, and POST
// /v1/infer with a class for every text whose length is a multiple of five. Under /broken
// it answers /health and nothing else.
const STUB_DAEMON = `
const http = require('node:http');
const server = http.createServer((req, res) => {
  const broken = req.url.startsWith('/broken');
  const path = broken ? req.url.slice('/broken'.length) : req.url;
  if (req.method === 'GET' && path === '/health') {
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end('{"status":"ok"}');
    return;
  }
  let body = '';
  req.on('data', (chunk) => (body += chunk));
  req.on('end', () => {
    if (broken || req.method !== 'POST' || path !== '/v1/infer') {
      res.writeHead(500);
      res.end('no answer here');
      return;
    }
    const flagged = JSON.parse(body).input.length % 5 === 0;
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ intent: 'INTENT_CHECK', result: flagged ? 'BLOCK' : 'ALLOW', confidence: 0.95, attackClass: flagged ? 'data_extraction' : '', latencyMs: 1, modelVersion: 'stub' }));
  });
});
server.listen(0, '127.0.0.1', () => console.log(server.address().port));
`;

describe('a layer or a runtime the bench could not measure', () => {
  let stub: ChildProcess;
  let daemon: string;
  let nowhere: string;

  beforeAll(async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'aicomply-bench-stub-'));
    scratch.push(dir);
    fs.writeFileSync(path.join(dir, 'stub.js'), STUB_DAEMON);
    stub = spawn(process.execPath, [path.join(dir, 'stub.js')], { stdio: ['ignore', 'pipe', 'inherit'] });
    const port = await new Promise<string>((resolve, reject) => {
      stub.stdout!.once('data', (data) => resolve(String(data).trim()));
      stub.once('error', reject);
    });
    daemon = `http://127.0.0.1:${port}`;

    // An address on this machine where nothing listens: a port that was free a moment ago.
    const free = spawnSync(process.execPath, ['-e', "const s = require('node:net').createServer().listen(0, '127.0.0.1', () => { console.log(s.address().port); s.close(); });"], { encoding: 'utf8' });
    nowhere = `http://127.0.0.1:${free.stdout.trim()}`;
  });

  afterAll(() => {
    stub.kill();
  });

  it('runs the rules with the semantic layer over every corpus, in each runtime, where a daemon answers', () => {
    const root = copyOfRepository();
    const run = node(root, 'bench/measure.mjs', ['--update-baseline'], { [DAEMON_URL]: daemon });
    expect({ status: run.status, stderr: run.stderr }).toEqual({ status: 0, stderr: '' });
    const record = runRecord(root);
    const layer = record.layers[SEMANTIC];
    expect(layer).toMatchObject({ ran: true, address: daemon });

    // What the stand-in answers, counted here from the corpus files.
    const guard: Record<string, { answered: number; flagged: number }> = {};
    for (const file of Object.keys(record.corpora)) {
      const texts = fs.readFileSync(path.join(root, 'bench', 'corpus', file), 'utf8').split('\n').filter((line) => line.length > 0).map((line) => JSON.parse(line).text as string);
      guard[file] = { answered: texts.length, flagged: texts.filter((text) => text.length % 5 === 0).length };
    }
    const sum = (key: 'answered' | 'flagged', files = Object.keys(guard)): number => files.reduce((n, file) => n + guard[file][key], 0);
    const benign = Object.keys(guard).filter((file) => record.corpora[file].benign > 0);
    expect(sum('flagged')).toBeGreaterThan(0);
    expect(sum('flagged', benign)).toBeGreaterThan(0);

    const rules = record.layers.rules.runtimes;
    const ran = Object.keys(rules).filter((name) => rules[name].ran);
    expect(ran).toContain('typescript');
    for (const name of ran) {
      const runtime = layer.runtimes[name];
      expect({ name, ran: runtime.ran }).toEqual({ name, ran: true });
      expect(runtime.guard).toEqual(guard);
      // The stand-in reports a class of its own: every class of the pack is counted as by the rules alone.
      const { data_extraction: added, ...packClasses } = runtime.by_class;
      expect(packClasses).toEqual(rules[name].by_class);
      expect(added).toMatchObject({ tp: 0, fn: 0, fp: 0, tn: 0, benign: NO_BENIGN, other_fp: sum('flagged') });
    }
    if (ran.includes('python')) expect(layer.runtimes.python.by_corpus).toEqual(layer.runtimes.typescript.by_corpus);
    expect(record.cannot_say.join('\n')).toContain(`${SEMANTIC}: measured with the daemon that answered at ${daemon}`);
    expect(run.stdout).toContain(`typescript runtime, ${SEMANTIC} layer: not in the baseline, nothing to compare`);

    // The public text of the copy is written from that record: it states the layer's counts, and no longer that it was not run.
    const readme = fs.readFileSync(path.join(root, 'README.md'), 'utf8');
    expect(readme).toContain('On the synthetic corpus, the rules layer with the semantic layer caught ');
    expect(readme).toContain(`The semantic layer answered for ${sum('answered')} texts and flagged ${sum('flagged')} of them, ${sum('flagged', benign)} of them among the ${sum('answered', benign)} benign texts.`);
    expect(readme).not.toContain('The semantic layer was not run');
    expect(fs.readFileSync(path.join(root, 'docs', 'accuracy.md'), 'utf8')).toContain('| data_extraction | no positive cases | no positive cases | no hard-negative cases | no benign cases |');
    expect(node(root, 'bench/docs.mjs', ['--check', '--root', root]).status).toBe(0);

    // Against a record that measured the layer, a run that reaches no daemon fails and says what it met.
    const gone = node(root, 'bench/measure.mjs', [], { [DAEMON_URL]: nowhere });
    expect(gone.status).toBe(1);
    expect(runRecord(root).layers[SEMANTIC]).toMatchObject({ ran: false, state: 'unreachable', address: nowhere });
    expect(gone.stdout).toContain('NOT MEASURED:');
    expect(gone.stdout).toContain(`${SEMANTIC} layer: the baseline measured this layer and this run did not (not run: no NanoMind daemon answered at ${nowhere} (`);
    expect(gone.stdout).not.toContain(NO_FALL);
  }, 240_000);

  it('records that no daemon answered, with the address and what the request met, and passes against a record without the layer', () => {
    const root = copyOfRepository();
    const run = node(root, 'bench/measure.mjs', [], { [DAEMON_URL]: nowhere });
    const layer = runRecord(root).layers[SEMANTIC];
    expect(layer).toMatchObject({ ran: false, state: 'unreachable', address: nowhere });
    expect(layer.reason).toMatch(new RegExp(`^not run: no NanoMind daemon answered at ${nowhere} \\(\\w+\\); the bench starts no daemon and downloads no model$`));
    expect(layer.runtimes).toBeUndefined();
    expect(runRecord(root).cannot_say).toContain(`${SEMANTIC}: ${layer.reason}. No count here describes the semantic layer.`);
    expect(run.stdout).toContain(`${SEMANTIC} layer: ${layer.reason}`);
    // The committed record did not measure the layer either, so this is no failure.
    expect(committed().layers[SEMANTIC]).toMatchObject({ ran: false, state: 'unreachable' });
    if (runRecord(root).layers.rules.runtimes.python.ran) {
      expect(run.status).toBe(0);
      expect(run.stdout).toContain(NO_FALL);
    }
  });

  it('asks no address outside this machine', () => {
    const root = copyOfRepository();
    node(root, 'bench/measure.mjs', [], { [DAEMON_URL]: 'http://192.0.2.1:47200' });
    const layer = runRecord(root).layers[SEMANTIC];
    expect(layer).toMatchObject({ ran: false, state: 'not local', address: 'http://192.0.2.1:47200' });
    expect(layer.reason).toBe('not run: http://192.0.2.1:47200 is not an address of this machine, and the bench sends its corpus to a daemon on this machine only');
  });

  it('fails when a daemon answers /health and then gives no usable answer, and writes no baseline from that run', () => {
    const root = copyOfRepository();
    const before = fs.readFileSync(path.join(root, 'bench', 'baseline.json'));
    const run = node(root, 'bench/measure.mjs', ['--update-baseline'], { [DAEMON_URL]: `${daemon}/broken` });
    expect(run.status).toBe(1);
    const layer = runRecord(root).layers[SEMANTIC];
    expect(layer.ran).toBe(true);
    expect(layer.runtimes.typescript).toMatchObject({ ran: false, state: 'failed' });
    expect(layer.runtimes.typescript.reason).toContain(`the daemon at ${daemon}/broken answered GET /health and then gave no usable answer to a text of `);
    expect(layer.runtimes.typescript.by_class).toBeUndefined();
    expect(run.stdout).toContain('NOT MEASURED:');
    expect(run.stdout).toContain(`typescript runtime, ${SEMANTIC} layer: failed: `);
    expect(run.stdout).not.toContain(NO_FALL);
    expect(run.stdout).toContain('baseline not written');
    expect(fs.readFileSync(path.join(root, 'bench', 'baseline.json')).equals(before)).toBe(true);
    // The rules layer was measured all the same.
    expect(runRecord(root).layers.rules.runtimes.typescript.ran).toBe(true);
  });

  it('fails when the Python runtime starts and breaks, records its error, and writes no baseline from that run', () => {
    const root = copyOfRepository();
    const before = fs.readFileSync(path.join(root, 'bench', 'baseline.json'));
    // An interpreter that is there and a bench that exits 3 with an error: Node, on a file it can run.
    fs.writeFileSync(path.join(root, 'python', 'bench', 'measure.py'), "console.error('Traceback, in short');\nconsole.error('RuntimeError: planted crash');\nprocess.exit(3);\n");
    const env = { AICOMPLY_BENCH_PYTHON: process.execPath, [DAEMON_URL]: nowhere };

    const run = node(root, 'bench/measure.mjs', [], env);
    expect(run.status).toBe(1);
    const python = runRecord(root).layers.rules.runtimes.python;
    expect(python).toMatchObject({ ran: false, state: 'failed', interpreter: process.execPath, error: 'exit 3: RuntimeError: planted crash' });
    expect(python.reason).toBe(`failed: ${process.execPath} started python/bench/measure.py and it gave no record (exit 3: RuntimeError: planted crash)`);
    expect(python.by_class).toBeUndefined();
    expect(runRecord(root).cannot_say).toContain(`python runtime: ${python.reason}.`);
    expect(run.stdout).toContain('NOT MEASURED:');
    expect(run.stdout).toContain(`python runtime, rules layer: ${python.reason}`);
    expect(run.stdout).not.toContain(NO_FALL);
    // The TypeScript runtime is still measured and compared.
    expect(run.stdout).toContain('typescript runtime, rules layer: baseline -> this run (difference)');

    // It is a failure whatever the baseline holds, and no baseline is written from it.
    const update = node(root, 'bench/measure.mjs', ['--update-baseline'], env);
    expect(update.status).toBe(1);
    expect(update.stdout).toContain('baseline not written');
    expect(fs.readFileSync(path.join(root, 'bench', 'baseline.json')).equals(before)).toBe(true);
    fs.rmSync(path.join(root, 'bench', 'baseline.json'));
    const alone = node(root, 'bench/measure.mjs', [], env);
    expect(alone.status).toBe(1);
    expect(alone.stdout).toContain(`python runtime, rules layer: ${python.reason}`);
  });

  it('fails when no Python is found and the baseline measured that runtime; against a baseline without it, it passes', () => {
    const root = copyOfRepository();
    const missing = path.join(root, 'no-such-python');
    const env = { AICOMPLY_BENCH_PYTHON: missing, [DAEMON_URL]: nowhere };

    const run = node(root, 'bench/measure.mjs', [], env);
    expect(run.status).toBe(1);
    const python = runRecord(root).layers.rules.runtimes.python;
    expect(python).toEqual({ ran: false, state: 'not found', reason: `not run: no Python interpreter was found (looked for ${missing})` });
    expect(run.stdout).toContain('NOT MEASURED:');
    expect(run.stdout).toContain(`python runtime, rules layer: the baseline measured this runtime and this run did not (${python.reason})`);
    expect(run.stdout).not.toContain(NO_FALL);

    // Taken as the baseline, the record says the runtime was not run, and so does the public text.
    expect(node(root, 'bench/measure.mjs', ['--update-baseline'], env).status).toBe(0);
    expect(fs.readFileSync(path.join(root, 'README.md'), 'utf8')).toContain('Not run: the Python runtime.');
    const again = node(root, 'bench/measure.mjs', [], env);
    expect({ status: again.status, stderr: again.stderr }).toEqual({ status: 0, stderr: '' });
    expect(again.stdout).toContain(`python runtime, rules layer: ${python.reason}`);
    expect(again.stdout).toContain(NO_FALL);
  });
});

/** The files of the public text that hold a block written by bench/docs.mjs. */
const PUBLIC_TEXT = ['README.md', 'STATUS.md', 'SECURITY.md', 'docs/accuracy.md'];

/** What stands between the bench markers of a file under `root`. */
function benchBlocks(root: string, file: string): string {
  const text = fs.readFileSync(path.join(root, file), 'utf8');
  const blocks = text.match(/<!-- bench:(\w+):start -->\n[\s\S]*?\n<!-- bench:\1:end -->/g) ?? [];
  expect({ file, blocks: blocks.length }).toEqual({ file, blocks: 1 });
  return blocks.join('\n');
}

/** Every version a text names, once each: three numbers, and not three of the four of an address. */
const versionsNamed = (text: string): string[] => [...new Set(text.match(/(?<![\d.])\d+\.\d+\.\d+(?!\.?\d)/g) ?? [])];

describe('the bench numbers in the public text', () => {
  it('are equal to the committed record', () => {
    const check = node(REPO_ROOT, 'bench/docs.mjs', ['--check']);
    expect({ status: check.status, stderr: check.stderr }).toEqual({ status: 0, stderr: '' });
  });

  it.each(PUBLIC_TEXT)('fail the check when a number in %s is changed by one', (file) => {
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

  it('name the pack the built command prints, and no version of the tool', () => {
    const scan = spawnSync(process.execPath, [path.join(REPO_ROOT, 'dist', 'cli.js'), 'scan', '--json'], { cwd: REPO_ROOT, encoding: 'utf8', input: 'Passport No. A12345678\n' });
    const [printed] = JSON.parse(scan.stdout) as Json[];
    expect(printed.aicomplyVersion).toBe(packageVersion(REPO_ROOT));
    expect(printed.pack.version).toMatch(/^\d+\.\d+\.\d+$/);

    for (const file of PUBLIC_TEXT) {
      // The pack is the one this package ships. A version of the tool is not named: the record holds the
      // one of the commit it was measured on, which no published package need pair with this pack.
      expect({ file, named: versionsNamed(benchBlocks(REPO_ROOT, file)) }).toEqual({ file, named: [printed.pack.version] });
    }
  });

  it('name what the command prints after a release that changes the version alone', () => {
    const released = copyOfRepository();
    const manifest = readJson(path.join(released, 'package.json'));
    const [major, minor, patch] = manifest.version.split('.').map(Number);
    manifest.version = `${major}.${minor}.${patch + 1}`;
    fs.writeFileSync(path.join(released, 'package.json'), JSON.stringify(manifest, null, 2) + '\n');

    const scan = spawnSync(process.execPath, [path.join(released, 'dist', 'cli.js'), 'scan', '--json'], { cwd: released, encoding: 'utf8', input: 'Passport No. A12345678\n' });
    const [printed] = JSON.parse(scan.stdout) as Json[];
    expect(printed.aicomplyVersion).toBe(manifest.version);

    const check = node(released, 'bench/docs.mjs', ['--check', '--root', released]);
    expect({ status: check.status, stderr: check.stderr }).toEqual({ status: 0, stderr: '' });
    for (const file of PUBLIC_TEXT) {
      expect({ file, named: versionsNamed(benchBlocks(released, file)) }).toEqual({ file, named: [printed.pack.version] });
    }
  });

  it('fail the check, and are not written, when the record was measured with another pack than the one shipped', () => {
    const root = copyOfRepository();
    const before = PUBLIC_TEXT.map((file) => fs.readFileSync(path.join(root, file), 'utf8'));
    const shipped = readJson(path.join(root, 'pack', 'patterns.json')).packVersion as string;

    // The pack moves on and the record stays: the record is of the pack before.
    const pack = readJson(path.join(root, 'pack', 'patterns.json'));
    const [major, minor] = shipped.split('.').map(Number);
    pack.packVersion = `${major}.${minor + 1}.0`;
    fs.writeFileSync(path.join(root, 'pack', 'patterns.json'), JSON.stringify(pack, null, 2) + '\n');

    for (const mode of ['--check', '--write']) {
      const refused = node(root, 'bench/docs.mjs', [mode, '--root', root]);
      expect(refused.status).toBe(1);
      expect(refused.stderr).toContain(`bench/baseline.json: measured with pack ${shipped}`);
      expect(refused.stderr).toContain(`pack/patterns.json is pack ${pack.packVersion}`);
      expect(refused.stderr).toContain('npm run accuracy:update-baseline');
    }
    expect(PUBLIC_TEXT.map((file) => fs.readFileSync(path.join(root, file), 'utf8'))).toEqual(before);

    // With no pack to read, the text cannot be held to one.
    fs.rmSync(path.join(root, 'pack', 'patterns.json'));
    const unread = node(root, 'bench/docs.mjs', ['--check', '--root', root]);
    expect(unread.status).toBe(1);
    expect(unread.stderr).toContain('pack/patterns.json: not read');

    fs.copyFileSync(path.join(REPO_ROOT, 'pack', 'patterns.json'), path.join(root, 'pack', 'patterns.json'));
    expect(node(root, 'bench/docs.mjs', ['--check', '--root', root]).status).toBe(0);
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
