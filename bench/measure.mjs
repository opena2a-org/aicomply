#!/usr/bin/env node
// The bench, as one command: `npm run accuracy:measure`.
//
// Runs every corpus under bench/corpus (every *.jsonl, in any folder below
// it) through each layer and each runtime that can run here, and writes one
// record: tool version, pack version, commit, corpus hashes, and per corpus
// and per class the counts of true and false positives and negatives. A
// corpus or a class added later is measured with no change to this file.
//
//   node bench/measure.mjs                     measure, write bench/run/record.json,
//                                              print the difference from
//                                              bench/baseline.json per class, exit 1
//                                              on a fall beyond bench/bounds.json
//   node bench/measure.mjs --update-baseline   as above, and write the record to
//                                              bench/baseline.json and the numbers
//                                              into the docs (bench/docs.mjs)
//
// A corpus record is { class, label, text, variant }. `label` is `positive`
// (the text holds a value of `class`), `negative` (a hard negative: a near
// miss of `class`) or `benign` (ordinary text in the subject area of `class`
// that holds nothing to detect). Benign text is counted on its own.
//
// The Python runtime is measured by python/bench/measure.py --record, started
// from here. The interpreter is $AICOMPLY_BENCH_PYTHON, else .venv/bin/python
// at the repository root, else python3. Where none is found, the record says
// the runtime was not run; where one starts and does not finish, the record
// holds its error. Neither reports zeros.
//
// The semantic layer is tried on every run: the command asks GET /health of
// the NanoMind daemon at $AICOMPLY_BENCH_NANOMIND_URL, else at the package's
// default address, http://127.0.0.1:47200. Where a daemon answers, every corpus is run again
// through the rules with the semantic layer, in each runtime; where none
// does, the record holds what the request met. The command starts no daemon,
// downloads no model and asks no address outside this machine.
//
// The command exits 1 on a fall beyond the bound, on a runtime or a layer that
// started and did not finish, and on a runtime or a layer that the baseline
// measured and this run did not.

import { createHash } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { existsSync, mkdirSync, readFileSync, readdirSync, realpathSync, writeFileSync } from 'node:fs';
import { dirname, join, relative, resolve, sep } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const CORPUS_DIR = join(ROOT, 'bench', 'corpus');
const BASELINE_PATH = join(ROOT, 'bench', 'baseline.json');
const BOUNDS_PATH = join(ROOT, 'bench', 'bounds.json');
const RUN_RECORD_PATH = join(ROOT, 'bench', 'run', 'record.json');

export const NO_BENIGN = 'no benign cases';
const SEMANTIC = 'rules+semantic';
const DAEMON_ENV = 'AICOMPLY_BENCH_NANOMIND_URL';
const DAEMON_PROBE_MS = 2000;
const NO_DAEMON_STARTED = 'the bench starts no daemon and downloads no model';

const readJson = (path) => JSON.parse(readFileSync(path, 'utf8'));

/** Every *.jsonl under bench/corpus, as paths relative to it with `/`, sorted. */
function corpusFiles(dir = CORPUS_DIR) {
  const found = [];
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const path = join(dir, entry.name);
    if (entry.isDirectory()) found.push(...corpusFiles(path));
    else if (entry.name.endsWith('.jsonl')) found.push(relative(CORPUS_DIR, path).split(sep).join('/'));
  }
  return found.sort();
}

function loadCorpus(file) {
  const bytes = readFileSync(join(CORPUS_DIR, file));
  const records = bytes
    .toString('utf8')
    .split('\n')
    .filter((line) => line.length > 0)
    .map((line) => JSON.parse(line));
  return { sha256: createHash('sha256').update(bytes).digest('hex'), records };
}

const emptyCell = () => ({ tp: 0, fn: 0, fp: 0, tn: 0, benign_cases: 0, benign_fp: 0, other_fp: 0 });

/**
 * Counts for one corpus: for the class a record is labelled with, what was
 * caught (tp), missed (fn), wrongly flagged on a hard negative (fp) or on
 * benign text (benign_fp); for any other class flagged on that record,
 * other_fp. python/bench/measure.py counts the same way.
 */
function countCorpus(records, detect) {
  const cells = {};
  const cell = (klass) => (cells[klass] ??= emptyCell());
  for (const rec of records) {
    const detected = detect(rec.text);
    const hit = detected.has(rec.class);
    const own = cell(rec.class);
    if (rec.label === 'positive') own[hit ? 'tp' : 'fn'] += 1;
    else if (rec.label === 'negative') own[hit ? 'fp' : 'tn'] += 1;
    else if (rec.label === 'benign') {
      own.benign_cases += 1;
      if (hit) own.benign_fp += 1;
    } else throw new Error(`corpus record has label ${JSON.stringify(rec.label)}: expected positive, negative or benign`);
    for (const klass of detected) if (klass !== rec.class) cell(klass).other_fp += 1;
  }
  return cells;
}

/**
 * Whether a NanoMind daemon answers on this machine: `{ answers: true, address }`,
 * or `{ answers: false, state, address, reason }` with what the request met.
 */
async function probeDaemon(defaultAddress) {
  const address = (process.env[DAEMON_ENV] || defaultAddress).replace(/\/+$/, '');
  let host = null;
  try {
    host = new URL(address).hostname;
  } catch {
    return { answers: false, state: 'unreachable', address, reason: `not run: ${DAEMON_ENV} is not an address (${JSON.stringify(address)}); ${NO_DAEMON_STARTED}` };
  }
  if (!/^(localhost|127(\.\d{1,3}){3}|\[::1\])$/.test(host)) {
    return { answers: false, state: 'not local', address, reason: `not run: ${address} is not an address of this machine, and the bench sends its corpus to a daemon on this machine only` };
  }
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), DAEMON_PROBE_MS);
  let observed;
  try {
    const res = await fetch(`${address}/health`, { method: 'GET', signal: controller.signal });
    await res.arrayBuffer();
    if (res.ok) return { answers: true, address };
    observed = `GET /health answered HTTP ${res.status}`;
  } catch (e) {
    observed = e?.name === 'AbortError' ? `no answer within ${DAEMON_PROBE_MS} ms` : String(e?.cause?.code ?? e?.cause?.message ?? e?.message ?? e);
  } finally {
    clearTimeout(timer);
  }
  return { answers: false, state: 'unreachable', address, reason: `not run: no NanoMind daemon answered at ${address} (${observed}); ${NO_DAEMON_STARTED}` };
}

/** The rules layer and, with the address of a daemon that answers, the rules with the semantic layer. */
async function measureTypeScript(corpora, lib, address) {
  const identity = { version: readJson(join(ROOT, 'package.json')).version, pack: { version: lib.PACK_VERSION, sha256: lib.PACK_SHA256 } };
  const rules = {};
  for (const [file, { records }] of Object.entries(corpora)) {
    const texts = new Map();
    for (const rec of records) {
      // useGuard: false makes no request to a daemon: this is the rules layer alone.
      const result = await lib.comply({ content: rec.text, useGuard: false });
      texts.set(rec.text, new Set(result.violations.map((v) => v.type)));
    }
    rules[file] = countCorpus(records, (text) => texts.get(text));
  }
  const out = { rules: { ran: true, ...identity, by_corpus: rules } };
  if (!address) return out;

  const semantic = {};
  const guard = {};
  for (const [file, { records }] of Object.entries(corpora)) {
    const texts = new Map();
    const counts = { answered: 0, flagged: 0 };
    for (const rec of records) {
      const result = await lib.comply({ content: rec.text, guardOptions: { baseUrl: address } });
      texts.set(rec.text, new Set(result.violations.map((v) => v.type)));
      if (rec.text.trim().length === 0) continue; // comply() sends no blank text to the daemon
      const answer = result.classifierResults.guard;
      if (answer === undefined) {
        // One answer missing and the counts are of the rules alone for that text: no count is kept.
        out.semantic = {
          ran: false,
          state: 'failed',
          error: `no usable answer to a text of ${file}, after ${counts.answered} answered`,
          reason: `failed: the daemon at ${address} answered GET /health and then gave no usable answer to a text of ${file}`,
        };
        return out;
      }
      counts.answered += 1;
      if (answer.verdict === 'VIOLATION') counts.flagged += 1;
    }
    semantic[file] = countCorpus(records, (text) => texts.get(text));
    guard[file] = counts;
  }
  out.semantic = { ran: true, ...identity, by_corpus: semantic, guard };
  return out;
}

/**
 * The Python runtime, by python/bench/measure.py --record. An interpreter that
 * is not there is passed over; one that starts and does not give a record is a
 * failure, and no other is tried after it.
 */
function measurePython(address) {
  const venv = join(ROOT, '.venv', process.platform === 'win32' ? 'Scripts' : 'bin', process.platform === 'win32' ? 'python.exe' : 'python');
  const candidates = process.env.AICOMPLY_BENCH_PYTHON ? [process.env.AICOMPLY_BENCH_PYTHON] : [...(existsSync(venv) ? [venv] : []), 'python3'];
  const args = [join(ROOT, 'python', 'bench', 'measure.py'), '--record', ...(address ? ['--semantic', address] : [])];
  const both = (runtime) => ({ rules: runtime, ...(address ? { semantic: { ...runtime } } : {}) });
  for (const python of candidates) {
    const run = spawnSync(python, args, { encoding: 'utf8', maxBuffer: 64 * 1024 * 1024 });
    if (run.error?.code === 'ENOENT') continue;
    let error = null;
    let record = null;
    if (run.error) error = String(run.error.message);
    else if (run.status !== 0) {
      const last = run.stderr.trim().split('\n').pop();
      error = `${run.signal ? `signal ${run.signal}` : `exit ${run.status}`}${last ? `: ${last}` : ''}`;
    } else {
      try {
        record = JSON.parse(run.stdout);
      } catch (e) {
        error = `exit 0 and no record on its output: ${e.message}`;
      }
    }
    if (error !== null) {
      return both({ ran: false, state: 'failed', interpreter: python, error, reason: `failed: ${python} started python/bench/measure.py and it gave no record (${error})` });
    }
    const { semantic, ...rules } = record;
    const out = { rules: { ran: true, ...rules } };
    if (address) {
      const identity = { version: rules.version, pack: rules.pack };
      if (semantic?.by_corpus) out.semantic = { ran: true, ...identity, ...semantic };
      else {
        const said = semantic?.error ?? 'python/bench/measure.py gave no counts for the semantic layer';
        out.semantic = { ran: false, state: 'failed', interpreter: python, error: said, reason: `failed: ${said}` };
      }
    }
    return out;
  }
  return both({ ran: false, state: 'not found', reason: `not run: no Python interpreter was found (looked for ${candidates.join(', ')})` });
}

/** The per-class totals of one runtime, over every corpus, with what they cannot say. */
function byClass(byCorpus, classes, minCases) {
  const out = {};
  for (const klass of classes) {
    const sum = emptyCell();
    for (const cells of Object.values(byCorpus)) {
      for (const [key, n] of Object.entries(cells[klass] ?? {})) sum[key] += n;
    }
    const positives = sum.tp + sum.fn;
    const negatives = sum.fp + sum.tn;
    const notes = [];
    if (positives === 0) notes.push('no positive cases');
    else if (positives < minCases) notes.push(`fewer than ${minCases} positive cases`);
    if (negatives === 0) notes.push('no hard-negative cases');
    else if (negatives < minCases) notes.push(`fewer than ${minCases} hard-negative cases`);
    if (sum.benign_cases === 0) notes.push(NO_BENIGN);
    else if (sum.benign_cases < minCases) notes.push(`fewer than ${minCases} benign cases`);
    out[klass] = {
      tp: sum.tp,
      fn: sum.fn,
      fp: sum.fp,
      tn: sum.tn,
      benign: sum.benign_cases === 0 ? NO_BENIGN : { cases: sum.benign_cases, fp: sum.benign_fp },
      other_fp: sum.other_fp,
      notes,
    };
  }
  return out;
}

function commit() {
  const git = (args) => spawnSync('git', args, { cwd: ROOT, encoding: 'utf8' });
  const head = git(['rev-parse', 'HEAD']);
  if (head.status !== 0) return { commit: null, tree_dirty: null };
  return { commit: head.stdout.trim(), tree_dirty: git(['status', '--porcelain']).stdout.trim().length > 0 };
}

async function measure() {
  const bounds = readJson(BOUNDS_PATH);
  const corpora = Object.fromEntries(corpusFiles().map((file) => [file, loadCorpus(file)]));
  const lib = await import(pathToFileURL(join(ROOT, 'dist', 'index.js')).href);
  const daemon = await probeDaemon(lib.DEFAULT_NANOMIND_DAEMON_URL);
  const address = daemon.answers ? daemon.address : null;
  const typescript = await measureTypeScript(corpora, lib, address);
  const python = measurePython(address);
  const { answers, ...unanswered } = daemon;
  const layers = {
    rules: { ran: true, runtimes: { typescript: typescript.rules, python: python.rules } },
    [SEMANTIC]: answers
      ? { ran: true, address, runtimes: { typescript: typescript.semantic, python: python.semantic } }
      : { ran: false, ...unanswered },
  };

  const packClasses = readJson(join(ROOT, 'pack', 'patterns.json')).patterns?.map((p) => p.class) ?? [];
  for (const layer of Object.values(layers)) {
    // The classes of the pack, and any other class a runtime of this layer met.
    const runtimes = Object.values(layer.runtimes ?? {});
    const seen = runtimes.flatMap((r) => Object.values(r.by_corpus ?? {}).flatMap((cells) => Object.keys(cells)));
    const classes = [...new Set([...packClasses, ...seen].filter((c) => typeof c === 'string'))].sort();
    for (const runtime of runtimes) {
      if (runtime.ran) runtime.by_class = byClass(runtime.by_corpus, classes, bounds.min_cases);
    }
  }

  const thin = Object.entries(layers.rules.runtimes.typescript.by_class)
    .filter(([, c]) => c.notes.length > 0)
    .map(([klass, c]) => `${klass}: ${c.notes.join(', ')}`);
  // What a runtime could not say, once where it is the same in both layers.
  const notRun = [];
  for (const [name, layer] of Object.entries(layers)) {
    for (const [runtime, r] of Object.entries(layer.runtimes ?? {})) {
      if (r.ran) continue;
      const line = name === 'rules' || r.reason !== layers.rules.runtimes[runtime]?.reason ? `${runtime} runtime${name === 'rules' ? '' : `, ${name}`}: ${r.reason}.` : null;
      if (line) notRun.push(line);
    }
  }
  return {
    schema: 1,
    time: new Date().toISOString(),
    tool: { name: readJson(join(ROOT, 'package.json')).name, version: readJson(join(ROOT, 'package.json')).version },
    pack: layers.rules.runtimes.typescript.pack,
    ...commit(),
    bounds,
    corpora: Object.fromEntries(
      Object.entries(corpora).map(([file, { sha256, records }]) => [
        file,
        {
          sha256,
          records: records.length,
          positive: records.filter((r) => r.label === 'positive').length,
          negative: records.filter((r) => r.label === 'negative').length,
          benign: records.filter((r) => r.label === 'benign').length,
        },
      ]),
    ),
    layers,
    cannot_say: [
      'Every corpus is synthetic text written by bench/generate.mjs. None is recorded text from a real use, so these counts say nothing about the rate on real input.',
      answers
        ? `${SEMANTIC}: measured with the daemon that answered at ${address}. The record does not name the model that daemon serves, and no corpus holds a case of a class that only the semantic layer reports: such a class has other_fp alone.`
        : `${SEMANTIC}: ${daemon.reason}. No count here describes the semantic layer.`,
      ...notRun,
      `A class with fewer than ${bounds.min_cases} cases of a kind is too thin to measure: ${thin.length > 0 ? thin.join('; ') : 'none'}.`,
      'other_fp counts a class flagged on a record labelled for another class. A record is labelled for one class only, so these are counted apart and are not part of fp.',
      'A count is of records, not of findings: a record with two findings of one class counts once.',
    ],
  };
}

const rate = (n, of) => (of === 0 ? null : n / of);
const shown = (n, of) => (of === 0 ? 'no cases' : `${n}/${of}`);
const points = (now, was) => (now === null || was === null ? 'n/a' : `${now - was >= 0 ? '+' : ''}${((now - was) * 100).toFixed(2)}pp`);

/**
 * The difference per class, as lines, and what fails the command: the falls
 * beyond the bound, what started and did not finish (`failed`), and what the
 * baseline measured and this run did not (`absent`).
 */
export function compare(record, baseline) {
  const lines = [];
  const falls = [];
  const failed = [];
  const absent = [];
  const maxFall = record.bounds.max_fall;
  for (const [layerName, layer] of Object.entries(record.layers)) {
    const wasLayer = baseline.layers?.[layerName];
    if (!layer.ran) {
      lines.push(`${layerName} layer: ${layer.reason}`);
      if (wasLayer?.ran) absent.push(`${layerName} layer: the baseline measured this layer and this run did not (${layer.reason})`);
      continue;
    }
    compareRuntimes(layerName, layer, wasLayer, maxFall, { lines, falls, failed, absent });
  }
  return { lines, falls, failed, absent };
}

function compareRuntimes(layerName, layer, wasLayer, maxFall, { lines, falls, failed, absent }) {
  for (const [runtimeName, runtime] of Object.entries(layer.runtimes)) {
    const was = wasLayer?.runtimes?.[runtimeName];
    // A fall in the rules layer is named by its runtime; in another layer, by the layer as well.
    const name = layerName === 'rules' ? runtimeName : `${layerName} ${runtimeName}`;
    const title = `${runtimeName} runtime, ${layerName} layer`;
    if (!runtime.ran) {
      lines.push(`${title}: ${runtime.reason}`);
      if (runtime.state === 'failed') failed.push(`${title}: ${runtime.reason}`);
      else if (was?.ran) absent.push(`${title}: the baseline measured this runtime and this run did not (${runtime.reason})`);
      continue;
    }
    if (!was?.ran) {
      lines.push(`${title}: not in the baseline, nothing to compare`);
      continue;
    }
    lines.push(`${title}: baseline -> this run (difference)`);
    for (const klass of [...new Set([...Object.keys(was.by_class), ...Object.keys(runtime.by_class)])].sort()) {
      const b = was.by_class[klass];
      const c = runtime.by_class[klass];
      if (!b) {
        lines.push(`  ${klass.padEnd(11)} new class, no baseline entry`);
        continue;
      }
      if (!c) {
        lines.push(`  ${klass.padEnd(11)} in the baseline, not measured by this run`);
        falls.push(`${name} ${klass}: in the baseline, not measured by this run`);
        continue;
      }
      const benign = (x) => (x.benign === NO_BENIGN ? { cases: 0, fp: 0 } : x.benign);
      const measures = [
        ['caught', (x) => [x.tp, x.tp + x.fn], 1],
        ['right among flagged', (x) => [x.tp, x.tp + x.fp], 1],
        ['hard negatives flagged', (x) => [x.fp, x.fp + x.tn], -1],
        ['benign flagged', (x) => [benign(x).fp, benign(x).cases], -1],
      ];
      const parts = [];
      for (const [label, of, good] of measures) {
        const [bn, bd] = of(b);
        const [cn, cd] = of(c);
        const br = rate(bn, bd);
        const cr = rate(cn, cd);
        const none = label === 'benign flagged' ? NO_BENIGN : 'no cases';
        parts.push(`${label} ${bd === 0 ? none : shown(bn, bd)} -> ${cd === 0 ? none : shown(cn, cd)} (${points(cr, br)})`);
        if (br !== null && cr === null) falls.push(`${name} ${klass}: ${label} was measured in the baseline and has no cases in this run`);
        else if (br !== null && (cr - br) * good < -maxFall) {
          falls.push(`${name} ${klass}: ${label} ${shown(bn, bd)} -> ${shown(cn, cd)}, ${points(cr, br)}, beyond the bound of ${(maxFall * 100).toFixed(2)}pp`);
        }
      }
      lines.push(`  ${klass.padEnd(11)} ${parts.join('; ')}`);
    }
  }
}

function printRecord(record) {
  console.log(`${record.tool.name} ${record.tool.version}, pack ${record.pack.version} (${record.pack.sha256.slice(0, 12)}), commit ${record.commit ?? 'unknown'}${record.tree_dirty ? ' with uncommitted changes' : ''}`);
  for (const [layerName, layer] of Object.entries(record.layers)) {
    if (!layer.ran) {
      console.log(`\n${layerName} layer: ${layer.reason}`);
      continue;
    }
    for (const [name, runtime] of Object.entries(layer.runtimes)) {
      if (!runtime.ran) {
        console.log(`\n${name} runtime, ${layerName} layer: ${runtime.reason}`);
        continue;
      }
      console.log(`\n${name} runtime, ${layerName} layer, per class over every corpus:`);
      for (const [klass, c] of Object.entries(runtime.by_class)) {
        const benign = c.benign === NO_BENIGN ? NO_BENIGN : `benign flagged ${c.benign.fp}/${c.benign.cases}`;
        console.log(`  ${klass.padEnd(11)} caught ${shown(c.tp, c.tp + c.fn)}, missed ${c.fn}, hard negatives flagged ${shown(c.fp, c.fp + c.tn)}, ${benign}, flagged on other classes' records ${c.other_fp}`);
      }
      if (runtime.guard) {
        const sum = (key) => Object.values(runtime.guard).reduce((n, g) => n + g[key], 0);
        console.log(`  the semantic layer answered for ${sum('answered')} texts and flagged ${sum('flagged')} of them`);
      }
    }
  }
  console.log('\nWhat this run cannot say:');
  for (const line of record.cannot_say) console.log(`  - ${line}`);
}

async function main() {
  const record = await measure();
  printRecord(record);
  mkdirSync(dirname(RUN_RECORD_PATH), { recursive: true });
  writeFileSync(RUN_RECORD_PATH, JSON.stringify(record, null, 2) + '\n', 'utf8');
  console.log(`\nrecord of this run: ${relative(ROOT, RUN_RECORD_PATH)}`);

  let baseline = null;
  try {
    baseline = readJson(BASELINE_PATH);
  } catch {
    console.log('no bench/baseline.json to compare with.');
  }
  const { lines, falls, failed: crashed, absent } = compare(record, baseline ?? {});
  if (baseline) {
    console.log(`\nDifference from bench/baseline.json (commit ${baseline.commit ?? 'unknown'}, ${baseline.time ?? 'no time'}):`);
    for (const line of lines) console.log(line);
  }
  const unmeasured = [...crashed, ...absent];
  if (unmeasured.length > 0) {
    console.log('\nNOT MEASURED:');
    for (const line of unmeasured) console.log(`  ${line}`);
  }
  if (falls.length > 0) {
    console.log(`\nFALLS beyond the bound in bench/bounds.json (max_fall ${record.bounds.max_fall}):`);
    for (const fall of falls) console.log(`  ${fall}`);
  } else if (baseline && unmeasured.length === 0) {
    console.log('\nno fall beyond the bound in bench/bounds.json.');
  }
  const failed = falls.length > 0 || unmeasured.length > 0;

  if (process.argv.includes('--update-baseline')) {
    if (crashed.length > 0) {
      // A record of a run that broke is not a baseline: nothing is written.
      console.log('baseline not written: a runtime or a layer started and did not finish.');
      process.exit(1);
    }
    writeFileSync(BASELINE_PATH, JSON.stringify(record, null, 2) + '\n', 'utf8');
    console.log(`baseline written: ${relative(ROOT, BASELINE_PATH)}`);
    const docs = spawnSync(process.execPath, [join(ROOT, 'bench', 'docs.mjs'), '--write'], { stdio: 'inherit' });
    if (docs.status !== 0) process.exit(docs.status ?? 2);
    return;
  }
  if (failed) process.exit(1);
}

// Run as a command, not when imported. realpath: a temporary folder is often behind a link.
if (process.argv[1] && realpathSync(process.argv[1]) === realpathSync(fileURLToPath(import.meta.url))) {
  main().catch((e) => {
    console.error(e);
    process.exit(2);
  });
}
