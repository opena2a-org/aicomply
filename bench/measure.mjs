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
// at the repository root, else python3. Where none starts, the record says the
// runtime was not run; it does not report zeros for it.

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
const SEMANTIC_NOT_RUN =
  'not run: the semantic layer needs the NanoMind daemon and its model on this machine, and the bench neither starts a daemon nor downloads a model';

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

async function measureTypeScript(corpora) {
  const { comply, PACK_VERSION, PACK_SHA256 } = await import(pathToFileURL(join(ROOT, 'dist', 'index.js')).href);
  const byCorpus = {};
  for (const [file, { records }] of Object.entries(corpora)) {
    const texts = new Map();
    for (const rec of records) {
      // useGuard: false makes no request to a daemon: this is the rules layer alone.
      const result = await comply({ content: rec.text, useGuard: false });
      texts.set(rec.text, new Set(result.violations.map((v) => v.type)));
    }
    byCorpus[file] = countCorpus(records, (text) => texts.get(text));
  }
  return { ran: true, version: readJson(join(ROOT, 'package.json')).version, pack: { version: PACK_VERSION, sha256: PACK_SHA256 }, by_corpus: byCorpus };
}

function measurePython() {
  const venv = join(ROOT, '.venv', process.platform === 'win32' ? 'Scripts' : 'bin', process.platform === 'win32' ? 'python.exe' : 'python');
  const candidates = process.env.AICOMPLY_BENCH_PYTHON ? [process.env.AICOMPLY_BENCH_PYTHON] : [...(existsSync(venv) ? [venv] : []), 'python3'];
  let reason = '';
  for (const python of candidates) {
    const run = spawnSync(python, [join(ROOT, 'python', 'bench', 'measure.py'), '--record'], { encoding: 'utf8', maxBuffer: 64 * 1024 * 1024 });
    if (run.status === 0) return { ran: true, ...JSON.parse(run.stdout) };
    reason = run.error ? String(run.error.message) : (run.stderr.trim().split('\n').pop() ?? `exit ${run.status}`);
  }
  return { ran: false, reason: `not run: no Python interpreter ran python/bench/measure.py here (${reason})` };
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
  const runtimes = { typescript: await measureTypeScript(corpora), python: measurePython() };

  const packClasses = readJson(join(ROOT, 'pack', 'patterns.json')).patterns?.map((p) => p.class) ?? [];
  const seen = Object.values(runtimes).flatMap((r) => Object.values(r.by_corpus ?? {}).flatMap((cells) => Object.keys(cells)));
  const classes = [...new Set([...packClasses, ...seen].filter((c) => typeof c === 'string'))].sort();
  for (const runtime of Object.values(runtimes)) {
    if (runtime.ran) runtime.by_class = byClass(runtime.by_corpus, classes, bounds.min_cases);
  }

  const thin = Object.entries(runtimes.typescript.by_class)
    .filter(([, c]) => c.notes.length > 0)
    .map(([klass, c]) => `${klass}: ${c.notes.join(', ')}`);
  return {
    schema: 1,
    time: new Date().toISOString(),
    tool: { name: readJson(join(ROOT, 'package.json')).name, version: readJson(join(ROOT, 'package.json')).version },
    pack: runtimes.typescript.pack,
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
    layers: {
      rules: { ran: true, runtimes },
      'rules+semantic': { ran: false, reason: SEMANTIC_NOT_RUN },
    },
    cannot_say: [
      'Every corpus is synthetic text written by bench/generate.mjs. None is recorded text from a real use, so these counts say nothing about the rate on real input.',
      `rules+semantic: ${SEMANTIC_NOT_RUN}. No count here describes the semantic layer.`,
      ...Object.entries(runtimes).filter(([, r]) => !r.ran).map(([name, r]) => `${name} runtime: ${r.reason}.`),
      `A class with fewer than ${bounds.min_cases} cases of a kind is too thin to measure: ${thin.length > 0 ? thin.join('; ') : 'none'}.`,
      'other_fp counts a class flagged on a record labelled for another class. A record is labelled for one class only, so these are counted apart and are not part of fp.',
      'A count is of records, not of findings: a record with two findings of one class counts once.',
    ],
  };
}

const rate = (n, of) => (of === 0 ? null : n / of);
const shown = (n, of) => (of === 0 ? 'no cases' : `${n}/${of}`);
const points = (now, was) => (now === null || was === null ? 'n/a' : `${now - was >= 0 ? '+' : ''}${((now - was) * 100).toFixed(2)}pp`);

/** The difference per class, as lines, and the falls beyond the bound. */
export function compare(record, baseline) {
  const lines = [];
  const falls = [];
  const maxFall = record.bounds.max_fall;
  for (const [name, runtime] of Object.entries(record.layers.rules.runtimes)) {
    const was = baseline.layers?.rules?.runtimes?.[name];
    if (!runtime.ran) {
      lines.push(`${name}: ${runtime.reason}`);
      if (was?.ran) lines.push(`${name}: the baseline measured this runtime; this run says nothing about it`);
      continue;
    }
    if (!was?.ran) {
      lines.push(`${name}: not in the baseline, nothing to compare`);
      continue;
    }
    lines.push(`${name} runtime, rules layer: baseline -> this run (difference)`);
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
  return { lines, falls };
}

function printRecord(record) {
  console.log(`${record.tool.name} ${record.tool.version}, pack ${record.pack.version} (${record.pack.sha256.slice(0, 12)}), commit ${record.commit ?? 'unknown'}${record.tree_dirty ? ' with uncommitted changes' : ''}`);
  for (const [name, runtime] of Object.entries(record.layers.rules.runtimes)) {
    if (!runtime.ran) continue;
    console.log(`\n${name} runtime, rules layer, per class over every corpus:`);
    for (const [klass, c] of Object.entries(runtime.by_class)) {
      const benign = c.benign === NO_BENIGN ? NO_BENIGN : `benign flagged ${c.benign.fp}/${c.benign.cases}`;
      console.log(`  ${klass.padEnd(11)} caught ${shown(c.tp, c.tp + c.fn)}, missed ${c.fn}, hard negatives flagged ${shown(c.fp, c.fp + c.tn)}, ${benign}, flagged on other classes' records ${c.other_fp}`);
    }
  }
  console.log(`\nrules+semantic layer: ${record.layers['rules+semantic'].reason}`);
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
  let failed = false;
  if (baseline) {
    const { lines, falls } = compare(record, baseline);
    console.log(`\nDifference from bench/baseline.json (commit ${baseline.commit ?? 'unknown'}, ${baseline.time ?? 'no time'}):`);
    for (const line of lines) console.log(line);
    if (falls.length > 0) {
      failed = true;
      console.log(`\nFALLS beyond the bound in bench/bounds.json (max_fall ${record.bounds.max_fall}):`);
      for (const fall of falls) console.log(`  ${fall}`);
    } else {
      console.log('\nno fall beyond the bound in bench/bounds.json.');
    }
  }

  if (process.argv.includes('--update-baseline')) {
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
