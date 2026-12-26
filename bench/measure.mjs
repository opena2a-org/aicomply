#!/usr/bin/env node
// The bench: one command that runs every corpus under bench/corpus through
// each layer and each runtime that can run here, and writes one record.
//
//   npm run bench                       measure, compare with bench/baseline.json,
//                                       write the run's record to bench/run/record.json
//   npm run bench -- --update-baseline  the same, and write the record to
//                                       bench/baseline.json as the new baseline
//
// What is measured
//   Every *.jsonl file under bench/corpus, at any depth, is a corpus; a file or
//   a class added later is measured with no change here. A record is
//     { label: "positive" | "negative", class, text, variant }   a case of one class
//     { label: "benign", text, variant }                         ordinary text
//   and may carry `source: "recorded"` when its text was recorded from real use;
//   without it the text is synthetic.
//
//   For a class C the record counts, per corpus and in total:
//     positives          cases of C that hold a value of C: caught, missed
//     negatives          hard negatives of C (built to sit just outside its
//                        rules): wrongly flagged as C
//     benign             benign records: wrongly flagged as C
//     otherClassRecords  cases of another class: wrongly flagged as C
//   A group with no cases is the text "no ... cases", never a count of zero.
//
// Layers and runtimes
//   rules               TypeScript (dist/) and Python (python/src), the Guard
//                       not attempted
//   rules+semantic      TypeScript, only when AICOMPLY_BENCH_GUARD_URL names a
//                       nanomind-daemon that is already running. This command
//                       starts no daemon and downloads no model; without the
//                       variable the layer is listed as not run.
//
// The gate
//   The run is compared with bench/baseline.json class by class and the
//   difference is printed. A fall beyond a bound of bench/bounds.json, the one
//   file that holds the bounds, exits 1. Exit 2 is a run that could not measure.

import { existsSync, mkdirSync, readFileSync, readdirSync, writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { createHash } from 'node:crypto';
import { spawnSync } from 'node:child_process';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const BOUNDS_PATH = resolve(ROOT, 'bench/bounds.json');

function option(name, fallback) {
  const at = process.argv.indexOf(name);
  if (at === -1) return fallback;
  const value = process.argv[at + 1];
  if (value === undefined || value.startsWith('--')) throw new Error(`${name} needs a value`);
  return resolve(value);
}

const NO_CASES = {
  positives: 'no positive cases',
  negatives: 'no hard negatives',
  benign: 'no benign cases',
  otherClassRecords: 'no cases of another class',
};

const sha256 = (bytes) => createHash('sha256').update(bytes).digest('hex');

// --- corpora ---------------------------------------------------------------

function corpusFiles(dir, prefix = '') {
  const out = [];
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const rel = prefix === '' ? entry.name : `${prefix}/${entry.name}`;
    if (entry.isDirectory()) out.push(...corpusFiles(resolve(dir, entry.name), rel));
    else if (entry.name.endsWith('.jsonl')) out.push(rel);
  }
  return out.sort();
}

function loadCorpora(dir) {
  const corpora = [];
  for (const name of corpusFiles(dir)) {
    const bytes = readFileSync(resolve(dir, name));
    const records = bytes
      .toString('utf8')
      .split('\n')
      .filter((line) => line.length > 0)
      .map((line, i) => {
        const rec = JSON.parse(line);
        const where = `${name}:${i + 1}`;
        if (typeof rec.text !== 'string') throw new Error(`${where}: text is not a string`);
        if (rec.label === 'benign') {
          if (rec.class !== undefined) throw new Error(`${where}: a benign record names no class`);
        } else if (rec.label === 'positive' || rec.label === 'negative') {
          if (typeof rec.class !== 'string' || rec.class === '') throw new Error(`${where}: no class`);
        } else {
          throw new Error(`${where}: label is ${JSON.stringify(rec.label)}, not positive, negative or benign`);
        }
        return rec;
      });
    corpora.push({ name, sha256: sha256(bytes), records });
  }
  if (corpora.length === 0) throw new Error(`no corpus (*.jsonl) under ${dir}`);
  return corpora;
}

// --- counting --------------------------------------------------------------

const emptyCell = () => ({
  positives: { cases: 0, caught: 0, missed: 0 },
  negatives: { cases: 0, wronglyFlagged: 0 },
  benign: { cases: 0, wronglyFlagged: 0 },
  otherClassRecords: { cases: 0, wronglyFlagged: 0 },
});

function addRecord(cell, klass, rec, flagged) {
  if (rec.label === 'benign') {
    cell.benign.cases += 1;
    if (flagged) cell.benign.wronglyFlagged += 1;
  } else if (rec.class !== klass) {
    cell.otherClassRecords.cases += 1;
    if (flagged) cell.otherClassRecords.wronglyFlagged += 1;
  } else if (rec.label === 'positive') {
    cell.positives.cases += 1;
    if (flagged) cell.positives.caught += 1;
    else cell.positives.missed += 1;
  } else {
    cell.negatives.cases += 1;
    if (flagged) cell.negatives.wronglyFlagged += 1;
  }
}

// A group that holds no case is written as text: a count of zero wrongly
// flagged out of zero cases would read as a clean result.
function written(cell) {
  const out = {};
  for (const group of Object.keys(NO_CASES)) out[group] = cell[group].cases === 0 ? NO_CASES[group] : cell[group];
  return out;
}

// detections[corpus][i] is the list of classes flagged on record i.
function count(corpora, detections, packClasses) {
  const classes = new Set(packClasses);
  for (const corpus of corpora) {
    corpus.records.forEach((rec, i) => {
      if (rec.class !== undefined) classes.add(rec.class);
      for (const flagged of detections[corpus.name][i]) classes.add(flagged);
    });
  }

  const perClass = {};
  for (const klass of [...classes].sort()) {
    const total = emptyCell();
    const byCorpus = {};
    for (const corpus of corpora) {
      const cell = emptyCell();
      corpus.records.forEach((rec, i) => {
        const flagged = detections[corpus.name][i].includes(klass);
        addRecord(cell, klass, rec, flagged);
        addRecord(total, klass, rec, flagged);
      });
      byCorpus[corpus.name] = written(cell);
    }
    perClass[klass] = { ...written(total), byCorpus };
  }

  // Top line. Positives and hard negatives are summed over the classes; a
  // benign record counts once however many classes were flagged on it.
  const totals = {
    positives: { cases: 0, caught: 0, missed: 0 },
    negatives: { cases: 0, wronglyFlagged: 0 },
    benign: { cases: 0, wronglyFlagged: 0 },
    otherClassFlags: 0,
  };
  for (const corpus of corpora) {
    corpus.records.forEach((rec, i) => {
      const flags = detections[corpus.name][i];
      if (rec.label === 'benign') {
        totals.benign.cases += 1;
        if (flags.length > 0) totals.benign.wronglyFlagged += 1;
        return;
      }
      const own = flags.includes(rec.class);
      totals.otherClassFlags += flags.length - (own ? 1 : 0);
      if (rec.label === 'positive') {
        totals.positives.cases += 1;
        if (own) totals.positives.caught += 1;
        else totals.positives.missed += 1;
      } else {
        totals.negatives.cases += 1;
        if (own) totals.negatives.wronglyFlagged += 1;
      }
    });
  }
  if (totals.benign.cases === 0) totals.benign = NO_CASES.benign;
  return { totals, classes: perClass };
}

// --- runtimes --------------------------------------------------------------

const classesOf = (result) => [...new Set(result.violations.map((v) => v.type))].sort();

async function detectTypescript(lib, corpora, complyOptions) {
  const detections = {};
  let guarded = 0;
  let asked = 0;
  for (const corpus of corpora) {
    detections[corpus.name] = [];
    for (const rec of corpus.records) {
      const result = await lib.comply({ content: rec.text, ...complyOptions });
      detections[corpus.name].push(classesOf(result));
      asked += 1;
      if (result.layers.includes('guard')) guarded += 1;
    }
  }
  return { detections, guarded, asked };
}

function pythonCommand() {
  if (process.env.AICOMPLY_BENCH_PYTHON) return process.env.AICOMPLY_BENCH_PYTHON;
  const venv = resolve(ROOT, '.venv/bin/python');
  return existsSync(venv) ? venv : 'python3';
}

function detectPython(corpusDir) {
  const script = resolve(ROOT, 'python/bench/measure.py');
  if (!existsSync(script)) return { reason: 'python/bench/measure.py is not in this tree' };
  const command = pythonCommand();
  const run = spawnSync(command, [script, '--detect', corpusDir], {
    encoding: 'utf8',
    maxBuffer: 1 << 28,
  });
  if (run.error) return { reason: `the Python interpreter did not start (${run.error.code ?? run.error.message})` };
  if (run.status !== 0) {
    const last = run.stderr.trim().split('\n').pop() ?? '';
    return { reason: `the Python runtime exited ${run.status}: ${last}` };
  }
  return JSON.parse(run.stdout);
}

// --- comparison ------------------------------------------------------------

const cases = (group) => (typeof group === 'string' ? 0 : group.cases);
const rate = (n, d) => (d === 0 ? null : n / d);

// The four rates the bounds apply to. A rate over no cases is null, and a
// null rate is never compared: it is printed as not measured.
function rates(entry) {
  const caught = cases(entry.positives) === 0 ? 0 : entry.positives.caught;
  const wrong = cases(entry.negatives) === 0 ? 0 : entry.negatives.wronglyFlagged;
  return {
    recall: rate(caught, cases(entry.positives)),
    precision: cases(entry.positives) === 0 ? null : rate(caught, caught + wrong) ?? 1,
    benignFlagRate: rate(cases(entry.benign) === 0 ? 0 : entry.benign.wronglyFlagged, cases(entry.benign)),
    otherClassFlagRate: rate(
      cases(entry.otherClassRecords) === 0 ? 0 : entry.otherClassRecords.wronglyFlagged,
      cases(entry.otherClassRecords),
    ),
  };
}

const CHECKS = [
  { key: 'recall', bound: 'recallFall', worse: -1, label: 'recall' },
  { key: 'precision', bound: 'precisionFall', worse: -1, label: 'precision' },
  { key: 'benignFlagRate', bound: 'benignFlagRateRise', worse: 1, label: 'benign flag rate' },
  { key: 'otherClassFlagRate', bound: 'otherClassFlagRateRise', worse: 1, label: 'other-class flag rate' },
];

const shown = (value) => (value === null ? 'not measured' : value.toFixed(4));
const signed = (value) => `${value >= 0 ? '+' : ''}${value.toFixed(4)}`;

function compare(name, now, before, bounds, lines, failures) {
  lines.push(`\n${name}: difference from the baseline, per class`);
  const classes = [...new Set([...Object.keys(before.classes), ...Object.keys(now.classes)])].sort();
  for (const klass of classes) {
    const b = before.classes[klass];
    const n = now.classes[klass];
    if (b === undefined) {
      lines.push(`  ${klass.padEnd(12)} new class, no baseline entry`);
      continue;
    }
    if (n === undefined) {
      lines.push(`  ${klass.padEnd(12)} in the baseline, not in this run`);
      failures.push(`${name} ${klass}: in the baseline, not measured by this run`);
      continue;
    }
    const rb = rates(b);
    const rn = rates(n);
    for (const check of CHECKS) {
      const was = rb[check.key];
      const is = rn[check.key];
      if (was === null && is === null) continue;
      if (was === null || is === null) {
        lines.push(`  ${klass.padEnd(12)} ${check.label.padEnd(21)} ${shown(was)} -> ${shown(is)}`);
        if (is === null) failures.push(`${name} ${klass}: ${check.label} was measured in the baseline and is not now`);
        continue;
      }
      const delta = is - was;
      const beyond = delta * check.worse > bounds[check.bound] + 1e-12;
      lines.push(
        `  ${klass.padEnd(12)} ${check.label.padEnd(21)} ${shown(was)} -> ${shown(is)}  (${signed(delta)})${beyond ? '  BEYOND THE BOUND' : ''}`,
      );
      if (beyond) {
        failures.push(
          `${name} ${klass}: ${check.label} moved ${signed(delta)} (${shown(was)} -> ${shown(is)}), bound ${bounds[check.bound]} (${check.bound} in bench/bounds.json)`,
        );
      }
    }
  }
}

// --- main ------------------------------------------------------------------

function commit() {
  const git = (args) => spawnSync('git', args, { cwd: ROOT, encoding: 'utf8' });
  const head = git(['rev-parse', 'HEAD']);
  if (head.error || head.status !== 0) return { sha: null, worktree: 'not a git checkout' };
  const status = git(['status', '--porcelain']);
  return { sha: head.stdout.trim(), worktree: status.stdout.trim() === '' ? 'clean' : 'has uncommitted changes' };
}

function topLine(name, m) {
  const t = m.totals;
  const benign = typeof t.benign === 'string' ? t.benign : `${t.benign.wronglyFlagged} of ${t.benign.cases} benign records flagged`;
  return (
    `${name}: ${t.positives.caught} of ${t.positives.cases} positives caught, ${t.positives.missed} missed; ` +
    `${t.negatives.wronglyFlagged} of ${t.negatives.cases} hard negatives flagged; ${benign}; ` +
    `${t.otherClassFlags} flags of a class other than the record's own`
  );
}

async function main() {
  const corpusDir = option('--corpus', resolve(ROOT, 'bench/corpus'));
  const baselinePath = option('--baseline', resolve(ROOT, 'bench/baseline.json'));
  const outPath = option('--out', resolve(ROOT, 'bench/run/record.json'));
  const updateBaseline = process.argv.includes('--update-baseline');

  const bounds = JSON.parse(readFileSync(BOUNDS_PATH, 'utf8'));
  const pkg = JSON.parse(readFileSync(resolve(ROOT, 'package.json'), 'utf8'));
  const packBytes = readFileSync(resolve(ROOT, 'pack/patterns.json'));
  const packClasses = [...new Set(JSON.parse(packBytes.toString('utf8')).patterns.map((p) => p.class))];
  const lib = await import(pathToFileURL(resolve(ROOT, 'dist/index.js')).href);
  const corpora = loadCorpora(corpusDir);

  const notRun = [];
  const layers = { rules: { runtimes: {} }, 'rules+semantic': { runtimes: {} } };

  const ts = await detectTypescript(lib, corpora, { useGuard: false });
  layers.rules.runtimes.typescript = count(corpora, ts.detections, packClasses);

  const py = detectPython(corpusDir);
  if (py.reason !== undefined) {
    notRun.push({ layer: 'rules', runtime: 'python', reason: py.reason });
  } else if (py.pack.sha256 !== lib.PACK_SHA256) {
    notRun.push({ layer: 'rules', runtime: 'python', reason: 'the Python package carries another pattern pack than pack/patterns.json' });
  } else {
    layers.rules.runtimes.python = count(corpora, py.detections, packClasses);
  }

  const guardUrl = process.env.AICOMPLY_BENCH_GUARD_URL;
  if (!guardUrl) {
    notRun.push({
      layer: 'rules+semantic',
      runtime: 'typescript',
      reason:
        'AICOMPLY_BENCH_GUARD_URL names no running nanomind-daemon; the bench starts no daemon and downloads no model',
    });
  } else {
    const guard = await detectTypescript(lib, corpora, { guardOptions: { baseUrl: guardUrl } });
    if (guard.guarded !== guard.asked) {
      notRun.push({
        layer: 'rules+semantic',
        runtime: 'typescript',
        reason: `the Guard answered ${guard.guarded} of ${guard.asked} records, so its counts would mix two layers`,
      });
    } else {
      layers['rules+semantic'].runtimes.typescript = count(corpora, guard.detections, packClasses);
    }
  }
  notRun.push({
    layer: 'rules+semantic',
    runtime: 'python',
    reason: 'the bench has no Guard run for the Python runtime',
  });

  // What these counts cannot say, written beside them.
  const reference = layers.rules.runtimes.typescript.classes;
  const thinClasses = Object.keys(reference)
    .filter((klass) => cases(reference[klass].positives) < bounds.thinClassBelow)
    .map((klass) => ({
      class: klass,
      positives: cases(reference[klass].positives),
      negatives: cases(reference[klass].negatives),
    }));
  const sources = { synthetic: 0, recorded: 0 };
  const corpusIndex = {};
  for (const corpus of corpora) {
    const recorded = corpus.records.filter((rec) => rec.source === 'recorded').length;
    sources.recorded += recorded;
    sources.synthetic += corpus.records.length - recorded;
    corpusIndex[corpus.name] = {
      sha256: corpus.sha256,
      records: corpus.records.length,
      synthetic: corpus.records.length - recorded,
      recorded,
    };
  }

  const record = {
    schema: 1,
    generatedAt: new Date().toISOString(),
    tool: { name: pkg.name, version: pkg.version },
    pack: { version: lib.PACK_VERSION, sha256: sha256(packBytes) },
    commit: commit(),
    bounds,
    corpora: corpusIndex,
    layers,
    limits: {
      thinClassBelow: bounds.thinClassBelow,
      thinClasses,
      thinClassesNote:
        'a class with fewer positive cases than thinClassBelow is too thin to measure: its recall and precision are not gated and no figure for it is to be stated',
      sources,
      sourcesNote:
        sources.recorded === 0
          ? 'every record is synthetic text written by bench/generate.mjs; none is recorded from real use, so these counts are not field rates'
          : 'synthetic records are written by bench/generate.mjs; recorded ones carry source "recorded"',
      notRun,
    },
  };

  for (const [layer, entry] of Object.entries(layers)) {
    for (const [runtime, m] of Object.entries(entry.runtimes)) console.log(topLine(`${layer} / ${runtime}`, m));
  }
  for (const skipped of notRun) console.log(`not run: ${skipped.layer} / ${skipped.runtime}: ${skipped.reason}`);
  for (const thin of thinClasses) {
    console.log(`too thin to measure: ${thin.class} (${thin.positives} positive cases, fewer than ${bounds.thinClassBelow})`);
  }
  console.log(record.limits.sourcesNote);

  const text = JSON.stringify(record, null, 2) + '\n';
  mkdirSync(dirname(outPath), { recursive: true });
  writeFileSync(outPath, text, 'utf8');
  console.log(`\nrecord written to ${outPath}`);

  if (updateBaseline) {
    writeFileSync(baselinePath, text, 'utf8');
    console.log(`baseline updated: ${baselinePath}`);
    return 0;
  }

  let baseline;
  try {
    baseline = JSON.parse(readFileSync(baselinePath, 'utf8'));
  } catch {
    console.log('\nno baseline record found: run with --update-baseline to write one.');
    return 0;
  }
  if (baseline.schema !== 1) throw new Error(`${baselinePath} is not a bench record (schema 1)`);

  const lines = [];
  const failures = [];
  for (const [layer, entry] of Object.entries(baseline.layers)) {
    for (const [runtime, before] of Object.entries(entry.runtimes)) {
      const now = layers[layer]?.runtimes[runtime];
      if (now === undefined) {
        lines.push(`\n${layer} / ${runtime}: in the baseline, not run now, so not compared`);
        continue;
      }
      compare(`${layer} / ${runtime}`, now, before, bounds, lines, failures);
    }
  }
  console.log(lines.join('\n'));

  if (failures.length > 0) {
    console.log('\nFALLS BEYOND THE BOUND:');
    for (const failure of failures) console.log(`  ${failure}`);
    return 1;
  }
  console.log('\nno fall beyond the bounds of bench/bounds.json.');
  return 0;
}

main().then(
  (code) => {
    process.exitCode = code;
  },
  (error) => {
    console.error(error);
    process.exitCode = 2;
  },
);
