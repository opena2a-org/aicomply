#!/usr/bin/env node
// The numbers of the bench in the public text, held equal to the record.
//
// bench/baseline.json is the record of a run. Every number the bench produces
// that the README, STATUS.md, SECURITY.md or the docs state is written by this
// file, between a pair of markers:
//
//   <!-- bench:summary:start --> ... <!-- bench:summary:end -->
//   <!-- bench:table:start -->   ... <!-- bench:table:end -->
//
//   node bench/docs.mjs --write   write each block from the record
//   node bench/docs.mjs --check   exit 1 when a block is not what the record
//                                 gives, when a file is to hold a block and
//                                 does not, when a bench number stands
//                                 outside a block, or when the record was
//                                 measured with another pack than
//                                 pack/patterns.json
//
// The blocks name the pack of the run and no version of the tool. The record
// holds the version package.json had at the commit of the run. Between two
// releases that is the number of the last release, on code and a pack that
// release may not have: named beside the pack, it reads as a published
// package that does not exist. And a release changes the number alone, so a
// block that named it would name the version before in every package after.
// What a block can say of the package it ships in is the pack: the check
// holds that the pack version of the record is that of pack/patterns.json.
//
// `--root DIR` reads and writes under DIR in place of the repository.

import { existsSync, readFileSync, readdirSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const args = process.argv.slice(2);
const rootAt = args.indexOf('--root');
const ROOT = rootAt >= 0 ? resolve(args[rootAt + 1]) : resolve(dirname(fileURLToPath(import.meta.url)), '..');
const NO_BENIGN = 'no benign cases';
const PACK = 'pack/patterns.json';

// The blocks each file is to hold.
const BLOCKS = {
  'README.md': ['summary'],
  'STATUS.md': ['summary'],
  'SECURITY.md': ['table'],
  'docs/accuracy.md': ['table'],
};

// A number of the bench standing outside a block: a count of cases, or a
// value of a measure. Each is either written by this file or not stated.
const STRAY = [
  /\b\d[\d,]*\s+(?:synthetic\s+)?(?:samples|positives|negatives|hard[- ]negatives|benign texts|records total)\b/i,
  /\b(?:precision|recall|F1)\b[^.|\n]{0,40}\b(?:0\.\d+|1\.0+|\d+(?:\.\d+)?\s?%)/i,
  /^\|[^\n]*\|\s*(?:0\.\d{2,}|1\.0{2,})\s*\|/,
  /\b\d+(?:\.\d+)?\s?pp\b/,
];

const marker = (name, end) => `<!-- bench:${name}:${end} -->`;

function totals(runtime) {
  const sum = { tp: 0, fn: 0, fp: 0, tn: 0, benign_cases: 0, benign_fp: 0 };
  for (const c of Object.values(runtime.by_class)) {
    sum.tp += c.tp;
    sum.fn += c.fn;
    sum.fp += c.fp;
    sum.tn += c.tn;
    if (c.benign !== NO_BENIGN) {
      sum.benign_cases += c.benign.cases;
      sum.benign_fp += c.benign.fp;
    }
  }
  return sum;
}

const NAMES = { typescript: 'TypeScript', python: 'Python' };
const LAYERS = { rules: 'the rules layer', 'rules+semantic': 'the rules layer with the semantic layer' };
const layerPhrase = (name) => LAYERS[name] ?? `the ${name} layer`;

/** The layers that ran, in the order of the record. */
const layersRun = (record) => Object.entries(record.layers).filter(([, layer]) => layer.ran);

/** The runtimes of a layer that ran, grouped where their counts are equal. */
function groups(layer) {
  const out = [];
  for (const [name, runtime] of Object.entries(layer.runtimes)) {
    if (!runtime.ran) continue;
    const key = JSON.stringify([runtime.by_class, runtime.guard]);
    const same = out.find((g) => g.key === key);
    if (same) same.names.push(NAMES[name] ?? name);
    else out.push({ key, names: [NAMES[name] ?? name], runtime });
  }
  return out;
}

const runtimesPhrase = (names) => (names.length === 1 ? `the ${names[0]} runtime` : `the ${names.join(' and the ')} runtime alike`);

/** What the semantic layer itself said, where the runtime asked it: of all texts, and of the benign ones. */
function guardSentence(record, runtime) {
  if (!runtime.guard) return '';
  const files = Object.entries(runtime.guard);
  const sum = (key, list = files) => list.reduce((n, [, g]) => n + g[key], 0);
  const benign = files.filter(([file]) => record.corpora[file]?.benign > 0 && record.corpora[file].benign === record.corpora[file].records);
  return ` The semantic layer answered for ${sum('answered')} texts and flagged ${sum('flagged')} of them, ${sum('flagged', benign)} of them among the ${sum('answered', benign)} benign texts.`;
}

function summary(record) {
  const lines = layersRun(record).flatMap(([layerName, layer]) =>
    groups(layer).map(({ names, runtime }) => {
      const t = totals(runtime);
      return `On the synthetic corpus, ${layerPhrase(layerName)} caught ${t.tp} of ${t.tp + t.fn} positive cases and flagged ${t.fp} of ${t.fp + t.tn} hard negatives and ${t.benign_fp} of ${t.benign_cases} benign texts, in ${runtimesPhrase(names)}.${guardSentence(record, runtime)}`;
    }),
  );
  const rules = record.layers.rules.runtimes;
  const first = Object.values(rules).find((r) => r.ran);
  const unmeasured = Object.entries(first.by_class)
    .filter(([, c]) => c.tp + c.fn === 0)
    .map(([klass]) => `\`${klass}\``);
  const notRun = Object.entries(rules).filter(([, r]) => !r.ran).map(([name]) => NAMES[name] ?? name);
  const semantic = record.layers['rules+semantic'];
  const semanticNotRun = semantic?.ran ? Object.entries(semantic.runtimes).filter(([name, r]) => !r.ran && rules[name]?.ran).map(([name]) => NAMES[name] ?? name) : [];
  return [
    ...lines,
    `Measured with pack ${record.pack.version}, the pack this version ships; the record of the run is [\`bench/baseline.json\`](https://github.com/opena2a-org/aicomply/blob/main/bench/baseline.json).`,
    unmeasured.length > 0 ? `No cases, so no count: ${unmeasured.join(', ')}.` : '',
    notRun.length > 0 ? `Not run: the ${notRun.join(' and the ')} runtime.` : '',
    semanticNotRun.length > 0 ? `Not run with the semantic layer: the ${semanticNotRun.join(' and the ')} runtime.` : '',
    semantic?.ran
      ? 'Every case is synthetic text: none of this is a rate on real input.'
      : 'The semantic layer was not run, and every case is synthetic text: none of this is a rate on real input.',
  ]
    .filter((line) => line.length > 0)
    .join('\n');
}

function table(record) {
  const out = [];
  for (const [layerName, layer] of layersRun(record)) {
    for (const { names, runtime } of groups(layer)) {
      const phrase = layerPhrase(layerName).replace(/^the /, '');
      out.push(`${phrase[0].toUpperCase()}${phrase.slice(1)}, ${runtimesPhrase(names)}:`, '');
      out.push('| Class | Caught | Missed | Hard negatives flagged | Benign texts flagged | Flagged on another class\'s cases |');
      out.push('|---|---|---|---|---|---|');
      for (const [klass, c] of Object.entries(runtime.by_class)) {
        const positives = c.tp + c.fn;
        const negatives = c.fp + c.tn;
        out.push(
          `| ${klass} | ${positives === 0 ? 'no positive cases' : `${c.tp} of ${positives}`} | ${positives === 0 ? 'no positive cases' : c.fn} | ` +
            `${negatives === 0 ? 'no hard-negative cases' : `${c.fp} of ${negatives}`} | ${c.benign === NO_BENIGN ? NO_BENIGN : `${c.benign.fp} of ${c.benign.cases}`} | ${c.other_fp} |`,
        );
      }
      out.push('');
      if (runtime.guard) out.push(guardSentence(record, runtime).trim(), '');
    }
  }
  const corpora = Object.values(record.corpora);
  const count = (key) => corpora.reduce((n, c) => n + c[key], 0);
  out.push(
    `The corpus is ${corpora.length} files under \`bench/corpus\`: ${count('positive')} positive cases, ${count('negative')} hard negatives and ${count('benign')} benign texts. ` +
      `The record names each file with its SHA-256, the pack (${record.pack.version}) and the commit of the run.`,
    '',
    `The command fails when a class falls by more than ${Number((record.bounds.max_fall * 100).toFixed(4))} percentage points against the record; a class with fewer than ${record.bounds.min_cases} cases of a kind is listed as too thin to measure. Both bounds are in \`bench/bounds.json\`.`,
    '',
    'What these counts cannot say:',
    '',
    ...record.cannot_say.map((line) => `- ${line}`),
  );
  return out.join('\n');
}

const RENDER = { summary, table };

function blockPattern(name) {
  return new RegExp(`(${marker(name, 'start')}\\n)[\\s\\S]*?(\\n${marker(name, 'end')})`);
}

function outsideBlocks(text) {
  let out = text;
  for (const name of Object.keys(RENDER)) out = out.replace(new RegExp(blockPattern(name).source, 'g'), (m) => m.replace(/[^\n]/g, ''));
  return out;
}

function scanned() {
  const docs = existsSync(join(ROOT, 'docs')) ? readdirSync(join(ROOT, 'docs')).filter((f) => f.endsWith('.md')).sort().map((f) => `docs/${f}`) : [];
  return ['README.md', 'STATUS.md', 'SECURITY.md', 'python/README.md', ...docs].filter((f) => existsSync(join(ROOT, f)));
}

/** Why the pack of the record is not the pack under ROOT, or null where it is. */
function otherPack(record) {
  let version;
  try {
    version = JSON.parse(readFileSync(join(ROOT, PACK), 'utf8')).packVersion;
  } catch {
    return `${PACK}: not read, so the pack the public text names cannot be held to the pack shipped`;
  }
  if (typeof version === 'string' && record.pack?.version === version) return null;
  return (
    `bench/baseline.json: measured with pack ${record.pack?.version}, and ${PACK} is pack ${version}. ` +
    'The public text says the pack measured is the pack shipped. Run: npm run accuracy:update-baseline'
  );
}

function main() {
  const record = JSON.parse(readFileSync(join(ROOT, 'bench', 'baseline.json'), 'utf8'));
  const write = args.includes('--write');
  const problems = [];

  const other = otherPack(record);
  if (other) {
    // Nothing is written from a record of another pack: the text would say of this pack what was measured of that one.
    console.error(other);
    process.exit(1);
  }

  for (const [file, names] of Object.entries(BLOCKS)) {
    const path = join(ROOT, file);
    let text = readFileSync(path, 'utf8');
    for (const name of names) {
      const pattern = blockPattern(name);
      const found = pattern.exec(text);
      if (!found) {
        problems.push(`${file}: no ${marker(name, 'start')} ... ${marker(name, 'end')} block`);
        continue;
      }
      const wanted = `${found[1]}${RENDER[name](record)}${found[2]}`;
      if (found[0] === wanted) continue;
      if (write) text = text.replace(pattern, () => wanted);
      else problems.push(`${file}: the bench:${name} block is not what bench/baseline.json gives`);
    }
    if (write) writeFileSync(path, text, 'utf8');
  }

  for (const file of scanned()) {
    outsideBlocks(readFileSync(join(ROOT, file), 'utf8'))
      .split('\n')
      .forEach((line, i) => {
        if (STRAY.some((pattern) => pattern.test(line))) {
          problems.push(`${file}:${i + 1}: a bench number outside a generated block: ${line.trim().slice(0, 120)}`);
        }
      });
  }

  if (problems.length > 0) {
    for (const problem of problems) console.error(problem);
    console.error('The record is bench/baseline.json. Run: node bench/docs.mjs --write, or remove the number.');
    process.exit(1);
  }
  console.log(write ? 'bench numbers written into the public text from bench/baseline.json.' : 'every bench number in the public text is equal to bench/baseline.json.');
}

main();
