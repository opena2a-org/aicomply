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
//                                 does not, or when a bench number stands
//                                 outside a block
//
// `--root DIR` reads and writes under DIR in place of the repository.

import { existsSync, readFileSync, readdirSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const args = process.argv.slice(2);
const rootAt = args.indexOf('--root');
const ROOT = rootAt >= 0 ? resolve(args[rootAt + 1]) : resolve(dirname(fileURLToPath(import.meta.url)), '..');
const NO_BENIGN = 'no benign cases';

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

/** The runtimes that ran, grouped where their per-class counts are equal. */
function groups(record) {
  const out = [];
  for (const [name, runtime] of Object.entries(record.layers.rules.runtimes)) {
    if (!runtime.ran) continue;
    const key = JSON.stringify(runtime.by_class);
    const same = out.find((g) => g.key === key);
    if (same) same.names.push(NAMES[name] ?? name);
    else out.push({ key, names: [NAMES[name] ?? name], runtime });
  }
  return out;
}

const runtimesPhrase = (names) => (names.length === 1 ? `the ${names[0]} runtime` : `the ${names.join(' and the ')} runtime alike`);

function summary(record) {
  const lines = groups(record).map(({ names, runtime }) => {
    const t = totals(runtime);
    return `On the synthetic corpus, the rules layer caught ${t.tp} of ${t.tp + t.fn} positive cases and flagged ${t.fp} of ${t.fp + t.tn} hard negatives and ${t.benign_fp} of ${t.benign_cases} benign texts, in ${runtimesPhrase(names)}.`;
  });
  const first = Object.values(record.layers.rules.runtimes).find((r) => r.ran);
  const unmeasured = Object.entries(first.by_class)
    .filter(([, c]) => c.tp + c.fn === 0)
    .map(([klass]) => `\`${klass}\``);
  const notRun = Object.entries(record.layers.rules.runtimes).filter(([, r]) => !r.ran).map(([name]) => NAMES[name] ?? name);
  return [
    ...lines,
    `Measured with version ${record.tool.version} and pack ${record.pack.version}; the record of the run is [\`bench/baseline.json\`](https://github.com/opena2a-org/aicomply/blob/main/bench/baseline.json).`,
    unmeasured.length > 0 ? `No cases, so no count: ${unmeasured.join(', ')}.` : '',
    notRun.length > 0 ? `Not run: the ${notRun.join(' and the ')} runtime.` : '',
    'The semantic layer was not run, and every case is synthetic text: none of this is a rate on real input.',
  ]
    .filter((line) => line.length > 0)
    .join('\n');
}

function table(record) {
  const out = [];
  for (const { names, runtime } of groups(record)) {
    out.push(`Rules layer, ${runtimesPhrase(names)}:`, '');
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
  }
  const corpora = Object.values(record.corpora);
  const count = (key) => corpora.reduce((n, c) => n + c[key], 0);
  out.push(
    `The corpus is ${corpora.length} files under \`bench/corpus\`: ${count('positive')} positive cases, ${count('negative')} hard negatives and ${count('benign')} benign texts. ` +
      `The record names each file with its SHA-256, the tool version (${record.tool.version}), the pack (${record.pack.version}) and the commit.`,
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

function main() {
  const record = JSON.parse(readFileSync(join(ROOT, 'bench', 'baseline.json'), 'utf8'));
  const write = args.includes('--write');
  const problems = [];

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
