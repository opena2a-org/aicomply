// The bench (`npm run bench`, bench/measure.mjs) and its committed record,
// bench/baseline.json.
//
// Held here:
//   - the committed record is the record of the tree as it stands: its tool
//     version, pack, corpus hashes and counts are what a run gives now;
//   - a second run gives the same record but for the time;
//   - a rule disabled in a copy of the pack makes the command report the fall
//     in that class and exit non-zero, and the restored copy passes;
//   - every count a tracked Markdown file states about the bench equals the
//     record, and a figure the record does not hold is in no file.
//
// The command reads dist/, so the package is built before this suite runs, as
// `npm run bench` and CI do.

import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import {
  cpSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

const ROOT = join(__dirname, '..', '..');
const BASELINE_PATH = join(ROOT, 'bench', 'baseline.json');

type Group = string | Record<string, number>;
interface ClassEntry {
  positives: Group;
  negatives: Group;
  benign: Group;
  otherClassRecords: Group;
  byCorpus: Record<string, Omit<ClassEntry, 'byCorpus'>>;
}
interface Measurement {
  totals: { positives: Record<string, number>; negatives: Record<string, number>; benign: Group; otherClassFlags: number };
  classes: Record<string, ClassEntry>;
}
interface BenchRecord {
  schema: number;
  generatedAt: string;
  tool: { name: string; version: string };
  pack: { version: string; sha256: string };
  commit: { sha: string | null; worktree: string };
  bounds: Record<string, unknown>;
  corpora: Record<string, { sha256: string; records: number; synthetic: number; recorded: number }>;
  layers: Record<string, { runtimes: Record<string, Measurement> }>;
  limits: {
    thinClassBelow: number;
    thinClasses: { class: string; positives: number; negatives: number }[];
    sources: { synthetic: number; recorded: number };
    notRun: { layer: string; runtime: string; reason: string }[];
  };
}

const readRecord = (path: string): BenchRecord => JSON.parse(readFileSync(path, 'utf8')) as BenchRecord;
const sha256 = (path: string): string => createHash('sha256').update(readFileSync(path)).digest('hex');

// The interpreter the repository's own virtual environment holds, when there
// is one; the command otherwise looks for python3 itself.
const VENV_PYTHON = join(ROOT, '.venv', 'bin', 'python');
const ENV = {
  ...process.env,
  ...(existsSync(VENV_PYTHON) ? { AICOMPLY_BENCH_PYTHON: VENV_PYTHON } : {}),
  AICOMPLY_BENCH_GUARD_URL: '',
};

function bench(root: string, args: string[] = []) {
  const run = spawnSync(process.execPath, [join(root, 'bench', 'measure.mjs'), ...args], {
    encoding: 'utf8',
    env: ENV,
  });
  return { status: run.status, stdout: run.stdout, stderr: run.stderr };
}

function corpusFiles(dir: string, prefix = ''): string[] {
  const out: string[] = [];
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const rel = prefix === '' ? entry.name : `${prefix}/${entry.name}`;
    if (entry.isDirectory()) out.push(...corpusFiles(join(dir, entry.name), rel));
    else if (entry.name.endsWith('.jsonl')) out.push(rel);
  }
  return out.sort();
}

const scratch = mkdtempSync(join(tmpdir(), 'aicomply-bench-'));
afterAll(() => rmSync(scratch, { recursive: true, force: true }));

const baseline = readRecord(BASELINE_PATH);

describe('the committed record, bench/baseline.json', () => {
  it('names the tool version, the pack and the bounds of this tree', () => {
    const pkg = JSON.parse(readFileSync(join(ROOT, 'package.json'), 'utf8')) as { name: string; version: string };
    const pack = JSON.parse(readFileSync(join(ROOT, 'pack', 'patterns.json'), 'utf8')) as { packVersion: string };
    expect(baseline.schema).toBe(1);
    expect(baseline.tool).toEqual({ name: pkg.name, version: pkg.version });
    expect(baseline.pack).toEqual({ version: pack.packVersion, sha256: sha256(join(ROOT, 'pack', 'patterns.json')) });
    expect(baseline.bounds).toEqual(JSON.parse(readFileSync(join(ROOT, 'bench', 'bounds.json'), 'utf8')));
    expect(baseline.commit.sha).toMatch(/^[0-9a-f]{40}$/);
  });

  it('holds the hash of every corpus under bench/corpus, at any depth', () => {
    const files = corpusFiles(join(ROOT, 'bench', 'corpus'));
    expect(Object.keys(baseline.corpora)).toEqual(files);
    for (const file of files) expect(baseline.corpora[file].sha256).toBe(sha256(join(ROOT, 'bench', 'corpus', file)));
    expect(files.filter((file) => file.startsWith('benign/')).length).toBeGreaterThan(0);
  });

  it('holds both runtimes of the rules layer, and lists the Guard layer as not run', () => {
    expect(Object.keys(baseline.layers.rules.runtimes).sort()).toEqual(['python', 'typescript']);
    expect(baseline.layers['rules+semantic'].runtimes).toEqual({});
    expect(baseline.limits.notRun.map((skipped) => `${skipped.layer}/${skipped.runtime}`)).toEqual([
      'rules+semantic/typescript',
      'rules+semantic/python',
    ]);
  });

  it('counts benign records per class, and lists a class with too few positives as thin', () => {
    const classes = baseline.layers.rules.runtimes.typescript.classes;
    for (const entry of Object.values(classes)) {
      expect(entry.benign).toEqual({ cases: 600, wronglyFlagged: expect.any(Number) });
      expect(entry.byCorpus['ssn.jsonl'].benign).toBe('no benign cases');
    }
    expect(classes.DOB.positives).toBe('no positive cases');
    expect(baseline.limits.thinClasses).toEqual([{ class: 'DOB', positives: 0, negatives: 0 }]);
    expect(baseline.limits.sources.recorded).toBe(0);
  });
});

describe('npm run bench', () => {
  const first = join(scratch, 'first.json');
  const second = join(scratch, 'second.json');
  let run: ReturnType<typeof bench>;

  beforeAll(() => {
    run = bench(ROOT, ['--out', first]);
    bench(ROOT, ['--out', second]);
  });

  it('passes on this tree and prints the difference from the baseline per class', () => {
    expect(run.stderr).toBe('');
    expect(run.status).toBe(0);
    expect(run.stdout).toContain('rules / typescript: difference from the baseline, per class');
    expect(run.stdout).toMatch(/ {2}IBAN {9}recall {16}1\.0000 -> 1\.0000 {2}\(\+0\.0000\)/);
    expect(run.stdout).toContain('no fall beyond the bounds of bench/bounds.json.');
    expect(run.stdout).toContain('not run: rules+semantic / typescript:');
    expect(run.stdout).toContain('too thin to measure: DOB (0 positive cases, fewer than 30)');
  });

  it('writes a record equal to the committed one in everything it measures', () => {
    const record = readRecord(first);
    expect(record.tool).toEqual(baseline.tool);
    expect(record.pack).toEqual(baseline.pack);
    expect(record.corpora).toEqual(baseline.corpora);
    expect(record.bounds).toEqual(baseline.bounds);
    expect(record.layers.rules.runtimes.typescript).toEqual(baseline.layers.rules.runtimes.typescript);
    // The Python runtime is compared wherever an interpreter is found; a
    // machine without one lists it as not run, and python/tests holds the
    // Python counts to the record there.
    if (record.layers.rules.runtimes.python !== undefined) {
      expect(record.layers).toEqual(baseline.layers);
      expect(record.limits).toEqual(baseline.limits);
    } else {
      expect(record.limits.notRun.map((skipped) => skipped.runtime)).toContain('python');
    }
  });

  it('writes the same record on a second run, but for the time', () => {
    const a = readRecord(first);
    const b = readRecord(second);
    expect(typeof a.generatedAt).toBe('string');
    expect({ ...b, generatedAt: a.generatedAt }).toEqual(a);
  });

  it('measures a corpus and a class added later, and says "no benign cases" where there are none', () => {
    const corpus = join(scratch, 'corpus');
    mkdirSync(join(corpus, 'later'), { recursive: true });
    writeFileSync(
      join(corpus, 'later', 'added.jsonl'),
      [
        { class: 'LATER', label: 'positive', text: 'Record: nothing a rule knows.', variant: 'canonical' },
        { class: 'SSN', label: 'positive', text: 'Record: 516-81-3086.', variant: 'canonical' },
        { class: 'SSN', label: 'negative', text: 'Reference: 666-12-3456.', variant: 'near-miss' },
      ]
        .map((rec) => JSON.stringify(rec))
        .join('\n') + '\n',
    );
    const out = join(scratch, 'later.json');
    const later = bench(ROOT, ['--corpus', corpus, '--baseline', join(scratch, 'none.json'), '--out', out]);
    expect(later.status).toBe(0);
    expect(later.stdout).toContain('no baseline record found');
    const m = readRecord(out).layers.rules.runtimes.typescript;
    expect(Object.keys(readRecord(out).corpora)).toEqual(['later/added.jsonl']);
    expect(m.classes.LATER.positives).toEqual({ cases: 1, caught: 0, missed: 1 });
    expect(m.classes.SSN.positives).toEqual({ cases: 1, caught: 1, missed: 0 });
    expect(m.classes.SSN.negatives).toEqual({ cases: 1, wronglyFlagged: 0 });
    for (const entry of Object.values(m.classes)) expect(entry.benign).toBe('no benign cases');
    expect(m.totals.benign).toBe('no benign cases');
    expect(JSON.stringify(m)).not.toContain('"cases":0');
  });
});

describe('a rule disabled in a copy of the pack', () => {
  // A copy of what the command reads: the built package, the pack, the bench
  // and the Python runtime. The repository's own pack is not touched.
  const copy = join(scratch, 'copy');
  const packs = [join(copy, 'pack', 'patterns.json'), join(copy, 'python', 'src', 'aicomply', 'pack', 'patterns.json')];
  const original = readFileSync(join(ROOT, 'pack', 'patterns.json'), 'utf8');

  beforeAll(() => {
    mkdirSync(join(copy, 'python'), { recursive: true });
    for (const dir of ['dist', 'pack', 'python/src', 'python/bench']) cpSync(join(ROOT, dir), join(copy, dir), { recursive: true });
    cpSync(join(ROOT, 'bench'), join(copy, 'bench'), { recursive: true, filter: (source) => !source.endsWith(join('bench', 'run')) });
    cpSync(join(ROOT, 'package.json'), join(copy, 'package.json'));
    symlinkSync(join(ROOT, 'node_modules'), join(copy, 'node_modules'), 'dir');
  });

  it('reports the fall in that class and exits non-zero', () => {
    const pack = JSON.parse(original) as { patterns: { id: string }[] };
    pack.patterns = pack.patterns.filter((pattern) => pattern.id !== 'iban');
    for (const path of packs) writeFileSync(path, JSON.stringify(pack, null, 2) + '\n');

    const run = bench(copy);
    expect(run.status).toBe(1);
    expect(run.stdout).toMatch(/ {2}IBAN {9}recall {16}1\.0000 -> 0\.0000 {2}\(-1\.0000\) {2}BEYOND THE BOUND/);
    const falls = run.stdout.slice(run.stdout.indexOf('FALLS BEYOND THE BOUND:')).trim().split('\n').slice(1);
    const ran = Object.keys(readRecord(join(copy, 'bench', 'run', 'record.json')).layers.rules.runtimes);
    // One fall per runtime that ran, in the order the record lists them. With
    // no flag left in the class its precision is not a fall.
    expect(falls.map((line) => line.trim())).toEqual(
      ran.map(
        (runtime) => `rules / ${runtime} IBAN: recall moved -1.0000 (1.0000 -> 0.0000), bound 0.02 (recallFall in bench/bounds.json)`,
      ),
    );
    expect(ran).toContain('typescript');
  });

  it('passes again once the rule is restored', () => {
    for (const path of packs) writeFileSync(path, original);
    const run = bench(copy);
    expect(run.stdout).toContain('no fall beyond the bounds of bench/bounds.json.');
    expect(run.status).toBe(0);
  });
});

// ---------------------------------------------------------------------------
// Public text: every figure the bench can produce equals the record
// ---------------------------------------------------------------------------

/** All whitespace, newlines included, as one space: a figure wrapped across a line reads as one. */
const flat = (text: string): string => text.replace(/\s+/g, ' ');

const measurements = Object.values(baseline.layers).flatMap((layer) => Object.values(layer.runtimes));

// The ratios and sizes the record holds, per kind of case.
const HELD = (() => {
  const ratios = { positives: new Set<string>(), negatives: new Set<string>(), benign: new Set<string>() };
  const sizes = { positives: new Set<number>(), negatives: new Set<number>(), benign: new Set<number>(), records: new Set<number>() };
  const add = (kind: keyof typeof ratios, group: Group, count: string) => {
    if (typeof group === 'string') return;
    ratios[kind].add(`${group[count]} of ${group.cases}`);
    sizes[kind].add(group.cases);
  };
  const addAll = (entry: { positives: Group; negatives: Group; benign: Group }) => {
    add('positives', entry.positives, 'caught');
    add('negatives', entry.negatives, 'wronglyFlagged');
    add('benign', entry.benign, 'wronglyFlagged');
  };
  for (const m of measurements) {
    addAll(m.totals);
    for (const entry of Object.values(m.classes)) {
      addAll(entry);
      for (const cell of Object.values(entry.byCorpus)) addAll(cell);
    }
  }
  let total = 0;
  for (const corpus of Object.values(baseline.corpora)) {
    sizes.records.add(corpus.records);
    total += corpus.records;
  }
  sizes.records.add(total);
  return { ratios, sizes };
})();

const number = (digits: string): number => Number(digits.replace(/,/g, ''));
const around = (text: string, at: number, width: number): string => text.slice(Math.max(0, at - width), at + width);

const BENCH_WORDS = /benign|false[- ]positives?|\bFPR?\b|over-flag|flagged|precision|recall|accuracy|caught|missed/i;
const CORPUS_WORDS = /corpus|corpora|synthetic|bench|baseline|benign|positives|negatives/i;

/** Every figure in the text that the bench can produce and the record does not hold. */
function unheldFigures(text: string): string[] {
  const out: string[] = [];
  const t = flat(text);

  // "N of M <cases>": a ratio of cases.
  for (const match of t.matchAll(/(\d[\d,]*) of (\d[\d,]*) ((?:[\w-]+ ){0,2}[\w-]+)/g)) {
    const words = match[3].toLowerCase();
    const ratio = `${number(match[1])} of ${number(match[2])}`;
    const kinds: (keyof typeof HELD.ratios)[] = /benign/.test(words)
      ? ['benign']
      : /negative/.test(words)
        ? ['negatives']
        : /positive/.test(words)
          ? ['positives']
          : /\b(records|sentences|samples|cases|texts|inputs)\b/.test(words)
            ? ['positives', 'negatives', 'benign']
            : [];
    if (kinds.length > 0 && !kinds.some((kind) => HELD.ratios[kind].has(ratio))) out.push(`ratio "${match[0]}"`);
  }

  // A percentage beside words of the bench. The record holds counts.
  for (const match of t.matchAll(/~?\d+(?:\.\d+)?\s?(?:%(?![0-9A-Fa-f]{2})|percent\b)/g)) {
    if (BENCH_WORDS.test(around(t, match.index, 120))) out.push(`percentage "${match[0]}"`);
  }

  // Precision, recall or F1 as a decimal, inline or as a table column.
  for (const match of t.matchAll(/\b(?:precision|recall|F1|P|R)\s?(?:=|:|of|is|was)?\s?[01]\.\d{2,4}\b/gi)) {
    out.push(`rate "${match[0]}"`);
  }
  const lines = text.split('\n');
  lines.forEach((line, i) => {
    const next = lines[i + 1] ?? '';
    if (line.includes('|') && /^[\s|:-]+$/.test(next) && next.includes('-') && /\b(precision|recall|F1)\b/i.test(line)) {
      out.push(`table of rates "${line.trim()}"`);
    }
  });

  // "N positives", "N hard negatives", "N benign records", "N records": a size.
  for (const match of t.matchAll(
    /(\d[\d,]*) ((?:synthetic |hard[- ]|benign |ordinary[- ]benign |labelled )*)(positives|negatives|samples|records|sentences)\b/gi,
  )) {
    const noun = match[3].toLowerCase();
    const kind = /benign/i.test(match[2]) ? 'benign' : noun === 'positives' || noun === 'negatives' ? noun : 'records';
    if (kind === 'records' && !CORPUS_WORDS.test(around(t, match.index, 150))) continue;
    if (!HELD.sizes[kind].has(number(match[1]))) out.push(`size "${match[0]}"`);
  }
  return out;
}

/** Every Markdown file of the repository, outside dependency, build and dot directories. */
function markdownFiles(dir: string, prefix = ''): string[] {
  const out: string[] = [];
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    if (entry.name.startsWith('.') || ['node_modules', 'dist', 'coverage', 'conformance'].includes(entry.name)) continue;
    const rel = prefix === '' ? entry.name : `${prefix}/${entry.name}`;
    if (entry.isDirectory()) out.push(...markdownFiles(join(dir, entry.name), rel));
    else if (entry.name.endsWith('.md')) out.push(rel);
  }
  return out.sort();
}

const MARKDOWN = markdownFiles(ROOT);
const read = (file: string): string => readFileSync(join(ROOT, file), 'utf8');

/** The rows of the per-class table of docs/accuracy.md, as cells. */
function classRows(text: string): string[][] {
  const start = text.indexOf('<!-- bench:classes -->');
  const end = text.indexOf('<!-- /bench:classes -->');
  if (start === -1 || end === -1) throw new Error('docs/accuracy.md has no bench:classes table');
  return text
    .slice(start, end)
    .split('\n')
    .filter((line) => line.startsWith('|'))
    .slice(2)
    .map((line) => line.split('|').slice(1, -1).map((cell) => cell.trim()));
}

/** The cells the record gives for one class: a group with no cases is its text and blanks. */
function recordRow(klass: string, entry: ClassEntry): string[] {
  const cells = (group: Group, counts: string[]): string[] =>
    typeof group === 'string' ? [group, ...counts.map(() => '')] : [String(group.cases), ...counts.map((count) => String(group[count]))];
  return [
    klass,
    ...cells(entry.positives, ['caught', 'missed']),
    ...cells(entry.negatives, ['wronglyFlagged']),
    ...cells(entry.benign, ['wronglyFlagged']),
    ...cells(entry.otherClassRecords, ['wronglyFlagged']),
  ];
}

const tableDiffers = (text: string): boolean =>
  Object.values(baseline.layers.rules.runtimes).some(
    (m) => JSON.stringify(classRows(text)) !== JSON.stringify(Object.entries(m.classes).map(([klass, entry]) => recordRow(klass, entry))),
  );

describe('the figures of the public text', () => {
  it('reads the Markdown files that state them', () => {
    expect(MARKDOWN).toEqual(
      expect.arrayContaining(['README.md', 'STATUS.md', 'SECURITY.md', 'docs/accuracy.md', 'docs/semantic-guard.md', 'python/README.md']),
    );
  });

  it.each(MARKDOWN)('%s states no figure the record does not hold', (file) => {
    expect(unheldFigures(read(file))).toEqual([]);
  });

  it('README.md, SECURITY.md and docs/accuracy.md state the top line of the record', () => {
    const t = baseline.layers.rules.runtimes.typescript.totals;
    const benign = t.benign as Record<string, number>;
    for (const file of ['README.md', 'SECURITY.md', 'docs/accuracy.md']) {
      const text = flat(read(file));
      expect(text).toContain(`${t.positives.caught} of ${t.positives.cases} positives`);
      expect(text).toContain(`${t.negatives.wronglyFlagged} of ${t.negatives.cases} hard negatives`);
      expect(text).toContain(`${benign.wronglyFlagged} of ${benign.cases} benign records`);
    }
    // The two runtimes are stated together, so they have to agree.
    expect(baseline.layers.rules.runtimes.python.totals).toEqual(t);
  });

  it('the per-class table of docs/accuracy.md equals the record, in both runtimes', () => {
    expect(tableDiffers(read('docs/accuracy.md'))).toBe(false);
    expect(classRows(read('docs/accuracy.md')).length).toBe(Object.keys(baseline.layers.rules.runtimes.typescript.classes).length);
  });

  it('the thin-class bound and the bounds of the gate in docs/accuracy.md are those of bench/bounds.json', () => {
    const text = read('docs/accuracy.md');
    const bounds = baseline.bounds as Record<string, number>;
    expect(text).toContain(`fewer than ${bounds.thinClassBelow} positive cases`);
    expect([bounds.recallFall, bounds.precisionFall, bounds.benignFlagRateRise, bounds.otherClassFlagRateRise]).toEqual([0.02, 0.02, 0.02, 0.02]);
    expect(text.match(/`0\.02`/g)).toHaveLength(2);
    for (const thin of baseline.limits.thinClasses) expect(text).toContain(`\`${thin.class}\``);
  });

  describe('planted faults', () => {
    it('a README number changed by one fails', () => {
      const readme = read('README.md');
      for (const [held, planted] of [
        ['1600 of 1600 positives', '1601 of 1600 positives'],
        ['1600 of 1600 positives', '1600 of 1601 positives'],
        ['2 of 1600 hard negatives', '1 of 1600 hard negatives'],
        ['0 of 600 benign records', '1 of 600 benign records'],
      ]) {
        expect(readme).toContain(held);
        expect(unheldFigures(readme.replace(held, planted))).not.toEqual([]);
      }
    });

    it('a table cell of docs/accuracy.md changed by one fails', () => {
      const text = read('docs/accuracy.md');
      const row = '| IBAN | 200 | 200 | 0 | 200 | 2 | 600 | 0 | 2800 | 0 |';
      expect(text).toContain(row);
      for (const planted of [
        '| IBAN | 200 | 200 | 0 | 200 | 3 | 600 | 0 | 2800 | 0 |',
        '| IBAN | 200 | 199 | 0 | 200 | 2 | 600 | 0 | 2800 | 0 |',
        '| IBAN | 200 | 200 | 0 | 200 | 2 | 600 | 1 | 2800 | 0 |',
      ]) {
        expect(tableDiffers(text.replace(row, planted))).toBe(true);
      }
    });

    it('a ratio wrapped across a line fails', () => {
      expect(
        unheldFigures(
          'benign text (measured 2026-06-25 against `@nanomind/daemon` 0.3.0: 7 of\n  10 ordinary-benign sentences flagged at the 0.8 block threshold), so it',
        ),
      ).toEqual(['ratio "7 of 10 ordinary-benign sentences flagged"', 'size "10 ordinary-benign sentences"']);
      expect(unheldFigures('7\nof\n10 ordinary-benign\nsentences were flagged')).not.toEqual([]);
      expect(unheldFigures('caught 1600 of\n1601 positives')).not.toEqual([]);
      expect(unheldFigures('caught 1600 of\n1600 positives')).toEqual([]);
    });

    it('a percentage, a rate and a size the record does not hold fail', () => {
      expect(unheldFigures('measured 2026-06-25: roughly 70% benign false positives at the 0.8 block threshold')).toEqual(['percentage "70%"']);
      expect(unheldFigures('over-flags benign text (~70% FP at 0.8).')).toEqual(['percentage "~70%"']);
      expect(unheldFigures('about 70\npercent of benign text is flagged')).toEqual(['percentage "70 percent"']);
      expect(unheldFigures('| Class | Precision | Recall |\n|---|---|---|\n| SSN | 1.000 | 1.000 |')).toEqual([
        'table of rates "| Class | Precision | Recall |"',
      ]);
      expect(unheldFigures('IBAN precision 0.990 on the corpus')).toEqual(['rate "precision 0.990"']);
      expect(unheldFigures('the corpus (200 positives + 201 hard-negatives per class)')).toEqual(['size "201 hard-negatives"']);
      expect(unheldFigures('a measured-accuracy baseline (3200 synthetic samples)')).toEqual(['size "3200 synthetic samples"']);
    });

    it('text that is not a bench figure passes', () => {
      expect(unheldFigures('So `ssn=123%2D45%2D6789` (19 characters) is decoded; confidence 0.95, the 0.8 block threshold.')).toEqual([]);
      expect(unheldFigures('an id of 10 to 13 digits and 24 letters; 1 finding across 1 input')).toEqual([]);
    });
  });
});
