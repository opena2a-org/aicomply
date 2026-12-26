/**
 * Holds the section of docs/detection.md on SSN, passport, medical record and
 * NPI numbers, and the bullet on them in its "does NOT detect" list, to the
 * pattern pack: every example is a case of pack/conformance/label-cases.jsonl
 * with the result the page gives, so the TypeScript and the Python runtime both
 * reproduce it, and comply() gives that result here; and the labels, words,
 * separator characters and values the page names are the ones the rules take.
 */

import { readFileSync } from 'fs';
import { join } from 'path';
import { PATTERNS } from '../classifier/regex/patterns';
import { comply } from '../index';

const ROOT = join(__dirname, '..', '..');
const HEADING = '#### SSN, passport, medical record and NPI numbers';
const page = readFileSync(join(ROOT, 'docs', 'detection.md'), 'utf8');
const section = page.slice(page.indexOf(`\n${HEADING}\n`), page.indexOf('\n#### Dates of birth\n'));
const cases = readFileSync(join(ROOT, 'pack', 'conformance', 'label-cases.jsonl'), 'utf8')
  .split('\n')
  .filter((line) => line !== '')
  .map((line) => JSON.parse(line) as { id: string; input: string; expect: { types: string[] } });

const codeSpans = (text: string): string[] => [...text.matchAll(/`([^`]+)`/g)].map((m) => m[1]);

/** The first line of the page's section, or of its "does NOT detect" list, that starts with `start`. */
function lineAt(text: string, start: string): string {
  const line = text.split('\n').find((l) => l.startsWith(start));
  if (line === undefined) throw new Error(`no line starts with ${start}`);
  return line;
}

/** The bullets of the list under `intro`. */
function bullets(intro: string): string[] {
  const at = section.indexOf(`\n${intro}\n\n`);
  expect(at).toBeGreaterThan(-1);
  return section.slice(at + intro.length + 3).split('\n\n')[0].split('\n');
}

const FOUND = bullets('Each of these is a finding of the class its label names:').map((l) => codeSpans(l)[0]);
/** The code spans before the `: ` that starts the reason. */
const CLEAN = bullets('Each of these is `CLEAN`:').flatMap((l) =>
  codeSpans((/^- ((?:`[^`]+`(?:, | and )?)+): /.exec(l) as RegExpExecArray)[1]),
);

async function types(content: string): Promise<string[]> {
  const result = await comply({ content, useGuard: false });
  return result.violations.map((v) => v.type);
}

/** Each content whose findings are not `expected`, with what they are. */
async function differing(contents: string[], expected: string[]): Promise<string[]> {
  const wrong: string[] = [];
  for (const content of contents) {
    const got = await types(content);
    if (got.join() !== expected.join()) wrong.push(`${JSON.stringify(content)}: ${got.join() || 'CLEAN'}`);
  }
  return wrong;
}

describe('SSN, passport, medical record and NPI numbers under a label', () => {
  // The inputs of the report this section answers.
  it.each([
    ['Passport No. A12345678', 'PASSPORT', 'passport'],
    ['Passport Number A12345678', 'PASSPORT', 'passport'],
    ['medical record number: 12345678', 'MRN', 'mrn'],
    ['NPI number: 1234567893', 'NPI', 'npi'],
    ['SSN: 123456789', 'SSN', 'ssn-labelled'],
    ['Passport: 123456789', 'PASSPORT', 'passport'],
    ['passport_number=A12345678', 'PASSPORT', 'passport'],
    ['Passport ID: A12345678', 'PASSPORT', 'passport'],
  ])('%s is one %s finding', async (content, type, patternId) => {
    const result = await comply({ content, useGuard: false });
    expect(result.verdict).toBe('VIOLATION');
    expect(result.violations).toHaveLength(1);
    expect(result.violations[0]).toMatchObject({ type, patternId, view: 'normalized' });
    // The value starts after the label, and the label is not part of what is masked.
    expect(result.violations[0].originalValueStart).toBe(content.search(/A?\d+$/));
    expect(FOUND).toContain(content);
  });

  it('the page gives each stored case, with its result, and no other example', async () => {
    const stored = (clean: boolean) =>
      cases
        .filter((c) => !c.id.startsWith('label-view-') && (c.expect.types.length === 0) === clean)
        .map((c) => c.input);
    expect(FOUND).toEqual(stored(false));
    expect(CLEAN).toEqual(stored(true));
    for (const c of cases) expect({ id: c.id, types: await types(c.input) }).toEqual({ id: c.id, types: c.expect.types });
    const view = cases.filter((c) => c.id.startsWith('label-view-'));
    expect(view.map((c) => c.input)).toEqual(['SSN: 123 45 6789']);
    expect(section).toContain('`SSN: 123 45 6789` is an `SSN` finding, found in the compact view');
  });

  it('the "does NOT detect" bullet gives only inputs the section lists as CLEAN', () => {
    const list = page.slice(page.indexOf('\n## What this package does NOT detect\n'));
    const bullet = lineAt(list, '- **An undashed SSN, a passport number,');
    const examples = codeSpans(bullet).filter((s) => s !== 'CLEAN');
    expect(examples.length).toBeGreaterThanOrEqual(5);
    expect(examples.filter((e) => !CLEAN.includes(e))).toEqual([]);
  });

  it('the table names each pattern of the four classes, and its labels are ones the rule takes', async () => {
    const VALUES: Record<string, string> = {
      'ssn-labelled': '123456789', passport: 'A12345678', mrn: '12345678', npi: '1234567893',
    };
    const rows = section.split('\n').filter((l) => /^\| `/.test(l)).map((l) => l.split(' | '));
    const ofClass = PATTERNS.filter((p) => ['SSN', 'PASSPORT', 'MRN', 'NPI'].includes(p.type));
    expect(rows.map((r) => [codeSpans(r[0])[0], codeSpans(r[1])[0]])).toEqual(ofClass.map((p) => [p.type, p.id]));
    for (const [klass, pattern, labels] of rows.slice(1)) {
      const type = codeSpans(klass)[0];
      const named = codeSpans(labels).filter((l) => l !== '#').map((l) => (l.startsWith('medical') ? `${l} number` : l));
      const value = VALUES[codeSpans(pattern)[0]];
      const forms = named.flatMap((l) => [l, l.toUpperCase(), l.replace(/ /g, '_'), l.replace(/ /g, '-'), l.replace(/ /g, '')]);
      expect(await differing(forms.map((l) => `${l}: ${value}`), [type])).toEqual([]);
      expect(await differing(forms.map((l) => `${l}: ${value}0000`.replace(/12345678(?=0)/, '12345678_')), [])).toEqual([]);
    }
  });

  it('the optional words and separator characters are the ones the rules take', async () => {
    const labelled: Array<[string, string, string]> = [
      ['SSN', 'SSN', '123456789'],
      ['Passport', 'PASSPORT', 'A12345678'],
      ['MRN', 'MRN', '12345678'],
      ['NPI', 'NPI', '1234567893'],
    ];
    const [wordList, limit] = lineAt(section, '- **Optional words**').split(' At most four ');
    expect(limit).toContain('stand before each word');
    expect(await differing(['SSN    number    is 123456789', 'SSN____no=123456789', 'social    security 123456789'], ['SSN'])).toEqual([]);
    expect(await differing(['SSN     number 123456789', 'SSN     is 123456789', 'social     security 123456789'], [])).toEqual([]);
    expect(await differing([`travel${' '.repeat(9)}document A12345678`], ['PASSPORT'])).toEqual([]);
    const words = codeSpans(wordList).filter((w) => w !== '.' && w !== 'is');
    expect(words).toEqual(['number', 'num', 'nbr', 'no', 'nr', 'id', 'identifier']);
    const separators = codeSpans(lineAt(section, '- **The separator characters**'));
    expect(separators).toEqual([':', '=', '#', '|', '>', '"', "'", '\\', '(', ')', '*', '-']);
    for (const [label, type, value] of labelled) {
      const taken = [
        ...words.flatMap((w) => [`${label} ${w} ${value}`, `${label} ${w}.: ${value}`, `${label}_${w}=${value}`]),
        ...[...separators, ' ', '\t', '\n', '\r\n'].map((s) => `${label}${s}${value}`),
        `${label} ID number: ${value}`,
        `The ${label} is ${value}.`,
        `The ${label} number is: ${value}`,
      ];
      expect(await differing(taken, [type])).toEqual([]);
      const left = [
        `${label} no id number ${value}`,
        `${label}, ${value}`,
        `${label}; ${value}`,
        `${label} was ${value}`,
        `${label} notes ${value}`,
        `${label}: ${value}_1`,
      ];
      expect(await differing(left, [])).toEqual([]);
    }
  });

  it('a long run of separators or label words is read in linear time', () => {
    const inputs = [' ', '-', ' no', 'number ', '\n'].flatMap((run) =>
      ['SSN', 'passport', 'MRN', 'NPI', 'medical record no', 'travel', 'national'].map((label) => label + run.repeat(100_000)),
    );
    inputs.push(...['SSN ', 'passport no ', 'medical record ', 'national provider '].map((s) => s.repeat(50_000)));
    const rules = PATTERNS.filter((p) => ['ssn-labelled', 'passport', 'mrn', 'npi'].includes(p.id));
    const started = process.cpuUsage();
    for (const { regex, validate } of rules) {
      for (const input of inputs) {
        expect([...input.matchAll(regex)].filter((m) => validate === undefined || validate(m[1]))).toEqual([]);
      }
    }
    const used = process.cpuUsage(started);
    expect((used.user + used.system) / 1e6).toBeLessThan(5);
  });
});
