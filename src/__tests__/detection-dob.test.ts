/**
 * Holds the Dates of birth section of docs/detection.md, and the bullet on
 * dates of birth in its "does NOT detect" list, to the `date-of-birth` rule of
 * the pattern pack:
 * - every example in the section's two lists, and in the bullet, is a case of
 *   pack/conformance/dob-cases.jsonl with the result the page gives, so the
 *   TypeScript and the Python runtime both reproduce it, and comply() gives
 *   that result here;
 * - the labels, separator characters and date forms the page names are the
 *   ones the rule takes, and the ones it says are left alone are;
 * - what the page says of a label and a date on two lines, of table cells and
 *   of the compact and decoded views is what comply() does.
 */

import { readFileSync } from 'fs';
import { join } from 'path';
import { comply } from '../index';

const ROOT = join(__dirname, '..', '..');
const page = readFileSync(join(ROOT, 'docs', 'detection.md'), 'utf8');
const pack = JSON.parse(readFileSync(join(ROOT, 'pack', 'patterns.json'), 'utf8')) as {
  patterns: Array<{ id: string; class: string; source: string }>;
};
const cases = readFileSync(join(ROOT, 'pack', 'conformance', 'dob-cases.jsonl'), 'utf8')
  .split('\n')
  .filter((line) => line !== '')
  .map((line) => JSON.parse(line) as { id: string; input: string; expect: { types: string[]; verdict: string } });

/** The text of the `#### Dates of birth` section, up to the next heading. */
function section(): string {
  const start = page.indexOf('\n#### Dates of birth\n');
  expect(start).toBeGreaterThan(-1);
  const rest = page.slice(start + 1);
  const end = rest.slice(1).search(/\n#{1,4} /);
  return end === -1 ? rest : rest.slice(0, end + 1);
}

/** The "does NOT detect" bullet on a date of birth with no label. */
function noLabelBullet(): string {
  const list = page.slice(page.indexOf('\n## What this package does NOT detect\n'));
  const line = list.split('\n').find((l) => l.startsWith('- **A date of birth with no birth label, or apart from its label.**'));
  expect(line).toBeDefined();
  return line as string;
}

const codeSpans = (text: string): string[] => [...text.matchAll(/`([^`]+)`/g)].map((m) => m[1]);

/** The bullet of the section that starts with `**<name>**`. */
function part(name: string): string {
  const line = section().split('\n').find((l) => l.startsWith(`- **${name}**`));
  expect(line).toBeDefined();
  return line as string;
}

/**
 * The examples of the list under `intro`: in each bullet, the code spans it
 * starts with, joined by `, ` or ` and `, before the words that explain them.
 */
function listedExamples(intro: string): string[] {
  const lines = section().split('\n');
  const at = lines.indexOf(intro);
  expect(at).toBeGreaterThan(-1);
  const examples: string[] = [];
  for (let i = at + 2; i < lines.length && lines[i].startsWith('- '); i += 1) {
    const lead = /^- ((?:`[^`]+`(?:, | and )?)+)/.exec(lines[i]);
    expect(lead).not.toBeNull();
    examples.push(...codeSpans((lead as RegExpExecArray)[1]));
  }
  return examples;
}

async function result(content: string): Promise<{ verdict: string; types: string[]; views: string[] }> {
  const res = await comply({ content, useGuard: false });
  return {
    verdict: res.verdict,
    types: [...new Set(res.violations.map((v) => v.type))].sort(),
    views: [...new Set(res.violations.map((v) => String(v.view)))].sort(),
  };
}

const isDob = async (content: string) => (await result(content)).types.join() === 'DOB';
const isClean = async (content: string) => (await result(content)).verdict === 'CLEAN';

/** The inputs of `inputs` for which `holds` is false. */
async function failing(inputs: string[], holds: (content: string) => Promise<boolean>): Promise<string[]> {
  const failed: string[] = [];
  for (const input of inputs) if (!(await holds(input))) failed.push(input);
  return failed;
}

/** The stored result of the conformance case with this input, or what is missing. */
function stored(input: string): string {
  const found = cases.find((c) => c.input === input);
  return found === undefined ? 'no case' : `${found.expect.verdict} ${found.expect.types.join()}`.trim();
}

describe('docs/detection.md on dates of birth', () => {
  it('lists the class in the regex layer table, with a link to the section', () => {
    const row = page.split('\n').find((l) => l.startsWith('| PII '));
    expect(row).toContain('dates of birth [under a birth label](#dates-of-birth)');
    expect(pack.patterns.filter((p) => p.class === 'DOB').map((p) => p.id)).toEqual(['date-of-birth']);
  });

  it('gives as DOB findings only inputs both runtimes report, each a conformance case', async () => {
    const examples = listedExamples('Each of these is a `DOB` finding:');
    expect(examples.length).toBeGreaterThanOrEqual(8);
    expect(examples.filter((e) => stored(e) !== 'VIOLATION DOB')).toEqual([]);
    expect(await failing(examples, isDob)).toEqual([]);
  });

  it('gives as CLEAN only inputs both runtimes leave alone, each a conformance case', async () => {
    const examples = listedExamples('Each of these is `CLEAN`:');
    expect(examples.length).toBeGreaterThanOrEqual(12);
    expect(examples.filter((e) => stored(e) !== 'CLEAN')).toEqual([]);
    expect(await failing(examples, isClean)).toEqual([]);
  });

  it('gives in the "does NOT detect" bullet only inputs both runtimes leave alone', async () => {
    const examples = codeSpans(noLabelBullet()).filter((span) => span !== 'DOB');
    expect(examples.length).toBeGreaterThanOrEqual(4);
    expect(examples.filter((e) => stored(e) !== 'CLEAN')).toEqual([]);
    expect(await failing(examples, isClean)).toEqual([]);
    const first = page
      .slice(page.indexOf('\n## What this package does NOT detect\n'))
      .split('\n')
      .find((l) => l.startsWith('- '));
    expect(first).not.toMatch(/dates? of birth/i);
  });

  it('names the labels the rule takes and the words it does not', async () => {
    const text = part('The label');
    const labels = [
      'dob', 'd.o.b.', 'born', 'born on', 'date of birth', 'birth date', 'date_of_birth', 'dateOfBirth',
      'birth-date', 'birthdate', 'patientBirthDate', 'patient_dob', 'Date of Birth (MM/DD/YYYY)',
    ];
    const others = ['patientDob', 'Adobe', 'newborn', 'birthday'];
    for (const word of [...labels, ...others]) expect(text).toContain(`\`${word}\``);
    const withDate = (label: string) => `${label}: 1984-03-07`;
    expect(await failing(labels.map(withDate), isDob)).toEqual([]);
    expect(await failing(['D.O.B', 'DOB', 'Born On', 'born\ton', 'born_on', 'DATE-OF-BIRTH'].map(withDate), isDob)).toEqual([]);
    expect(await failing(others.map(withDate), isClean)).toEqual([]);
    // Before dob, d.o.b. and born: not an ASCII letter or a digit.
    expect(await failing(['xdob', '2dob', 'xborn', '9d.o.b.', 'dobs', 'bornx'].map(withDate), isClean)).toEqual([]);
    expect(await failing(['(dob', '_dob', '.born', '"d.o.b.'].map(withDate), isDob)).toEqual([]);
    // The format hint: at most two spaces or tabs, and 4 to 12 characters in the brackets.
    expect(await failing(['DOB (dd.mm.yyyy)', 'dob  (yyyy-mm-dd)', 'dob(m/d/y)', 'dob (dd / mm / yy)'].map(withDate), isDob)).toEqual([]);
    expect(await failing(['dob   (dd.mm.yyyy)', 'dob (d/m)', 'dob (dd / mm / yyyy)', 'dob (ISO 8601)'].map(withDate), isClean)).toEqual([]);
  });

  it('names the separator characters the rule takes, and its limit of 40', async () => {
    const text = part('The separator');
    expect(text).toContain('1 to 40 characters, each of them a space, a tab, a line break or one of');
    const named = codeSpans(text.slice(0, text.indexOf('Nothing else'))).sort();
    const source = pack.patterns.find((p) => p.id === 'date-of-birth')?.source ?? '';
    const separator = /\)\?\[( \\t\\r\\n[^\]]+)\]\{1,40\}\(\?:the\[ \\t\]\{1,2\}\)\?\(/.exec(source);
    expect(separator).not.toBeNull();
    const inRule = (separator as RegExpExecArray)[1].replace(' \\t\\r\\n', '').replace('\\\\', '\\');
    expect(named).toEqual([...inRule].sort());
    expect(await failing([...named, ' ', '\t', '\n', '\r\n'].map((s) => `dob${s}1984-03-07`), isDob)).toEqual([]);
    expect(await failing([',', ';', '(', '#', ' is '].map((s) => `dob${s}1984-03-07`), isClean)).toEqual([]);
    expect(await failing(['born on the 7th of March 1984', 'dob: the  1984-03-07'], isDob)).toEqual([]);
    expect(await failing(['dob: the   1984-03-07', 'dob: on 1984-03-07'], isClean)).toEqual([]);
    expect(await isDob(`DOB${'='.repeat(40)}1984-03-07`)).toBe(true);
    expect(await isClean(`DOB${'='.repeat(41)}1984-03-07`)).toBe(true);
  });

  it('names date forms the rule takes, and where a date ends', async () => {
    const text = part('The date');
    const forms = [
      '1984-03-07', '19840307', '03/07/1984', '7 March 1984', '7th of March, 1984', '07-Mar-1984',
      'March 7th, 1984', '1984-03-07T00:00:00Z',
    ];
    for (const form of forms) expect(text).toContain(`\`${form}\``);
    expect(text).toContain('`Sept`');
    const more = ['1984/3/7', '1984.03.07', '7.3.1984', '7 Sept 1984', 'Sept. 7, 1984', 'Mar. 7 1984', '1984-03-07t09'];
    expect(await failing([...forms, ...more].map((d) => `DOB: ${d}`), isDob)).toEqual([]);
    expect(await failing(['1984-03-07x', '1984-03-07_', '1984-03-075', '1984-03-07Tx', '7 Marches 1984'].map((d) => `DOB: ${d}`), isClean)).toEqual([]);
  });

  it('says which dates the validator keeps, and how a two-digit year is read', async () => {
    const text = section();
    expect(text).toContain('a four-digit year only from 1900 to 2099');
    expect(text).toContain('a date in the future is reported');
    expect(text).toContain('the date is reported when either reading is a day the calendar has');
    expect(text).toContain('`03/07/84` after a birth label is a finding');
    expect(text).toContain('29 February goes with a year that divides by 4');
    expect(text).toContain('`84-03-07` and `7 Mar 84` are not read as dates');
    const kept = ['1900-01-01', '2099-12-31', '13/12/1984', '12/13/1984', '03/07/84', '29/02/84', '29.02.00'];
    const dropped = ['1899-12-31', '2100-01-01', '9999-12-31', '13/13/1984', '29/02/83', '84-03-07', '7 Mar 84'];
    expect(await failing(kept.map((d) => `DOB: ${d}`), isDob)).toEqual([]);
    expect(await failing(dropped.map((d) => `DOB: ${d}`), isClean)).toEqual([]);
  });

  it('says a label on the line above its date is reported, and one with another cell between is not', async () => {
    const text = section();
    expect(text).toContain('`Date of birth:` on one line and `1984-03-07` on the next is a `DOB` finding');
    expect(text).toContain('So is the header line `name,dob` above the line `1984-03-07,Ann Lee`');
    expect(text).toContain('the header line `dob,name` above the line `1984-03-07,Ann Lee` is `CLEAN`');
    expect(text).toContain('a table of the three rows `| DOB | Name |`, `|---|---|` and `| 1984-03-07 | Ann Lee |`');
    const reported = ['Date of birth:\n1984-03-07', 'Date of birth\n1984-03-07', 'Date of birth:\r\n1984-03-07', 'name,dob\n1984-03-07,Ann Lee'];
    const left = ['dob,name\n1984-03-07,Ann Lee', '| DOB | Name |\n|---|---|\n| 1984-03-07 | Ann Lee |'];
    expect(await failing(reported, isDob)).toEqual([]);
    expect(await failing(left, isClean)).toEqual([]);
    expect(['Date of birth:\n1984-03-07', 'name,dob\n1984-03-07,Ann Lee'].map(stored)).toEqual(['VIOLATION DOB', 'VIOLATION DOB']);
    expect(left.map(stored)).toEqual(['CLEAN', 'CLEAN']);
    // Nothing in the section says a line break or a table cell keeps a label from its date.
    expect(text).not.toMatch(/another (?:line|table cell) than/i);
  });

  it('says what the compact and decoded views add, as comply() gives it', async () => {
    const text = section();
    expect(text).toContain('`dob: 1 9 8 4 - 0 3 - 0 7` is a `DOB` finding, found in the compact view');
    expect(text).toContain('a Base64 run that decodes to `patient dob: 1984-03-07` is one with `view` `decoded-base64`');
    expect(text).toContain('`DOB:`, 45 spaces and `1984-03-07` is a `DOB` finding, found in the compact view');
    expect(text).toContain('while `DOB`, 45 spaces and `1984-03-07` is `CLEAN`');
    const dob = (view: string) => ({ verdict: 'VIOLATION', types: ['DOB'], views: [view] });
    expect(await result('dob: 1 9 8 4 - 0 3 - 0 7')).toEqual(dob('compact'));
    expect(await result(Buffer.from('patient dob: 1984-03-07').toString('base64'))).toEqual(dob('decoded-base64'));
    expect(await result(`DOB:${' '.repeat(45)}1984-03-07`)).toEqual(dob('compact'));
    expect(await result(`DOB${' '.repeat(45)}1984-03-07`)).toEqual({ verdict: 'CLEAN', types: [], views: [] });
  });
});
