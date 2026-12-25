/**
 * The date-of-birth class: a date directly after a birth label is a DOB
 * finding, and a date with no birth label is not. python/tests/test_patterns.py
 * holds the same three lists, and together they are the cases of
 * pack/conformance/dob-cases.jsonl, which each runtime's conformance run
 * reproduces with every offset and masked value.
 */

import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { comply } from '../../../index';
import { scanPatterns } from '../patterns';
import { VALIDATORS } from '../validators';

/** Case id, input, and the date the finding captures. */
const MUST_MATCH: Array<[string, string, string]> = [
  ['dob-label-iso', 'DOB: 1984-03-07', '1984-03-07'],
  ['dob-label-written-day-first', 'date of birth 7 March 1984', '7 March 1984'],
  ['dob-label-born-on', 'born on 03/07/1984', '03/07/1984'],
  ['dob-label-json-dob', '{"dob": "1984-03-07"}', '1984-03-07'],
  ['dob-label-json-birthdate-timestamp', '{"birthDate":"1984-03-07T00:00:00Z"}', '1984-03-07'],
  ['dob-label-form-member', 'name=Ann+Lee&date_of_birth=1984-03-07', '1984-03-07'],
  ['dob-label-format-hint', 'Date of Birth (MM/DD/YYYY): 03/07/1984', '03/07/1984'],
  ['dob-label-two-digit-year', 'D.O.B. 03/07/84', '03/07/84'],
  ['dob-label-table-row', '| patient_dob | 1984.03.07 |', '1984.03.07'],
  ['dob-label-line-above', 'Date of birth:\n1984-03-07', '1984-03-07'],
  ['dob-label-written-month-first', 'She was born March 7th, 1984 in Leeds.', 'March 7th, 1984'],
  ['dob-label-born-on-the', 'born on the 7th of March 1984', '7th of March 1984'],
  ['dob-label-eight-digits', 'DOB 19840307', '19840307'],
  ['dob-label-xml-element', '<dob>1984-03-07</dob>', '1984-03-07'],
  ['dob-label-escaped-json', '{\\"patientBirthDate\\":\\"07-Mar-1984\\"}', '07-Mar-1984'],
  ['dob-label-leap-day', 'DOB: 29/02/1984', '29/02/1984'],
  ['dob-label-future-year', 'DOB: 2090-01-01', '2090-01-01'],
  ['dob-label-last-header-cell', 'name,dob\n1984-03-07,Ann Lee', '1984-03-07'],
];

/** Case id and input: no finding of any class. */
const MUST_NOT_MATCH: Array<[string, string]> = [
  ['dob-none-release-date', 'Release date: 2024-03-07'],
  ['dob-none-log-timestamp', '2024-03-07T12:00:05Z INFO server started'],
  ['dob-none-expiry-date', 'Card expiry date 2027-03-31'],
  ['dob-none-born-digital', 'A born-digital archive, catalogued 2019-05-02.'],
  ['dob-none-version-string', 'Upgrade to version 2024.03.07 of the build.'],
  ['dob-none-label-without-date', 'Please enter your date of birth.'],
  ['dob-none-date-not-after-label', 'Date of birth: not given. Issued 2020-01-01.'],
  ['dob-none-impossible-day', 'DOB: 1984-02-30'],
  ['dob-none-impossible-either-order', 'DOB: 31/04/1984'],
  ['dob-none-impossible-written', 'date of birth 30 February 1984'],
  ['dob-none-not-a-leap-year', 'DOB: 1983-02-29'],
  ['dob-none-placeholder-year', 'DOB: 9999-12-31'],
  ['dob-none-zero-date', 'dob=0000-00-00'],
  ['dob-none-two-digit-year-first', 'DOB: 84-03-07'],
  ['dob-none-longer-digit-run', 'DOB: 1984-03-071'],
  ['dob-none-month-and-year-only', 'born in March 1984'],
  ['dob-none-birthday', 'birthday: 1984-03-07'],
  ['dob-none-dob-inside-a-word', 'Adobe shipped it on 2024-03-07.'],
  ['dob-none-camel-case-dob', '{"patientDob": "1984-03-07"}'],
  ['dob-none-newborn', 'The newborn 2024-03-07 cohort'],
  ['dob-none-column-header', 'dob,name\n1984-03-07,Ann Lee'],
  ['dob-none-other-cell-between', '| DOB | Name |\n|---|---|\n| 1984-03-07 | Ann Lee |'],
  ['dob-none-html-cells', '<td>DOB</td><td>1984-03-07</td>'],
  ['dob-none-weekday-between', 'Date of birth: Wednesday, 7 March 1984'],
  ['dob-none-written-two-digit-year', 'DOB: 7 Mar 84'],
  ['dob-none-year-only', 'born in 1984'],
  ['dob-none-other-language', 'Geburtsdatum: 07.03.1984'],
  ['dob-none-date-before-label', '1984-03-07 is her date of birth.'],
];

/** Case id, input, and the finding types comply() gives through the compact and decoded views. */
const THROUGH_VIEWS: Array<[string, string, string[]]> = [
  ['dob-view-spaced-digits', 'dob: 1 9 8 4 - 0 3 - 0 7', ['DOB']],
  ['dob-view-fullwidth-digits', 'DOB: １９８４-０３-０７', ['DOB']],
  ['dob-view-base64', 'payload=cGF0aWVudCBkb2I6IDE5ODQtMDMtMDc=', ['DOB']],
  ['dob-view-colon-spaces', 'DOB:' + ' '.repeat(45) + '1984-03-07', ['DOB']],
  ['dob-view-label-spaces', 'DOB' + ' '.repeat(45) + '1984-03-07', []],
];

const CASES_FILE = join(__dirname, '..', '..', '..', '..', 'pack', 'conformance', 'dob-cases.jsonl');

function birthDates(text: string): string[] {
  return scanPatterns(text)
    .filter((m) => m.type === 'DOB')
    .map((m) => m.value);
}

async function complyTypes(text: string): Promise<{ verdict: string; types: string[] }> {
  const result = await comply(text, { useGuard: false });
  return { verdict: result.verdict, types: [...new Set(result.violations.map((v) => v.type))].sort() };
}

describe('date-of-birth class', () => {
  it('holds at least eight labelled dates and twelve inputs to leave alone', () => {
    expect(MUST_MATCH.length).toBeGreaterThanOrEqual(8);
    expect(MUST_NOT_MATCH.length).toBeGreaterThanOrEqual(12);
  });

  it.each(MUST_MATCH)('reports the date under a birth label: %s', (_id, input, date) => {
    expect(birthDates(input)).toEqual([date]);
  });

  it.each(MUST_NOT_MATCH)('reports nothing: %s', (_id, input) => {
    expect(scanPatterns(input)).toEqual([]);
  });

  it('gives the same verdict through comply() as through the pattern scan', async () => {
    for (const [id, input] of MUST_MATCH) {
      expect({ id, ...(await complyTypes(input)) }).toEqual({ id, verdict: 'VIOLATION', types: ['DOB'] });
    }
    for (const [id, input] of MUST_NOT_MATCH) {
      expect({ id, ...(await complyTypes(input)) }).toEqual({ id, verdict: 'CLEAN', types: [] });
    }
  });

  it.each(THROUGH_VIEWS)('reads the compact and decoded views as every pattern does: %s', async (_id, input, types) => {
    expect(await complyTypes(input)).toEqual({ verdict: types.length === 0 ? 'CLEAN' : 'VIOLATION', types });
  });

  it('lists the cases of pack/conformance/dob-cases.jsonl, which the Python tests list too', () => {
    const stored = readFileSync(CASES_FILE, 'utf8')
      .split('\n')
      .filter((line) => line !== '')
      .map((line) => JSON.parse(line) as { id: string; input: string; expect: { types: string[] } });
    expect(stored.map((c) => [c.id, c.input, c.expect.types])).toEqual([
      ...MUST_MATCH.map(([id, input]) => [id, input, ['DOB']]),
      ...MUST_NOT_MATCH.map(([id, input]) => [id, input, []]),
      ...THROUGH_VIEWS,
    ]);
  });

  // The choice for a two-digit year: under a birth label it is a finding when
  // the year stands last (03/07/84), because the label says what the date is
  // and forms write birth dates that way. It names no century, so any two
  // digits are kept. In first place (84-03-07) it is not read as a year, and
  // a date with a month name needs four digits.
  it('reports a two-digit year in last place and not in first place', () => {
    expect(birthDates('D.O.B. 03/07/84')).toEqual(['03/07/84']);
    expect(birthDates('DOB: 7.3.84')).toEqual(['7.3.84']);
    expect(birthDates('DOB: 29/02/84')).toEqual(['29/02/84']);
    expect(birthDates('DOB: 29/02/83')).toEqual([]);
    expect(birthDates('DOB: 84-03-07')).toEqual([]);
    expect(birthDates('DOB: 7 Mar 84')).toEqual([]);
  });

  it('keeps a date the calendar has and drops one it does not', () => {
    const calendarDate = VALIDATORS.calendarDate;
    const kept = [
      '1984-03-07', '1984/3/7', '19840307', '03/07/1984', '31/12/1984', '12/31/1984', '29.02.2000',
      '7 March 1984', '7th of March, 1984', '07-Mar-1984', 'Sept. 7 1984', 'March 7th, 1984',
      '1900-01-01', '2099-12-31', '03/07/84', '29/02/00',
    ];
    const dropped = [
      '1984-02-30', '1984-13-01', '1984-00-10', '1984-01-00', '19841301', '31/04/1984', '13/13/1984',
      '29/02/1900', '29.02.1983', '30 February 1984', '31 June 1984', 'Foo 7, 1984', '1899-12-31',
      '2100-01-01', '0001-01-01', '9999-12-31', '32/01/84', '29/02/83', '84-03-07', '', 'tomorrow',
    ];
    expect(kept.filter((date) => !calendarDate(date))).toEqual([]);
    expect(dropped.filter((date) => calendarDate(date))).toEqual([]);
  });

  it('takes as a separator a space, a tab, a line break and : = | > " \' \\ -, at most 40 of them', () => {
    const separators = [' ', '\t', '\n', '\r\n', ':', '=', '|', '>', '"', "'", '\\', '-', ' | ', '": "'];
    expect(separators.filter((s) => birthDates(`dob${s}1984-03-07`).join() !== '1984-03-07')).toEqual([]);
    const others = ['', ',', ';', '.', '(', '/', '#', '_', ' is ', ' of the patient: '];
    expect(others.filter((s) => birthDates(`dob${s}1984-03-07`).length !== 0)).toEqual([]);
    expect(birthDates(`DOB${' '.repeat(40)}1984-03-07`)).toEqual(['1984-03-07']);
    expect(birthDates(`DOB${' '.repeat(41)}1984-03-07`)).toEqual([]);
  });
});
