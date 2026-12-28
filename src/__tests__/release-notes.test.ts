/**
 * The release notes give each version the results its published package gives.
 * The expected results are recorded from the packages on npm
 * (fixtures/published-results.json) and not computed from the source of this
 * tree: a later fix changes the source, and notes held to the source would then
 * credit a published version with a fix it does not have. Behaviour changed
 * after a release belongs in the notes of the release that carries it.
 */

import { readFileSync } from 'node:fs';
import { join } from 'node:path';

const ROOT = join(__dirname, '..', '..');

type Version = '2.2.3' | '2.3.0' | '2.3.1';
type Recorded = Record<Version, string>;

const { calls, places } = JSON.parse(
  readFileSync(join(__dirname, 'fixtures', 'published-results.json'), 'utf8'),
) as { calls: Array<Recorded & { call: string }>; places: Array<Recorded & { input: string }> };

const read = (...path: string[]): string => readFileSync(join(ROOT, ...path), 'utf8');
const notes = (version: Version): string => read('docs', 'releases', `${version}.md`);
const flat = (text: string): string => text.replace(/\s+/g, ' ');

/** The text under a `## ` heading, up to the next one. */
function section(version: Version, heading: string): string {
  const found = notes(version).split(/^## /m).find((part) => part.startsWith(`${heading}\n`));
  if (found === undefined) throw new Error(`the ${version} notes have no heading "${heading}"`);
  return found;
}

/** Each table row of `text` as header cell to cell, code marks and "(run)" left out. */
function rows(text: string): Array<Record<string, string>> {
  const cells = (line: string): string[] =>
    line.split('|').slice(1, -1).map((cell) => cell.trim().replace(/`/g, '').replace(/ \(run\)$/, ''));
  return text
    .split(/\n(?!\|)/)
    .map((block) => block.split('\n').filter((line) => line.startsWith('|')))
    .filter((table) => table.length > 2)
    .flatMap(([header, , ...body]) =>
      body.map((line) => Object.fromEntries(cells(line).map((cell, i) => [cells(header)[i], cell]))),
    );
}

const answered = (result: string): boolean => !result.startsWith('TypeError: ');

describe('the 2.3.0 release notes on what 2.3.1 changed', () => {
  it('give each call with a null option the result of the published 2.3.0, a TypeError', () => {
    const expected = calls.filter((c) => answered(c['2.2.3']));
    expect(expected.filter((c) => answered(c['2.3.0']))).toEqual([]);
    expect(rows(section('2.3.0', 'An option given as `null` now throws a TypeError'))).toEqual(
      expected.map((c) => ({ Call: c.call, '2.2.3': c['2.2.3'], '2.3.0': c['2.3.0'] })),
    );
  });

  it('do not say anywhere that 2.3.0 reads null as not set', () => {
    expect(flat(notes('2.3.0'))).not.toMatch(/`null`[^.|]* is read as|2\.3\.0 answers them|2\.3\.0 returns that result for `null`/);
  });

  it('give null the message of the published 2.3.0 in the other tables that list it', () => {
    const recorded = (call: string): string =>
      (calls.find((c) => c.call === call) as Recorded)['2.3.0'].replace('TypeError: ', '');
    const packs = rows(section('2.3.0', 'Policy packs that 2.3.0 rejects')).filter((r) => r.Pack === 'null');
    expect(packs.map((r) => r['2.3.0'])).toEqual([recorded('comply({ content }, { policyPack: null })')]);
    const call = 'new GuardClient({ socketPath: null })';
    const clients = rows(section('2.3.0', 'Library')).filter((r) => r.Call?.startsWith('new GuardClient({ socketPath: null })'));
    expect(clients.map((r) => [r.Call, r['2.3.0']])).toEqual([[call, recorded(call)]]);
  });

  it('give a finding after a label the column of the published 2.3.0, the label', () => {
    const dob = places.find((p) => p.input === 'DOB: 1984-03-07') as Recorded;
    const cli = flat(section('2.3.0', 'CLI'));
    expect(cli).toContain(`2.3.0 gives the place of the label: \`${dob['2.3.0']}\` for \`DOB: 1984-03-07\``);
    expect(cli).not.toMatch(/at which its value starts/);
  });

  it('send the reader to the 2.3.1 notes for both changes', () => {
    const url = 'https://github.com/opena2a-org/aicomply/blob/main/docs/releases/2.3.1.md';
    expect(notes('2.3.0').slice(0, notes('2.3.0').indexOf('\n## '))).toContain(`(${url})`);
    for (const heading of ['An option given as `null` is read as not set', 'A finding is located at its value']) {
      expect(section('2.3.1', heading)).not.toBe('');
      const anchor = heading.toLowerCase().replace(/`/g, '').replace(/ /g, '-');
      expect(notes('2.3.0')).toContain(`(${url}#${anchor})`);
    }
  });
});

describe('the 2.3.1 release notes', () => {
  it('give each call with a null option the result of each published version', () => {
    // The calls 2.3.1 answers are listed first, then those it still refuses.
    const listed = [...calls.filter((c) => answered(c['2.3.1'])), ...calls.filter((c) => !answered(c['2.3.1']))];
    expect(rows(section('2.3.1', 'An option given as `null` is read as not set'))).toEqual(
      listed.map(({ call, ...results }) => ({ Call: call, ...results })),
    );
  });

  it('give the place of a finding in each published version', () => {
    const shown = (input: string): string =>
      input.includes('\n') ? `The line ${input.replace('\n', ' above the line ')}` : input;
    expect(rows(section('2.3.1', 'A finding is located at its value'))).toEqual(
      places.map((p) => ({ 'Input to aicomply scan': shown(p.input), '2.3.0': p['2.3.0'], '2.3.1': p['2.3.1'] })),
    );
  });

  it('are named by SECURITY.md beside the exception it records for 2.3.0', () => {
    expect(flat(read('SECURITY.md'))).toContain(
      '`2.3.1` answers again most of the calls with a `null` option that `2.3.0` refuses; [its release notes](./docs/releases/2.3.1.md) list them.',
    );
  });
});
