/**
 * SECURITY.md says of a patch release "no API surface changes". 2.3.1 is a
 * patch, and it changed the surface of 2.3.0: its fixes added a field to a
 * finding and to a pattern match, and widened a parameter. SECURITY.md and
 * docs/releases/2.3.1.md record that, and these tests hold the record to the
 * package:
 *
 * - the declarations the 2.3.1 notes list are every declaration that differs
 *   between the surface recorded for 2.3.0 and the one recorded for 2.3.1,
 *   and SECURITY.md names each of them;
 * - the surface recorded for 2.3.1 is the one this tree exports, for as long
 *   as its version is a patch of the 2.3 line, so a later patch that changes
 *   a declaration fails here;
 * - what comply(), scanPatterns() and scanEachPattern() return carries no
 *   field that the surface does not declare.
 *
 * The surface is computed by apiSurface() in ./api-surface.ts.
 */

import { readFileSync } from 'fs';
import { join } from 'path';
import { comply, loadPolicyPack, scanEachPattern, scanPatterns } from '../index';
import { apiSurface, type ApiSurface } from './api-surface';

const ROOT = join(__dirname, '..', '..');
const NOT_DECLARED = 'not declared';

interface Recorded {
  comment: string;
  commit: string;
  surface: ApiSurface;
}

interface Change {
  declaration: string;
  before: string | undefined;
  after: string | undefined;
}

const recorded = (version: string): Recorded =>
  JSON.parse(readFileSync(join(__dirname, 'fixtures', `api-surface-${version}.json`), 'utf8')) as Recorded;
const read = (...path: string[]): string => readFileSync(join(ROOT, ...path), 'utf8');
const flat = (text: string): string => text.replace(/\s+/g, ' ');

/** Every declaration that is in one surface and not the other, or differs between them. */
function changes(before: ApiSurface, after: ApiSurface): Change[] {
  return [...new Set([...Object.keys(before), ...Object.keys(after)])]
    .sort()
    .filter((declaration) => before[declaration] !== after[declaration])
    .map((declaration) => ({ declaration, before: before[declaration], after: after[declaration] }));
}

/** The cells of each row under the header of the tables in `text`. A `\|` in a cell is a `|` of its text. */
function rows(text: string): string[][] {
  const lines = text.split('\n');
  const isDelimiter = (line = ''): boolean => /^\|[\s|-]+$/.test(line);
  return lines
    .filter((line, i) => line.startsWith('|') && !isDelimiter(line) && !isDelimiter(lines[i + 1]))
    .map((line) => line.split(/(?<!\\)\|/).slice(1, -1).map((cell) => cell.trim().replace(/\\\|/g, '|')));
}

const code = (text: string | undefined): string => (text === undefined ? NOT_DECLARED : `\`${text}\``);

describe('the API surface of 2.3.1, a patch release', () => {
  const before = recorded('2.3.0').surface;
  const after = recorded('2.3.1').surface;
  const changed = changes(before, after);
  const notes = (): string => read('docs', 'releases', '2.3.1.md');
  const supportedVersions = (): string =>
    flat(read('SECURITY.md').split(/^## /m).find((part) => part.startsWith('Supported versions')) as string);

  let exported: ApiSurface;
  beforeAll(() => {
    exported = apiSurface(ROOT);
  }, 120_000);

  it('is the surface this tree exports while its version is a patch of the 2.3 line', () => {
    const { version } = JSON.parse(read('package.json')) as { version: string };
    const [major, minor, patch] = version.split('.').map(Number);
    // A minor may add to the surface and a major may break it; a patch may do neither.
    if (major !== 2 || minor !== 3) return;
    expect(patch).toBeGreaterThanOrEqual(1);
    // A difference here is an API surface change in a patch release, which
    // SECURITY.md (Supported versions) says a patch does not make.
    expect(changes(after, exported)).toEqual([]);
  });

  it('differs from the surface of 2.3.0 in the declarations the 2.3.1 notes list, and in no other', () => {
    expect(changed.length).toBeGreaterThan(0);
    // The notes hold other tables below, of results; the declarations have a section of their own.
    const declarations = notes().split(/^## /m).filter((part) => part.startsWith('Declarations that 2.3.1 changes\n'));
    expect(declarations).toHaveLength(1);
    expect(rows(declarations[0])).toEqual(changed.map((c) => [code(c.declaration), code(c.before), code(c.after)]));
    expect(flat(notes())).toContain('2.3.1 removes no declaration that 2.3.0 exports, and changes no other.');
    expect(changed.filter((c) => c.after === undefined)).toEqual([]);
    const counted = ['no', 'one', 'two', 'three', 'four', 'five'][changed.length];
    expect(flat(notes())).toContain(`These ${counted} are the whole difference.`);
  });

  it('is read from the commits the notes name', () => {
    expect(notes()).toContain(`\`${recorded('2.3.0').commit}\``);
    expect(notes()).toContain(`\`${recorded('2.3.1').commit}\``);
  });

  it('is recorded by SECURITY.md as a patch that does not keep to the patch rule, each declaration named', () => {
    const versions = supportedVersions();
    expect(versions).toContain('- **Patch** (`1.0.x`): security and bug fixes; no API surface changes.');
    expect(versions).toContain('`2.3.1` is a patch that does not keep to the patch rule.');
    const counted = ['no', 'one', 'two', 'three', 'four', 'five'][changed.length];
    expect(versions).toContain(`It changes the API surface of \`2.3.0\` in ${counted} places.`);
    for (const { declaration } of changed) {
      // `Violation.originalValueStart` is named as the type and its field.
      for (const name of declaration.split('.')) expect(versions).toContain(`\`${name}\``);
    }
    expect(versions).toContain('[release notes](./docs/releases/2.3.1.md)');
    expect(versions).toContain('The patch rule applies to every patch after `2.3.1`.');
  });

  it('is quoted by the notes from SECURITY.md, whose patch rule they say 2.3.1 does not keep', () => {
    const intro = flat(notes().slice(0, notes().indexOf('\n## ')));
    expect(intro).toContain('2.3.1 is a patch release, and it does not keep to the patch rule.');
    const quoted = /says of a patch that it brings "([^"]+)"/.exec(intro)?.[1];
    expect(quoted).toBeDefined();
    expect(supportedVersions()).toContain(`${quoted}.`);
    expect(intro).toContain('https://github.com/opena2a-org/aicomply/blob/main/SECURITY.md#supported-versions');
  });

  describe('in what the library returns', () => {
    const CONTENT = 'x DOB: 1984-03-07';
    const declared = (type: string): string[] =>
      Object.keys(exported)
        .filter((declaration) => declaration.startsWith(`${type}.`))
        .map((declaration) => declaration.slice(type.length + 1));

    it('has every field of a violation declared, originalValueStart among them, with the positions the notes give', async () => {
      const { violations } = await comply({ content: CONTENT, useGuard: false });
      expect(violations).toHaveLength(1);
      expect(declared('Violation')).toEqual(expect.arrayContaining(Object.keys(violations[0])));
      expect(violations[0]).toMatchObject({ type: 'DOB', originalStart: 2, originalEnd: 17, originalValueStart: 7 });
      expect(flat(notes())).toContain(
        `\`comply('${CONTENT}')\` returns one \`DOB\` violation with \`originalStart\` 2, \`originalEnd\` 17 and \`originalValueStart\` 7.`,
      );
    });

    it('has no positions in the original content on a finding that is not a pattern match', async () => {
      const { violations } = await comply({
        content: 'hello',
        sourcePackage: 'left-pad',
        onRegistryUnknown: 'violation',
        useGuard: false,
      });
      expect(violations).toHaveLength(1);
      expect(declared('Violation')).toEqual(expect.arrayContaining(Object.keys(violations[0])));
      expect(violations[0]).not.toHaveProperty('originalStart');
      expect(violations[0]).not.toHaveProperty('originalEnd');
      expect(violations[0]).not.toHaveProperty('originalValueStart');
    });

    it('has every field of a pattern match declared, valueStart among them, from scanPatterns() and scanEachPattern()', () => {
      const scans = [scanPatterns(CONTENT), scanEachPattern(CONTENT).matches];
      for (const matches of scans) {
        expect(matches).toHaveLength(1);
        expect(Object.keys(matches[0]).sort()).toEqual(declared('PatternMatch').sort());
        expect(matches[0]).toMatchObject({ start: 2, end: 17, valueStart: 7 });
      }
      expect(flat(notes())).toContain(`for \`${CONTENT}\` the match has \`start\` 2, \`end\` 17 and \`valueStart\` 7.`);
      expect(declared('PatternScan')).toEqual(expect.arrayContaining(Object.keys(scanEachPattern(CONTENT))));
    });

    it('reads loadPolicyPack(null) as no name, as the declaration of 2.3.1 allows', () => {
      expect(exported['loadPolicyPack()']).toBe('(name?: string | null): PolicyPack');
      expect(loadPolicyPack(null)).toBe(loadPolicyPack());
      expect(flat(notes())).toContain('`loadPolicyPack(null)` returns the default pack, as `loadPolicyPack()` does.');
    });

    it('is described where the library is documented: detection.md names both fields', () => {
      const detection = read('docs', 'detection.md');
      expect(detection).toContain('`originalValueStart`');
      expect(detection).toContain('`valueStart`');
    });
  });
});
