/**
 * The line and column of a finding are where its value starts. A rule that
 * reads a label before the value, such as api_key= or DOB:, reported the
 * label, and a rule that reads none the value. The value is printed as a mask,
 * so its place is what a reader finds it by. The Python tests read the same
 * cases (python/tests/test_finding_location.py).
 */

import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { classifyWithRegex } from '../classifier/regex';
import { scanPatterns } from '../classifier/regex/patterns';
import { run } from '../cli';
import { loadConformanceCases } from '../conformance';

interface LocationCase {
  name: string;
  type: string;
  before: string;
  value: string[];
  after: string;
  view: string;
  line: number;
  column: number;
}

const { cases } = JSON.parse(
  readFileSync(join(__dirname, 'fixtures', 'finding-locations.json'), 'utf8'),
) as { cases: LocationCase[] };

describe('a finding is located at its value', () => {
  let dir: string;
  beforeAll(() => {
    dir = mkdtempSync(join(tmpdir(), 'aicomply-location-'));
  });
  afterAll(() => {
    rmSync(dir, { recursive: true, force: true });
  });

  async function scan(args: string[]): Promise<string> {
    const out: string[] = [];
    const spy = jest.spyOn(process.stdout, 'write').mockImplementation(((chunk: unknown, ...rest: unknown[]) => {
      out.push(String(chunk));
      const done = rest.find((r): r is () => void => typeof r === 'function');
      if (done) process.nextTick(done);
      return true;
    }) as typeof process.stdout.write);
    // The note that stdin was not read, which depends on how jest was started.
    const errSpy = jest.spyOn(process.stderr, 'write').mockImplementation(() => true);
    try {
      expect(await run(['scan', ...args])).toBe(1);
    } finally {
      spy.mockRestore();
      errSpy.mockRestore();
    }
    return out.join('');
  }

  it.each(cases.map((c) => [c.name, c] as const))('%s', async (_name, c) => {
    const file = join(dir, 'input.txt');
    writeFileSync(file, c.before + c.value.join('') + c.after);
    const { findings } = JSON.parse(await scan([file, '--json']))[0];
    expect(findings).toHaveLength(1);
    expect(findings[0]).toMatchObject({ type: c.type, view: c.view, line: c.line, column: c.column });
    expect(await scan([file])).toMatch(new RegExp(`\\n {4}${c.type} .* line ${c.line} col ${c.column}\\n`));
  });

  it('valueStart is where the value stands, for every match in the conformance inputs', () => {
    const labelled = new Set<string>();
    const wrong: string[] = [];
    for (const { id, input } of loadConformanceCases(join(__dirname, '..', '..', 'pack', 'conformance'))) {
      for (const m of scanPatterns(input)) {
        if (!input.startsWith(m.value, m.valueStart) || m.valueStart < m.start) wrong.push(`${id} ${m.patternId}`);
        if (m.valueStart > m.start) labelled.add(m.patternId);
      }
    }
    expect(wrong).toEqual([]);
    expect([...labelled]).toEqual(expect.arrayContaining(['date-of-birth', 'mrn', 'npi', 'passport']));
  });

  it('the range of the whole match keeps its label', () => {
    const [v] = classifyWithRegex('DOB: 1984-03-07').violations;
    expect(v).toMatchObject({ originalStart: 0, originalEnd: 15, originalValueStart: 5 });
  });
});
