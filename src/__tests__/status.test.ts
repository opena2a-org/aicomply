/**
 * STATUS.md contract tests. STATUS.md records the decisions a scan would
 * otherwise report as open items. HackMyAgent's AIM-001 ("No agent identity
 * declaration") fires on this repository because package.json carries an
 * agent keyword and no agent identity file exists at the root or under
 * `.well-known/`; aicomply is a classifier library and carries none by design.
 * The rationale must stay in STATUS.md, and must stay true: if an identity
 * file is ever added, an `agentCard` or `a2a` field added to package.json, or
 * the keyword removed, the section has to be rewritten with it.
 *
 * STATUS.md also gives the date through which the package is maintained, and
 * the package ships the file: a release made a day before that date installs
 * a promise that has run out by the time it is read. The date is held to the
 * release notes, which give the day their results were run, and not to the
 * clock: the test gives the same result for one tree whenever it runs, and it
 * fails while the notes of a release are written, which is when the horizon
 * can still be moved.
 */

import { readFileSync, readdirSync, existsSync } from 'fs';
import { join } from 'path';

const ROOT = join(__dirname, '..', '..');
const STATUS = readFileSync(join(ROOT, 'STATUS.md'), 'utf8');

/** The identity files HackMyAgent AIM-001 looks for, relative to the project root. */
const IDENTITY_FILES = [
  'agent-card.json',
  'agent.json',
  'aim.json',
  '.well-known/agent-card.json',
  '.well-known/agent.json',
  '.well-known/aim.json',
];

/**
 * HackMyAgent raises AIM-001 for a package whose package.json has one of these
 * fields, or a keyword that contains `agent` or `a2a`.
 */
const AGENT_FIELDS = ['agentCard', 'a2a'];
const AGENT_KEYWORD = /agent|a2a/;

/** The line of STATUS.md that gives the maintenance horizon. */
const HORIZON_LINE = /^\*\*Maintenance horizon:\*\* actively maintained through (\d{4}-\d{2}-\d{2}), status reviewed quarterly$/m;

/**
 * The status is reviewed each quarter, so a release has to leave at least one
 * quarter of the horizon. 92 days is the longest quarter of a year.
 */
const QUARTER_DAYS = 92;
const DAY_MS = 24 * 60 * 60 * 1000;

/** Milliseconds of the calendar day `iso` (YYYY-MM-DD) in UTC, or null when there is no such day. */
function day(iso: string): number | null {
  const ms = Date.parse(`${iso}T00:00:00Z`);
  if (Number.isNaN(ms) || new Date(ms).toISOString().slice(0, 10) !== iso) return null;
  return ms;
}

/**
 * The newest day on which the results of any release notes were run. Each
 * file says it as `on YYYY-MM-DD`; a date that stands elsewhere in the notes
 * is an input or a result (`DOB: 2090-01-01`) and is not read.
 */
function newestReleaseNotes(): { file: string; date: string } {
  const dir = join(ROOT, 'docs', 'releases');
  let newest = { file: '', date: '' };
  const files = readdirSync(dir).filter((f) => f.endsWith('.md'));
  // In the order of their versions, so the newest notes are named for a day that several share.
  files.sort((a, b) => a.localeCompare(b, 'en', { numeric: true }));
  for (const file of files) {
    const text = readFileSync(join(dir, file), 'utf8');
    for (const [, date] of text.matchAll(/\bon\s+(\d{4}-\d{2}-\d{2})\b/gi)) {
      if (day(date) !== null && date >= newest.date) newest = { file, date };
    }
  }
  return newest;
}

/** Body of the `## ` section whose heading matches `re`, or null. */
function section(re: RegExp): string | null {
  const lines = STATUS.split('\n');
  const start = lines.findIndex((l) => l.startsWith('## ') && re.test(l));
  if (start < 0) return null;
  const rest = lines.slice(start + 1);
  const end = rest.findIndex((l) => l.startsWith('## '));
  return (end < 0 ? rest : rest.slice(0, end)).join('\n');
}

describe('STATUS.md', () => {
  it('documents why aicomply carries no agent identity declaration (AIM-001)', () => {
    const body = section(/agent identity/i);
    expect(body).not.toBeNull();
    expect(body).toContain('AIM-001');
    for (const file of IDENTITY_FILES) expect(body).toContain(`\`${file}\``);
    // The section names the command that reproduces the finding.
    expect(body).toContain('npx hackmyagent secure --ci .');
  });

  it('matches the tree: no identity declaration file at the root or under .well-known/', () => {
    for (const file of IDENTITY_FILES) {
      expect({ file, exists: existsSync(join(ROOT, file)) }).toEqual({ file, exists: false });
    }
  });

  it('names the package.json keyword that makes AIM-001 apply', () => {
    const body = section(/agent identity/i);
    const pkg = JSON.parse(readFileSync(join(ROOT, 'package.json'), 'utf8')) as { keywords: string[] };
    const agentKeywords = pkg.keywords.filter((keyword) => AGENT_KEYWORD.test(keyword));
    expect(agentKeywords).not.toEqual([]);
    // The keyword clause as a whole, the way the field clause is pinned below:
    // `keywords` and the keyword names alone pass with `a2a` dropped from it.
    expect(body).toContain('an entry in `keywords` that contains `agent` or `a2a`');
    for (const keyword of agentKeywords) expect(body).toContain(`\`${keyword}\``);
  });

  it('has neither agent field in package.json, so the keyword is the only AIM-001 trigger', () => {
    const body = section(/agent identity/i);
    const pkg = JSON.parse(readFileSync(join(ROOT, 'package.json'), 'utf8')) as Record<string, unknown>;
    // The field clause as a whole: the keyword clause of the same sentence also
    // names `a2a`, so a check for each field name alone passes without it.
    expect(body).toContain('an `agentCard` or `a2a` field');
    for (const field of AGENT_FIELDS) {
      expect({ field, present: field in pkg }).toEqual({ field, present: false });
    }
  });

  it('points only at paths that are in the repository', () => {
    // Backticked directories (`dir/`) and relative link targets (](./file)).
    const paths = [
      ...Array.from(STATUS.matchAll(/`([\w.-]+(?:\/[\w.-]+)*)\/`/g), (m) => m[1]),
      ...Array.from(STATUS.matchAll(/\]\(\.\/([^)#]+)[^)]*\)/g), (m) => m[1]),
    ];
    for (const path of paths) {
      expect({ path, exists: existsSync(join(ROOT, path)) }).toEqual({ path, exists: true });
    }
  });

  it('gives the maintenance horizon as a day of the calendar', () => {
    const horizon = HORIZON_LINE.exec(STATUS)?.[1];
    expect(horizon).toBeDefined();
    expect({ horizon, isADay: day(horizon as string) !== null }).toEqual({ horizon, isADay: true });
  });

  it('gives a maintenance horizon that ends no sooner than a quarter after the newest release notes', () => {
    const horizon = HORIZON_LINE.exec(STATUS)?.[1] as string;
    const notes = newestReleaseNotes();
    // Every release notes file gives the day its results were run.
    expect(notes.date).not.toBe('');
    const daysLeft = Math.round(((day(horizon) as number) - (day(notes.date) as number)) / DAY_MS);
    // Fails with the horizon, the notes and their day in the message: move the
    // horizon in STATUS.md and add the row to its table of status changes.
    expect({ horizon, ...notes, enough: daysLeft >= QUARTER_DAYS }).toEqual({ horizon, ...notes, enough: true });
  });

  it('records the horizon it gives in the table of status changes', () => {
    const horizon = HORIZON_LINE.exec(STATUS)?.[1] as string;
    const rows = (section(/status changes/i) ?? '').split('\n').filter((l) => /^\| \d{4}-\d{2}-\d{2} \|/.test(l));
    expect(rows.length).toBeGreaterThan(0);
    // The newest row that speaks of the horizon names the date the header gives.
    const row = rows.filter((l) => /maintenance horizon/i.test(l)).pop();
    expect(row).toBeDefined();
    expect(row).toContain(`through ${horizon}`);
    // Rows are in the order of their dates, and none is dated after its horizon.
    const dates = rows.map((l) => l.slice(2, 12));
    expect(dates).toEqual([...dates].sort());
    expect(dates[dates.length - 1] <= horizon).toBe(true);
  });
});
