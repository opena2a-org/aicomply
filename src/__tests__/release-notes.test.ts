/**
 * The release notes give each version the results its published package gives.
 * The expected results are recorded from the packages on npm
 * (fixtures/published-results.json) and not computed from the source of this
 * tree: a later fix changes the source, and notes held to the source would then
 * credit a published version with a fix it does not have. Behaviour changed
 * after a release belongs in the notes of the release that carries it.
 * The 2.3.2 notes give the labelled identifiers that 2.3.1 calls CLEAN and
 * 2.3.2 reports, as recorded in fixtures/label-results.json, and a pattern pack
 * with a new version needs release notes that name that version.
 * The 2.3.3 notes give the help commands that 2.3.2 refuses, as recorded in
 * fixtures/help-results.json, and a new usage line in `aicomply --help` needs
 * release notes that name it.
 * The 2.3.4 notes give the help commands with an argument after the command,
 * which 2.3.3 answers with the help, as recorded in
 * fixtures/help-argument-results.json.
 * The 2.3.5 notes give the commands with an argument beside --help or --version,
 * which 2.3.4 leaves out, as recorded in
 * fixtures/help-version-argument-results.json.
 * The 2.3.6 notes give the comply() calls with no content, which 2.3.5 calls
 * CLEAN, as recorded in fixtures/missing-content-results.json.
 * The 2.3.7 notes give the calls with a misspelled option key, which 2.3.6
 * answers without the option, and the calls of the text functions with no text,
 * which 2.3.6 answers as if it had scanned some or fails on with an internal
 * error, as recorded in fixtures/option-key-results.json. They show each function
 * that docs/verdicts.md says refuses content that is not a string.
 * The 2.3.8 notes give the ClassificationSession.create() calls with a misspelled
 * option key, which 2.3.7 answers with a session that lacks the option, as
 * recorded in fixtures/session-option-key-results.json, and the inputs in which
 * 2.3.7 reports one value twice at one place, as recorded in
 * fixtures/repeated-finding-results.json.
 * The 2.3.9 notes give the ClassificationSession.create() calls with a value that
 * is not an options object, which 2.3.8 answers with a session or an internal
 * error, as recorded in fixtures/session-options-results.json.
 * The 2.3.10 notes give the warmRegistryCache() calls with such a value, which
 * 2.3.9 answers with a cache or an internal error, as recorded in
 * fixtures/warm-options-results.json, and the commands with --json or --quiet
 * and no command, which 2.3.9 answers with the help on stdout, as recorded in
 * fixtures/no-command-results.json.
 * The 2.3.11 notes give the commands with an input in the place of the command,
 * which 2.3.10 answers without naming the command to add, as recorded in
 * fixtures/missing-scan-results.json.
 * The 2.3.12 notes give the commands with a directory among the inputs, for which
 * 2.3.11 names *.txt whatever the directory holds, as recorded in
 * fixtures/directory-hint-results.json, and the commands with a file whose name
 * has a character outside ASCII in the place of the command, which 2.3.11 answers
 * with `<file>` in the place of the name, as recorded in
 * fixtures/outside-ascii-results.json.
 * The 2.3.13 notes give the commands with a directory among the inputs, for which
 * 2.3.12 names *.txt when one such file is there and says nothing of the others,
 * as recorded in fixtures/directory-left-out-results.json, the commands with
 * a file whose name has a character that shows as blank or as nothing in the
 * place of the command, which 2.3.12 answers with the name in its example, as
 * recorded in fixtures/unseen-character-results.json, and the commands with
 * only inputs of 0 bytes, for which 2.3.12 names no command to run, as recorded
 * in fixtures/empty-input-results.json.
 * The 2.3.14 notes give the commands with a directory that holds a named pipe
 * among the inputs, for which 2.3.13 names a pattern that matches the pipe, as
 * recorded in fixtures/directory-pipe-results.json, the commands with a
 * directory whose name is shown escaped, for which 2.3.13 prints a command that
 * does not find it, as recorded in
 * fixtures/directory-escaped-name-results.json, the commands with a
 * directory whose name has a character that is not seen as what it is, for which
 * 2.3.13 prints a command with the name in it, as recorded in
 * fixtures/unseen-directory-results.json, and the commands with a name
 * that holds a backslash, which 2.3.13 shows as it shows another name, as
 * recorded in fixtures/backslash-name-results.json.
 * The 2.3.15 notes give the commands with a directory whose name has a character
 * that is not seen as what it is, for which 2.3.14 prints no command and does not
 * say why, as recorded in fixtures/unseen-reason-results.json.
 * The 2.3.16 notes give the commands with such a directory that holds a named
 * pipe, which 2.3.15 does not say to leave out, as recorded in
 * fixtures/unseen-pipe-results.json. 2.3.16 is not released: its notes are held
 * to this tree as well, so a change that gives a recorded call, input or command
 * another result fails here until the notes of the next version give it.
 * Each version has its file: the version in package.json needs one.
 */

import fs, { mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { execFileSync } from 'node:child_process';
import { devNull, tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { Readable } from 'node:stream';
import { inspect } from 'node:util';
import { run } from '../cli';
import * as library from '..';
import { RegistryIntelligenceCache } from '../registry';
import * as guardAdapter from '../classifier/guard-client/nanomind-adapter';

const ROOT = join(__dirname, '..', '..');

type Version = '2.2.3' | '2.3.0' | '2.3.1' | '2.3.2' | '2.3.3' | '2.3.4' | '2.3.5' | '2.3.6' | '2.3.7' | '2.3.8' | '2.3.9' | '2.3.10' | '2.3.11' | '2.3.12' | '2.3.13' | '2.3.14' | '2.3.15' | '2.3.16';
type Recorded = Record<'2.2.3' | '2.3.0' | '2.3.1', string>;

const { calls, places } = JSON.parse(
  readFileSync(join(__dirname, 'fixtures', 'published-results.json'), 'utf8'),
) as { calls: Array<Recorded & { call: string }>; places: Array<Recorded & { input: string }> };

const { commit, labelled } = JSON.parse(
  readFileSync(join(__dirname, 'fixtures', 'label-results.json'), 'utf8'),
) as { commit: string; labelled: Array<Record<'input' | '2.3.1' | '2.3.2', string>> };

const help = JSON.parse(readFileSync(join(__dirname, 'fixtures', 'help-results.json'), 'utf8')) as {
  commits: Record<'2.3.2' | '2.3.3', string>;
  usage: string[];
  commands: Array<Record<'command' | '2.3.1' | '2.3.2' | '2.3.3', string>>;
};

const helpArguments = JSON.parse(
  readFileSync(join(__dirname, 'fixtures', 'help-argument-results.json'), 'utf8'),
) as {
  commits: Record<'2.3.3' | '2.3.4', string>;
  commands: Array<Record<'command' | '2.3.3' | '2.3.4', string>>;
};

const helpVersionArguments = JSON.parse(
  readFileSync(join(__dirname, 'fixtures', 'help-version-argument-results.json'), 'utf8'),
) as {
  commits: Record<'2.3.4' | '2.3.5', string>;
  commands: Array<Record<'command' | '2.3.4' | '2.3.5', string>>;
};

const missingContent = JSON.parse(
  readFileSync(join(__dirname, 'fixtures', 'missing-content-results.json'), 'utf8'),
) as { commit: string; calls: Array<Record<'call' | '2.3.5' | '2.3.6', string>> };

const optionKeys = JSON.parse(
  readFileSync(join(__dirname, 'fixtures', 'option-key-results.json'), 'utf8'),
) as {
  commits: Record<'2.3.6' | '2.3.7', string>;
  options: Array<Record<'call' | '2.3.6' | '2.3.7', string>>;
  text: Array<Record<'call' | '2.3.6' | '2.3.7', string>>;
  views: Array<Record<'call' | '2.3.6' | '2.3.7', string>>;
};

const sessionOptionKeys = JSON.parse(
  readFileSync(join(__dirname, 'fixtures', 'session-option-key-results.json'), 'utf8'),
) as { commits: Record<'2.3.7' | '2.3.8', string>; calls: Array<Record<'call' | '2.3.7' | '2.3.8', string>> };

const repeated = JSON.parse(
  readFileSync(join(__dirname, 'fixtures', 'repeated-finding-results.json'), 'utf8'),
) as {
  commits: Record<'2.3.7' | '2.3.8', string>;
  inputs: Array<Record<'input' | '2.3.7' | '2.3.8', string>>;
};

const sessionOptions = JSON.parse(
  readFileSync(join(__dirname, 'fixtures', 'session-options-results.json'), 'utf8'),
) as { commits: Record<'2.3.8' | '2.3.9', string>; calls: Array<Record<'call' | '2.3.8' | '2.3.9', string>> };

const warmOptions = JSON.parse(
  readFileSync(join(__dirname, 'fixtures', 'warm-options-results.json'), 'utf8'),
) as { commits: Record<'2.3.9' | '2.3.10', string>; calls: Array<Record<'call' | '2.3.9' | '2.3.10', string>> };

const noCommand = JSON.parse(
  readFileSync(join(__dirname, 'fixtures', 'no-command-results.json'), 'utf8'),
) as {
  commits: Record<'2.3.9' | '2.3.10', string>;
  commands: Array<Record<'command' | '2.3.9' | '2.3.10', string>>;
};

const missingScan = JSON.parse(
  readFileSync(join(__dirname, 'fixtures', 'missing-scan-results.json'), 'utf8'),
) as {
  commits: Record<'2.3.10' | '2.3.11', string>;
  directory: { files: string[]; directories: string[] };
  commands: Array<Record<'command' | '2.3.10' | '2.3.11', string>>;
};

const directoryHint = JSON.parse(
  readFileSync(join(__dirname, 'fixtures', 'directory-hint-results.json'), 'utf8'),
) as {
  commits: Record<'2.3.11' | '2.3.12', string>;
  directory: { files: string[]; directories: string[] };
  commands: Array<Record<'command' | '2.3.11' | '2.3.12', string>>;
};

const outsideAscii = JSON.parse(
  readFileSync(join(__dirname, 'fixtures', 'outside-ascii-results.json'), 'utf8'),
) as {
  commits: Record<'2.3.11' | '2.3.12', string>;
  directory: { files: string[]; directories: string[] };
  commands: Array<Record<'command' | '2.3.11' | '2.3.12', string>>;
};

const directoryLeftOut = JSON.parse(
  readFileSync(join(__dirname, 'fixtures', 'directory-left-out-results.json'), 'utf8'),
) as {
  commits: Record<'2.3.12' | '2.3.13', string>;
  directory: { files: string[]; directories: string[] };
  commands: Array<Record<'command' | '2.3.12' | '2.3.13', string>>;
};

const unseenCharacter = JSON.parse(
  readFileSync(join(__dirname, 'fixtures', 'unseen-character-results.json'), 'utf8'),
) as {
  commits: Record<'2.3.12' | '2.3.13', string>;
  directory: { files: string[]; directories: string[] };
  commands: Array<Record<'command' | '2.3.12' | '2.3.13', string>>;
};

const emptyInput = JSON.parse(
  readFileSync(join(__dirname, 'fixtures', 'empty-input-results.json'), 'utf8'),
) as {
  commits: Record<'2.3.12' | '2.3.13', string>;
  directory: { files: string[] };
  commands: Array<Record<'command' | '2.3.12' | '2.3.13', string>>;
};

const directoryPipe = JSON.parse(
  readFileSync(join(__dirname, 'fixtures', 'directory-pipe-results.json'), 'utf8'),
) as {
  commits: Record<'2.3.13' | '2.3.14', string>;
  directory: { files: string[]; pipes: string[] };
  commands: Array<Record<'command' | '2.3.13' | '2.3.14', string>>;
};

const directoryEscapedName = JSON.parse(
  readFileSync(join(__dirname, 'fixtures', 'directory-escaped-name-results.json'), 'utf8'),
) as {
  commits: Record<'2.3.13' | '2.3.14', string>;
  directory: { files: string[]; directories: string[] };
  commands: Array<Record<'command' | '2.3.13' | '2.3.14', string>>;
};

const unseenDirectory = JSON.parse(
  readFileSync(join(__dirname, 'fixtures', 'unseen-directory-results.json'), 'utf8'),
) as {
  commits: Record<'2.3.13' | '2.3.14', string>;
  directory: { files: string[]; directories: string[] };
  commands: Array<Record<'command' | '2.3.13' | '2.3.14', string>>;
};

const backslashName = JSON.parse(
  readFileSync(join(__dirname, 'fixtures', 'backslash-name-results.json'), 'utf8'),
) as {
  commits: Record<'2.3.13' | '2.3.14', string>;
  files: Record<string, string>;
  commands: Array<Record<'command' | '2.3.13' | '2.3.14', string>>;
};

const unseenReason = JSON.parse(
  readFileSync(join(__dirname, 'fixtures', 'unseen-reason-results.json'), 'utf8'),
) as {
  commits: Record<'2.3.14' | '2.3.15', string>;
  directory: { files: string[]; directories: string[] };
  commands: Array<Record<'command' | '2.3.14' | '2.3.15', string>>;
};

const unseenPipe = JSON.parse(
  readFileSync(join(__dirname, 'fixtures', 'unseen-pipe-results.json'), 'utf8'),
) as {
  commits: Record<'2.3.15' | '2.3.16', string>;
  directory: { files: string[]; pipes: string[] };
  commands: Array<Record<'command' | '2.3.15' | '2.3.16', string>>;
};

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

describe('the 2.3.2 release notes', () => {
  it('say before the first section that a CLEAN input can now fail a gate', () => {
    const intro = flat(notes('2.3.2').slice(0, notes('2.3.2').indexOf('\n## ')));
    expect(intro).toContain('text that is `CLEAN` on 2.3.1, exit `0`, can be a `VIOLATION` on 2.3.2, exit `1`');
    expect(intro).toContain(`\`${commit}\``);
  });

  it('give each labelled identifier the result recorded for each version', () => {
    expect(rows(section('2.3.2', 'Labelled identifiers that 2.3.2 reports'))).toEqual(
      labelled.map(({ input, ...results }) => ({ 'Input to aicomply scan': input, ...results })),
    );
  });

  it('show an input that turns from CLEAN to a finding for each class whose rule changed', () => {
    const turned = labelled.filter((r) => r['2.3.1'] === 'CLEAN, exit 0' && r['2.3.2'].endsWith(', exit 1'));
    const patterns = turned.map((r) => /\[(.+)\]/.exec(r['2.3.2'])?.[1]);
    expect([...new Set(patterns)]).toEqual(['SSN ssn-labelled', 'PASSPORT passport', 'MRN mrn', 'NPI npi']);
  });
});

describe('the 2.3.3 release notes', () => {
  it('say before the first section what changes, from which commits, and where the verdict changes are', () => {
    const intro = flat(notes('2.3.3').slice(0, notes('2.3.3').indexOf('\n## ')));
    expect(intro).toContain('`aicomply help` prints the help, exit `0`, where 2.3.2 refuses it as an unknown command, exit `2`');
    expect(intro).toContain('It changes no verdict.');
    expect(intro).toContain('(./2.3.2.md)');
    for (const commit of Object.values(help.commits)) expect(intro).toContain(`\`${commit}\``);
  });

  it('give each help command the result recorded for each version', () => {
    expect(rows(section('2.3.3', '`aicomply help` prints the help'))).toEqual(
      help.commands.map(({ command, ...results }) => ({ Command: command, ...results })),
    );
  });
});

describe('the 2.3.4 release notes', () => {
  it('say before the first section what changes, from which commits, and that no verdict does', () => {
    const intro = flat(notes('2.3.4').slice(0, notes('2.3.4').indexOf('\n## ')));
    expect(intro).toContain(
      '`aicomply help` with an argument after its command is a usage error, exit `2`, where 2.3.3 ignores the argument and prints the help, exit `0`',
    );
    expect(intro).toContain('It changes no verdict.');
    expect(intro).toContain('(./2.3.3.md)');
    for (const commit of Object.values(helpArguments.commits)) expect(intro).toContain(`\`${commit}\``);
  });

  it('give each help command the result recorded for each version', () => {
    expect(rows(section('2.3.4', '`aicomply help` refuses an argument after its command'))).toEqual(
      helpArguments.commands.map(({ command, ...results }) => ({ Command: command, ...results })),
    );
  });

  it('show a command that turns from the help to a usage error, and one that stays as it is', () => {
    const turned = helpArguments.commands.filter((c) => c['2.3.3'].endsWith(', exit 0') && c['2.3.4'].endsWith(', exit 2'));
    expect(turned.map((c) => c.command)).toContain('aicomply help scan extra');
    for (const c of turned) expect(c['2.3.4']).toMatch(/^unexpected argument '.+' after 'help (scan|help)', exit 2$/);
    const same = helpArguments.commands.filter((c) => c['2.3.3'] === c['2.3.4']);
    expect(same.map((c) => c.command)).toEqual(expect.arrayContaining(['aicomply help', 'aicomply help scan']));
  });

  // The 2.3.3 notes and these record the same version from the same commit.
  it('give 2.3.3 the results the 2.3.3 notes give it, for the commands both list', () => {
    expect(helpArguments.commits['2.3.3']).toBe(help.commits['2.3.3']);
    const before = new Map(help.commands.map((c) => [c.command, c['2.3.3']]));
    const both = helpArguments.commands.filter((c) => before.has(c.command));
    expect(both).not.toEqual([]);
    expect(both.filter((c) => before.get(c.command) !== c['2.3.3'])).toEqual([]);
  });
});

describe('the 2.3.5 release notes', () => {
  it('say before the first section what changes, from which commits, and that no verdict does', () => {
    const intro = flat(notes('2.3.5').slice(0, notes('2.3.5').indexOf('\n## ')));
    expect(intro).toContain(
      '`--help` or `--version` beside an unknown command or an input of `scan` is a usage error, exit `2`, where 2.3.4 ignores the argument and prints the help or the version, exit `0`',
    );
    expect(intro).toContain('It changes no verdict.');
    expect(intro).toContain('(./2.3.4.md)');
    for (const commit of Object.values(helpVersionArguments.commits)) expect(intro).toContain(`\`${commit}\``);
  });

  it('give each command the result recorded for each version', () => {
    expect(rows(section('2.3.5', '`--help` and `--version` refuse an argument they do not use'))).toEqual(
      helpVersionArguments.commands.map(({ command, ...results }) => ({ Command: command, ...results })),
    );
  });

  it('show commands that turn from exit 0 to a usage error, and ones that stay as they are', () => {
    const { commands } = helpVersionArguments;
    const turned = commands.filter((c) => c['2.3.4'].endsWith(', exit 0') && c['2.3.5'].endsWith(', exit 2'));
    expect(turned.map((c) => c.command)).toEqual(
      expect.arrayContaining(['aicomply --help bogus', 'aicomply scan --help extra', 'aicomply --version extra']),
    );
    for (const c of turned) expect(c['2.3.5']).toMatch(/^(unknown command|unexpected argument) '.+'.*, exit 2$/);
    const same = commands.filter((c) => c['2.3.4'] === c['2.3.5']);
    expect(same.map((c) => c.command)).toEqual(expect.arrayContaining(['aicomply --help', 'aicomply --version']));
    expect(turned.length + same.length).toBe(commands.length);
  });

  // The 2.3.4 notes and these take 2.3.4 from two commits with the same source.
  it('give 2.3.4 the results the 2.3.4 notes give it, for the commands both list', () => {
    const before = new Map(helpArguments.commands.map((c) => [c.command, c['2.3.4']]));
    const both = helpVersionArguments.commands.filter((c) => before.has(c.command));
    expect(both).not.toEqual([]);
    expect(both.filter((c) => before.get(c.command) !== c['2.3.4'])).toEqual([]);
  });
});

describe('the 2.3.6 release notes', () => {
  it('say before the first section what changes, from which commit, and which verdicts stay', () => {
    const intro = flat(notes('2.3.6').slice(0, notes('2.3.6').indexOf('\n## ')));
    expect(intro).toContain(
      '`comply()` with an options object that has no `content` rejects with a `TypeError`, where 2.3.5 returns `CLEAN`',
    );
    expect(intro).toContain('The verdict of a call whose `content` is a string does not change');
    expect(intro).toContain('(./2.3.5.md)');
    expect(intro).toContain(`\`${missingContent.commit}\``);
  });

  it('give each call the result recorded for each version', () => {
    expect(rows(section('2.3.6', '`comply()` refuses an options object with no `content`'))).toEqual(
      missingContent.calls.map(({ call, ...results }) => ({ Call: call, ...results })),
    );
  });

  it('show calls that turn from CLEAN to a TypeError, and ones that stay as they are', () => {
    const { calls: recorded } = missingContent;
    const turned = recorded.filter((c) => c['2.3.5'] !== c['2.3.6']);
    expect(turned.map((c) => c.call)).toEqual(
      expect.arrayContaining(['comply({})', "comply({ contents: 'SSN: 123-45-6789' })"]),
    );
    for (const c of turned) {
      expect(c['2.3.5']).toBe('CLEAN');
      expect(c['2.3.6']).toBe('TypeError: comply: options.content must be a string (got undefined)');
    }
    const same = recorded.filter((c) => c['2.3.5'] === c['2.3.6']);
    expect(same.map((c) => c.call)).toEqual(
      expect.arrayContaining(["comply('')", "comply({ content: '' })", "comply({ content: 'SSN: 123-45-6789' })"]),
    );
  });
});

/**
 * What `call` gives on this tree, in the words of the fixtures: the verdict and
 * the finding of the pattern pack, the matches of a scan, the normalized content,
 * 'a session' for a ClassificationSession, 'a cache' for a
 * RegistryIntelligenceCache, or the error.
 */
async function resultOf(call: string): Promise<string> {
  type Found = { type: string; patternId?: string };
  const found = (list: Found[]): string[] =>
    list.filter((item) => item.patternId !== undefined).map((item) => `${item.type} ${item.patternId}`);
  const names = [
    'comply',
    'normalize',
    'classifyDualLayer',
    'classifyWithRegex',
    'scanPatterns',
    'scanEachPattern',
    'ClassificationSession',
    'warmRegistryCache',
  ] as const;
  try {
    const result = (await new Function(...names, `return ${call};`)(...names.map((name) => library[name]))) as
      | Found[]
      | { matches: Found[] }
      | ReturnType<typeof library.normalize>
      | { verdict: string; violations: Found[] }
      | library.ClassificationSession
      | library.RegistryIntelligenceCache;
    if (result instanceof library.ClassificationSession) return 'a session';
    if (result instanceof library.RegistryIntelligenceCache) return 'a cache';
    if (Array.isArray(result)) return found(result).join(', ') || 'no match';
    if ('matches' in result) return found(result.matches).join(', ') || 'no match';
    if ('decodedExtractions' in result) return `normalizedContent: ${inspect(result.normalizedContent)}`;
    return [result.verdict, ...found(result.violations)].join(', ');
  } catch (error) {
    return `${(error as Error).name}: ${(error as Error).message}`;
  }
}

describe('the 2.3.7 release notes', () => {
  const { options, text, views } = optionKeys;
  const optionsHeading = 'A misspelled option key is rejected';
  const textHeading = '`classifyWithRegex()`, `scanPatterns()` and `scanEachPattern()` refuse content that is not a string';
  const viewsHeading = '`normalize()` and `classifyDualLayer()` refuse content that is not a string';

  it('say before the first section what changes, from which commits, and which verdicts stay', () => {
    const intro = flat(notes('2.3.7').slice(0, notes('2.3.7').indexOf('\n## ')));
    expect(intro).toContain('2.3.7 is a patch release that changes three results of the library');
    expect(intro).toContain(
      '`comply()` with a misspelled option key, such as `policypack` or `useGaurd`, rejects with a `TypeError`, where 2.3.6 ignores the key and answers without the option',
    );
    expect(intro).toContain(
      '`classifyWithRegex()`, `scanPatterns()` and `scanEachPattern()` throw a `TypeError` for content that is not a string, where 2.3.6 scans it as if it were text: `CLEAN` or no match for no argument, `null`, a number or an options object',
    );
    expect(intro).toContain(
      '`normalize()` throws and `classifyDualLayer()` rejects with a `TypeError` that names the function for content that is not a string, where 2.3.6 returns a result for some such values and fails on the others with an internal error',
    );
    expect(intro).toContain(
      'The verdict of a call whose content is a string and whose options are spelled as the package spells them does not change',
    );
    expect(intro).toContain('(./2.3.6.md)');
    for (const commit of Object.values(optionKeys.commits)) expect(intro).toContain(`\`${commit}\``);
  });

  it('give each call the result recorded for each version', () => {
    expect(rows(section('2.3.7', optionsHeading))).toEqual(
      options.map(({ call, ...results }) => ({ Call: call, ...results })),
    );
    expect(rows(section('2.3.7', textHeading))).toEqual(text.map(({ call, ...results }) => ({ Call: call, ...results })));
    expect(rows(section('2.3.7', viewsHeading))).toEqual(views.map(({ call, ...results }) => ({ Call: call, ...results })));
  });

  it('show the calls of the release walk, turned from an answer to a TypeError that names the option', () => {
    const turned = options.filter((c) => c['2.3.6'] !== c['2.3.7']);
    expect(turned.map((c) => [c.call, c['2.3.6']])).toEqual(
      expect.arrayContaining([
        ["comply({ content: 'SSN: 123-45-6789', policypack: 'default' })", 'VIOLATION, SSN ssn'],
        ["comply({ content: 'hi', useGaurd: false })", 'CLEAN'],
      ]),
    );
    for (const c of turned) {
      expect(answered(c['2.3.6'])).toBe(true);
      expect(c['2.3.7']).toMatch(
        /^TypeError: (comply: options|comply: dualLayerOptions|classifyDualLayer: options) has no option '.+'; did you mean '.+'\?$/,
      );
    }
    // Each function that reads the options is shown: comply() on both arguments, and classifyDualLayer().
    for (const where of ['comply: options', 'comply: dualLayerOptions', 'classifyDualLayer: options']) {
      expect(turned.filter((c) => c['2.3.7'].startsWith(`TypeError: ${where} has`))).not.toEqual([]);
    }
    const same = options.filter((c) => c['2.3.6'] === c['2.3.7']);
    expect(same.map((c) => [c.call, c['2.3.7']])).toEqual(
      expect.arrayContaining([
        ["comply({ content: 'SSN: 123-45-6789', policyPack: 'default' })", 'DENY, SSN ssn'],
        ["comply({ content: 'SSN: 123-45-6789', role: 'user', id: 'm1' })", 'VIOLATION, SSN ssn'],
      ]),
    );
  });

  it('show the text functions turned from an answer to a TypeError, each of the three', () => {
    const turned = text.filter((c) => c['2.3.6'] !== c['2.3.7']);
    for (const name of ['classifyWithRegex', 'scanPatterns', 'scanEachPattern']) {
      expect(turned.map((c) => c.call)).toEqual(
        expect.arrayContaining([`${name}()`, `${name}({ content: 'SSN: 123-45-6789' })`]),
      );
      const same = text.filter((c) => c['2.3.6'] === c['2.3.7'] && c.call.startsWith(`${name}(`));
      expect(same.map((c) => c.call)).toEqual(expect.arrayContaining([`${name}('')`, `${name}('SSN: 123-45-6789')`]));
    }
    for (const c of turned) {
      expect(answered(c['2.3.6'])).toBe(true);
      expect(c['2.3.7']).toMatch(/^TypeError: (classifyWithRegex|scanPatterns|scanEachPattern): content must be a string \(got \w+\)$/);
    }
  });

  it('show normalize() and classifyDualLayer() turned from an answer or an internal error to a TypeError that names them', () => {
    const turned = views.filter((c) => c['2.3.6'] !== c['2.3.7']);
    // Calls 2.3.6 answers: the two of the release walk, and text in an options object called CLEAN.
    expect(turned.filter((c) => answered(c['2.3.6'])).map((c) => [c.call, c['2.3.6']])).toEqual(
      expect.arrayContaining([
        ['normalize(42)', 'normalizedContent: 42'],
        ["classifyDualLayer(new String('SSN: 123-45-6789'))", 'VIOLATION, SSN ssn'],
        ["classifyDualLayer({ content: 'SSN: 123-45-6789' }, { useGuard: false })", 'CLEAN'],
      ]),
    );
    for (const c of turned) {
      expect(c['2.3.6']).not.toContain('content must be a string');
      expect(c['2.3.7']).toMatch(/^TypeError: (normalize|classifyDualLayer): content must be a string \(got \w+\)$/);
    }
    const same = views.filter((c) => c['2.3.6'] === c['2.3.7']);
    expect(same.map((c) => c.call)).toEqual(
      ['normalize', 'classifyDualLayer'].flatMap((name) => [`${name}('')`, `${name}('SSN: 123-45-6789')`]),
    );
  });

  it('show a refused call of each function that docs/verdicts.md says takes the text itself', () => {
    const listed = /The functions that take the text itself as their first argument, (.+?), reject/.exec(
      flat(read('docs', 'verdicts.md')),
    )?.[1];
    const names = [...(listed ?? '').matchAll(/`(\w+)\(\)`/g)].map((m) => m[1]);
    expect(names).toEqual(expect.arrayContaining(['classifyDualLayer', 'normalize']));
    const refused = rows(notes('2.3.7')).map((r) => r['2.3.7']);
    const missing = names.filter((name) => !refused.some((r) => r?.startsWith(`TypeError: ${name}: content must be a string`)));
    expect(missing).toEqual([]);
  });

  // The 2.3.6 notes take 2.3.6 from the source they were written against, these from its release commit.
  it('give 2.3.6 the results the 2.3.6 notes give it, for the calls both list', () => {
    const before = new Map(missingContent.calls.map((c) => [c.call, c['2.3.6']]));
    const both = options.filter((c) => before.has(c.call));
    expect(both).not.toEqual([]);
    expect(both.filter((c) => before.get(c.call) !== c['2.3.6'])).toEqual([]);
  });

  // A released version keeps its notes: what changes after its release is not written into them.
  it('leave the 2.3.6 notes without the changes that 2.3.6 does not have', () => {
    expect(optionKeys.commits).toEqual({ '2.3.6': 'a871008', '2.3.7': 'd6e04a9' });
    expect(flat(notes('2.3.6'))).not.toMatch(/has no option|did you mean|(normalize|classifyDualLayer|classifyWithRegex|scanPatterns|scanEachPattern): content must be/);
    expect(flat(notes('2.3.6'))).toContain('2.3.6 is a patch release that changes one result');
  });
});

describe('the 2.3.8 release notes', () => {
  const { calls: sessionCalls, commits } = sessionOptionKeys;
  const heading = '`ClassificationSession.create()` rejects a misspelled option key';
  const listed = "[{ name: 'a', type: 'mcp_server' }]";

  it('say before the first section what changes, from which commits, and what stays', () => {
    const intro = flat(notes('2.3.8').slice(0, notes('2.3.8').indexOf('\n## ')));
    expect(intro).toContain(
      '`ClassificationSession.create()` with a misspelled option key, such as `sourcePackage` or `gaurdOptions`, rejects with a `TypeError`, where 2.3.7 ignores the key and creates the session without the option',
    );
    expect(intro).toContain('A session created with options spelled as the package spells them is the session 2.3.7 creates');
    expect(intro).toContain('(./2.3.7.md)');
    for (const commit of Object.values(commits)) expect(intro).toContain(`\`${commit}\``);
  });

  it('give each call the result recorded for each version', () => {
    expect(rows(section('2.3.8', heading))).toEqual(sessionCalls.map(({ call, ...results }) => ({ Call: call, ...results })));
  });

  it('show the calls of the release walk, turned from a session to a TypeError that names the option', () => {
    const turned = sessionCalls.filter((c) => c['2.3.7'] !== c['2.3.8']);
    expect(turned.map((c) => c.call)).toEqual(
      expect.arrayContaining([
        `ClassificationSession.create({ sourcePackage: ${listed} })`,
        "ClassificationSession.create({ gaurdOptions: { baseUrl: 'http://x' } })",
      ]),
    );
    for (const c of turned) {
      expect(c['2.3.7']).toBe('a session');
      expect(c['2.3.8']).toMatch(/^TypeError: ClassificationSession\.create: options has no option '.+'; did you mean '.+'\?$/);
    }
    // Each option of create() is shown as the one a misspelled key is close to.
    for (const option of ['baseUrl', 'cacheTtlMs', 'timeoutMs', 'sourcePackages', 'guardOptions']) {
      expect(turned.filter((c) => c['2.3.8'].endsWith(`did you mean '${option}'?`))).not.toEqual([]);
    }
    const same = sessionCalls.filter((c) => c['2.3.7'] === c['2.3.8']);
    expect(same.map((c) => [c.call, c['2.3.8']])).toEqual(
      expect.arrayContaining([
        ['ClassificationSession.create()', 'a session'],
        [`ClassificationSession.create({ sourcePackages: ${listed} })`, 'a session'],
        ["ClassificationSession.create({ guardOptions: { baseUrl: 'http://x' } })", 'a session'],
        ["ClassificationSession.create({ name: 'support', id: 7 })", 'a session'],
      ]),
    );
  });

  it('say which functions still ignore a misspelled key', () => {
    expect(flat(section('2.3.8', 'What does not change'))).toContain(
      '`warmRegistryCache()` and `new RegistryIntelligenceCache()` read their options by name, as in 2.3.7: a misspelled key there is still ignored.',
    );
  });

  // A released version keeps its notes: what changes after its release is not written into them.
  it('leave the 2.3.7 notes without the change that 2.3.7 does not have', () => {
    expect(commits['2.3.7']).toBe('d6e04a9');
    expect(flat(notes('2.3.7'))).not.toMatch(/ClassificationSession\.create|gaurdOptions/);
    expect(flat(notes('2.3.7'))).toContain('2.3.7 is a patch release that changes three results');
  });

  it('say before the first section what changes, from which commits, and that no verdict does', () => {
    const intro = flat(notes('2.3.8').slice(0, notes('2.3.8').indexOf('\n## ')));
    expect(intro).toContain('is one finding, where 2.3.7 reports it twice at the same place');
    expect(intro).toContain('It changes no verdict and no exit code.');
    expect(intro).toContain('(./2.3.7.md)');
    for (const commit of Object.values(repeated.commits)) expect(intro).toContain(`\`${commit}\``);
  });

  it('give each input the result recorded for each version', () => {
    const shown = (input: string): string =>
      input.includes('\n') ? `The line ${input.replace('\n', ' above the line ')}` : input;
    expect(rows(section('2.3.8', 'A value is reported once at its place'))).toEqual(
      repeated.inputs.map(({ input, ...results }) => ({ 'Input to aicomply scan': shown(input), ...results })),
    );
  });

  it('show inputs that lose the repeat and nothing else, and ones that stay as they are', () => {
    const turned = repeated.inputs.filter((r) => r['2.3.7'] !== r['2.3.8']);
    expect(turned.map((r) => r.input)).toContain('api_key=example-key-000001\n4111 1111 1111 1111');
    const listed = (result: string): string[] => result.replace(/^\d+ findings?: |, exit 1$/g, '').split('; ');
    for (const r of turned) {
      expect(listed(r['2.3.7']).filter((f) => !f.includes(' view compact '))).toEqual(listed(r['2.3.8']));
    }
    expect(turned.length).toBeLessThan(repeated.inputs.length);
  });
});

describe('the 2.3.9 release notes', () => {
  const { calls: sessionCalls, commits } = sessionOptions;
  const heading = '`ClassificationSession.create()` rejects a value that is not an options object';

  it('say before the first section what changes, from which commits, and what stays', () => {
    const intro = flat(notes('2.3.9').slice(0, notes('2.3.9').indexOf('\n## ')));
    expect(intro).toContain(
      '`ClassificationSession.create()` with a value that is not an options object, such as a string, a number or an array, rejects with a `TypeError`, where 2.3.8 creates a session with every option at its default',
    );
    expect(intro).toContain('A session created with an options object, or with no argument, is the session 2.3.8 creates');
    expect(intro).toContain('(./2.3.8.md)');
    for (const commit of Object.values(commits)) expect(intro).toContain(`\`${commit}\``);
  });

  it('give each call the result recorded for each version', () => {
    expect(rows(section('2.3.9', heading))).toEqual(sessionCalls.map(({ call, ...results }) => ({ Call: call, ...results })));
  });

  it('show the calls of the release walk, turned to a TypeError that says what create() takes', () => {
    const turned = sessionCalls.filter((c) => c['2.3.8'] !== c['2.3.9']);
    expect(turned.map((c) => c.call)).toEqual(
      expect.arrayContaining(['null', "'x'", '5', '[]'].map((value) => `ClassificationSession.create(${value})`)),
    );
    for (const c of turned) {
      if (c.call === 'ClassificationSession.create(null)') expect(c['2.3.8']).toMatch(/^TypeError: Cannot destructure /);
      else expect(c['2.3.8']).toBe('a session');
      expect(c['2.3.9']).toMatch(/^TypeError: ClassificationSession\.create: options must be an object like \{.+\}, got .+$/);
    }
    const same = sessionCalls.filter((c) => c['2.3.8'] === c['2.3.9'] && c['2.3.9'] === 'a session');
    expect(same.map((c) => c.call)).toEqual(
      expect.arrayContaining(['', 'undefined', '{}'].map((value) => `ClassificationSession.create(${value})`)),
    );
  });

  // A released version keeps its notes: what changes after its release is not written into them.
  it('leave the 2.3.8 notes without the change that 2.3.8 does not have', () => {
    expect(commits['2.3.8']).toBe('549277a');
    expect(flat(notes('2.3.8'))).not.toMatch(/options must be an object/);
    expect(flat(notes('2.3.8'))).toContain('2.3.8 is a patch release that changes one result of the library and one count');
  });
});

describe('the 2.3.10 release notes', () => {
  const { calls: warmCalls, commits } = warmOptions;
  const heading = '`warmRegistryCache()` rejects a value that is not an options object';
  const { commands } = noCommand;
  const commandHeading = '`--json` and `--quiet` with no command are a usage error on stderr';

  it('say before the first section what changes, from which commits, and what stays', () => {
    const intro = flat(notes('2.3.10').slice(0, notes('2.3.10').indexOf('\n## ')));
    expect(intro).toContain(
      '`warmRegistryCache()` with a value that is not an options object, such as a string, a number or an array, rejects with a `TypeError`, where 2.3.9 warms a cache with every option at its default',
    );
    expect(intro).toContain('A cache warmed with an options object, or with no argument, is the cache 2.3.9 warms');
    expect(intro).toContain('(./2.3.9.md)');
    for (const commit of Object.values(commits)) expect(intro).toContain(`\`${commit}\``);
  });

  it('give each call the result recorded for each version', () => {
    expect(rows(section('2.3.10', heading))).toEqual(warmCalls.map(({ call, ...results }) => ({ Call: call, ...results })));
  });

  it('show the calls of the release walk, turned to a TypeError that says what warmRegistryCache() takes', () => {
    const turned = warmCalls.filter((c) => c['2.3.9'] !== c['2.3.10']);
    expect(turned.map((c) => c.call)).toEqual(
      expect.arrayContaining(['null', "'x'", '[]'].map((value) => `warmRegistryCache(${value})`)),
    );
    for (const c of turned) {
      if (c.call === 'warmRegistryCache(null)') expect(c['2.3.9']).toMatch(/^TypeError: Cannot read properties of null /);
      else expect(c['2.3.9']).toBe('a cache');
      expect(c['2.3.10']).toMatch(/^TypeError: warmRegistryCache: options must be an object like \{.+\}, got .+$/);
    }
    const same = warmCalls.filter((c) => c['2.3.9'] === c['2.3.10'] && c['2.3.10'] === 'a cache');
    expect(same.map((c) => c.call)).toEqual(
      expect.arrayContaining(['', 'undefined', '{}'].map((value) => `warmRegistryCache(${value})`)),
    );
  });

  it('say what is still not checked', () => {
    const stays = flat(section('2.3.10', 'What does not change'));
    expect(stays).toContain('`warmRegistryCache()` still ignores a misspelled option key');
    expect(stays).toContain('`new RegistryIntelligenceCache()` does not check the value it is given as options');
  });

  it('say before the first section what changes, from which commits, and that no verdict does', () => {
    const intro = flat(notes('2.3.10').slice(0, notes('2.3.10').indexOf('\n## ')));
    expect(intro).toContain(
      '`--json` or `--quiet` with no command is a usage error with a line on stderr and nothing on stdout, where 2.3.9 prints the help on stdout and nothing on stderr',
    );
    expect(intro).toContain('The exit code is `2` in both.');
    expect(intro).toContain('It changes no verdict.');
    expect(intro).toContain('(./2.3.9.md)');
    for (const commit of Object.values(noCommand.commits)) expect(intro).toContain(`\`${commit}\``);
  });

  it('give each command the result recorded for each version', () => {
    expect(rows(section('2.3.10', commandHeading))).toEqual(
      commands.map(({ command, ...results }) => ({ Command: command, ...results })),
    );
  });

  it('show the command of the release walk, turned from the help to a usage error, and ones that stay as they are', () => {
    const turned = commands.filter((c) => c['2.3.9'] !== c['2.3.10']);
    expect(turned.map((c) => c.command)).toEqual(
      expect.arrayContaining(['aicomply --json', 'aicomply --quiet', 'aicomply -q', 'aicomply --json --quiet']),
    );
    for (const c of turned) {
      expect(c['2.3.9']).toBe('the general help, exit 2');
      expect(c['2.3.10']).toMatch(/^no command given with --(json|quiet).*; the one command is scan, as in 'aicomply scan --(json|quiet)', exit 2$/);
    }
    const same = commands.filter((c) => c['2.3.9'] === c['2.3.10']);
    expect(same.map((c) => c.command)).toEqual(
      expect.arrayContaining(['aicomply', 'aicomply --help', 'aicomply --json --help', 'aicomply --json --version']),
    );
    expect(turned.length + same.length).toBe(commands.length);
  });

  it('give the whole line of the usage error, as the CLI writes it', () => {
    const line = "aicomply: no command given with --json; the one command is scan, as in 'aicomply scan --json'. Try 'aicomply --help'.";
    expect(section('2.3.10', commandHeading)).toContain(`\`${line}\``);
    expect(flat(read('docs', 'commands.md'))).toContain(`\`${line}\``);
  });

  // The 2.3.5 notes and these take the commands both list from two releases: none changed between them.
  it('give 2.3.9 the results the 2.3.5 notes give 2.3.5, for the commands both list', () => {
    const before = new Map(helpVersionArguments.commands.map((c) => [c.command, c['2.3.5']]));
    const both = commands.filter((c) => before.has(c.command));
    expect(both).not.toEqual([]);
    expect(both.filter((c) => before.get(c.command) !== c['2.3.9'])).toEqual([]);
  });

  // A released version keeps its notes: what changes after its release is not written into them.
  it('leave the 2.3.9 notes without the change that 2.3.9 does not have', () => {
    expect(commits['2.3.9']).toBe('4c727d2');
    expect(flat(notes('2.3.9'))).not.toMatch(/warmRegistryCache: options must be/);
    expect(flat(notes('2.3.9'))).toContain('`warmRegistryCache()` and `new RegistryIntelligenceCache()` do not check the value');
    expect(flat(notes('2.3.9'))).not.toMatch(/no command/);
    expect(flat(notes('2.3.9'))).toContain('`aicomply scan` and the other commands give the output and exit code of 2.3.8.');
  });
});

describe('the 2.3.11 release notes', () => {
  const { commands, commits } = missingScan;
  const heading = 'An input in the place of the command names `scan` as the command to add';
  const hinted = /^unknown command '(.+)'; the one command is scan, as in 'aicomply scan (?:-- )?\1', exit 2$/;

  it('say before the first section what changes, from which commits, and that no verdict does', () => {
    const intro = flat(notes('2.3.11').slice(0, notes('2.3.11').indexOf('\n## ')));
    expect(intro).toContain(
      'An input in the place of the command, `-` or the name of a file that exists, is an unknown command whose line on stderr names the command to add, `scan`, where 2.3.10 names only the word',
    );
    expect(intro).toContain('The exit code is `2` in both.');
    expect(intro).toContain('It changes no verdict.');
    expect(intro).toContain('(./2.3.10.md)');
    for (const commit of Object.values(commits)) expect(intro).toContain(`\`${commit}\``);
    for (const name of [...missingScan.directory.files, ...missingScan.directory.directories]) {
      expect(intro).toContain(`\`${name}\``);
    }
  });

  it('give each command the result recorded for each version', () => {
    expect(rows(section('2.3.11', heading))).toEqual(
      commands.map(({ command, ...results }) => ({ Command: command, ...results })),
    );
  });

  it('show the commands of the release walk, turned to a line that names scan, and ones that stay as they are', () => {
    const turned = commands.filter((c) => c['2.3.10'] !== c['2.3.11']);
    expect(turned.map((c) => c.command)).toEqual(
      expect.arrayContaining(['aicomply clean.txt', 'aicomply --json -', 'aicomply -', 'aicomply -- -notes.txt']),
    );
    for (const c of turned) {
      expect(c['2.3.10']).toMatch(/^unknown command '[^']+', exit 2$/);
      expect(c['2.3.11']).toMatch(hinted);
      // The line of 2.3.10, and then the command to add.
      expect(c['2.3.11'].startsWith(c['2.3.10'].replace(/, exit 2$/, ';'))).toBe(true);
    }
    const same = commands.filter((c) => c['2.3.10'] === c['2.3.11']);
    expect(same.map((c) => c.command)).toEqual(
      expect.arrayContaining(['aicomply missing.txt', 'aicomply reports', 'aicomply help clean.txt', 'aicomply bogus']),
    );
    for (const c of same) expect(c['2.3.11']).toMatch(/^unknown command '[^']+', exit 2$/);
    expect(turned.length + same.length).toBe(commands.length);
  });

  it('give the whole line of the usage error, as the CLI writes it', () => {
    const line = "aicomply: unknown command 'clean.txt'; the one command is scan, as in 'aicomply scan clean.txt'. Try 'aicomply --help'.";
    expect(section('2.3.11', heading)).toContain(`\`${line}\``);
    expect(flat(read('docs', 'commands.md'))).toContain(`\`${line}\``);
  });

  // The 2.3.10 notes and these take the commands both list from two builds of 2.3.10.
  it('give 2.3.10 the results the 2.3.10 notes give it, for the commands both list', () => {
    const before = new Map(noCommand.commands.map((c) => [c.command, c['2.3.10']]));
    const both = commands.filter((c) => before.has(c.command));
    expect(both).not.toEqual([]);
    expect(both.filter((c) => before.get(c.command) !== c['2.3.10'])).toEqual([]);
  });

  // A released version keeps its notes: what changes after its release is not written into them.
  it('leave the 2.3.10 notes without the change that 2.3.10 does not have', () => {
    expect(commits['2.3.10']).toBe('6bb02d9');
    expect(flat(notes('2.3.10'))).not.toMatch(/unknown command '[^']+'; the one command is scan/);
    expect(flat(notes('2.3.10'))).toContain("| `aicomply --json bogus` | `unknown command 'bogus'`, exit 2 | `unknown command 'bogus'`, exit 2 |");
  });
});

describe('the 2.3.12 release notes', () => {
  const { commands, commits, directory } = directoryHint;
  const heading = 'The command for a directory names files that are in it';

  it('say before the first section what changes, from which commits, and that no verdict does', () => {
    const intro = flat(notes('2.3.12').slice(0, notes('2.3.12').indexOf('\n## ')));
    expect(intro).toContain(
      'For a directory, `aicomply scan` prints a command that names files the directory holds, where 2.3.11 names `*.txt` whether or not a `.txt` file is there.',
    );
    expect(intro).toContain('The exit code is `2` in both.');
    expect(intro).toContain('It changes no verdict.');
    expect(intro).toContain('(./2.3.11.md)');
    for (const commit of Object.values(commits)) expect(intro).toContain(`\`${commit}\``);
    for (const name of [...directory.files, ...directory.directories]) expect(intro).toContain(`\`${name}\``);
  });

  it('give each command the result recorded for each version', () => {
    expect(rows(section('2.3.12', heading))).toEqual(
      commands.map(({ command, ...results }) => ({ Command: command, ...results })),
    );
  });

  it('show a directory with no .txt file turned to * or to no command, and one with a .txt file as it was', () => {
    for (const c of commands) expect(c['2.3.11']).toMatch(/^name the files in it: aicomply scan \w+\/\*\.txt, exit 2$/i);
    const result = (command: string): string | undefined => commands.find((c) => c.command === command)?.['2.3.12'];
    expect(result('aicomply scan docs')).toBe('Name the files in it: aicomply scan docs/*, exit 2');
    expect(result('aicomply scan empty')).toBe('Name each file to scan, exit 2');
    const same = commands.filter((c) => c['2.3.11'] === c['2.3.12']);
    expect(same.map((c) => c.command)).toEqual(['aicomply scan mixed', 'aicomply scan texts']);
  });

  // A released version keeps its notes: what changes after its release is not written into them.
  it('leave the 2.3.11 notes without the change that 2.3.11 does not have', () => {
    expect(commits['2.3.11']).toBe('bf66e29');
    expect(flat(notes('2.3.11'))).not.toMatch(/name each file to scan|name the files in it/i);
  });
});

describe('the 2.3.12 release notes, for a name outside ASCII in the place of the command', () => {
  const { commands, commits } = outsideAscii;
  const heading = 'The example of the line names a file whose name has a character outside ASCII';
  const placeholder = /^unknown command '(.+)'; the one command is scan, as in 'aicomply scan <file>', exit 2$/;
  const named = /^unknown command '(.+)'; the one command is scan, as in 'aicomply scan (?:-- )?\1', exit 2$/;

  it('say before the first section what changes, from which commits, and that no verdict does', () => {
    const intro = flat(notes('2.3.12').slice(0, notes('2.3.12').indexOf('\n## ')));
    expect(intro).toContain(
      'An input in the place of the command whose name has a character outside ASCII, such as `é.txt`, is an unknown command whose line on stderr names the file in its example, `aicomply scan é.txt`, where 2.3.11 ends it `aicomply scan <file>`',
    );
    expect(intro).toContain('The exit code is `2` in both.');
    expect(intro).toContain('It changes no verdict.');
    expect(intro).toContain('(./2.3.11.md)');
    for (const commit of Object.values(commits)) expect(intro).toContain(`\`${commit}\``);
    for (const name of [...outsideAscii.directory.files, ...outsideAscii.directory.directories]) {
      expect(intro).toContain(`\`${name}\``);
    }
  });

  it('give each command the result recorded for each version', () => {
    expect(rows(section('2.3.12', heading))).toEqual(
      commands.map(({ command, ...results }) => ({ Command: command, ...results })),
    );
  });

  it('show the command of the release walk, turned to an example that names the file, and ones that stay as they are', () => {
    const turned = commands.filter((c) => c['2.3.11'] !== c['2.3.12']);
    expect(turned.map((c) => c.command)).toEqual(
      expect.arrayContaining(['aicomply é.txt', 'aicomply --json é.txt', 'aicomply 日本語.txt', 'aicomply -- -é.txt']),
    );
    for (const c of turned) {
      // The line of 2.3.11 with the name in the place of <file>, and a name outside ASCII.
      const word = placeholder.exec(c['2.3.11'])?.[1];
      expect(word).toMatch(/[^\0-\x7f]/);
      expect(named.exec(c['2.3.12'])?.[1]).toBe(word);
    }
    const same = commands.filter((c) => c['2.3.11'] === c['2.3.12']);
    expect(same.map((c) => c.command)).toEqual(
      expect.arrayContaining(['aicomply a&b.txt', 'aicomply clean.txt', 'aicomply naïve.txt', 'aicomply réports', 'aicomply help é.txt']),
    );
    expect(turned.length + same.length).toBe(commands.length);
  });

  it('give the whole line of the usage error, as the CLI writes it', () => {
    const line = "aicomply: unknown command 'é.txt'; the one command is scan, as in 'aicomply scan é.txt'. Try 'aicomply --help'.";
    expect(section('2.3.12', heading)).toContain(`\`${line}\``);
    expect(flat(read('docs', 'commands.md'))).toContain("`aicomply é.txt` gives `as in 'aicomply scan é.txt'`");
  });

  // The 2.3.11 notes and these take the command both list from two builds of 2.3.11.
  it('give 2.3.11 the results the 2.3.11 notes give it, for the commands both list', () => {
    const before = new Map(missingScan.commands.map((c) => [c.command, c['2.3.11']]));
    const both = commands.filter((c) => before.has(c.command));
    expect(both).not.toEqual([]);
    expect(both.filter((c) => before.get(c.command) !== c['2.3.11'])).toEqual([]);
  });

  // A released version keeps its notes: what changes after its release is not written into them.
  it('leave the 2.3.11 notes without the change that 2.3.11 does not have', () => {
    expect(commits['2.3.11']).toBe('bf66e29');
    expect(notes('2.3.11')).not.toMatch(/[^\0-\x7f]/);
    expect(flat(notes('2.3.11'))).toContain(
      "A name with a character that a shell would not read as it is written, such as a space, is not printed in the example: it ends `as in 'aicomply scan <file>'`.",
    );
  });
});

describe('the 2.3.13 release notes', () => {
  const { commands, commits, directory } = directoryLeftOut;
  const heading = 'The command for a directory leaves out no file without saying so';
  const leftOut = 'and each file whose name starts with a dot, which the command leaves out';

  it('say before the first section what changes, from which commits, and which verdicts stay', () => {
    const intro = flat(notes('2.3.13').slice(0, notes('2.3.13').indexOf('\n## ')));
    expect(intro).toContain(
      'For a directory, `aicomply scan` prints a command that names every file the directory holds, or says which it leaves out, where 2.3.12 names `*.txt` when one `.txt` file is there and says nothing of the other files.',
    );
    expect(intro).toContain('The exit code is `2` in both.');
    expect(intro).toContain('It changes no verdict of an input that 2.3.12 reads.');
    expect(intro).toContain('(./2.3.12.md)');
    for (const commit of Object.values(commits)) expect(intro).toContain(`\`${commit}\``);
    for (const name of [...directory.files, ...directory.directories]) expect(intro).toContain(`\`${name}\``);
  });

  it('give each command the result recorded for each version', () => {
    expect(rows(section('2.3.13', heading))).toEqual(
      commands.map(({ command, ...results }) => ({ Command: command, ...results })),
    );
  });

  it('show the directory of the release walk turned to * and to a word on the names with a dot, and ones that stay as they are', () => {
    const result = (command: string): string | undefined => commands.find((c) => c.command === command)?.['2.3.13'];
    expect(result('aicomply scan mixed')).toBe('Name the files in it: aicomply scan mixed/*, exit 2');
    expect(result('aicomply scan all')).toBe(`Name the files in it, ${leftOut}: aicomply scan all/*, exit 2`);
    expect(flat(read('docs', 'commands.md'))).toContain(`\`name the files in it, ${leftOut}: aicomply scan docs/*\``);
    const same = commands.filter((c) => c['2.3.12'] === c['2.3.13']);
    expect(same.map((c) => c.command)).toEqual(['docs', 'texts', 'hidden', 'empty'].map((d) => `aicomply scan ${d}`));
    for (const c of commands.filter((c) => !same.includes(c))) {
      expect(c['2.3.12']).toMatch(/^name the files in it: aicomply scan \w+\/\*\.txt, exit 2$/i);
    }
  });

  // The 2.3.12 notes and these take the commands both list from two builds of 2.3.12.
  it('give 2.3.12 the results the 2.3.12 notes give it, for the directories both list with the same files', () => {
    const before = new Map(directoryHint.commands.map((c) => [c.command, c['2.3.12']]));
    const both = commands.filter((c) => before.has(c.command) && c.command !== 'aicomply scan nested');
    expect(both.map((c) => c.command)).toContain('aicomply scan mixed');
    expect(both.filter((c) => before.get(c.command) !== c['2.3.12'])).toEqual([]);
  });

  // A released version keeps its notes: what changes after its release is not written into them.
  it('leave the 2.3.12 notes without the change that 2.3.12 does not have', () => {
    expect(commits['2.3.12']).toBe('2099b0a');
    expect(flat(notes('2.3.12'))).not.toContain('which the command leaves out');
    expect(flat(notes('2.3.12'))).toContain('In `mixed` it matches `b.txt` and not `a.md`.');
  });
});

describe('the 2.3.13 release notes, for a name with a character that is not seen in the place of the command', () => {
  const { commands, commits, directory } = unseenCharacter;
  const heading = 'The example of the line does not print a name with a character that is not seen';
  const placeholder = /^unknown command '(.+)'; the one command is scan, as in 'aicomply scan <file>', exit 2$/;
  const named = /^unknown command '(.+)'; the one command is scan, as in 'aicomply scan \1', exit 2$/;
  // The Hangul filler, the Braille blank, the combining grapheme joiner and a variation selector.
  const unseen = /[\u3164\u2800\u034f\ufe0f]/;

  it('say before the first section what changes, from which commits, and which verdicts stay', () => {
    const intro = flat(notes('2.3.13').slice(0, notes('2.3.13').indexOf('\n## ')));
    expect(intro).toContain(
      'An input in the place of the command whose name has a character that shows as blank or as nothing, such as the Hangul filler (U+3164), is an unknown command whose line on stderr ends its example `aicomply scan <file>`, where 2.3.12 prints the name in it.',
    );
    expect(intro).toContain('The exit code is `2` in both.');
    expect(intro).toContain('It changes no verdict of an input that 2.3.12 reads.');
    expect(intro).toContain('(./2.3.12.md)');
    for (const commit of Object.values(commits)) expect(intro).toContain(`\`${commit}\``);
    expect(directory.directories).toEqual([]);
    for (const name of directory.files) expect(intro).toContain(`\`${name}\``);
    // A character that is not seen is named by its code point as well.
    for (const name of directory.files) {
      for (const ch of name.match(new RegExp(unseen, 'g')) ?? []) {
        expect(intro).toContain(`U+${ch.codePointAt(0)!.toString(16).toUpperCase().padStart(4, '0')}`);
      }
    }
  });

  it('give each command the result recorded for each version', () => {
    expect(rows(section('2.3.13', heading))).toEqual(
      commands.map(({ command, ...results }) => ({ Command: command, ...results })),
    );
  });

  it('show the commands of the release walk, turned to an example that names no file, and ones that stay as they are', () => {
    const turned = commands.filter((c) => c['2.3.12'] !== c['2.3.13']);
    expect(turned.map((c) => c.command)).toEqual(
      expect.arrayContaining(['aicomply a\u3164b.txt', 'aicomply a\u2800b.txt', 'aicomply a\u034fb.txt', 'aicomply \u2764\ufe0f.txt']),
    );
    for (const c of turned) {
      // The line of 2.3.12 with <file> in the place of the name, and a name with a character that is not seen.
      const word = named.exec(c['2.3.12'])?.[1];
      expect(word).toMatch(unseen);
      expect(placeholder.exec(c['2.3.13'])?.[1]).toBe(word);
    }
    const same = commands.filter((c) => c['2.3.12'] === c['2.3.13']);
    expect(same.map((c) => c.command)).toEqual([
      'aicomply \u2764.txt',
      'aicomply é.txt',
      'aicomply clean.txt',
      'aicomply help a\u3164b.txt',
    ]);
    expect(turned.length + same.length).toBe(commands.length);
  });

  it('give the whole line of the usage error, as the CLI writes it', () => {
    const line = "aicomply: unknown command 'a\u3164b.txt'; the one command is scan, as in 'aicomply scan <file>'. Try 'aicomply --help'.";
    expect(section('2.3.13', heading)).toContain(`\`${line}\``);
    const doc = flat(read('docs', 'commands.md'));
    expect(doc).toContain('the Hangul filler (U+3164), the Braille blank (U+2800), the combining grapheme joiner (U+034F) and a variation selector');
    expect(doc).toContain('a name that holds one is not printed either');
  });

  // The 2.3.12 notes and these take the commands both list from two builds of 2.3.12.
  it('give 2.3.12 the results the 2.3.12 notes give it, for the commands both list', () => {
    const before = new Map(outsideAscii.commands.map((c) => [c.command, c['2.3.12']]));
    const both = commands.filter((c) => before.has(c.command));
    expect(both.map((c) => c.command)).toEqual(['aicomply é.txt', 'aicomply clean.txt']);
    expect(both.filter((c) => before.get(c.command) !== c['2.3.12'])).toEqual([]);
  });

  // A released version keeps its notes: what changes after its release is not written into them.
  it('leave the 2.3.12 notes without the change that 2.3.12 does not have', () => {
    expect(commits['2.3.12']).toBe('2099b0a');
    expect(notes('2.3.12')).not.toMatch(unseen);
    expect(flat(notes('2.3.12'))).toContain(
      'In 2.3.12 a character outside ASCII is printed in the example when it is a letter, a mark such as a combining accent, a digit, a punctuation sign or a symbol.',
    );
  });
});

describe('the 2.3.13 release notes, for inputs of 0 bytes', () => {
  const { commands, commits, directory } = emptyInput;
  const heading = 'The line for inputs of 0 bytes names a command to run';

  it('say before the first section what changes, from which commits, and which verdicts stay', () => {
    const intro = flat(notes('2.3.13').slice(0, notes('2.3.13').indexOf('\n## ')));
    expect(intro).toContain(
      'When every input is 0 bytes, as an empty stdin is, the line `aicomply scan` prints on stderr says what to pass, names a command to run and points to `aicomply --help`, where 2.3.12 only names the inputs.',
    );
    expect(intro).toContain('The exit code is `2` in both.');
    expect(intro).toContain('It changes no verdict of an input that 2.3.12 reads.');
    expect(intro).toContain('(./2.3.12.md)');
    for (const commit of Object.values(commits)) expect(intro).toContain(`\`${commit}\``);
    for (const name of directory.files) expect(intro).toContain(`\`${name}\``);
  });

  it('give each command the result recorded for each version', () => {
    expect(rows(section('2.3.13', heading))).toEqual(
      commands.map(({ command, ...results }) => ({ Command: command, ...results })),
    );
  });

  it('show the command of the release walk, and each line of 2.3.12 followed by a command to run and --help', () => {
    expect(commands.map((c) => c.command)).toContain('aicomply scan');
    for (const c of commands) {
      const before = c['2.3.12'].replace(/, exit 2$/, '');
      expect(before).toMatch(/^no input: .+ 0 bytes$/);
      expect(c['2.3.13'].startsWith(`${before}. `)).toBe(true);
      expect(c['2.3.13'].slice(before.length)).toMatch(/ 'aicomply scan \S+'.* Try 'aicomply --help'\., exit 2$/);
    }
  });

  it('give the line that docs/commands.md gives for an empty stdin', () => {
    const line = commands.find((c) => c.command === 'aicomply scan')?.['2.3.13'].replace(/, exit 2$/, '');
    expect(read('docs', 'commands.md')).toContain(`\`aicomply: ${line}\``);
  });

  // A released version keeps its notes: what changes after its release is not written into them.
  it('leave the 2.3.12 notes without the change that 2.3.12 does not have', () => {
    expect(commits['2.3.12']).toBe('2099b0a');
    expect(flat(notes('2.3.12'))).not.toMatch(/no input|0 bytes/);
  });
});

describe('the 2.3.13 release notes, for a name that is not valid UTF-8', () => {
  const heading = 'A file whose name is not valid UTF-8 is scanned';
  const lost =
    'no file has this name; \ufffd can stand for bytes that are not valid UTF-8, which were lost before aicomply got the name. If the file exists, pipe it:';

  it('say before the first section that such a file is scanned, and what its exit code was', () => {
    expect(flat(notes('2.3.13').slice(0, notes('2.3.13').indexOf('\n## ')))).toContain(
      'A file whose name is not valid UTF-8 is scanned on Linux, and its content decides the exit code, where 2.3.12 says to check the path and exits `2`.',
    );
  });

  // cli.test.ts holds the CLI to the same line.
  it('give the line for a name whose bytes were lost, as docs/commands.md does', () => {
    expect(section('2.3.13', heading)).toContain(`\`aicomply: cannot read '\ufffd.txt': ${lost}\``);
    expect(flat(read('docs', 'commands.md'))).toContain(`\`cannot read: ${lost} cat <file> | aicomply scan -\``);
  });

  it('leave the 2.3.12 notes without the change that 2.3.12 does not have', () => {
    expect(notes('2.3.12')).not.toContain('/proc/self/cmdline');
  });
});

describe('the 2.3.14 release notes', () => {
  const { commands, commits, directory } = directoryPipe;
  const heading = 'The command for a directory reads no pipe or device';
  const endless = 'and leave out each pipe and device in it: reading one can wait without end';

  it('say before the first section what changes, from which commits, and that no verdict does', () => {
    const intro = flat(notes('2.3.14').slice(0, notes('2.3.14').indexOf('\n## ')));
    expect(intro).toContain(
      'For a directory that holds a named pipe or a device beside its files, `aicomply scan` prints no command that would read it, where the command 2.3.13 prints can wait without end and with no output.',
    );
    expect(intro).toContain('The exit code is `2` in both. It changes no verdict.');
    expect(intro).toContain('(./2.3.13.md)');
    for (const commit of Object.values(commits)) expect(intro).toContain(`\`${commit}\``);
    for (const name of [...directory.files, ...directory.pipes]) expect(intro).toContain(`\`${name}\``);
  });

  it('give each command the result recorded for each version', () => {
    expect(rows(section('2.3.14', heading))).toEqual(
      commands.map(({ command, ...results }) => ({ Command: command, ...results })),
    );
  });

  it('show the directory of the release walk turned to no command, and ones that stay as they are', () => {
    const same = commands.filter((c) => c['2.3.13'] === c['2.3.14']);
    expect(same.map((c) => c.command)).toEqual(['aicomply scan beside', 'aicomply scan mixed']);
    const turned = commands.filter((c) => !same.includes(c));
    expect(turned.map((c) => c.command)).toContain('aicomply scan pipe');
    for (const c of turned) {
      expect(c['2.3.13']).toMatch(/^name the files in it: aicomply scan \w+\/\*(\.txt)?, exit 2$/i);
      expect(c['2.3.14'].toLowerCase()).toBe(`name each file to scan, ${endless}, exit 2`);
    }
    expect(flat(read('docs', 'commands.md'))).toContain(`\`name each file to scan, ${endless}\``);
  });

  // A released version keeps its notes: what changes after its release is not written into them.
  it('leave the 2.3.13 notes without the change that 2.3.13 does not have', () => {
    expect(flat(notes('2.3.13'))).not.toContain('leave out each pipe');
  });
});

describe('the 2.3.14 release notes, for a directory whose name is shown escaped', () => {
  const { commands, commits } = directoryEscapedName;
  const heading = 'The command for a directory whose name is shown escaped finds the directory';

  it('say before the first section what changes, from which commits, and that no verdict does', () => {
    const intro = flat(notes('2.3.14').slice(0, notes('2.3.14').indexOf('\n## ')));
    expect(intro).toContain(
      'For a directory whose name holds a line break, a tab or another character that is shown escaped, `aicomply scan` prints a command that finds the directory, where the command 2.3.13 prints fails with `check the path`.',
    );
    expect(intro).toContain('The exit code is `2` in both.');
    expect(intro).toContain('It changes no verdict.');
    expect(intro).toContain('(./2.3.13.md)');
    for (const commit of Object.values(commits)) expect(intro).toContain(`\`${commit}\``);
  });

  it('give each command the result recorded for each version', () => {
    expect(rows(section('2.3.14', heading))).toEqual(
      commands.map(({ command, ...results }) => ({ Command: command, ...results })),
    );
  });

  it('show the directory of the release walk with a command that printf writes, as docs/commands.md does, and names that stay as they are', () => {
    const command = `aicomply scan "$(printf 'nl\\nx/')"*`;
    expect(commands[0]['2.3.13']).toBe("Name the files in it: aicomply scan 'nl\\nx'/*, exit 2");
    expect(commands[0]['2.3.14']).toBe(`Name the files in it: ${command}, exit 2`);
    expect(read('docs', 'commands.md')).toContain(`\`${command}\``);
    const same = commands.filter((c) => c['2.3.13'] === c['2.3.14']);
    expect(same.map((c) => c.command)).toEqual(["aicomply scan 'two words'", 'aicomply scan docs']);
  });

  it('leave the 2.3.13 notes without the change that 2.3.13 does not have', () => {
    expect(commits['2.3.13']).toBe('22ea20b');
    expect(notes('2.3.13')).not.toContain('/\')"*');
  });
});

describe('the 2.3.14 release notes, for a directory whose name has a character that is not seen', () => {
  const { commands, commits, directory } = unseenDirectory;
  const heading = 'No command is printed for a directory whose name has a character that is not seen';
  // The Hangul filler, the Braille blank, the combining grapheme joiner and a variation selector.
  const unseen = /[\u3164\u2800\u034f\ufe0f]/;
  const named = /^name the files in it: aicomply scan '(.+)'\/\*, exit 2$/i;

  it('say before the first section what changes, from which commits, and that no verdict does', () => {
    const intro = flat(notes('2.3.14').slice(0, notes('2.3.14').indexOf('\n## ')));
    expect(intro).toContain(
      'For a directory whose name has a character that is not seen as what it is, such as the Hangul filler (U+3164), `aicomply scan` says to name each file to scan, where 2.3.13 prints a command with the name in it.',
    );
    expect(intro).toContain('The exit code is `2` in both.');
    expect(intro).toContain('It changes no verdict.');
    expect(intro).toContain('(./2.3.13.md)');
    for (const commit of Object.values(commits)) expect(intro).toContain(`\`${commit}\``);
    expect(directory.directories).toEqual([]);
    for (const name of directory.files) expect(intro).toContain(`\`${name}\``);
    // A character that is not seen is named by its code point as well.
    for (const name of directory.files) {
      for (const ch of name.match(new RegExp(unseen, 'g')) ?? []) {
        expect(intro).toContain(`U+${ch.codePointAt(0)!.toString(16).toUpperCase().padStart(4, '0')}`);
      }
    }
  });

  it('give each command the result recorded for each version', () => {
    expect(rows(section('2.3.14', heading))).toEqual(
      commands.map(({ command, ...results }) => ({ Command: command, ...results })),
    );
  });

  it('show the directory of the release walk turned to no command, and ones that stay as they are', () => {
    const turned = commands.filter((c) => c['2.3.13'] !== c['2.3.14']);
    expect(turned.map((c) => c.command)).toEqual(
      expect.arrayContaining([
        'aicomply scan in\u3164v',
        'aicomply scan a\u2800b',
        'aicomply scan a\u034fb',
        'aicomply scan \u2764\ufe0f',
        'aicomply scan --json clean.txt in\u3164v',
      ]),
    );
    for (const c of turned) {
      // 2.3.13 prints a command with a name that has a character that is not seen; 2.3.14 prints none.
      expect(named.exec(c['2.3.13'])?.[1]).toMatch(unseen);
      expect(c['2.3.14']).toMatch(/^name each file to scan, exit 2$/i);
    }
    const same = commands.filter((c) => c['2.3.13'] === c['2.3.14']);
    expect(same.map((c) => c.command)).toEqual(['aicomply scan \u2764', 'aicomply scan é', 'aicomply scan docs']);
    for (const c of same) expect(c['2.3.14']).toMatch(/^Name the files in it: aicomply scan \S+\/\*, exit 2$/);
    expect(turned.length + same.length).toBe(commands.length);
  });

  it('give the whole message, as the CLI writes it, and docs/commands.md the same rule', () => {
    const line = "aicomply: 'in\u3164v' is a directory, and directories are not scanned. Name each file to scan.";
    expect(section('2.3.14', heading)).toContain(`\`${line}\``);
    const doc = flat(read('docs', 'commands.md'));
    expect(doc).toContain(
      'a name with a character outside ASCII that is not seen as what it is, such as a no-break space, a zero-width joiner or the Hangul filler (U+3164)',
    );
    expect(doc).toContain("`aicomply scan 'my notes'/*`");
    // Named by code point and not written in a name: package-unicode.test.ts refuses a shipped file that holds one.
    expect(flat(section('2.3.14', heading))).toContain('the no-break space (U+00A0), a format character, such as the zero-width joiner (U+200D)');
  });

  // The 2.3.13 notes and these take the command both list from two builds of 2.3.13.
  it('give 2.3.13 the result the 2.3.13 notes give it, for the directory both list with the same files', () => {
    const before = new Map(directoryLeftOut.commands.map((c) => [c.command, c['2.3.13']]));
    const both = commands.filter((c) => before.has(c.command));
    expect(both.map((c) => c.command)).toEqual(['aicomply scan docs']);
    expect(both.filter((c) => before.get(c.command) !== c['2.3.13'])).toEqual([]);
  });

  // A released version keeps its notes: what changes after its release is not written into them.
  it('leave the 2.3.13 notes without the change that 2.3.13 does not have', () => {
    expect(commits['2.3.13']).toBe('22ea20b');
    expect(flat(notes('2.3.13'))).not.toContain('whose name has a character that is not seen as what it is');
    expect(flat(notes('2.3.13'))).toContain('A directory with no file that either matches gets no command, as in 2.3.12.');
  });
});

describe('the 2.3.14 release notes, for a name that holds a backslash', () => {
  const { commands, commits, files } = backslashName;
  const heading = 'A backslash in a name is shown twice where it would read as an escaped form';

  it('say before the first section what changes, from which commit and in which files', () => {
    const intro = flat(notes('2.3.14').slice(0, notes('2.3.14').indexOf('\n## ')));
    expect(intro).toContain(
      'A backslash in a name is shown twice where one would read as the start of an escaped form, so no two names are shown alike, where 2.3.13 shows the file named with the text `\\udce9.txt` and the file named with the byte E9 and `.txt` both as `\\udce9.txt`.',
    );
    expect(intro).toContain('No exit code changes with it.');
    expect(commits).toEqual({ '2.3.13': directoryPipe.commits['2.3.13'], '2.3.14': 'a5bd319' });
    expect(intro).toContain(`\`${commits['2.3.14']}\``);
    for (const name of Object.keys(files)) expect(intro).toContain(`\`${name}\``);
  });

  it('give each command the result recorded for each version', () => {
    expect(rows(section('2.3.14', heading))).toEqual(
      commands.map(({ command, ...results }) => ({ Command: command, ...results })),
    );
  });

  it('show the name of the release walk with two backslashes, and the names that stay as they are', () => {
    const same = commands.filter((c) => c['2.3.13'] === c['2.3.14']);
    expect(same.map((c) => c.command)).toEqual(["aicomply scan 'C:\\Users\\me.txt'", "aicomply scan --json '\\udce9.txt'"]);
    expect(commands.find((c) => c.command === "aicomply scan '\\udce9.txt'")).toMatchObject({
      '2.3.13': 'VIOLATION \\udce9.txt 1 finding, exit 1',
      '2.3.14': 'VIOLATION \\\\udce9.txt 1 finding, exit 1',
    });
    for (const c of commands.filter((changed) => !same.includes(changed))) {
      // Only a backslash is added, before one that reads as an escape, and never in the command for a directory.
      const [shown, command = ''] = c['2.3.14'].split(' aicomply scan ');
      const [shownBefore, commandBefore = ''] = c['2.3.13'].split(' aicomply scan ');
      expect(shown.replace(/\\\\(?=[btnfr]|u[0-9a-f]{4})/g, '\\')).toBe(shownBefore);
      expect(command).toBe(commandBefore);
    }
    expect(flat(read('docs', 'commands.md'))).toContain(
      'a file named with the text `\\udce9.txt` is `\\\\udce9.txt`, and `\\udce9.txt` is the file named with the byte E9',
    );
  });

  // A released version keeps its notes: what changes after its release is not written into them.
  it('leave the 2.3.13 notes without the change that 2.3.13 does not have', () => {
    expect(notes('2.3.13')).not.toContain('\\\\udce9');
    expect(flat(notes('2.3.13'))).not.toContain('shown twice');
  });
});

describe('the 2.3.15 release notes', () => {
  const { commands, commits, directory } = unseenReason;
  const heading = 'The message for a directory names the character of its name that is not seen';
  // The Hangul filler, the Braille blank, the combining grapheme joiner and a variation selector.
  const unseen = /[\u3164\u2800\u034f\ufe0f]/g;
  const points = (name: string): string[] =>
    [...new Set(name.match(unseen) ?? [])].map((ch) => `U+${ch.codePointAt(0)!.toString(16).toUpperCase().padStart(4, '0')}`);

  it('say before the first section what changes, from which commits, and that no verdict does', () => {
    const intro = flat(notes('2.3.15').slice(0, notes('2.3.15').indexOf('\n## ')));
    expect(intro).toContain(
      'For a directory whose name has a character that is not seen as what it is, such as the Hangul filler (U+3164), `aicomply scan` names the character by its code point and says that no command is printed because of it, where 2.3.14 shows the name and says only to name each file to scan.',
    );
    expect(intro).toContain('The exit code is `2` in both. It changes no verdict.');
    expect(intro).toContain('(./2.3.14.md)');
    for (const commit of Object.values(commits)) expect(intro).toContain(`\`${commit}\``);
    expect(directory.directories).toEqual([]);
    for (const name of directory.files) {
      expect(intro).toContain(`\`${name}\``);
      for (const point of points(name)) expect(intro).toContain(point);
    }
  });

  it('give each command the result recorded for each version', () => {
    expect(rows(section('2.3.15', heading))).toEqual(
      commands.map(({ command, ...results }) => ({ Command: command, ...results })),
    );
  });

  it('show the directory of the release walk with its character named, and ones that stay as they are', () => {
    const turned = commands.filter((c) => c['2.3.14'] !== c['2.3.15']);
    expect(turned.map((c) => c.command)).toContain('aicomply scan in\u3164v');
    for (const c of turned) {
      expect(c['2.3.14']).toMatch(/^name each file to scan, exit 2$/i);
      const named = points(c.command);
      expect(named).not.toEqual([]);
      const has = named.length === 1 ? 'a character that is not seen as what it is' : 'characters that are not seen as what they are';
      expect(c['2.3.15'].toLowerCase()).toBe(
        `name each file to scan; no command is printed, as the directory's name has ${has}: ${named.join(', ')}, exit 2`.toLowerCase(),
      );
    }
    const same = commands.filter((c) => c['2.3.14'] === c['2.3.15']);
    expect(same.map((c) => c.command)).toEqual(['aicomply scan \u2764', 'aicomply scan docs']);
  });

  it('give the whole message, as the CLI writes it, and docs/commands.md the same reason', () => {
    const reason = "ame each file to scan; no command is printed, as the directory's name has a character that is not seen as what it is: U+3164";
    expect(section('2.3.15', heading)).toContain(
      `\`aicomply: 'in\u3164v' is a directory, and directories are not scanned. N${reason}.\``,
    );
    expect(flat(read('docs', 'commands.md'))).toContain(`\`n${reason}\``);
  });

  // The 2.3.14 notes and these take the commands both list from two builds of 2.3.14.
  it('give 2.3.14 the results the 2.3.14 notes give it, for the commands both list', () => {
    const before = new Map(unseenDirectory.commands.map((c) => [c.command, c['2.3.14']]));
    const both = commands.filter((c) => before.has(c.command));
    expect(both.map((c) => c.command)).toContain('aicomply scan in\u3164v');
    expect(both.filter((c) => before.get(c.command) !== c['2.3.14'])).toEqual([]);
  });

  // A released version keeps its notes: what changes after its release is not written into them.
  it('leave the 2.3.14 notes without the change that 2.3.14 does not have', () => {
    expect(flat(notes('2.3.14'))).not.toContain("as the directory's name has");
  });
});

describe('the 2.3.16 release notes', () => {
  const { commands, commits, directory } = unseenPipe;
  const heading = 'The message for a directory says to leave out a pipe when no command is printed';
  const endless = ', and leave out each pipe and device in it: reading one can wait without end';
  const reason = "; no command is printed, as the directory's name has a character that is not seen as what it is: U+3164";

  it('say before the first section what changes, from which commits, and that no verdict does', () => {
    const intro = flat(notes('2.3.16').slice(0, notes('2.3.16').indexOf('\n## ')));
    expect(intro).toContain(
      'For a directory that holds a named pipe or a device beside its files, and whose own name keeps a command from being printed, `aicomply scan` says to leave out each pipe and device, where 2.3.15 says only to name each file to scan.',
    );
    expect(intro).toContain('The exit code is `2` in both. It changes no verdict.');
    expect(intro).toContain('(./2.3.15.md)');
    for (const commit of Object.values(commits)) expect(intro).toContain(`\`${commit}\``);
    for (const name of [...directory.files, ...directory.pipes]) expect(intro).toContain(`\`${name}\``);
  });

  it('give each command the result recorded for each version', () => {
    expect(rows(section('2.3.16', heading))).toEqual(
      commands.map(({ command, ...results }) => ({ Command: command, ...results })),
    );
  });

  it('show the directory of the release walk with its pipe named, as docs/commands.md does, and ones that stay as they are', () => {
    const turned = commands.filter((c) => c['2.3.15'] !== c['2.3.16']);
    expect(turned.map((c) => c.command)).toContain('aicomply scan pin\u3164v');
    for (const c of turned) {
      expect(c['2.3.15']).toMatch(/^name each file to scan;/i);
      expect(c['2.3.15'].slice(1)).toBe(`ame each file to scan${reason}, exit 2`);
      expect(c['2.3.16'].slice(1)).toBe(`ame each file to scan${endless}${reason}, exit 2`);
    }
    const same = commands.filter((c) => !turned.includes(c));
    expect(same.map((c) => c.command)).toEqual(['aicomply scan in\u3164v', 'aicomply scan plainpipe', 'aicomply scan beside']);
    expect(flat(read('docs', 'commands.md'))).toContain(`\`name each file to scan${endless}${reason}\``);
  });

  // A released version keeps its notes: what changes after its release is not written into them.
  it('leave the 2.3.15 notes without the change that 2.3.15 does not have', () => {
    expect(flat(notes('2.3.15'))).not.toContain('leave out each pipe');
  });
});

// The newest notes describe this tree until the next version has notes. A change
// that gives one of their calls another result fails here: it comes with its
// entry in the notes of the next version, and the results recorded for a version
// are not edited to follow the source.
describe('this tree, which the newest release notes describe', () => {
  beforeEach(() => {
    jest.spyOn(guardAdapter, 'classifyWithNanoMindDaemon').mockResolvedValue(null);
    jest.spyOn(RegistryIntelligenceCache.prototype, 'warm').mockResolvedValue(undefined);
  });

  afterEach(() => {
    jest.restoreAllMocks();
  });

  /** What `aicomply` with `argv` prints on each stream, and its exit code. */
  const outcome = async (argv: string[]): Promise<{ code: number; out: string; err: string }> => {
    const out: string[] = [];
    const err: string[] = [];
    const record = (chunks: string[]) => (chunk: unknown) => chunks.push(String(chunk)) > 0;
    const outSpy = jest.spyOn(process.stdout, 'write').mockImplementation(record(out));
    const errSpy = jest.spyOn(process.stderr, 'write').mockImplementation(record(err));
    try {
      return { code: await run(argv), out: out.join(''), err: err.join('') };
    } finally {
      outSpy.mockRestore();
      errSpy.mockRestore();
    }
  };

  /** The arguments of `command`, read by a shell when one of them is quoted. */
  const argumentsOf = (command: string): string[] =>
    /["']/.test(command)
      ? execFileSync('/bin/sh', ['-c', `printf '%s\\0' ${command.replace(/^aicomply /, '')}`], { encoding: 'utf8' })
          .split('\0')
          .slice(0, -1)
      : command.split(' ').slice(1);

  /** What each command says to scan in place of a directory, where `files`, `directories` and named `pipes` are and nothing else. */
  const directoryHints = async (
    { files, directories = [], pipes = [] }: { files: string[]; directories?: string[]; pipes?: string[] },
    commands: Array<{ command: string }>,
  ): Promise<Array<[string, string]>> => {
    const dir = mkdtempSync(join(tmpdir(), 'aicomply-notes-'));
    for (const name of files) {
      mkdirSync(dirname(join(dir, name)), { recursive: true });
      writeFileSync(join(dir, name), 'hello\n');
    }
    for (const name of directories) mkdirSync(join(dir, name));
    for (const name of pipes) execFileSync('mkfifo', [join(dir, name)]);
    const cwd = process.cwd();
    const given: Array<[string, string]> = [];
    // --quiet waits for stdout to be flushed before it writes to stderr.
    const flushing = (chunks: string[]) =>
      ((chunk: unknown, ...rest: unknown[]) => {
        chunks.push(String(chunk));
        const done = rest.find((r): r is () => void => typeof r === 'function');
        if (done) process.nextTick(done);
        return true;
      }) as typeof process.stdout.write;
    const printed: string[] = [];
    jest.spyOn(process.stdout, 'write').mockImplementation(flushing(printed));
    jest.spyOn(process.stderr, 'write').mockImplementation(flushing(printed));
    try {
      process.chdir(dir);
      for (const { command } of commands) {
        printed.length = 0;
        const code = await run(argumentsOf(command));
        const text = printed.join('');
        const hint = /directories are not scanned[.;] (name .*?)\.?"?,?\n(?: {2}(aicomply scan .+)\n)?/i.exec(text);
        given.push([command, `${hint ? hint.slice(1).filter(Boolean).join(' ') : JSON.stringify(text)}, exit ${code}`]);
      }
    } finally {
      process.chdir(cwd);
      rmSync(dir, { recursive: true, force: true });
    }
    return given;
  };

  // mkfifo is POSIX-only.
  (process.platform === 'win32' ? it.skip : it)('gives each command of the 2.3.14 notes the result they give 2.3.14', async () => {
    expect(await directoryHints(directoryPipe.directory, directoryPipe.commands)).toEqual(
      directoryPipe.commands.map((c) => [c.command, c['2.3.14']]),
    );
  });

  // On Windows no directory can be created with a line break in its name.
  (process.platform === 'win32' ? it.skip : it)('gives each command of the 2.3.14 notes with a directory whose name is shown escaped the result they give 2.3.14', async () => {
    // The directory the results were recorded in: the files the notes name.
    expect(await directoryHints(directoryEscapedName.directory, directoryEscapedName.commands)).toEqual(
      directoryEscapedName.commands.map((c) => [c.command, c['2.3.14']]),
    );
  });

  // On Windows a backslash parts the names of a path.
  (process.platform === 'win32' ? it.skip : it)('gives each command of the 2.3.14 notes with a backslash in a name the result they give 2.3.14', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'aicomply-notes-'));
    for (const [name, content] of Object.entries(backslashName.files)) {
      mkdirSync(dirname(join(dir, name)), { recursive: true });
      writeFileSync(join(dir, name), content);
    }
    const cwd = process.cwd();
    const given: Array<[string, string]> = [];
    // --quiet waits for stdout to be flushed before it writes to stderr.
    const printed: string[] = [];
    const flushing = ((chunk: unknown, ...rest: unknown[]) => {
      printed.push(String(chunk));
      const done = rest.find((r): r is () => void => typeof r === 'function');
      if (done) process.nextTick(done);
      return true;
    }) as typeof process.stdout.write;
    jest.spyOn(process.stdout, 'write').mockImplementation(flushing);
    jest.spyOn(process.stderr, 'write').mockImplementation(flushing);
    try {
      process.chdir(dir);
      for (const { command } of backslashName.commands) {
        printed.length = 0;
        // A name is in single quotes, and none holds a space.
        const code = await run(command.split(' ').slice(1).map((word) => word.replace(/^'(.*)'$/, '$1')));
        const lines = printed.join('').split('\n').filter((line) => line.includes('\\'));
        given.push([command, `${lines.map((line) => line.trim().replace(/ +/g, ' ').replace(/,$/, '')).join(' ')}, exit ${code}`]);
      }
    } finally {
      process.chdir(cwd);
      rmSync(dir, { recursive: true, force: true });
    }
    expect(given).toEqual(backslashName.commands.map((c) => [c.command, c['2.3.14']]));
  });

  it('gives each command of the 2.3.13 notes with a directory the result they give 2.3.13: 2.3.14 changes none of them', async () => {
    // The directory the results were recorded in: the files and the directory the notes name.
    expect(await directoryHints(directoryLeftOut.directory, directoryLeftOut.commands)).toEqual(
      directoryLeftOut.commands.map((c) => [c.command, c['2.3.13']]),
    );
  });

  // mkfifo is POSIX-only.
  (process.platform === 'win32' ? it.skip : it)('gives each command of the 2.3.16 notes the result they give 2.3.16', async () => {
    expect(await directoryHints(unseenPipe.directory, unseenPipe.commands)).toEqual(
      unseenPipe.commands.map((c) => [c.command, c['2.3.16']]),
    );
  });

  it('gives each command of the 2.3.15 notes the result they give 2.3.15', async () => {
    // The directory the results were recorded in: the files the notes name.
    expect(await directoryHints(unseenReason.directory, unseenReason.commands)).toEqual(
      unseenReason.commands.map((c) => [c.command, c['2.3.15']]),
    );
  });

  // The notes said that an empty directory gets the message of 2.3.14, and not
  // what one gets whose name has such a character as well.
  it('gives a directory whose name has a character that is not seen the message of the 2.3.15 notes whatever it holds, and an empty one with another name that of 2.3.14, as they say', async () => {
    const changes = flat(section('2.3.15', 'The message for a directory names the character of its name that is not seen'));
    expect(changes).toContain('- A directory whose name has such a character gets this message whatever it holds, also when it is empty.');
    expect(changes).toContain(
      'A directory whose name has none, and for which no command is printed for another reason, as one that is empty, gets the message of 2.3.14.',
    );
    expect(flat(read('docs', 'commands.md'))).toContain('It does so whatever the directory holds, also when it is empty.');
    const message = unseenReason.commands.find((c) => c.command === 'aicomply scan in\u3164v')!;
    const given = await directoryHints(
      { files: ['dot\u3164v/.env', 'sub\u3164v/docs/a.md'], directories: ['ein\u3164v', 'empty'] },
      ['ein\u3164v', 'dot\u3164v', 'sub\u3164v', 'empty'].map((name) => ({ command: `aicomply scan ${name}` })),
    );
    expect(given).toEqual([
      ['aicomply scan ein\u3164v', message['2.3.15']],
      ['aicomply scan dot\u3164v', message['2.3.15']],
      ['aicomply scan sub\u3164v', message['2.3.15']],
      ['aicomply scan empty', message['2.3.14']],
    ]);
  });

  it('gives each command of the 2.3.14 notes with a directory whose name has a character that is not seen the result they give 2.3.14, but for the reason 2.3.15 adds', async () => {
    // The directory the results were recorded in: the files the notes name.
    const given = await directoryHints(unseenDirectory.directory, unseenDirectory.commands);
    const reason = /; no command is printed, as the directory's name has a character that is not seen as what it is: U\+[0-9A-F]{4}(?=, exit 2$)/;
    expect(given.map(([command, result]) => [command, result.replace(reason, '')])).toEqual(
      unseenDirectory.commands.map((c) => [c.command, c['2.3.14']]),
    );
    expect(given.filter(([, result]) => reason.test(result)).map(([command]) => command)).toEqual(
      unseenDirectory.commands.filter((c) => c['2.3.13'] !== c['2.3.14']).map((c) => c.command),
    );
  });

  it('gives each command of the 2.3.12 notes with a directory the result they give 2.3.12, but for the one 2.3.13 changes', async () => {
    const changed = 'aicomply scan mixed';
    const now = directoryLeftOut.commands.find((c) => c.command === changed)?.['2.3.13'];
    expect(await directoryHints(directoryHint.directory, directoryHint.commands)).toEqual(
      directoryHint.commands.map((c) => [c.command, c.command === changed ? now : c['2.3.12']]),
    );
  });

  it('gives each command of the 2.3.13 notes with only inputs of 0 bytes the result they give 2.3.13', async () => {
    // The directory the results were recorded in, and /dev/null opened for reading as stdin.
    const dir = mkdtempSync(join(tmpdir(), 'aicomply-notes-'));
    for (const name of emptyInput.directory.files) writeFileSync(join(dir, name), '');
    const { fstatSync, writeSync } = fs;
    jest.spyOn(fs, 'fstatSync').mockImplementation(((fd: number, ...rest: []) =>
      fd === 0 ? fs.statSync(devNull) : fstatSync(fd, ...rest)) as typeof fs.fstatSync);
    jest.spyOn(fs, 'writeSync').mockImplementation(((fd: number, ...rest: [string]) => {
      if (fd === 0) throw Object.assign(new Error('EBADF: bad file descriptor, write'), { code: 'EBADF' });
      return writeSync(fd, ...rest);
    }) as typeof fs.writeSync);
    const stdin = jest.spyOn(process, 'stdin', 'get');
    const cwd = process.cwd();
    const given: Array<[string, string]> = [];
    try {
      process.chdir(dir);
      for (const { command } of emptyInput.commands) {
        stdin.mockReturnValue(Readable.from([]) as unknown as typeof process.stdin);
        const { code, out, err } = await outcome(command.split(' ').slice(1));
        const line = /^aicomply: (.+)\n$/.exec(err)?.[1];
        given.push([command, `${out === '' && line !== undefined ? line : JSON.stringify({ out, err })}, exit ${code}`]);
      }
    } finally {
      process.chdir(cwd);
      rmSync(dir, { recursive: true, force: true });
    }
    expect(given).toEqual(emptyInput.commands.map((c) => [c.command, c['2.3.13']]));
  });

  /** What each command prints in a directory that holds `files` and `directories` and nothing else. */
  const inDirectory = async (
    { files, directories }: { files: string[]; directories: string[] },
    commands: Array<{ command: string }>,
  ): Promise<Array<[string, string]>> => {
    const dir = mkdtempSync(join(tmpdir(), 'aicomply-notes-'));
    for (const name of files) writeFileSync(join(dir, name), 'hello\n');
    for (const name of directories) mkdirSync(join(dir, name));
    const cwd = process.cwd();
    const given: Array<[string, string]> = [];
    try {
      process.chdir(dir);
      for (const { command } of commands) {
        const { code, out, err } = await outcome(command.split(' ').slice(1));
        const line = /^aicomply: (.+)\. Try 'aicomply --help'\.\n$/.exec(err)?.[1];
        given.push([command, `${out === '' && line !== undefined ? line : JSON.stringify({ out, err })}, exit ${code}`]);
      }
    } finally {
      process.chdir(cwd);
      rmSync(dir, { recursive: true, force: true });
    }
    return given;
  };

  it('gives each command of the 2.3.13 notes with a character that is not seen in a name in the place of the command the result they give 2.3.13', async () => {
    // The directory the results were recorded in: the files the notes name.
    expect(await inDirectory(unseenCharacter.directory, unseenCharacter.commands)).toEqual(
      unseenCharacter.commands.map((c) => [c.command, c['2.3.13']]),
    );
  });

  it('gives each command of the 2.3.12 notes with a name outside ASCII in the place of the command the result they give 2.3.12: 2.3.13 changes none of them', async () => {
    // The directory the results were recorded in: the files and the directory the notes name.
    expect(await inDirectory(outsideAscii.directory, outsideAscii.commands)).toEqual(
      outsideAscii.commands.map((c) => [c.command, c['2.3.12']]),
    );
  });

  it('gives each command of the 2.3.11 notes the result they give 2.3.11: 2.3.12 changes none of them', async () => {
    expect(await inDirectory(missingScan.directory, missingScan.commands)).toEqual(
      missingScan.commands.map((c) => [c.command, c['2.3.11']]),
    );
  });

  it('gives each call of the 2.3.10 notes the result they give 2.3.10: 2.3.11 changes none of them', async () => {
    const given: Array<[string, string]> = [];
    for (const c of warmOptions.calls) given.push([c.call, await resultOf(c.call)]);
    expect(given).toEqual(warmOptions.calls.map((c) => [c.call, c['2.3.10']]));
  });

  it('gives each command of the 2.3.10 notes the result they give 2.3.10: 2.3.11 changes none of them', async () => {
    // What a command with nothing on stderr printed, by the command that prints it alone.
    const named = new Map<string, string>();
    for (const [name, argv] of [
      ['the general help', ['--help']],
      ['the help of scan', ['scan', '--help']],
      ['the version', ['--version']],
    ] as Array<[string, string[]]>) {
      const { code, out, err } = await outcome(argv);
      expect({ code, err }).toEqual({ code: 0, err: '' });
      expect(out).not.toBe('');
      named.set(out, name);
    }
    expect(named.size).toBe(3);
    const given: Array<[string, string]> = [];
    for (const { command } of noCommand.commands) {
      const { code, out, err } = await outcome(command.split(' ').slice(1));
      const line = /^aicomply: (.+)\. Try 'aicomply --help'\.\n$/.exec(err)?.[1];
      // One of the two streams carries the result, and the other nothing.
      const printed = err === '' ? named.get(out) : out === '' ? line : undefined;
      given.push([command, `${printed ?? JSON.stringify({ out, err })}, exit ${code}`]);
    }
    expect(given).toEqual(noCommand.commands.map((c) => [c.command, c['2.3.10']]));
  });

  it('gives each call of the 2.3.9 notes the result they give 2.3.9: 2.3.10 changes none of them', async () => {
    const given: Array<[string, string]> = [];
    for (const c of sessionOptions.calls) given.push([c.call, await resultOf(c.call)]);
    expect(given).toEqual(sessionOptions.calls.map((c) => [c.call, c['2.3.9']]));
  });

  it('gives each call of the 2.3.8 notes the result they give 2.3.8: 2.3.9 changes none of them', async () => {
    const given: Array<[string, string]> = [];
    for (const c of sessionOptionKeys.calls) given.push([c.call, await resultOf(c.call)]);
    expect(given).toEqual(sessionOptionKeys.calls.map((c) => [c.call, c['2.3.8']]));
  });

  it('gives each input of the 2.3.8 notes the result they give 2.3.8: 2.3.9 changes none of them', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'aicomply-notes-'));
    const given: Array<[string, string]> = [];
    const out: string[] = [];
    const write = jest.spyOn(process.stdout, 'write').mockImplementation(((chunk: unknown, ...rest: unknown[]) => {
      out.push(String(chunk));
      const done = rest.find((r): r is () => void => typeof r === 'function');
      if (done) process.nextTick(done);
      return true;
    }) as typeof process.stdout.write);
    // The note that stdin was not read, which depends on how jest was started.
    jest.spyOn(process.stderr, 'write').mockImplementation(() => true);
    try {
      for (const { input } of repeated.inputs) {
        const file = join(dir, 'input.txt');
        writeFileSync(file, `${input}\n`);
        out.length = 0;
        const code = await run(['scan', file]);
        const report = out.join('');
        const found = [...report.matchAll(/^ {4}([A-Z]+) .*?layer regex(?: {2}(view \w+))? {2}(line \d+ col \d+)$/gm)];
        const count = /(\d+ findings?) across/.exec(report)?.[1];
        const list = found.map(([, type, view, place]) => [type, view, place].filter(Boolean).join(' '));
        given.push([input, `${count}: ${list.join('; ')}, exit ${code}`]);
      }
    } finally {
      write.mockRestore();
      rmSync(dir, { recursive: true, force: true });
    }
    expect(given).toEqual(repeated.inputs.map((r) => [r.input, r['2.3.8']]));
  });

  it('gives each call of the 2.3.7 notes the result they give 2.3.7: 2.3.8 changes none of them', async () => {
    const recorded = [...optionKeys.options, ...optionKeys.text, ...optionKeys.views];
    const given: Array<[string, string]> = [];
    for (const c of recorded) given.push([c.call, await resultOf(c.call)]);
    expect(given).toEqual(recorded.map((c) => [c.call, c['2.3.7']]));
  });

  it('gives each call of the 2.3.6 notes the result they give 2.3.6: no later version changes them', async () => {
    const given: Array<[string, string]> = [];
    for (const c of missingContent.calls) given.push([c.call, await resultOf(c.call)]);
    expect(given).toEqual(missingContent.calls.map((c) => [c.call, c['2.3.6']]));
  });
});

describe('the release notes in docs/releases', () => {
  const files = readdirSync(join(ROOT, 'docs', 'releases'));

  it('are there for each release from 2.3.0 to 2.3.15, each headed by its version', () => {
    const versions: Version[] = ['2.3.0', '2.3.1', '2.3.2', '2.3.3', '2.3.4', '2.3.5', '2.3.6', '2.3.7', '2.3.8', '2.3.9', '2.3.10', '2.3.11', '2.3.12', '2.3.13', '2.3.14', '2.3.15'];
    expect(files).toEqual(expect.arrayContaining(versions.map((version) => `${version}.md`)));
    for (const file of files) {
      expect(read('docs', 'releases', file).split('\n')[0]).toBe(`# aicomply ${file.replace(/\.md$/, '')}`);
    }
  });

  // The README says the notes cover each release from one version on, and excepts
  // none: the first file is that version, and the test below holds the last.
  it('start at the release the README says they start at', () => {
    const from = /\(docs\/releases\/\): what each release from (\d+\.\d+\.\d+) on changes/.exec(read('README.md'))?.[1];
    const parts = (file: string): number[] => file.replace(/\.md$/, '').split('.').map(Number);
    const first = [...files].sort((a, b) => parts(a).reduce((order, part, i) => order || part - parts(b)[i], 0))[0];
    expect(from).toBeDefined();
    expect(first).toBe(`${from}.md`);
  });

  // Held to the version in package.json: one file for each version, so a release
  // whose notes are not written fails here and not in the hands of its users.
  it('have a file for the version in package.json', () => {
    const { version } = JSON.parse(read('package.json')) as { version: string };
    expect(files).toContain(`${version}.md`);
  });

  // Held to the help and not to the version in package.json, as the pack is below.
  it('name each usage line of aicomply --help that 2.3.2 does not print', async () => {
    const out: string[] = [];
    const write = jest.spyOn(process.stdout, 'write').mockImplementation((chunk) => out.push(String(chunk)) > 0);
    try {
      expect(await run(['--help'])).toBe(0);
    } finally {
      write.mockRestore();
    }
    const block = /^USAGE\n((?: {2}.+\n)+)/m.exec(out.join(''))?.[1] ?? '';
    const added = block.trimEnd().split('\n').map((line) => line.trim()).filter((line) => !help.usage.includes(line));
    expect(added).not.toEqual([]);
    const all = files.map((file) => flat(read('docs', 'releases', file))).join('\n');
    expect(added.filter((line) => !all.includes(`\`${line.split(/ {2,}/)[0]}\``))).toEqual([]);
  });

  // Held to the pack and not to the version in package.json: a release changes
  // that version alone, and the change to the pack is what needs the notes.
  it('name the PACK_VERSION this tree ships', () => {
    const { packVersion } = JSON.parse(read('pack', 'patterns.json')) as { packVersion: string };
    const naming = files.filter((file) =>
      flat(read('docs', 'releases', file)).includes(`ships \`PACK_VERSION\` ${packVersion}`),
    );
    expect(naming).not.toEqual([]);
  });
});
