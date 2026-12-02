/**
 * Holds the Slack tokens section of docs/detection.md to the `slack-token`
 * rule of the pattern pack. The page names the prefixes and, for each shape,
 * a made-up example written in words (`xoxb-`, 12 `1`, `-`, ...), never as
 * token text. The test builds each example from those words, so this file and
 * the page hold no token-shaped text, and checks that:
 * - the page names the prefixes the rule matches, and one shape for each
 *   alternative of the rule, each example matching that alternative alone;
 * - a token of each named shape, with each prefix, is reported, also when it
 *   runs on into `-` and more segments, and also with a space on each side of
 *   a `-` between its ids, as the page says;
 * - a token of a named prefix in a shape the page does not name, each of the
 *   shapes its "does NOT detect" list gives, is not reported.
 */

import { readFileSync } from 'fs';
import { join } from 'path';
import { comply } from '../index';
import { scanPatterns } from '../classifier/regex/patterns';

const ROOT = join(__dirname, '..', '..');
const page = readFileSync(join(ROOT, 'docs', 'detection.md'), 'utf8');
const pack = JSON.parse(readFileSync(join(ROOT, 'pack', 'patterns.json'), 'utf8')) as {
  patterns: Array<{ id: string; source: string }>;
};

/** The text of the `#### Slack tokens` section, up to the next heading. */
function slackSection(): string {
  const start = page.indexOf('\n#### Slack tokens\n');
  expect(start).toBeGreaterThan(-1);
  const rest = page.slice(start + 1);
  const end = rest.slice(1).search(/\n#{1,4} /);
  return end === -1 ? rest : rest.slice(0, end + 1);
}

/** The "does NOT detect" bullet on Slack tokens in other shapes. */
function otherShapesBullet(): string {
  const section = page.slice(page.indexOf('\n## What this package does NOT detect\n'));
  const line = section.split('\n').find((l) => l.startsWith('- **Slack tokens in any other shape.**'));
  expect(line).toBeDefined();
  return line as string;
}

/**
 * Builds a token from an example in words: items separated by commas, each a
 * backticked literal or a count and a backticked string to repeat.
 */
function fromWords(words: string): string {
  return words
    .replace(/\.$/, '')
    .split(/,\s*/)
    .map((item) => {
      const literal = /^`([^`]+)`$/.exec(item);
      if (literal) return literal[1];
      const repeat = /^(\d+) `([^`]+)`$/.exec(item);
      if (repeat) return repeat[2].repeat(Number(repeat[1]));
      throw new Error(`not an example item: ${item}`);
    })
    .join('');
}

/** Each shape bullet of the section, by its bold name, with its example built. */
function namedShapes(): Array<{ name: string; example: string }> {
  return slackSection()
    .split('\n')
    .filter((line) => line.startsWith('- **'))
    .map((line) => {
      const name = /^- \*\*([^*]+)\*\*/.exec(line)?.[1] ?? '';
      const words = /Example: (.+)$/.exec(line)?.[1];
      expect(words).toBeDefined();
      return { name, example: fromWords(words as string) };
    });
}

/** The prefixes the section names, in the sentence that lists them. */
function namedPrefixes(): string[] {
  const sentence = slackSection()
    .split(/(?<=\.)\s+/)
    .find((s) => s.startsWith('Each starts with one of the prefixes'));
  expect(sentence).toBeDefined();
  return [...(sentence as string).matchAll(/`([^`]+)`/g)].map((m) => m[1]);
}

/** The rule's prefixes and its top-level alternatives, read from the pack. */
function rule(): { prefixes: string[]; alternatives: string[] } {
  const source = pack.patterns.find((p) => p.id === 'slack-token')?.source;
  expect(source).toBeDefined();
  const parts = /^\\b\(xox\[([a-z]+)\]-\(\?:(.*)\)\)\\b$/.exec(source as string);
  expect(parts).not.toBeNull();
  const [, letters, body] = parts as RegExpExecArray;
  const alternatives: string[] = [];
  let depth = 0;
  let current = '';
  for (let i = 0; i < body.length; i += 1) {
    const ch = body[i];
    if (ch === '\\') {
      current += ch + body[i + 1];
      i += 1;
      continue;
    }
    if (ch === '(' || ch === '[') depth += 1;
    if (ch === ')' || ch === ']') depth -= 1;
    if (ch === '|' && depth === 0) {
      alternatives.push(current);
      current = '';
    } else {
      current += ch;
    }
  }
  alternatives.push(current);
  return { prefixes: [...letters].map((l) => `xox${l}-`), alternatives };
}

const withPrefix = (token: string, prefix: string) => prefix + token.slice(token.indexOf('-') + 1);
const credentials = (text: string) =>
  scanPatterns(text)
    .filter((m) => m.type === 'CREDENTIAL')
    .map((m) => m.value);
const verdict = async (content: string) => (await comply({ content, useGuard: false })).verdict;

describe('docs/detection.md on Slack tokens', () => {
  it('names the prefixes the slack-token rule matches', () => {
    expect([...namedPrefixes()].sort()).toEqual([...rule().prefixes].sort());
  });

  it('names one shape for each alternative of the rule, each example matching that alternative alone', () => {
    const shapes = namedShapes();
    const { alternatives } = rule();
    expect(shapes.length).toBe(alternatives.length);
    const matching = (example: string) =>
      alternatives.filter((alt) => new RegExp(`^xox[a-z]-(?:${alt})$`).test(example));
    for (const alt of alternatives) {
      expect(shapes.filter((s) => matching(s.example).includes(alt))).toHaveLength(1);
    }
    for (const shape of shapes) expect(matching(shape.example)).toHaveLength(1);
  });

  it('reports a token of each named shape, with each prefix', async () => {
    for (const { example } of namedShapes()) {
      for (const prefix of rule().prefixes) {
        const token = withPrefix(example, prefix);
        expect(credentials(`SLACK=${token}`)).toEqual([token]);
        expect(await verdict(`SLACK=${token}`)).toBe('VIOLATION');
      }
    }
  });

  it('reports a token of a named shape that runs on into - and more segments, up to that -', async () => {
    const section = slackSection();
    expect(section).toContain('the three-segment example followed by `-x` is a `CREDENTIAL` finding');
    expect(section).toContain('The same example followed by `x`, or with `SLACK_` just before it, is `CLEAN`.');
    for (const { example } of namedShapes()) {
      expect(credentials(`SLACK=${example}-x`)).toEqual([example]);
      expect(credentials(`SLACK=${example}-${'4'.repeat(13)}-tail`)).toEqual([example]);
      expect(await verdict(`SLACK=${example}x`)).toBe('CLEAN');
      expect(await verdict(`SLACK_${example}`)).toBe('CLEAN');
    }
  });

  it('reports the three-segment example with a space on each side of the - between its ids, in the compact view', async () => {
    const three = namedShapes().find((s) => s.name === 'Three segments');
    expect(three).toBeDefined();
    const [prefix, first, second, last] = (three as { example: string }).example.split('-');
    const spaced = `${prefix}-${first} - ${second}-${last}`;
    const result = await comply({ content: `SLACK=${spaced}`, useGuard: false });
    expect(result.verdict).toBe('VIOLATION');
    expect(result.violations.map((v) => [v.type, v.view])).toEqual([['CREDENTIAL', 'compact']]);
  });

  it('does not report a token of a named prefix in each other shape the page lists', async () => {
    const bullet = otherShapesBullet();
    for (const phrase of [
      'with an id of 9 or of 14 digits',
      'with 23 or 25 letters or digits',
      'with its prefix in upper case',
      'with its last segment left out',
      'the four-segment example with 31 hex digits or with 24 `x` in place of its hex digits',
      'a token of five segments, the four-segment example with one more id of 13 digits before its hex digits',
      'A token with one of these prefixes in any other shape is not reported.',
    ]) {
      expect(bullet).toContain(phrase);
    }
    const shapes = namedShapes();
    const three = shapes.find((s) => s.name === 'Three segments')?.example as string;
    const four = shapes.find((s) => s.name.startsWith('Four segments'))?.example as string;
    expect(three).toBeDefined();
    expect(four).toBeDefined();
    const [p3, a3, b3, c3] = three.split('-');
    const [p4, a4, b4, c4, hex] = four.split('-');
    const others = [
      [p3, '1'.repeat(9), b3, c3].join('-'),
      [p3, '1'.repeat(14), b3, c3].join('-'),
      [p3, a3, b3, c3.slice(1)].join('-'),
      [p3, a3, b3, `${c3}y`].join('-'),
      [p3.toUpperCase(), a3, b3, c3].join('-'),
      [p3, a3, b3].join('-'),
      [p4, a4, b4, c4, hex.slice(1)].join('-'),
      [p4, a4, b4, c4, 'x'.repeat(24)].join('-'),
      [p4, a4, b4, c4, '4'.repeat(13), hex].join('-'),
    ];
    const { alternatives } = rule();
    for (const token of others) {
      expect(alternatives.some((alt) => new RegExp(`^xox[a-z]-(?:${alt})$`).test(token))).toBe(false);
      for (const prefix of rule().prefixes) {
        const other = token.startsWith('XOX') ? withPrefix(token, prefix.toUpperCase()) : withPrefix(token, prefix);
        expect(await verdict(`SLACK=${other}`)).toBe('CLEAN');
      }
      expect(credentials(`api_key=${token}`)).toEqual([token]);
      expect(credentials(`Authorization: Bearer ${token}`)).toEqual([token]);
    }
  });
});
