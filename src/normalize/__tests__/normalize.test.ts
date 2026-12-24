/**
 * Spec-driven tests for the adversarial-mutation normalization layer
 * (v1.0, threat-model scope 2026-05-28).
 *
 * Each assertion maps to one of:
 *   - NFKC compatibility folding for homoglyph defenses
 *   - Zero-width / bidi-control stripping
 *   - Compact-form (whitespace-removed) view for whitespace-injection defense
 *   - Bounded Base64 / URL-decoded extractions (depth ≤ 2, length ≥ 24 chars
 *     or, for a URL run, two percent-escapes and a digit; ASCII-printable
 *     round-trip gate)
 *   - Offset-map preservation back to the original content
 *   - No-op behavior on clean ASCII input
 */

import { normalize, normalizeForScan } from '../index';
import { nfkcStage, normalizeNFKC } from '../nfkc';
import { stripZeroWidth, zeroWidthStage } from '../zero-width';
import { buildCompactForm, compactStage } from '../whitespace';
import { extractEncoded } from '../encoded';
import { PIECES_PER_JOIN, TextBuilder } from '../text-builder';

describe('NFKC normalization (homoglyph defense)', () => {
  it('folds fullwidth digits to ASCII digits', () => {
    // U+FF11 FULLWIDTH DIGIT ONE → "1"
    const r = normalizeNFKC('１２３-４５-６７８９');
    expect(r.output).toBe('123-45-6789');
    expect(r.changedCount).toBe(9);
  });

  it('folds fullwidth ASCII letters to ASCII', () => {
    const r = normalizeNFKC('ＡＢＣ'); // ABC fullwidth
    expect(r.output).toBe('ABC');
  });

  it('preserves regular ASCII unchanged (no NFKC step recorded)', () => {
    const r = normalizeNFKC('My SSN is 123-45-6789.');
    expect(r.output).toBe('My SSN is 123-45-6789.');
    expect(r.changedCount).toBe(0);
  });

  it('offset map for fullwidth output points at the (single) source codepoint per ASCII char', () => {
    // Each fullwidth digit is one UTF-16 code unit at index 0,1,2...
    const r = normalizeNFKC('１２３');
    expect(r.output).toBe('123');
    expect(r.offsetMap).toEqual([0, 1, 2]);
  });

  // The stage held the pieces of its output in one array, two for each code
  // point below, and threw "Invalid array length" on both texts.
  it('keeps a text of 67108864 copies of U+1F600 as it is', () => {
    const input = '\u{1F600}'.repeat(67108864);
    const r = nfkcStage(input);
    const map = r.offsets;
    // Compared as a boolean: a failing toBe would print both strings.
    expect({
      same: r.output === input,
      changedCount: r.changedCount,
      mapLength: map?.length,
      // Both code units of a pair point at its first.
      firstPair: map && [map[0], map[1]],
      lastPair: map && [map[map.length - 2], map[map.length - 1]],
    }).toEqual({
      same: true,
      changedCount: 0,
      mapLength: input.length,
      firstPair: [0, 0],
      lastPair: [input.length - 2, input.length - 2],
    });
  }, 60_000);

  it('folds a text of 67108864 fullwidth digits', () => {
    const count = 67108864;
    const r = nfkcStage('\u{FF10}'.repeat(count));
    expect({ same: r.output === '0'.repeat(count), changedCount: r.changedCount, map: r.offsets }).toEqual({
      same: true,
      changedCount: count,
      map: undefined,
    });
  }, 60_000);
});

describe('TextBuilder (the output text of a stage)', () => {
  it('returns the pieces in the order they were appended, across joins', () => {
    const builder = new TextBuilder();
    const pieces: string[] = [];
    for (let k = 0; k < 2 * PIECES_PER_JOIN + 5; k += 1) {
      // Every third piece is empty.
      const piece = k % 3 === 0 ? '' : `${k},`;
      builder.append(piece);
      pieces.push(piece);
    }
    expect(builder.finish() === pieces.join('')).toBe(true);
  });

  it('returns an empty string when no piece or only empty pieces were appended', () => {
    expect(new TextBuilder().finish()).toBe('');
    const builder = new TextBuilder();
    builder.append('');
    expect(builder.finish()).toBe('');
  });
});

describe('Zero-width / bidi-control stripping', () => {
  it('strips U+200B ZERO WIDTH SPACE injected between digits of an SSN', () => {
    const injected = '1​2​3​-​4​5​-​6​7​8​9';
    const r = stripZeroWidth(injected);
    expect(r.output).toBe('123-45-6789');
    expect(r.removedCount).toBe(10);
  });

  it('strips U+202E RIGHT-TO-LEFT OVERRIDE without breaking the rest of the input', () => {
    const r = stripZeroWidth('aws_key=‮ABC');
    expect(r.output).toBe('aws_key=ABC');
    expect(r.removedCount).toBe(1);
  });

  it('strips U+FEFF BOM', () => {
    const r = stripZeroWidth('﻿123-45-6789');
    expect(r.output).toBe('123-45-6789');
    expect(r.removedCount).toBe(1);
  });

  it('preserves combining marks (out-of-scope for v1.0)', () => {
    const r = stripZeroWidth('café');
    expect(r.output).toBe('café');
    expect(r.removedCount).toBe(0);
  });

  it('offset map maps stripped output back to original positions', () => {
    const r = stripZeroWidth('a​b');
    expect(r.output).toBe('ab');
    // 'a' came from position 0, 'b' came from position 2 (U+200B was at 1).
    expect(r.offsetMap).toEqual([0, 2]);
  });

  // The stage held one array entry for each character it strips, and threw
  // "Invalid array length" on this text.
  it('strips 134217728 copies of U+200B, 1024 after each of 131072 copies of a', () => {
    const runs = 131072;
    const run = `a${'\u{200B}'.repeat(1024)}`;
    const r = zeroWidthStage(run.repeat(runs));
    const map = r.offsets;
    // Each a points at its own index in the input.
    let wrong = 0;
    for (let k = 0; k < runs; k += 1) if (map?.[k] !== k * run.length) wrong += 1;
    // Compared as a boolean: a failing toBe would print both strings.
    expect({ same: r.output === 'a'.repeat(runs), removedCount: r.removedCount, mapLength: map?.length, wrong }).toEqual({
      same: true,
      removedCount: 134217728,
      mapLength: runs,
      wrong: 0,
    });
  }, 60_000);
});

describe('Compact-form view (whitespace-injection defense)', () => {
  it('removes ASCII whitespace from a spaced-out SSN', () => {
    const r = buildCompactForm('1 2 3 - 4 5 - 6 7 8 9');
    expect(r.compact).toBe('123-45-6789');
    expect(r.removedCount).toBe(10);
  });

  it('removes tabs and newlines', () => {
    const r = buildCompactForm('1\t2\t3-\n4 5-6789');
    expect(r.compact).toBe('123-45-6789');
  });

  it('removes non-zero-width Unicode whitespace (U+00A0 NBSP)', () => {
    const r = buildCompactForm('1 2 3-45-6789');
    expect(r.compact).toBe('123-45-6789');
  });

  it('offset map for compact form points at source positions in input (digit run)', () => {
    const r = buildCompactForm('1 2 3');
    expect(r.compact).toBe('123');
    expect(r.offsetMap).toEqual([0, 2, 4]);
  });

  it('preserves whitespace between letters - does NOT collapse prose word boundaries', () => {
    const r = buildCompactForm('My SSN is 1 2 3');
    // "My SSN is" prose stays whitespaced; "1 2 3" digit run collapses
    // because both neighbors of each space are token chars.
    expect(r.compact).toBe('My SSN is 123');
  });

  // The stage held one array entry for each whitespace run it strips, and
  // threw "Invalid array length" on this text.
  it('compacts 134217728 copies of "1 " followed by "1"', () => {
    const count = 134217728;
    const r = compactStage(`${'1 '.repeat(count)}1`);
    const map = r.offsets;
    // Each 1 points at its own index in the input.
    let wrong = 0;
    for (let k = 0; k <= count; k += 1) if (map?.[k] !== 2 * k) wrong += 1;
    // Compared as a boolean: a failing toBe would print both strings.
    expect({ same: r.compact === '1'.repeat(count + 1), removedCount: r.removedCount, mapLength: map?.length, wrong }).toEqual({
      same: true,
      removedCount: count,
      mapLength: count + 1,
      wrong: 0,
    });
  }, 60_000);

  it('keeps the runs between removed whitespace in order across more runs than PIECES_PER_JOIN', () => {
    // The numbers 0 to 2 * PIECES_PER_JOIN + 4, one to three spaces between each two.
    let input = '0';
    let expected = '0';
    const map = [0];
    for (let k = 1; k < 2 * PIECES_PER_JOIN + 5; k += 1) {
      input += ' '.repeat(1 + (k % 3));
      for (const digit of String(k)) {
        map.push(input.length);
        input += digit;
      }
      expected += String(k);
    }
    const r = buildCompactForm(input);
    // Compared as booleans: a failing toEqual would print both texts.
    expect({
      same: r.compact === expected,
      sameMap: r.offsetMap.length === map.length && r.offsetMap.every((from, k) => from === map[k]),
      removedCount: r.removedCount,
    }).toEqual({ same: true, sameMap: true, removedCount: input.length - expected.length });
  });

  // The stage held the pieces of its output in one array, one for each
  // whitespace run it removed, and threw "Invalid array length" on this text.
  it('removes the space between each two digits of 134217728 copies of "1 " followed by "1"', () => {
    const count = 134217728;
    const r = normalizeForScan('1 '.repeat(count) + '1');
    const compact = r.decodedExtractions.find((ext) => ext.source === 'compact');
    const map = compact?.offsetMap;
    // Digit k of the compact view came from index 2k of the input.
    let firstWrong = -1;
    for (let k = 0; map !== undefined && k < map.length; k += 1) {
      if (map[k] !== 2 * k) {
        firstWrong = k;
        break;
      }
    }
    // Compared as a boolean: a failing toBe would print both strings.
    expect({
      steps: r.steps,
      same: compact?.decoded === '1'.repeat(count + 1),
      range: [compact?.originalStart, compact?.originalEnd],
      mapLength: map?.length,
      firstWrong,
    }).toEqual({
      steps: [{ transform: 'compact-whitespace', count }],
      same: true,
      range: [0, 2 * count + 1],
      mapLength: count + 1,
      firstWrong: -1,
    });
  }, 60_000);
});

describe('Base64 / URL decode extraction', () => {
  it('decodes a length-gated Base64-wrapped credential pattern', () => {
    // "api_key=ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789" base64-encoded
    const payload = 'api_key=ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789';
    const b64 = Buffer.from(payload).toString('base64');
    const exts = extractEncoded(`look: ${b64} end`);
    expect(exts).toHaveLength(1);
    expect(exts[0]?.decoded).toBe(payload);
    expect(exts[0]?.source).toBe('decoded-base64');
    expect(exts[0]?.depth).toBe(1);
  });

  it('rejects short Base64-shaped substrings below MIN_CANDIDATE_LENGTH', () => {
    const exts = extractEncoded('short token: dGVzdA==');
    expect(exts).toHaveLength(0);
  });

  it('rejects Base64 candidates that decode to non-printable bytes', () => {
    // 32 random bytes as Base64 → binary decode, should be rejected.
    const binary = Buffer.from([0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
                                16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31]);
    const b64 = binary.toString('base64');
    const exts = extractEncoded(`x: ${b64}`);
    expect(exts).toHaveLength(0);
  });

  it('recurses to depth 2: Base64 of a Base64-wrapped credential', () => {
    const inner = 'api_key=ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789';
    const layer1 = Buffer.from(inner).toString('base64');
    const layer2 = Buffer.from(layer1).toString('base64');
    const exts = extractEncoded(`wrapped: ${layer2}`);
    expect(exts.length).toBeGreaterThanOrEqual(2);
    const d1 = exts.find((e) => e.depth === 1);
    const d2 = exts.find((e) => e.depth === 2);
    expect(d1?.decoded).toBe(layer1);
    expect(d2?.decoded).toBe(inner);
  });

  it('decodes URL-encoded content with at least two percent-escapes', () => {
    // Payload chosen so encodeURIComponent produces ≥ 2 escapes
    // ('=' and ' ' both encode, giving %3D and %20).
    const inner = 'secret = ghp_THISisaGHPATtokenABCDEFGHIJKLMNOPQRSTU';
    const enc = encodeURIComponent(inner);
    const exts = extractEncoded(`q: ${enc}`);
    const urlExt = exts.find((e) => e.source === 'decoded-url');
    expect(urlExt?.decoded).toBe(inner);
  });

  it('rejects URL candidates with fewer than 2 percent-escapes', () => {
    // "a%20bcdefghijklmnopqrstuvwxyz" has only 1 escape.
    const exts = extractEncoded('a%20bcdefghijklmnopqrstuvwxyz');
    const urlExt = exts.find((e) => e.source === 'decoded-url');
    expect(urlExt).toBeUndefined();
  });

  it('decodes a short URL run that holds two percent-escapes and a digit', () => {
    // 19 characters, below MIN_CANDIDATE_LENGTH.
    const exts = extractEncoded('ssn=123%2D45%2D6789');
    expect(exts).toHaveLength(1);
    expect(exts[0]?.source).toBe('decoded-url');
    expect(exts[0]?.decoded).toBe('ssn=123-45-6789');
  });

  it('rejects a short URL run that holds two percent-escapes and no digit', () => {
    // The only digits are those of the escapes themselves.
    const exts = extractEncoded('a%20b%20c');
    const urlExt = exts.find((e) => e.source === 'decoded-url');
    expect(urlExt).toBeUndefined();
  });

  it('rejects a short URL run that holds a digit and one percent-escape', () => {
    const exts = extractEncoded('ssn=123-45%2D6789');
    const urlExt = exts.find((e) => e.source === 'decoded-url');
    expect(urlExt).toBeUndefined();
  });

  it('anchors decoded extraction range to the encoded token in the original', () => {
    const inner = 'api_key=ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789';
    const b64 = Buffer.from(inner).toString('base64');
    const prefix = 'here is data: ';
    const input = prefix + b64 + ' end';
    const exts = extractEncoded(input);
    expect(exts[0]?.originalStart).toBe(prefix.length);
    expect(exts[0]?.originalEnd).toBe(prefix.length + b64.length);
  });

  // On Node 26.12 the search for candidates threw "Maximum call stack size
  // exceeded" on a run of 5592394 copies of the letter a. The runs below are
  // longer.
  it('searches a run of 16777216 copies of the letter a without a stack overflow', () => {
    // "aaaa" decodes to bytes that are not ASCII-printable, and the run holds
    // no percent-escape, so nothing is extracted.
    expect(extractEncoded('a'.repeat(2 ** 24))).toEqual([]);
  });

  it('decodes a Base64 token of 16000024 characters', () => {
    const payload = `${'x'.repeat(12_000_000)} SSN 078-05-1120`;
    const b64 = Buffer.from(payload).toString('base64');
    expect(b64.length).toBe(16_000_024);
    const prefix = 'data: ';
    const exts = extractEncoded(`${prefix}${b64} end`);
    // Compared as a boolean: a failing toEqual would print the decoded text.
    expect(exts.map((e) => ({ ...e, decoded: e.decoded === payload }))).toEqual([
      {
        decoded: true,
        originalStart: prefix.length,
        originalEnd: prefix.length + b64.length,
        source: 'decoded-base64',
        depth: 1,
      },
    ]);
  });
});

describe('normalize() pipeline end-to-end', () => {
  it('no-op on whitespace-free ASCII: normalizedContent === input, no steps recorded', () => {
    // No whitespace, no Unicode → no normalization steps at all.
    const r = normalize('SSN:123-45-6789');
    expect(r.originalContent).toBe('SSN:123-45-6789');
    expect(r.normalizedContent).toBe('SSN:123-45-6789');
    expect(r.steps).toEqual([]);
    expect(r.decodedExtractions).toEqual([]);
  });

  it('compact-whitespace step is recorded only when intra-token whitespace was actually stripped', () => {
    // No intra-digit-run whitespace → no step.
    const clean = normalize('My SSN is 123-45-6789.');
    expect(clean.steps.find((s) => s.transform === 'compact-whitespace')).toBeUndefined();

    // Intra-digit-run whitespace → step recorded, compact extraction
    // available for the dual-layer to scan.
    const spaced = normalize('My SSN is 1 2 3 - 4 5 - 6 7 8 9.');
    expect(spaced.steps.find((s) => s.transform === 'compact-whitespace')).toBeDefined();
    expect(spaced.steps.find((s) => s.transform === 'nfkc')).toBeUndefined();
  });

  it('NFKC + zero-width strip compose: fullwidth digits with U+200B between them', () => {
    const r = normalize('１​２​３');
    expect(r.normalizedContent).toBe('123');
    expect(r.steps.map((s) => s.transform)).toContain('nfkc');
    expect(r.steps.map((s) => s.transform)).toContain('strip-zero-width');
  });

  it('records a compact-whitespace step when input contains whitespace', () => {
    const r = normalize('1 2 3 - 4 5 - 6 7 8 9');
    expect(r.steps.find((s) => s.transform === 'compact-whitespace')).toBeDefined();
    expect(r.decodedExtractions.some((e) => e.decoded === '123-45-6789')).toBe(true);
  });

  it('originalContent is byte-identical to the input', () => {
    const tricky = '​１２３ \t mixed';
    const r = normalize(tricky);
    expect(r.originalContent).toBe(tricky);
  });

  it('exposes decoded extractions for Base64-wrapped credentials', () => {
    const inner = 'api_key=ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789';
    const b64 = Buffer.from(inner).toString('base64');
    const r = normalize(`payload: ${b64}`);
    expect(r.decodedExtractions.some((e) => e.decoded === inner && e.source === 'decoded-base64')).toBe(true);
    expect(r.steps.find((s) => s.transform === 'decode-base64')).toBeDefined();
  });

  it('offsetMap length equals normalizedContent length', () => {
    const r = normalize('１​２​３');
    expect(r.offsetMap.length).toBe(r.normalizedContent.length);
  });

  it('offsetMap has one entry per normalized character when only the last character is stripped', () => {
    // NFKC turns U+FB01 into "fi", both from index 0; the trailing U+200B goes.
    const r = normalize('\u{FB01}le 078-05-1120\u{200B}');
    expect(r.normalizedContent).toBe('file 078-05-1120');
    expect(r.offsetMap).toEqual([0, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14]);
  });
});

describe('normalizeForScan() (the views the classifier scans)', () => {
  it('holds no offset map for content that no stage changes', () => {
    const content = 'Customer SSN 078-05-1120 on file\n'.repeat(1000);
    const r = normalizeForScan(content);
    expect(r.normalizedContent).toBe(content);
    expect(r.offsetMap).toBeUndefined();
    expect(r.decodedExtractions).toEqual([]);
  });

  it('holds the offset maps of normalize() as Uint32Arrays', () => {
    const input = '\u{FF11} 2 3-45-6789 \u{FB01}le\u{200B}';
    const scan = normalizeForScan(input);
    const full = normalize(input);
    expect(scan.offsetMap).toBeInstanceOf(Uint32Array);
    expect(Array.from(scan.offsetMap ?? [])).toEqual(full.offsetMap);
    const compact = scan.decodedExtractions.find((e) => e.source === 'compact');
    expect(compact?.offsetMap).toBeInstanceOf(Uint32Array);
    expect(Array.from(compact?.offsetMap ?? [])).toEqual(
      full.decodedExtractions.find((e) => e.source === 'compact')?.offsetMap,
    );
  });
});

describe('Threat-model bounds (scope decisions)', () => {
  it('does NOT fold Cyrillic look-alikes (different letter, out of scope)', () => {
    // U+0430 Cyrillic 'а' is NOT NFKC-equivalent to U+0061 ASCII 'a'.
    const r = normalize('pаssword=hunter2');
    expect(r.normalizedContent).toBe('pаssword=hunter2');
    const nfkcStep = r.steps.find((s) => s.transform === 'nfkc');
    expect(nfkcStep).toBeUndefined();
  });

  it('strips soft hyphen U+00AD injected between digits of an SSN', () => {
    const r = stripZeroWidth('1\u{00AD}2\u{00AD}3\u{00AD}-45-6789');
    expect(r.output).toBe('123-45-6789');
    expect(r.removedCount).toBe(3);
  });

  it('caps Base64 recursion at depth 2 (depth-3 wrapping not extracted)', () => {
    const inner = 'api_key=ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789';
    const l1 = Buffer.from(inner).toString('base64');
    const l2 = Buffer.from(l1).toString('base64');
    const l3 = Buffer.from(l2).toString('base64');
    const exts = extractEncoded(`x: ${l3}`);
    // l3 -> l2 (depth 1), l2 -> l1 (depth 2). l1 -> inner would be depth 3, skipped.
    expect(exts.some((e) => e.decoded === inner)).toBe(false);
  });
});
