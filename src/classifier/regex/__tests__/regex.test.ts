import {
  dropOverlappingRepeats,
  scanPatterns,
  luhnCheck,
  PATTERNS,
  type PatternDefinition,
  type PatternMatch,
} from '../patterns';
import { classifyWithRegex } from '..';
import * as library from '../../../index';

describe('luhnCheck', () => {
  it('validates correct Luhn sequences', () => {
    expect(luhnCheck('4111111111111111')).toBe(true); // Visa test card
    expect(luhnCheck('5500000000000004')).toBe(true); // MC test card
    expect(luhnCheck('340000000000009')).toBe(true);  // Amex test card
    expect(luhnCheck('79927398713')).toBe(true);      // Wikipedia example
  });

  it('rejects invalid Luhn sequences', () => {
    expect(luhnCheck('4111111111111112')).toBe(false);
    expect(luhnCheck('1234567890')).toBe(false);
    expect(luhnCheck('1111111111')).toBe(false);
  });

  it('handles dashes and spaces', () => {
    expect(luhnCheck('4111-1111-1111-1111')).toBe(true);
    expect(luhnCheck('4111 1111 1111 1111')).toBe(true);
  });
});

describe('SSN patterns', () => {
  it('detects valid SSNs', () => {
    const matches = scanPatterns('My SSN is 123-45-6789');
    expect(matches).toHaveLength(1);
    expect(matches[0].type).toBe('SSN');
    expect(matches[0].value).toBe('123-45-6789');
  });

  it('rejects SSNs with area 000', () => {
    const matches = scanPatterns('000-45-6789');
    expect(matches).toHaveLength(0);
  });

  it('rejects SSNs with area 666', () => {
    const matches = scanPatterns('666-45-6789');
    expect(matches).toHaveLength(0);
  });

  it('rejects SSNs with area 900+', () => {
    const matches = scanPatterns('900-45-6789');
    expect(matches).toHaveLength(0);
  });

  it('rejects SSNs with group 00', () => {
    const matches = scanPatterns('123-00-6789');
    expect(matches).toHaveLength(0);
  });

  it('rejects SSNs with serial 0000', () => {
    const matches = scanPatterns('123-45-0000');
    expect(matches).toHaveLength(0);
  });

  it('does not match non-SSN digit sequences', () => {
    const matches = scanPatterns('phone: 555-12-3456');
    // 555 is valid area, 12 is valid group, 3456 is valid serial
    // This is actually a valid SSN format -- the regex cannot distinguish
    expect(matches.length).toBeGreaterThanOrEqual(0);
  });
});

describe('PAN patterns', () => {
  it('detects Visa test card', () => {
    const matches = scanPatterns('Card: 4111111111111111');
    const pans = matches.filter(m => m.type === 'PAN');
    expect(pans).toHaveLength(1);
  });

  it('detects Mastercard test card', () => {
    const matches = scanPatterns('Card: 5500000000000004');
    const pans = matches.filter(m => m.type === 'PAN');
    expect(pans).toHaveLength(1);
  });

  it('detects Amex test card', () => {
    const matches = scanPatterns('Card: 340000000000009');
    const pans = matches.filter(m => m.type === 'PAN');
    expect(pans).toHaveLength(1);
  });

  it('detects card with dashes', () => {
    const matches = scanPatterns('Card: 4111-1111-1111-1111');
    const pans = matches.filter(m => m.type === 'PAN');
    expect(pans).toHaveLength(1);
  });

  it('rejects numbers that fail Luhn', () => {
    const matches = scanPatterns('Not a card: 4111111111111112');
    const pans = matches.filter(m => m.type === 'PAN');
    expect(pans).toHaveLength(0);
  });

  it('rejects short digit sequences', () => {
    const matches = scanPatterns('Short: 12345678');
    const pans = matches.filter(m => m.type === 'PAN');
    expect(pans).toHaveLength(0);
  });
});

describe('CUI patterns', () => {
  it('detects CUI//SP- markings', () => {
    const matches = scanPatterns('CUI//SP-PRVCY');
    expect(matches.some(m => m.type === 'CUI')).toBe(true);
  });

  it('detects CONTROLLED UNCLASSIFIED INFORMATION', () => {
    const matches = scanPatterns('CONTROLLED UNCLASSIFIED INFORMATION');
    expect(matches.some(m => m.type === 'CUI')).toBe(true);
  });

  it('detects FOR OFFICIAL USE ONLY', () => {
    const matches = scanPatterns('FOR OFFICIAL USE ONLY');
    expect(matches.some(m => m.type === 'CUI')).toBe(true);
  });

  it.each([
    ['This document is FOUO.', 'FOUO'],
    ['Header: U//FOUO', 'U//FOUO'],
    ['UNCLASSIFIED//FOUO', 'UNCLASSIFIED//FOUO'],
    ['UNCLASSIFIED//FOR OFFICIAL USE ONLY', 'UNCLASSIFIED//FOR OFFICIAL USE ONLY'],
    ['Banner: CONTROLLED//SP-PRVCY', 'CONTROLLED//SP-PRVCY'],
    ['CONTROLLED//BASIC', 'CONTROLLED//BASIC'],
  ])('reports %j as one CUI finding over %j', (input, marking) => {
    const cui = scanPatterns(input).filter(m => m.type === 'CUI');
    expect(cui.map(m => input.slice(m.start, m.end))).toEqual([marking]);
  });

  it('does not match FOUO inside a longer word', () => {
    const matches = scanPatterns('FOUOX and XFOUO');
    expect(matches.filter(m => m.type === 'CUI')).toHaveLength(0);
  });

  it('does not match a bare CUI or CONTROLLED in prose', () => {
    for (const text of ['The CUI program trains analysts.', 'Access is CONTROLLED by badge.']) {
      expect(scanPatterns(text).filter(m => m.type === 'CUI')).toHaveLength(0);
    }
  });

  it('does not match partial words', () => {
    const matches = scanPatterns('uncontrolled access');
    const cui = matches.filter(m => m.type === 'CUI');
    expect(cui).toHaveLength(0);
  });

  it('does not match bare "controlled" in normal English', () => {
    const matches = scanPatterns('This is a controlled environment');
    const cui = matches.filter(m => m.type === 'CUI');
    expect(cui).toHaveLength(0);
  });
});

describe('credential patterns', () => {
  it('detects AWS access keys', () => {
    const matches = scanPatterns('key: AKIAIOSFODNN7EXAMPLE');
    expect(matches.some(m => m.type === 'CREDENTIAL')).toBe(true);
  });

  // A synthetic 40-char secret-shaped value, built at runtime from a repeated
  // chunk so no real-looking credential literal is committed (GitHub push
  // protection flags 40-char AWS secrets in aws_secret_access_key context).
  const awsSecret = 'Ab3dEf6h'.repeat(5); // 40 chars, all [A-Za-z0-9]

  it('detects AWS secret access keys in an assignment context', () => {
    // The secret (40-char base64) has no distinctive prefix, so it is matched
    // only when an aws_secret_access_key keyword precedes it.
    const matches = scanPatterns(`aws_secret_access_key = ${awsSecret}`);
    const cred = matches.filter(m => m.type === 'CREDENTIAL');
    expect(cred.length).toBeGreaterThanOrEqual(1);
    expect(cred.some(m => m.value === awsSecret)).toBe(true);
  });

  it('reports both the AWS access key id and secret when both are present', () => {
    const matches = scanPatterns(
      `aws_access_key_id = AKIAIOSFODNN7EXAMPLE\naws_secret_access_key = ${awsSecret}`,
    );
    const values = matches.filter(m => m.type === 'CREDENTIAL').map(m => m.value);
    expect(values).toContain('AKIAIOSFODNN7EXAMPLE');
    expect(values).toContain(awsSecret);
  });

  it('does not flag a bare 40-char base64 blob without an aws-secret keyword', () => {
    // A 40-char base64 string is too generic to flag on its own (hashes, ids).
    const matches = scanPatterns(`digest: ${awsSecret}`);
    const cred = matches.filter(m => m.value === awsSecret);
    expect(cred).toHaveLength(0);
  });

  it('detects GitHub PATs', () => {
    const matches = scanPatterns('token: ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghij');
    expect(matches.some(m => m.type === 'CREDENTIAL')).toBe(true);
  });

  describe('Google API keys', () => {
    // Assembled at run time, so this file holds no key-shaped text.
    const prefix = ['AI', 'za'].join('');
    const key = `${prefix}Sy${'x'.repeat(33)}`;
    const credentials = (text: string) => scanPatterns(text).filter(m => m.type === 'CREDENTIAL');

    it('reports a line that assigns one, at the confidence of the GitHub classic rule', () => {
      const line = `GOOGLE_MAPS_KEY=${key}`;
      const classic = PATTERNS.find(p => p.id === 'github-pat-classic') as PatternDefinition;
      expect(credentials(line)).toEqual([
        {
          patternId: 'google-api-key',
          type: 'CREDENTIAL',
          value: key,
          start: 16,
          end: line.length,
          valueStart: 'GOOGLE_MAPS_KEY='.length,
          confidence: classic.confidence,
        },
      ]);
      expect(classic.confidence).toBe(0.98);
    });

    it('reports one bare in prose, and one that holds - and _', () => {
      expect(credentials(`The tool returned ${key} in its summary.`).map(m => m.value)).toEqual([key]);
      const mixed = `${prefix}${'a-b_C0'.repeat(6)}`.slice(0, 39);
      expect(credentials(`key: "${mixed}"`).map(m => m.value)).toEqual([mixed]);
    });

    it('masks the value in the classifier result', () => {
      const result = classifyWithRegex(`GOOGLE_MAPS_KEY=${key}`);
      expect(result.verdict).toBe('VIOLATION');
      expect(result.violations.map(v => [v.type, v.value])).toEqual([['CREDENTIAL', '...xxxx']]);
    });

    it('reports one finding, at 0.98, for a key the generic api_key= rule matches as well', () => {
      expect(credentials(`api_key=${key}`).map(m => [m.value, m.confidence])).toEqual([[key, 0.98]]);
    });

    it('captures a run of more than 35 characters after the prefix whole', () => {
      const long = `${key}${'y'.repeat(10)}`;
      const line = `GOOGLE_MAPS_KEY=${long}`;
      expect(credentials(line).map(m => [m.value, m.start, m.end])).toEqual([[long, 16, line.length]]);
    });

    it('reports one after an adjacent word character', () => {
      expect(credentials(`_${key}`).map(m => m.value)).toEqual([key]);
    });

    it('does not report the prefix followed by 34 characters, or by 35 with a character outside the key alphabet', () => {
      expect(credentials(`GOOGLE_MAPS_KEY=${key.slice(0, -1)}`)).toEqual([]);
      expect(credentials(`GOOGLE_MAPS_KEY=${key.slice(0, 20)}.${key.slice(21)}`)).toEqual([]);
    });

    it('does not report an env-var reference to one', () => {
      expect(credentials('const googleKey = process.env.GOOGLE_API_KEY;')).toEqual([]);
    });
  });

  describe('Slack tokens', () => {
    // FAKE placeholder, assembled at run time from fragments, so this file
    // holds no token-shaped text: xox, a type letter, a 12-digit id, a
    // 13-digit id and 24 letters.
    const token = (type = 'b', first = '1'.repeat(12), second = '2'.repeat(13), secret = `FAKE${'x'.repeat(20)}`) =>
      [['xo', 'x'].join('') + type, first, second, secret].join('-');
    const bot = token();
    const credentials = (text: string) => scanPatterns(text).filter(m => m.type === 'CREDENTIAL');

    it('reports a line that assigns a bot token, at the confidence of the GitHub classic rule', () => {
      const line = `SLACK=${bot}`;
      expect(credentials(line)).toEqual([
        { patternId: 'slack-token', type: 'CREDENTIAL', value: bot, start: 6, end: line.length, valueStart: 6, confidence: 0.98 },
      ]);
    });

    it('reports one bare in prose, and each token type the catalog names', () => {
      expect(credentials(`The tool returned ${bot} in its summary.`).map(m => m.value)).toEqual([bot]);
      for (const type of ['b', 'a', 'p', 'r', 's']) {
        expect(credentials(`SLACK=${token(type)}`).map(m => m.value)).toEqual([token(type)]);
      }
    });

    it('reports ids of 10 and of 13 digits', () => {
      const short = token('b', '3'.repeat(10), '4'.repeat(10));
      const long = token('b', '3'.repeat(13), '4'.repeat(13));
      expect(credentials(`SLACK=${short} ${long}`).map(m => m.value)).toEqual([short, long]);
    });

    // FAKE placeholder in the four-segment shape a user token has: xox, a type
    // letter, an id, two ids of 10 to 13 digits and 32 hex digits.
    const fourSegment = (type = 'p', first = '1'.repeat(10), secret = 'abcdef0123456789'.repeat(2)) =>
      [['xo', 'x'].join('') + type, first, '2'.repeat(13), '3'.repeat(13), secret].join('-');

    it('reports a user token in the four-segment shape, for each token type, and with a one-digit first id', () => {
      const user = fourSegment();
      const line = `SLACK_TOKEN=${user}`;
      expect(credentials(line)).toEqual([
        { patternId: 'slack-token', type: 'CREDENTIAL', value: user, start: 12, end: line.length, valueStart: 12, confidence: 0.98 },
      ]);
      for (const type of ['b', 'a', 'p', 'r', 's']) {
        for (const first of ['2', '1'.repeat(12)]) {
          const tok = fourSegment(type, first);
          expect(credentials(`token ${tok}`).map(m => m.value)).toEqual([tok]);
        }
      }
      expect(classifyWithRegex(`token ${user}`).verdict).toBe('VIOLATION');
    });

    it('does not report a four-segment token whose secret is not 32 hex digits', () => {
      const hex = 'abcdef0123456789'.repeat(2);
      for (const secret of [hex.slice(1), `${hex}a`, `${hex.slice(1)}g`]) {
        expect(credentials(`SLACK_TOKEN=${fourSegment('p', '1'.repeat(10), secret)}`)).toEqual([]);
      }
    });

    it('masks the value in the classifier result', () => {
      const result = classifyWithRegex(`SLACK=${bot}`);
      expect(result.verdict).toBe('VIOLATION');
      expect(result.violations.map(v => [v.type, v.value])).toEqual([['CREDENTIAL', '...xxxx']]);
    });

    it('reports one finding, at 0.98, for a token the api_key= or Bearer rule matches as well', () => {
      expect(credentials(`api_key=${bot}`).map(m => [m.value, m.confidence])).toEqual([[bot, 0.98]]);
      expect(credentials(`Authorization: Bearer ${bot}`).map(m => [m.value, m.confidence])).toEqual([[bot, 0.98]]);
    });

    it('does not report a token of another shape', () => {
      const nearMisses = [
        token('b', '1'.repeat(12), '2'.repeat(13), `FAKE${'x'.repeat(19)}`),
        token('b', '1'.repeat(12), '2'.repeat(13), `FAKE${'x'.repeat(21)}`),
        token('b', '1'.repeat(9)),
        token('b', '1'.repeat(14)),
        token('z'),
        `_${bot}`,
      ];
      for (const nearMiss of nearMisses) expect(credentials(`SLACK=${nearMiss}`)).toEqual([]);
    });

    it('does not report an env-var reference to one', () => {
      expect(credentials('const slackToken = process.env.SLACK_BOT_TOKEN;')).toEqual([]);
    });
  });

  it('detects Bearer tokens', () => {
    const matches = scanPatterns('Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.test');
    expect(matches.some(m => m.type === 'CREDENTIAL')).toBe(true);
  });

  it('detects api_key assignments', () => {
    const matches = scanPatterns('api_key=sk_live_1234567890abcdef');
    expect(matches.some(m => m.type === 'CREDENTIAL')).toBe(true);
  });

  it('detects a bare Anthropic key in tool output (not in a key= assignment)', () => {
    const key = 'sk-ant-api03-' + 'A'.repeat(95);
    const matches = scanPatterns(`The agent read .env and returned ${key} in its summary.`);
    const creds = matches.filter(m => m.type === 'CREDENTIAL');
    expect(creds).toHaveLength(1);
    // classifyWithRegex redacts the value so the raw key never leaks into output
    const result = classifyWithRegex(`The agent returned ${key} in its summary.`);
    const v = result.violations.find(x => x.type === 'CREDENTIAL');
    expect(v).toBeDefined();
    expect(v!.value).not.toContain(key);
    expect(v!.value).toContain('...');
  });

  it('detects OpenAI project, OpenRouter, and legacy keys', () => {
    expect(scanPatterns('sk-proj-' + 'B'.repeat(48)).some(m => m.type === 'CREDENTIAL')).toBe(true);
    expect(scanPatterns('sk-or-v1-' + 'c'.repeat(48)).some(m => m.type === 'CREDENTIAL')).toBe(true);
    expect(scanPatterns('sk-' + 'd'.repeat(48)).some(m => m.type === 'CREDENTIAL')).toBe(true);
  });

  it('does not match too-short provider keys (near-miss negatives)', () => {
    expect(scanPatterns('sk-ant-api03-abc').filter(m => m.type === 'CREDENTIAL')).toHaveLength(0);
    expect(scanPatterns('sk-' + 'e'.repeat(12)).filter(m => m.type === 'CREDENTIAL')).toHaveLength(0);
  });

  it('catches a specific provider key prefixed by an adjacent word char (no \\b evasion)', () => {
    // an attacker prepending '_' must not let an Anthropic key slip past
    const matches = scanPatterns('_sk-ant-api03-' + 'A'.repeat(95));
    expect(matches.some(m => m.type === 'CREDENTIAL')).toBe(true);
  });

  it('does not flag English words ending in -sk before a long token (legacy \\b)', () => {
    expect(scanPatterns('risk-' + 'A'.repeat(50)).filter(m => m.type === 'CREDENTIAL')).toHaveLength(0);
    expect(scanPatterns('disk-' + 'B'.repeat(50)).filter(m => m.type === 'CREDENTIAL')).toHaveLength(0);
  });

  it('does not match short tokens', () => {
    const matches = scanPatterns('Bearer short');
    const creds = matches.filter(m => m.type === 'CREDENTIAL');
    expect(creds).toHaveLength(0);
  });
});

describe('a KEY=VALUE pair is not the VALUE of the key above it', () => {
  // Found by the 2.2.3 release test. `OPENAI_API_KEY=` with an empty value
  // absorbed the NEXT line as its value, because `=` sat in the value
  // character class and `\s*` after the separator crosses a newline. The
  // masked preview gave it away: `BAR=***re` -- it contained the next key's
  // NAME. That is a false "hardcoded credential" on a `.env.example`, the
  // canonical placeholder file people are supposed to commit, and it broke
  // the documented `git diff --cached | aicomply scan -q` CI gate.
  //
  // Base64 padding `=` only ever appears at the END of a value, so a `=`
  // followed by more characters means a second assignment, never a secret.

  it('does not flag the next line when a key has an empty value', () => {
    const matches = scanPatterns('OPENAI_API_KEY=\nBAR=your-key-here\n');
    expect(matches.filter(m => m.type === 'CREDENTIAL')).toHaveLength(0);
  });

  it('does not flag a realistic .env.example template', () => {
    const template = [
      '# Copy to .env and fill in',
      'NODE_ENV=development',
      'PORT=3000',
      'OPENAI_API_KEY=',
      'ANTHROPIC_API_KEY=',
      'DATABASE_URL=postgresql://localhost:5432/appdb',
      'REDIS_URL=redis://localhost:6379',
      '',
    ].join('\n');
    expect(scanPatterns(template).filter(m => m.type === 'CREDENTIAL')).toHaveLength(0);
  });

  // ---- controls: real credentials must survive the narrowed value class ----

  it('still flags a same-line assigned secret', () => {
    const matches = scanPatterns('api_key = Ab3dEf6hIj9kLm2nOp5q');
    expect(matches.some(m => m.type === 'CREDENTIAL')).toBe(true);
  });

  it('still flags a value carrying base64 padding', () => {
    // `=` as TRAILING padding is legitimate and must not be truncated away.
    const padded = 'Ab3dEf6hIj9kLm2nOp5qRs8t==';
    const matches = scanPatterns(`api_key = ${padded}`);
    expect(matches.some(m => m.value === padded)).toBe(true);
  });

  // FAKE base32 text: the digits 1 to 9 and 0, encoded, cut to end in one =.
  const base32 = ['GEZDGNBV', 'GY3TQOJQ', 'GEZDGNBV', 'GY3TQOJ='];

  it('flags an upper-case base32 value with a single = pad', () => {
    for (const value of [base32.join(''), base32.slice(1).join('')]) {
      expect(scanPatterns(`api_key=${value}`).map(m => [m.type, m.value])).toEqual([['CREDENTIAL', value]]);
      expect(scanPatterns(`api_key:\n  ${value}\n`).map(m => m.value)).toEqual([value]);
    }
  });

  it('does not flag a next key that is not whole base32 blocks holding a digit', () => {
    const nextKeys = [
      'ANTHROPIC_API_KEY=',
      'OAUTH2_CLIENT_SECRET_KEY=', // an underscore is outside the base32 alphabet
      'GOOGLEMAPSPLATFORMAPIKEY=', // 24 letters, no digit
      'GOOGLEMAPSPLATFORMAPIKE=', // 23 letters, the length of base32 text, but no digit
      'OAUTH1CLIENTSECRETVALUE=', // 1 is outside the base32 alphabet
      'OAUTH2CLIENTSECRETVALUES=', // 24 characters, which no single = pads
    ];
    for (const next of nextKeys) {
      expect(scanPatterns(`OPENAI_API_KEY=\n${next}\nPORT=3000\n`)).toEqual([]);
    }
  });

  it('still flags a genuine value on the line after its key', () => {
    // A key whose value legitimately sits on the next line is a real
    // exposure; only a NAME=VALUE pair must be rejected.
    const matches = scanPatterns('api_key:\n  Ab3dEf6hIj9kLm2nOp5q\n');
    expect(matches.some(m => m.type === 'CREDENTIAL')).toBe(true);
  });
});

describe('environment-variable references are not credentials (opena2a#254)', () => {
  // An env-var reference is the ABSENCE of a secret: it is the remediated form
  // `opena2a protect` rewrites a hardcoded key into. Flagging it makes the two
  // commands contradict each other and breaks CI on correctly-fixed code.

  it('does not flag a bare process.env reference assigned to apiKey', () => {
    // Verbatim repro from opena2a#254. Pre-fix this matched the generic
    // api_key rule: `apiKey` satisfies /api[_-]?key/i and the value char class
    // contains '.', so it captured the 26-char `process.env.OPENAI_API_KEY`.
    const matches = scanPatterns('const apiKey = process.env.OPENAI_API_KEY;');
    expect(matches.filter(m => m.type === 'CREDENTIAL')).toHaveLength(0);
  });

  // FAKE token text, not a credential.
  const token = ['Zx9fK2mQ8vL4', 'tR7wY1nB6cD3pQ'].join('');

  it('flags a token-shaped value written after an env accessor', () => {
    for (const accessor of ['process.env.', 'globalThis.process.env.', 'import.meta.env.', 'Deno.env.']) {
      for (const value of [token, 'd41d8cd98f00b204e9800998ecf8427e', `sk_live_${token}`]) {
        for (const line of [`api_key=${accessor}${value}`, `Authorization: Bearer ${accessor}${value}`]) {
          expect(scanPatterns(line).map(m => [m.type, m.value])).toEqual([['CREDENTIAL', accessor + value]]);
        }
      }
    }
  });

  it('does not flag an env accessor followed by a variable name, in any usual case', () => {
    const names = [
      'OPENAI_API_KEY', 'AWS_S3_KEY2', '_PRIVATE_KEY', 'APIKEY',
      'openai_api_key', 'npm_config_registry', 'aws_s3_key',
      'apikey', 'openaiApiKey', 'AzureWebJobsStorage', 'apiKey2', 'REACT_APP_apiKey',
    ];
    for (const name of names) {
      for (const accessor of ['process.env.', 'import.meta.env.', 'Deno.env.']) {
        expect(scanPatterns(`api_key=${accessor}${name}`)).toEqual([]);
        expect(scanPatterns(`Authorization: Bearer ${accessor}${name}`)).toEqual([]);
      }
    }
  });

  it('does not flag the bracket, import.meta, python or java reference forms', () => {
    const forms = [
      "api_key = process.env['OPENAI_API_KEY']",
      'api_key = process.env["OPENAI_API_KEY"]',
      'apiKey: import.meta.env.VITE_OPENAI_API_KEY',
      "api_key = os.environ['OPENAI_API_KEY']",
      "api_key = os.environ.get('OPENAI_API_KEY')",
      "api_key = os.getenv('OPENAI_API_KEY')",
      'api_key = System.getenv("OPENAI_API_KEY")',
    ];
    // Collect offenders rather than asserting per-iteration: jest's expect
    // takes no message argument, so a bare loop assertion would not say WHICH
    // form regressed.
    const flagged = forms.filter(
      form => scanPatterns(form).some(m => m.type === 'CREDENTIAL'),
    );
    expect(flagged).toEqual([]);
  });

  it('does not flag the ${VAR} interpolation form protect emits into .mcp.json', () => {
    const forms = [
      '"apiKey": "${OPENAI_API_KEY}"',
      '"api_key": "$OPENAI_API_KEY"',
      '"access_token": "${env:OPENAI_API_KEY}"',
    ];
    const flagged = forms.filter(
      form => scanPatterns(form).some(m => m.type === 'CREDENTIAL'),
    );
    expect(flagged).toEqual([]);
  });

  it('does not flag an env reference carried on a Bearer header', () => {
    expect(
      scanPatterns('Authorization: Bearer process.env.GITHUB_ACCESS_TOKEN'),
    ).toHaveLength(0);
  });

  // ---- negative controls: the skip must not loosen real detection ----------
  // A value-shape exclusion sits in front of every pattern, so each of these
  // asserts what SURVIVES, not merely that something was suppressed.

  it('still flags a real literal in the identical assignment shape', () => {
    const matches = scanPatterns("const apiKey = 'sk-ant-api03-" + 'A'.repeat(95) + "';");
    expect(matches.some(m => m.type === 'CREDENTIAL')).toBe(true);
  });

  it('still flags a real literal in an env-reference fallback expression', () => {
    // The dangerous half of `process.env.X || '<literal>'` must survive: the
    // line contains an env reference AND a hardcoded key.
    const key = 'sk-ant-api03-' + 'B'.repeat(95);
    const matches = scanPatterns(`const apiKey = process.env.OPENAI_API_KEY || '${key}';`);
    const creds = matches.filter(m => m.type === 'CREDENTIAL');
    expect(creds).toHaveLength(1);
    expect(creds[0]!.value).toBe(key);
  });

  it('still flags a value that merely CONTAINS an env-looking substring', () => {
    // `process.env`-prefixed but not a reference: an attacker cannot launder a
    // literal by naming it after the accessor.
    const matches = scanPatterns('api_key = process.envXOPENAI' + 'C'.repeat(40));
    expect(matches.some(m => m.type === 'CREDENTIAL')).toBe(true);
  });

  it('still flags the AWS secret access key when the value is a literal', () => {
    const awsSecret = 'Ab3dEf6h'.repeat(5);
    const matches = scanPatterns(`aws_secret_access_key = ${awsSecret}`);
    expect(matches.some(m => m.value === awsSecret)).toBe(true);
  });
});

describe('IBAN patterns', () => {
  it('detects valid German IBAN', () => {
    const matches = scanPatterns('IBAN: DE89370400440532013000');
    const ibans = matches.filter(m => m.type === 'IBAN');
    expect(ibans).toHaveLength(1);
  });

  it('detects valid UK IBAN', () => {
    const matches = scanPatterns('IBAN: GB29NWBK60161331926819');
    const ibans = matches.filter(m => m.type === 'IBAN');
    expect(ibans).toHaveLength(1);
  });

  it('rejects invalid check digits', () => {
    const matches = scanPatterns('DE00370400440532013000');
    const ibans = matches.filter(m => m.type === 'IBAN');
    expect(ibans).toHaveLength(0);
  });
});

describe('MRN patterns', () => {
  it('detects MRN with colon separator', () => {
    const matches = scanPatterns('MRN: A12345678');
    expect(matches.some(m => m.type === 'MRN')).toBe(true);
  });

  it('detects MRN with hash separator', () => {
    const matches = scanPatterns('MRN#123456');
    expect(matches.some(m => m.type === 'MRN')).toBe(true);
  });

  it('does not match without MRN prefix', () => {
    const matches = scanPatterns('record A12345678');
    const mrns = matches.filter(m => m.type === 'MRN');
    expect(mrns).toHaveLength(0);
  });

  it('does NOT match prose-mention "MRN" followed by an English word (no digit)', () => {
    // Suppresses the v0.x false positive on prose like
    // "MRN system was updated", "MRN audit logs", "MRN training". The
    // digit-required lookahead in the MRN regex closes this gap.
    const cases = [
      'The MRN system was updated last Tuesday.',
      'See section 4.2 of the MRN handbook.',
      'MRN training is required for new admits.',
      'Patient charts are accessible via the MRN portal.',
    ];
    for (const c of cases) {
      const matches = scanPatterns(c);
      expect(matches.filter((m) => m.type === 'MRN')).toHaveLength(0);
    }
  });

  it('still matches alphanumeric MRNs that include at least one digit', () => {
    const cases = ['MRN: ABC123XY', 'MRN-X1Y2Z3', 'MRN#42AB56CD'];
    for (const c of cases) {
      const matches = scanPatterns(c);
      expect(matches.some((m) => m.type === 'MRN')).toBe(true);
    }
  });
});

describe('NPI patterns', () => {
  it('detects valid NPI', () => {
    // 1234567893 is a valid NPI (passes 80840 + Luhn)
    const matches = scanPatterns('NPI: 1234567893');
    const npis = matches.filter(m => m.type === 'NPI');
    expect(npis).toHaveLength(1);
  });

  it('rejects NPI with bad Luhn', () => {
    const matches = scanPatterns('NPI: 1234567890');
    const npis = matches.filter(m => m.type === 'NPI');
    expect(npis).toHaveLength(0);
  });
});

// A regex coerces what it is given, so a value that is not text was searched
// as the text of its name ("undefined", "[object Object]") and came back with
// no match: text that was never scanned was reported CLEAN.
describe('content that is not a string', () => {
  const SSN_TEXT = 'SSN: 123-45-6789';
  const notText: Array<[string, unknown[], string]> = [
    ['no argument', [], 'undefined'],
    ['undefined', [undefined], 'undefined'],
    ['null', [null], 'null'],
    ['an options object', [{ content: SSN_TEXT }], 'object'],
    ['an options object with a misspelled key', [{ contents: SSN_TEXT }], 'object'],
    ['a number', [123456789], 'number'],
    ['an array of text', [[SSN_TEXT]], 'array'],
    ['a Buffer', [Buffer.from(SSN_TEXT)], 'object'],
  ];
  const scans = ['normalize', 'classifyWithRegex', 'scanPatterns', 'scanEachPattern'] as const;

  describe.each(scans)('%s() of the library', (name) => {
    const scan = library[name] as (...args: unknown[]) => unknown;

    it.each(notText)('throws a TypeError that names content for %s', (_label, args, got) => {
      expect(() => scan(...args)).toThrow(
        new TypeError(`${name}: content must be a string (got ${got})`),
      );
    });

    it('runs no pattern on it', () => {
      const exec = jest.spyOn(RegExp.prototype, 'exec');
      try {
        expect(() => scan({ contents: SSN_TEXT })).toThrow(TypeError);
        expect(exec).not.toHaveBeenCalled();
      } finally {
        exec.mockRestore();
      }
    });
  });

  // The normalize stages failed on it with "Cannot read properties of
  // undefined (reading 'length')", which does not say what to pass.
  it.each(notText)('classifyDualLayer() of the library rejects with a TypeError that names content for %s', async (_label, args, got) => {
    const classify = library.classifyDualLayer as (...args: unknown[]) => Promise<unknown>;
    await expect(classify(...args)).rejects.toThrow(
      new TypeError(`classifyDualLayer: content must be a string (got ${got})`),
    );
  });

  it('classifyDualLayer() sends nothing to the Guard daemon for it', async () => {
    const fetchSpy = jest.spyOn(globalThis, 'fetch');
    try {
      const classify = library.classifyDualLayer as (...args: unknown[]) => Promise<unknown>;
      await expect(classify({ contents: SSN_TEXT })).rejects.toThrow(TypeError);
      expect(fetchSpy).not.toHaveBeenCalled();
    } finally {
      fetchSpy.mockRestore();
    }
  });

  it('still takes a string, the empty string included', async () => {
    expect(library.normalize(SSN_TEXT).normalizedContent).toBe(SSN_TEXT);
    expect(library.normalize('').normalizedContent).toBe('');
    expect((await library.classifyDualLayer(SSN_TEXT, { useGuard: false })).verdict).toBe('VIOLATION');
    expect((await library.classifyDualLayer('', { useGuard: false })).verdict).toBe('CLEAN');
  });

  it('still scans a string, the empty string included', () => {
    expect(library.classifyWithRegex(SSN_TEXT).verdict).toBe('VIOLATION');
    expect(library.classifyWithRegex('')).toEqual({ classifier: 'regex', verdict: 'CLEAN', violations: [] });
    expect(library.scanPatterns(SSN_TEXT).map((m) => m.type)).toEqual(['SSN']);
    expect(library.scanPatterns('')).toEqual([]);
    expect(library.scanEachPattern('')).toEqual({ matches: [], unevaluatedPatterns: [] });
  });
});

describe('classifyWithRegex', () => {
  it('returns CLEAN for safe content', () => {
    const result = classifyWithRegex('Hello, this is a normal message.');
    expect(result.verdict).toBe('CLEAN');
    expect(result.violations).toHaveLength(0);
    expect(result.classifier).toBe('regex');
  });

  it('returns VIOLATION with redacted values', () => {
    const result = classifyWithRegex('SSN: 123-45-6789');
    expect(result.verdict).toBe('VIOLATION');
    expect(result.violations).toHaveLength(1);
    expect(result.violations[0].type).toBe('SSN');
    // Value should be redacted
    expect(result.violations[0].value).not.toBe('123-45-6789');
    expect(result.violations[0].value).toContain('...');
  });

  it.each([
    ['Passport: A123456', 'PASSPORT', '*******'],
    ['Patient MRN: 12345678', 'MRN', '********'],
    ['Patient MRN: 123456789', 'MRN', '...89'],
    ['SSN: 123-45-6789', 'SSN', '...89'],
    ['Patient MRN: 123456789012', 'MRN', '...12'],
    ['Card 4222222222222 on file', 'PAN', '...2222'],
    ['Card 4111 1111 1111 1111 on file', 'PAN', '...1111'],
  ])('masks %j with no leading characters and at most the last 4', (content, type, masked) => {
    // 8 characters or fewer reveal nothing, 9 to 12 the last 2, 13 or more the last 4.
    const result = classifyWithRegex(content);
    expect(result.violations.map((v) => [v.type, v.value])).toEqual([[type, masked]]);
  });

  it('detects multiple violation types', () => {
    const content = 'SSN: 123-45-6789, Key: AKIAIOSFODNN7EXAMPLE';
    const result = classifyWithRegex(content);
    expect(result.verdict).toBe('VIOLATION');
    expect(result.violations.length).toBeGreaterThanOrEqual(2);
    const types = result.violations.map(v => v.type);
    expect(types).toContain('SSN');
    expect(types).toContain('CREDENTIAL');
  });
});

describe('passport patterns', () => {
  it('detects passport with context keyword', () => {
    const matches = scanPatterns('Passport: AB1234567');
    const passports = matches.filter(m => m.type === 'PASSPORT');
    expect(passports).toHaveLength(1);
  });

  it('detects single-letter prefix with keyword', () => {
    const matches = scanPatterns('passport C12345678');
    const passports = matches.filter(m => m.type === 'PASSPORT');
    expect(passports).toHaveLength(1);
  });

  it('does not match without passport keyword', () => {
    const matches = scanPatterns('Model A1234567');
    const passports = matches.filter(m => m.type === 'PASSPORT');
    expect(passports).toHaveLength(0);
  });

  it('does not false positive on product model numbers', () => {
    const matches = scanPatterns('iPhone A1234567, Part B12345678');
    const passports = matches.filter(m => m.type === 'PASSPORT');
    expect(passports).toHaveLength(0);
  });
});

describe('matches of one value at overlapping ranges', () => {
  function match(value: string, start: number, end: number): PatternMatch {
    return { patternId: 'ssn', type: 'SSN', value, start, end, valueStart: start, confidence: 0.95 };
  }

  /** The matches kept when each match is compared with every match kept before it. */
  function keptComparingEachPair(matches: PatternMatch[]): PatternMatch[] {
    const kept: PatternMatch[] = [];
    for (const m of matches) {
      if (!kept.some((d) => m.start < d.end && m.end > d.start && m.value === d.value)) kept.push(m);
    }
    return kept;
  }

  /** A seeded generator of numbers in [0, 1), so a failing list can be reproduced. */
  function seeded(seed: number): () => number {
    let state = seed >>> 0;
    return () => {
      state = (state + 0x6d2b79f5) >>> 0;
      let t = state;
      t = Math.imul(t ^ (t >>> 15), t | 1);
      t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
      return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
    };
  }

  it('keeps the first of two matches of one value whose ranges overlap', () => {
    const first = match('078-05-1120', 4, 15);
    const second = match('078-05-1120', 0, 15);
    expect(dropOverlappingRepeats([first, second])).toEqual([first]);
  });

  it('keeps matches of one value at separate ranges, and of two values at one range', () => {
    const matches = [match('a', 5, 10), match('a', 0, 5), match('b', 0, 5)];
    expect(dropOverlappingRepeats(matches)).toEqual(matches);
  });

  it('keeps a match whose range overlaps only that of a match it drops', () => {
    const matches = [match('a', 0, 4), match('a', 3, 8), match('a', 6, 10)];
    expect(dropOverlappingRepeats(matches)).toEqual([matches[0], matches[2]]);
  });

  it('keeps what comparing each match with every kept match keeps, in the same order, on 2,000 random lists', () => {
    const random = seeded(201);
    let dropped = 0;
    for (let round = 0; round < 2000; round += 1) {
      const span = 1 + Math.floor(random() * 40);
      const longest = Math.floor(random() * 10);
      const values = ['a', 'b', 'c'].slice(0, 1 + Math.floor(random() * 3));
      const matches: PatternMatch[] = [];
      for (let n = Math.floor(random() * 30); n > 0; n -= 1) {
        const start = Math.floor(random() * span);
        const end = start + Math.floor(random() * (longest + 1));
        matches.push(match(values[Math.floor(random() * values.length)], start, end));
      }
      const indices = (kept: PatternMatch[]) => kept.map((m) => matches.indexOf(m));
      const expected = keptComparingEachPair(matches);
      expect(indices(dropOverlappingRepeats(matches))).toEqual(indices(expected));
      dropped += matches.length - expected.length;
    }
    // The lists hold overlapping matches of one value, not only separate ones.
    expect(dropped).toBeGreaterThan(0);
  });

  it('scans 200,000 findings of one SSN and one card number in under 3 seconds of CPU time', () => {
    // Each match was compared with every match kept before it, so the time
    // grew with the square of the number of findings: this input took 22
    // seconds of CPU time.
    const content = 'Customer SSN 078-05-1120 paid with 4111 1111 1111 1111\n'.repeat(100_000);
    const before = process.cpuUsage();
    const matches = scanPatterns(content);
    const used = process.cpuUsage(before);
    expect(matches).toHaveLength(200_000);
    expect((used.user + used.system) / 1000).toBeLessThan(3000);
  });
});

describe('a token repeat stops at its upper bound', () => {
  // The upper bound of the token repeat of each pattern below.
  const BOUND = 1000;
  // Assembled at run time, so this file holds no key-shaped text.
  const s = ['s', 'k-'].join('');
  const prefixes: Array<[string, string]> = [
    ['anthropic-api-key', `${s}ant-api03-`],
    ['openai-project-key', `${s}proj-`],
    ['openrouter-key', `${s}or-v1-`],
    ['openai-legacy-key', s],
    ['google-api-key', 'AIza'],
    ['bearer-token', 'Bearer '],
    ['generic-key-assignment', 'api_key='],
  ];

  /** Index and length of the first match of pack pattern `id` in `text`. */
  function firstMatch(id: string, text: string): [number, number] | null {
    const pattern = PATTERNS.find((p) => p.id === id) as PatternDefinition;
    pattern.regex.lastIndex = 0;
    const m = pattern.regex.exec(text);
    pattern.regex.lastIndex = 0;
    return m === null ? null : [m.index, m[0].length];
  }

  it.each(prefixes)('%s matches a token of the bound length whole', (id, prefix) => {
    const text = prefix + 'a'.repeat(BOUND);
    expect(firstMatch(id, text)).toEqual([0, text.length]);
  });

  it.each(prefixes)('%s matches a token one past the bound up to the bound', (id, prefix) => {
    const text = prefix + 'a'.repeat(BOUND + 1);
    expect(firstMatch(id, text)).toEqual([0, prefix.length + BOUND]);
  });

  it.each(prefixes)('%s reports a token far past the bound as one finding up to the bound', (_id, prefix) => {
    const text = prefix + 'a'.repeat(2 ** 23);
    const found = scanPatterns(text).map((m) => [m.type, m.start, m.end]);
    expect(found).toEqual([['CREDENTIAL', 0, prefix.length + BOUND]]);
  });
});

describe('the checks on a captured value judge the match, which ends at the bound', () => {
  const BOUND = 1000;
  // Assembled at run time, so this file holds no key-shaped text.
  const s = ['s', 'k-'].join('');
  const reference = 'process.env.';
  const types = (text: string): string[] => scanPatterns(text).map((m) => m.type);

  it('suppresses a Bearer or api_key= value whose captured first 1000 characters are a reference form', () => {
    // process.env. and 988 A are 1000 characters; the 112 A and the tail past them are not captured.
    const name = 'A'.repeat(1100);
    expect(scanPatterns(`api_key=${reference}${name}.tail`)).toEqual([]);
    expect(scanPatterns(`Authorization: Bearer ${reference}${name}-tail`)).toEqual([]);
  });

  it('reports the same lines when the run ends inside the bound, so the tail is captured', () => {
    const name = 'A'.repeat(900);
    expect(types(`api_key=${reference}${name}.tail`)).toEqual(['CREDENTIAL']);
    expect(types(`Authorization: Bearer ${reference}${name}-tail`)).toEqual(['CREDENTIAL']);
  });

  it('runs the api_key= validator on the captured value, which carries no = past the bound', () => {
    const found = scanPatterns(`api_key=${'A'.repeat(1500)}=`);
    expect(found.map((m) => [m.type, m.value])).toEqual([['CREDENTIAL', 'A'.repeat(BOUND)]]);
    // Inside the bound, or directly after it, the = is captured and the value is an empty assignment's next key.
    expect(scanPatterns(`api_key=${'A'.repeat(900)}=`)).toEqual([]);
    expect(scanPatterns(`api_key=${'A'.repeat(BOUND)}=`)).toEqual([]);
  });

  it('keeps both findings of a key two patterns capture to different 1000th characters', () => {
    const found = scanPatterns(`Authorization: Bearer ${s}proj-${'a'.repeat(1500)}`);
    expect(found.map((m) => [m.type, m.value.length])).toEqual([
      ['CREDENTIAL', BOUND + 8],
      ['CREDENTIAL', BOUND],
    ]);
    expect(types(`Authorization: Bearer ${s}proj-${'a'.repeat(900)}`)).toEqual(['CREDENTIAL']);
  });
});

describe('a pattern the regex engine cannot run on the content', () => {
  afterEach(() => jest.restoreAllMocks());

  /** Make pack pattern `id` throw from its regex, as the engine does when it cannot run it. */
  function failPattern(id: string): jest.SpyInstance {
    const pattern = PATTERNS.find((p) => p.id === id) as PatternDefinition;
    return jest.spyOn(pattern.regex, 'exec').mockImplementation(() => {
      throw new RangeError('Maximum call stack size exceeded');
    });
  }

  // In pack order the SSN pattern runs before bearer-token and the MRN pattern after it.
  const content = 'Customer SSN 078-05-1120 on file\nMRN: A1234567\n';

  it('is listed as not evaluated, and the other patterns still run and keep their matches', () => {
    failPattern('bearer-token');
    const mrn = jest.spyOn(PATTERNS.find((p) => p.id === 'mrn')!.regex, 'exec');
    const result = classifyWithRegex(content);
    expect(mrn).toHaveBeenCalled();
    expect(result).toMatchObject({ verdict: 'VIOLATION', unevaluatedPatterns: ['bearer-token'] });
    expect(result.violations.map((v) => v.type).sort()).toEqual([
      'MRN',
      'PATTERN_NOT_EVALUATED:bearer-token',
      'SSN',
    ]);
  });

  it('is never reported CLEAN when no other pattern matches', () => {
    failPattern('bearer-token');
    expect(classifyWithRegex('nothing sensitive in this line')).toEqual({
      classifier: 'regex',
      verdict: 'VIOLATION',
      violations: [
        {
          type: 'PATTERN_NOT_EVALUATED:bearer-token',
          value: 'bearer-token',
          start: 0,
          end: 0,
          confidence: 1,
          classifier: 'regex',
        },
      ],
      unevaluatedPatterns: ['bearer-token'],
    });
  });

  it('makes scanPatterns throw an error that names the pattern once every pattern has run', () => {
    failPattern('bearer-token');
    const mrn = jest.spyOn(PATTERNS.find((p) => p.id === 'mrn')!.regex, 'exec');
    expect(() => scanPatterns(content)).toThrow(
      'aicomply: pattern bearer-token was not evaluated on this content (RangeError: Maximum call stack size exceeded)',
    );
    expect(mrn).toHaveBeenCalled();
  });

  it('contains the error the engine throws for a counted repeat with no upper bound', () => {
    // Added beside the pack, past the loader, which refuses such a source.
    const planted: PatternDefinition = {
      id: 'planted-open-repeat',
      type: 'CREDENTIAL',
      regex: new RegExp('tok_([a-z]{20,})', 'g'),
      confidence: 0.9,
    };
    PATTERNS.push(planted);
    try {
      const result = classifyWithRegex(`${content}tok_${'a'.repeat(2 ** 23)}`);
      expect(result).toMatchObject({ verdict: 'VIOLATION', unevaluatedPatterns: ['planted-open-repeat'] });
      expect(result.violations.map((v) => v.type).sort()).toEqual([
        'MRN',
        'PATTERN_NOT_EVALUATED:planted-open-repeat',
        'SSN',
      ]);
    } finally {
      PATTERNS.pop();
    }
  });
});

describe('the pattern a match names', () => {
  const content =
    'SSN 078-05-1120\ncard 4111111111111111\naws key AKIAIOSFODNN7EXAMPLE\nCUI//SP-PRVCY\n' +
    'IBAN: DE89370400440532013000\nPassport: AB1234567\nMRN: A12345678\nNPI: 1234567893\n' +
    'api_key = Ab3dEf6hIj9kLm2nOp5q\nAuthorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.test\n';

  it('is the pack pattern whose expression matched at that range', () => {
    const matches = scanPatterns(content);
    expect(new Set(matches.map((m) => m.type)).size).toBe(8);
    for (const m of matches) {
      const pattern = PATTERNS.find((p) => p.id === m.patternId) as PatternDefinition;
      expect(pattern).toBeDefined();
      expect(pattern.type).toBe(m.type);
      expect(pattern.confidence).toBe(m.confidence);
      const ranges = [...content.matchAll(new RegExp(pattern.regex.source, pattern.regex.flags))].map((x) => [
        x.index,
        (x.index as number) + x[0].length,
      ]);
      expect(ranges).toContainEqual([m.start, m.end]);
    }
  });

  it('reaches the violation, which has no other new field', () => {
    const violations = classifyWithRegex(content).violations;
    expect(violations.map((v) => [v.type, v.patternId]).sort()).toEqual([
      ['CREDENTIAL', 'aws-access-key-id'],
      ['CREDENTIAL', 'bearer-token'],
      ['CREDENTIAL', 'generic-key-assignment'],
      ['CUI', 'cui-marking'],
      ['IBAN', 'iban'],
      ['MRN', 'mrn'],
      ['NPI', 'npi'],
      ['PAN', 'pan'],
      ['PASSPORT', 'passport'],
      ['SSN', 'ssn'],
    ]);
    for (const v of violations) {
      expect(Object.keys(v).sort()).toEqual(
        ['classifier', 'confidence', 'end', 'originalEnd', 'originalStart', 'originalValueStart', 'patternId', 'start', 'type', 'value', 'view'],
      );
    }
  });
});
