/** The most characters of a caller's string an error message shows. */
const MAX_SHOWN_LENGTH = 64;

/**
 * Control characters, the two line separators and the direction controls
 * (U+061C, U+200E, U+200F, U+202A to U+202E, U+2066 to U+2069), as the inside
 * of a character class.
 */
const NOT_PRINTED = String.raw`\u0000-\u001f\u007f-\u009f\u061c\u200e\u200f\u2028-\u202e\u2066-\u2069`;

/** The characters above, quotes and the backslash. */
const SPECIAL = new RegExp(String.raw`[${NOT_PRINTED}"'\\]`, 'g');

/**
 * The characters above and each surrogate that is not half of a pair: with the
 * `u` flag a pair is one character, which the range does not hold.
 */
const TERMINAL_SPECIAL = new RegExp(String.raw`[${NOT_PRINTED}\ud800-\udfff]`, 'gu');

const ESCAPES: Readonly<Record<string, string>> = {
  '\b': '\\b',
  '\t': '\\t',
  '\n': '\\n',
  '\f': '\\f',
  '\r': '\\r',
};

/** One UTF-16 code unit in JSON's escape notation. */
function escapeUnit(character: string): string {
  return ESCAPES[character] ?? `\\u${character.charCodeAt(0).toString(16).padStart(4, '0')}`;
}

/**
 * Each run of backslashes that the text after it would turn into an escape:
 * one of the characters terminalText() escapes, or text that reads as one of
 * its escapes (`b`, `t`, `n`, `f`, `r`, or `u` and four hex digits).
 */
const BACKSLASHES_READ_AS_ESCAPE = new RegExp(
  String.raw`\\+(?=[btnfr${NOT_PRINTED}\ud800-\udfff]|u[0-9A-Fa-f]{4})`,
  'gu',
);

/**
 * Text the CLI writes to the terminal that is not one name: a message, or a
 * command to run, which holds a name as the shell takes it. Control
 * characters, line separators, direction controls and a surrogate that is not
 * half of a pair are written in JSON's escape notation (`\n`, `\u001b`); every
 * other character is left as it is, a backslash too. The Python CLI's
 * _terminal_line() returns the same text.
 */
export function terminalLine(value: string): string {
  return value.replace(TERMINAL_SPECIAL, escapeUnit);
}

/**
 * A string from the command line, such as a file name, as the CLI writes it to
 * the terminal: whole, without quotes, on one line. Control characters, line
 * separators, direction controls and a surrogate that is not half of a pair
 * are written in JSON's escape notation (`\n`, `\u001b`). A backslash of the
 * string is written twice where one would read as the start of such an escape:
 * before `b`, `t`, `n`, `f`, `r`, before `u` and four hex digits, and before a
 * character that is escaped, with each backslash that comes right before it.
 * So no two strings are written alike: the name that is the text `\udce9.txt`
 * is written `\\udce9.txt`, and `\udce9.txt` is the name with the byte E9.
 * Every other character is left as it is, a backslash before any other text
 * too (`C:\Users\me`). The Python CLI's _terminal_text() returns the same text.
 */
export function terminalText(value: string): string {
  return terminalLine(value.replace(BACKSLASHES_READ_AS_ESCAPE, (run) => run + run));
}

/**
 * A string a caller passed, as an error message shows it. Control characters,
 * line separators and direction controls are written in JSON's escape notation
 * (`\n`, `\u0000`), so the value cannot break the message across lines. That
 * includes U+007F to U+009F, U+2028, U+2029 and the direction controls, which
 * JSON.stringify() leaves as they are. A value longer than 64 characters is
 * cut to its first 64, followed by `...` and its length, so the message does
 * not grow with the value. With a `quote`, the value is enclosed in it, and
 * that quote and backslashes inside are escaped.
 */
export function showString(value: string, quote: '' | '"' | "'" = ''): string {
  let shown = value;
  if (value.length > MAX_SHOWN_LENGTH) {
    // Cut before a surrogate pair, not inside it.
    const last = value.charCodeAt(MAX_SHOWN_LENGTH - 1);
    shown = value.slice(0, last >= 0xd800 && last <= 0xdbff ? MAX_SHOWN_LENGTH - 1 : MAX_SHOWN_LENGTH);
  }
  const escaped = shown.replace(SPECIAL, (character) => {
    if (character === '"' || character === "'" || character === '\\') {
      return quote !== '' && (character === quote || character === '\\') ? `\\${character}` : character;
    }
    return escapeUnit(character);
  });
  return shown.length < value.length
    ? `${quote}${escaped}...${quote} (length ${value.length})`
    : `${quote}${escaped}${quote}`;
}
