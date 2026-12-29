/**
 * Throw a TypeError naming `caller` unless `content` is a string. A regex
 * coerces what it is given, so without this a value that is not text is
 * searched as the text of its name: no argument, null, a number or an options
 * object such as `{ contents: '...' }` would come back with no match, as if
 * it were text that had been scanned and found clean. The normalize stages
 * read `length` and `charCodeAt` instead, and fail on such a value with an
 * error that names neither the function called nor the argument, or return it
 * as if it were normalized text.
 */
export function assertStringContent(caller: string, content: unknown): asserts content is string {
  if (typeof content === 'string') return;
  const got = content === null ? 'null' : Array.isArray(content) ? 'array' : typeof content;
  throw new TypeError(`${caller}: content must be a string (got ${got})`);
}
