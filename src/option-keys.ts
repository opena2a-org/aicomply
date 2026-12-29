import { showString } from './show-string';

/** The most single-character edits between an option and a misspelling of it. */
const MAX_EDITS = 2;

/**
 * Reject an options object that has a misspelled option key, such as
 * `policypack`, `use_guard` or `useGaurd`. Read by name, the option the caller
 * meant would be not set and the call would go ahead without it. A key is a
 * misspelling when, letter case, `_` and `-` aside, it is within two
 * single-character edits of an option in `names` and is not one itself.
 *
 * Any other key is ignored, so an object that carries more than the options,
 * such as a chat message with a `role` and an `id`, is still accepted. So is
 * a key that starts with `_`: that is how a class names the field behind an
 * accessor. Keys on the prototype chain are checked because the options are
 * read from there too. No value is read, so no getter runs. `where` is how
 * the error refers to the object, e.g. 'comply: options'.
 */
export function assertNoMisspelledKeys(value: unknown, names: readonly string[], where: string): void {
  if (typeof value !== 'object') return;
  for (let holder: object | null = value; holder !== null; holder = Object.getPrototypeOf(holder)) {
    for (const key of Object.getOwnPropertyNames(holder)) {
      if (names.includes(key) || key.startsWith('_')) continue;
      const meant = names.find((name) => isMisspelling(key, name));
      if (meant !== undefined) {
        throw new TypeError(`${where} has no option ${showString(key, "'")}; did you mean '${meant}'?`);
      }
    }
  }
}

function isMisspelling(key: string, name: string): boolean {
  // Checked first, so a long key costs nothing. No name has a separator; a
  // key can have one between each two of its words.
  if (key.length > 2 * name.length) return false;
  const plain = key.replace(/[_-]/g, '').toLowerCase();
  return Math.abs(plain.length - name.length) <= MAX_EDITS && edits(plain, name.toLowerCase()) <= MAX_EDITS;
}

/** Levenshtein distance: the insertions, deletions and substitutions from `a` to `b`. */
function edits(a: string, b: string): number {
  let previous = Array.from({ length: b.length + 1 }, (_, j) => j);
  for (let i = 1; i <= a.length; i++) {
    const row = [i];
    for (let j = 1; j <= b.length; j++) {
      const substituted = previous[j - 1] + (a[i - 1] === b[j - 1] ? 0 : 1);
      row.push(Math.min(substituted, previous[j] + 1, row[j - 1] + 1));
    }
    previous = row;
  }
  return previous[b.length];
}
