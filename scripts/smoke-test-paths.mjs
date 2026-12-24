// What the smoke test accepts from `npm pack --json` before it reads, installs
// or removes anything. Importing this module runs nothing: it only defines the
// two functions below, which scripts/smoke-test.mjs calls and
// src/__tests__/smoke-test.test.ts tests.

import { basename, dirname, resolve } from 'node:path';

// The one entry of the answer `npm pack --json` printed, once parsed. Anything
// other than an array holding exactly one object is an error.
export function onlyPackEntry(answer) {
  if (!Array.isArray(answer) || answer.length !== 1 || answer[0] === null || typeof answer[0] !== 'object') {
    throw new Error('npm pack --json did not describe exactly one package');
  }
  return answer[0];
}

// The full path of the tarball `filename` in `pkgRoot`. `filename` must be a
// non-empty string that names a file directly in `pkgRoot`: no directory part
// and no path separator of either kind. Anything else is an error.
export function tarballPathIn(pkgRoot, filename) {
  if (typeof filename !== 'string' || filename === '') {
    throw new Error('npm pack --json gave no tarball filename');
  }
  const refused = new Error(
    `npm pack --json gave the tarball filename ${JSON.stringify(filename)}, which does not name a file directly in the package root`,
  );
  if (/[\\/\0]/.test(filename) || filename === '.' || filename === '..') throw refused;
  const root = resolve(pkgRoot);
  const full = resolve(root, filename);
  if (dirname(full) !== root || basename(full) !== filename) throw refused;
  return full;
}
