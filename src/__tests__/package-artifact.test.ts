// The packed artifact carries the library. This suite copies the package
// sources into a scratch directory with no dist/, as a fresh checkout has none,
// runs `npm pack` there, unpacks the tarball into a consumer's node_modules and
// requires it, as the README's Quickstart does. The 2.3.0 tarball was packed
// from a tree with no dist/: npm pack succeeded, and `require('@opena2a/aicomply')`
// failed with MODULE_NOT_FOUND on the "main" entry, dist/index.js. `npm pack`
// must build what package.json's "main", "types" and "bin" name.
import { spawnSync } from 'node:child_process';
import * as fs from 'node:fs';
import * as path from 'node:path';
import * as os from 'node:os';

const REPO_ROOT = path.resolve(__dirname, '..', '..');

// What the build and the pack read: the manifest, the sources and their
// compiler settings, the scripts the lifecycle runs, and the `files` entries
// other than dist.
const COPIED = ['package.json', 'tsconfig.json', 'tsconfig.build.json', 'src', 'scripts', 'pack', 'docs', 'README.md', 'LICENSE', 'SECURITY.md', 'STATUS.md'];

let scratch: string;
beforeAll(() => {
  scratch = fs.mkdtempSync(path.join(os.tmpdir(), 'aicomply-artifact-'));
});
afterAll(() => {
  if (scratch) fs.rmSync(scratch, { recursive: true, force: true });
});

// `npm <args>` in `cwd`. The npm is the one running this suite when an npm run
// started it, else the one on the PATH; the calling run's npm_config_
// variables are not passed on.
function npm(cwd: string, args: string[]): { status: number | null; stdout: string; stderr: string } {
  const execpath = process.env.npm_execpath;
  const viaCli = execpath !== undefined && path.basename(execpath) === 'npm-cli.js' && fs.existsSync(execpath);
  const env = Object.fromEntries(Object.entries(process.env).filter(([key]) => !/^npm_config_/i.test(key)));
  const run = spawnSync(viaCli ? process.execPath : 'npm', viaCli ? [execpath as string, ...args] : args, {
    cwd,
    env,
    encoding: 'utf8',
    maxBuffer: 256 * 1024 * 1024,
  });
  return { status: run.status, stdout: run.stdout, stderr: run.stderr };
}

describe('the packed tarball carries the library its package.json names', () => {
  it(
    'npm pack from a tree with no dist/ yields a tarball whose main, types and bin exist and whose main loads',
    () => {
      const source = path.join(scratch, 'source');
      fs.mkdirSync(source);
      for (const entry of COPIED) {
        fs.cpSync(path.join(REPO_ROOT, entry), path.join(source, entry), { recursive: true });
      }
      fs.symlinkSync(path.join(REPO_ROOT, 'node_modules'), path.join(source, 'node_modules'), 'dir');
      expect(fs.existsSync(path.join(source, 'dist'))).toBe(false);

      const out = path.join(scratch, 'out');
      fs.mkdirSync(out);
      const packed = npm(source, ['pack', '--json', '--pack-destination', out]);
      expect({ status: packed.status, stderr: packed.status === 0 ? '' : packed.stderr }).toEqual({ status: 0, stderr: '' });
      const tarball = path.join(out, JSON.parse(packed.stdout)[0].filename);

      const consumer = path.join(scratch, 'consumer');
      const scope = path.join(consumer, 'node_modules', '@opena2a');
      fs.mkdirSync(scope, { recursive: true });
      const untar = spawnSync('tar', ['-xzf', tarball, '-C', scope], { encoding: 'utf8' });
      expect(untar.status).toBe(0);
      fs.renameSync(path.join(scope, 'package'), path.join(scope, 'aicomply'));
      // The runtime dependency, from this repository's install, as npm would
      // install it beside the package.
      fs.symlinkSync(path.join(REPO_ROOT, 'node_modules', '@noble'), path.join(consumer, 'node_modules', '@noble'), 'dir');

      const installed = path.join(scope, 'aicomply');
      const manifest = JSON.parse(fs.readFileSync(path.join(installed, 'package.json'), 'utf8'));
      const named = [manifest.main, manifest.types, ...Object.values(manifest.bin as Record<string, string>)];
      expect(named.filter((file) => !fs.existsSync(path.join(installed, file)))).toEqual([]);

      const script = [
        "const { comply, classifyWithRegex } = require('@opena2a/aicomply');",
        "if (typeof comply !== 'function') throw new Error('comply is not a function');",
        "process.stdout.write(classifyWithRegex('My SSN is 123-45-6789.').verdict);",
      ].join('\n');
      const loaded = spawnSync(process.execPath, ['-e', script], { cwd: consumer, encoding: 'utf8' });
      expect({ status: loaded.status, stdout: loaded.stdout, stderr: loaded.stderr }).toEqual({
        status: 0,
        stdout: 'VIOLATION',
        stderr: '',
      });
    },
    180_000,
  );
});
