// `npm pack` on a fresh checkout must produce a tarball that carries the
// package's entry points. dist/ is not committed, so a checkout has none until
// something builds it; 2.3.0 was packed from such a tree and shipped no dist/,
// so installing it gave no `aicomply` command. This suite copies the tracked
// sources to a scratch directory with no dist/, runs `npm pack` there with the
// package's own scripts, and asserts that the tarball holds every file
// package.json points at, and that the packed bin runs and prints the version.
import { spawnSync } from 'node:child_process';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';

const REPO_ROOT = path.resolve(__dirname, '..', '..');

// Top-level entries of the repository that `npm pack` does not need: build
// output, installed modules, the Python package and its environment, and VCS
// and local state.
const SKIP = new Set(['.git', '.venv', 'node_modules', 'dist', 'coverage', 'conformance', 'python', 'bench']);

interface Manifest {
  name: string;
  version: string;
  main: string;
  types: string;
  bin: Record<string, string>;
}

const scratchRoots: string[] = [];
afterAll(() => {
  for (const root of scratchRoots) fs.rmSync(root, { recursive: true, force: true });
});

function makeTemp(prefix: string): string {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  scratchRoots.push(root);
  return root;
}

// The npm running this suite when an npm run started it, else the one on the
// PATH, without the calling run's npm_config_ variables.
function npm(args: string[], cwd: string): { status: number | null; stdout: string; stderr: string } {
  const execpath = process.env.npm_execpath;
  const viaCli = execpath !== undefined && path.basename(execpath) === 'npm-cli.js' && fs.existsSync(execpath);
  const env = Object.fromEntries(Object.entries(process.env).filter(([key]) => !/^npm_config_/i.test(key)));
  const run = spawnSync(viaCli ? process.execPath : 'npm', viaCli ? [execpath as string, ...args] : args, {
    cwd,
    env,
    encoding: 'utf8',
    maxBuffer: 64 * 1024 * 1024,
  });
  return { status: run.status, stdout: run.stdout, stderr: run.stderr };
}

describe('npm pack on a checkout with no dist/', () => {
  let manifest: Manifest;
  let packDir: string;
  let tarball: string;
  let entries: string[];

  beforeAll(() => {
    manifest = JSON.parse(fs.readFileSync(path.join(REPO_ROOT, 'package.json'), 'utf8'));
    packDir = makeTemp('aicomply-pack-');
    for (const entry of fs.readdirSync(REPO_ROOT)) {
      if (SKIP.has(entry) || entry.endsWith('.tgz')) continue;
      fs.cpSync(path.join(REPO_ROOT, entry), path.join(packDir, entry), { recursive: true });
    }
    // The build reads the compiler and type packages from the repository's
    // installed modules.
    fs.symlinkSync(path.join(REPO_ROOT, 'node_modules'), path.join(packDir, 'node_modules'), 'dir');
    expect(fs.existsSync(path.join(packDir, 'dist'))).toBe(false);

    const outDir = makeTemp('aicomply-pack-out-');
    const run = npm(['pack', '--json', '--pack-destination', outDir], packDir);
    if (run.status !== 0) throw new Error(`npm pack exited ${run.status}:\n${run.stderr}`);
    const info = JSON.parse(run.stdout) as Array<{ filename: string; files: Array<{ path: string }> }>;
    tarball = path.join(outDir, info[0].filename);
    entries = info[0].files.map((file) => file.path);
  }, 180_000);

  it('the tarball carries main, types and every bin target that package.json declares', () => {
    const declared = [manifest.main, manifest.types, ...Object.values(manifest.bin)].map((p) => path.posix.normalize(p));
    expect(declared.filter((p) => !entries.includes(p))).toEqual([]);
    expect(Object.keys(manifest.bin)).toContain('aicomply');
  });

  it('the packed aicomply bin starts with a node shebang and prints the package version', () => {
    const extractDir = makeTemp('aicomply-pack-extract-');
    const untar = spawnSync('tar', ['-xzf', tarball, '-C', extractDir], { encoding: 'utf8' });
    expect(untar.status).toBe(0);
    const pkgDir = path.join(extractDir, 'package');
    fs.symlinkSync(path.join(REPO_ROOT, 'node_modules'), path.join(pkgDir, 'node_modules'), 'dir');

    const bin = path.join(pkgDir, manifest.bin.aicomply);
    expect(fs.readFileSync(bin, 'utf8').split('\n')[0]).toBe('#!/usr/bin/env node');
    const run = spawnSync(process.execPath, [bin, '--version'], { encoding: 'utf8' });
    expect({ status: run.status, stdout: run.stdout.trim() }).toEqual({ status: 0, stdout: manifest.version });
  });
});
