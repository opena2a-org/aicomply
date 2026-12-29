/**
 * A misspelled option key is rejected, not ignored. Up to 2.3.6 comply() read
 * its options by name and nothing else, so `policypack: 'default'` applied no
 * policy and `useGaurd: false` still sent the content to the Guard daemon,
 * both without an error. Up to 2.3.7 ClassificationSession.create() did the
 * same: `sourcePackage: [...]` listed no package and `gaurdOptions` left the
 * session on the default Guard address.
 */

import { classifyDualLayer, ClassificationSession, comply } from '..';
import type { ClassificationSessionOptions, ComplyOptions, DualLayerOptions } from '..';
import { RegistryIntelligenceCache } from '../registry';
import * as guardAdapter from '../classifier/guard-client/nanomind-adapter';

const SSN_TEXT = 'SSN: 123-45-6789';

let adapter: jest.SpiedFunction<typeof guardAdapter.classifyWithNanoMindDaemon>;
let warm: jest.SpiedFunction<RegistryIntelligenceCache['warm']>;

beforeEach(() => {
  adapter = jest.spyOn(guardAdapter, 'classifyWithNanoMindDaemon').mockResolvedValue(null);
  warm = jest.spyOn(RegistryIntelligenceCache.prototype, 'warm').mockResolvedValue(undefined);
});

afterEach(() => {
  jest.restoreAllMocks();
});

const complyKeys: Array<[key: string, meant: string]> = [
  ['policypack', 'policyPack'],
  ['policy_pack', 'policyPack'],
  ['PolicyPack', 'policyPack'],
  ['polcyPak', 'policyPack'],
  ['useGaurd', 'useGuard'],
  ['use_guard', 'useGuard'],
  ['riskcontext', 'riskContext'],
  ['sourcePackages', 'sourcePackage'],
  ['registrycache', 'registryCache'],
  ['on-registry-unknown', 'onRegistryUnknown'],
  ['onRegistryUnkown', 'onRegistryUnknown'],
  ['guardOption', 'guardOptions'],
];
const dualLayerKeys: Array<[key: string, meant: string]> = [
  ...complyKeys,
  ['guardresult', 'guardResult'],
  ['guardVerfiyOptions', 'guardVerifyOptions'],
];

describe('a misspelled option key', () => {
  it.each(complyKeys)('%s on the first argument is rejected, naming %s', async (key, meant) => {
    const session = await ClassificationSession.create();
    const error = new TypeError(`comply: options has no option '${key}'; did you mean '${meant}'?`);

    for (const content of [SSN_TEXT, '']) {
      const options = { content, [key]: false } as ComplyOptions;
      await expect(comply(options)).rejects.toThrow(error);
      await expect(session.comply(options)).rejects.toThrow(error);
    }
    await expect(comply({ content: SSN_TEXT, [key]: false } as ComplyOptions)).rejects.toThrow(TypeError);
    expect(adapter).not.toHaveBeenCalled();
  });

  it.each(dualLayerKeys)('%s on the dual-layer options is rejected, naming %s', async (key, meant) => {
    const session = await ClassificationSession.create();
    const options = { [key]: false } as DualLayerOptions;
    const problem = `has no option '${key}'; did you mean '${meant}'?`;

    for (const content of [SSN_TEXT, '']) {
      await expect(comply(content, options)).rejects.toThrow(`comply: dualLayerOptions ${problem}`);
      await expect(session.comply(content, options)).rejects.toThrow(`comply: dualLayerOptions ${problem}`);
    }
    await expect(classifyDualLayer(SSN_TEXT, options)).rejects.toThrow(`classifyDualLayer: options ${problem}`);
    expect(adapter).not.toHaveBeenCalled();
  });

  it('is rejected beside the option spelled correctly', async () => {
    const options = { content: SSN_TEXT, useGuard: true, useGaurd: false } as ComplyOptions;

    await expect(comply(options)).rejects.toThrow("did you mean 'useGuard'?");
  });

  it('is rejected where the options are read from: a prototype and a class accessor', async () => {
    class Options {
      content = SSN_TEXT;
      get policypack(): string {
        throw new Error('a getter that is not an option was read');
      }
    }

    for (const options of [new Options(), Object.create({ content: SSN_TEXT, policypack: 'default' })]) {
      await expect(comply(options as ComplyOptions)).rejects.toThrow("did you mean 'policyPack'?");
    }
  });
});

describe('a key that is not a misspelled option', () => {
  it('is accepted when it is an option: every one is, on both arguments', async () => {
    const shared: DualLayerOptions = {
      riskContext: {},
      sourcePackage: undefined,
      registryCache: undefined,
      useGuard: false,
      onRegistryUnknown: undefined,
      guardOptions: {},
    };

    const named = await comply({ ...shared, content: SSN_TEXT, policyPack: 'default' });
    expect(named.verdict).toBe('DENY');
    const second = await comply(SSN_TEXT, {
      ...shared,
      policyPack: undefined,
      guardResult: undefined,
      guardVerifyOptions: undefined,
    });
    expect(second.verdict).toBe('VIOLATION');
  });

  it('is ignored: a chat message is classified as it is', async () => {
    const message = {
      id: 'm1',
      role: 'user',
      content: SSN_TEXT,
      contents: [],
      context: 'support',
      userAgent: 'x',
      userId: 7,
      source: 'web',
      package: 'p',
      policy: 'p',
      ['x'.repeat(100_000)]: 1,
    };

    expect((await comply(message)).violations.map((v) => v.type)).toEqual(['SSN']);
  });

  it('is ignored when it is the field behind an accessor of a class', async () => {
    class Options {
      content = SSN_TEXT;
      _policyPack = 'default';
      get policyPack(): string {
        return this._policyPack;
      }
    }

    expect((await comply(new Options())).verdict).toBe('DENY');
  });
});

describe('ClassificationSession.create()', () => {
  const LISTED = [{ name: 'a', type: 'mcp_server' }];
  const GUARD = { baseUrl: 'http://10.0.0.5:47200' };
  const sessionKeys: Array<[key: string, meant: string, value: unknown]> = [
    ['sourcePackage', 'sourcePackages', LISTED],
    ['source_packages', 'sourcePackages', LISTED],
    ['sourcepackages', 'sourcePackages', LISTED],
    ['gaurdOptions', 'guardOptions', GUARD],
    ['guard_options', 'guardOptions', GUARD],
    ['guardOption', 'guardOptions', GUARD],
    ['baseURL', 'baseUrl', 'http://127.0.0.1:1'],
    ['base-url', 'baseUrl', 'http://127.0.0.1:1'],
    ['timeout', 'timeoutMs', 100],
    ['cacheTtl', 'cacheTtlMs', 1000],
  ];

  it.each(sessionKeys)('rejects %s, naming %s, before the Registry is fetched', async (key, meant, value) => {
    const options = { [key]: value } as ClassificationSessionOptions;

    await expect(ClassificationSession.create(options)).rejects.toThrow(
      new TypeError(`ClassificationSession.create: options has no option '${key}'; did you mean '${meant}'?`),
    );
    await expect(ClassificationSession.create(options)).rejects.toThrow(TypeError);
    expect(warm).not.toHaveBeenCalled();
  });

  it('rejects a misspelled key beside the option spelled correctly, and one on a prototype', async () => {
    const beside = { guardOptions: GUARD, gaurdOptions: GUARD } as ClassificationSessionOptions;
    const inherited = Object.create({ sourcePackage: LISTED }) as ClassificationSessionOptions;

    await expect(ClassificationSession.create(beside)).rejects.toThrow("did you mean 'guardOptions'?");
    await expect(ClassificationSession.create(inherited)).rejects.toThrow("did you mean 'sourcePackages'?");
    expect(warm).not.toHaveBeenCalled();
  });

  it('accepts every option, and uses the Guard address it was given', async () => {
    const session = await ClassificationSession.create({
      baseUrl: 'http://127.0.0.1:1',
      cacheTtlMs: 1000,
      timeoutMs: 100,
      sourcePackages: LISTED,
      guardOptions: GUARD,
    });

    expect(warm).toHaveBeenCalledTimes(1);
    expect((await session.comply(SSN_TEXT)).verdict).toBe('VIOLATION');
    expect(adapter).toHaveBeenCalledWith(SSN_TEXT, GUARD);
  });

  it('accepts no options, and ignores a key that is no misspelled option', async () => {
    const config = { name: 'support', id: 7, guard: true, _guardOptions: GUARD, ['x'.repeat(100_000)]: 1 };

    for (const options of [undefined, {}, config as ClassificationSessionOptions]) {
      expect(await ClassificationSession.create(options)).toBeInstanceOf(ClassificationSession);
    }
    expect(warm).toHaveBeenCalledTimes(3);
  });
});
