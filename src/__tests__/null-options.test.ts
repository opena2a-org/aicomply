/**
 * A `null` in place of an option is read as the option not being set, as
 * `undefined` is. 2.2.3 answered these calls, 2.3.0 threw a TypeError for each,
 * and 2.3.1 answers them again, since SECURITY.md says of a minor that existing
 * exports remain backwards-compatible: `policyPack` on the second argument, `guardOptions`, `sourcePackage`,
 * the name given to loadPolicyPack() and the two options of GuardClient.
 *
 * The first test is the call the release walk of 2.3.0 reported as throwing.
 * The last block holds the places where `null` is still refused.
 */

import { comply, classifyDualLayer, ClassificationSession, GuardClient, loadPolicyPack, SessionVault } from '..';
import type { ComplyOptions, ComplyResult, DualLayerOptions } from '..';
import { RegistryIntelligenceCache } from '../registry';
import type { ClassificationSessionOptions } from '../types';
import * as guardAdapter from '../classifier/guard-client/nanomind-adapter';

const SSN_TEXT = 'My SSN is 123-45-6789.';
const GUARD = { baseUrl: 'http://10.0.0.5:47200' };

/** `null` where the type of an option has no null: what a JavaScript caller can pass. */
const NULL = null as never;

const shown = (result: ComplyResult): string =>
  `${result.verdict} [${result.violations.map((v) => v.type).join(', ')}]`;

let adapter: jest.SpiedFunction<typeof guardAdapter.classifyWithNanoMindDaemon>;
let lookup: jest.SpiedFunction<RegistryIntelligenceCache['lookup']>;

beforeEach(() => {
  adapter = jest.spyOn(guardAdapter, 'classifyWithNanoMindDaemon').mockResolvedValue(null);
  jest.spyOn(RegistryIntelligenceCache.prototype, 'warm').mockResolvedValue(undefined);
  lookup = jest.spyOn(RegistryIntelligenceCache.prototype, 'lookup');
});

afterEach(() => {
  jest.restoreAllMocks();
});

describe('policyPack: null on the second argument', () => {
  it('returns a verdict from comply(), as the call without a pack does', async () => {
    const result = await comply({ content: SSN_TEXT }, { policyPack: null } as unknown as DualLayerOptions);

    expect(result.verdict).toBe('VIOLATION');
    expect(shown(result)).toBe('VIOLATION [SSN]');
    expect(result).toEqual(await comply({ content: SSN_TEXT }));
  });

  it('applies no pack for empty content, from classifyDualLayer() and on a session', async () => {
    const options = { policyPack: null } as unknown as DualLayerOptions;
    const session = await ClassificationSession.create();

    expect(shown(await comply({ content: '' }, options))).toBe('CLEAN []');
    expect(shown(await classifyDualLayer(SSN_TEXT, options))).toBe('VIOLATION [SSN]');
    expect(shown(await session.comply({ content: SSN_TEXT }, options))).toBe('VIOLATION [SSN]');
    expect(shown(await session.comply(SSN_TEXT, options))).toBe('VIOLATION [SSN]');
  });
});

describe('guardOptions: null', () => {
  it.each<[string, () => Promise<ComplyResult>]>([
    ['the first argument of comply()', () => comply({ content: SSN_TEXT, guardOptions: NULL })],
    ['the second argument of comply()', () => comply({ content: SSN_TEXT }, { guardOptions: NULL })],
    ['both arguments of comply()', () => comply({ content: SSN_TEXT, guardOptions: NULL }, { guardOptions: NULL })],
    ['classifyDualLayer()', () => classifyDualLayer(SSN_TEXT, { guardOptions: NULL })],
  ])('on %s asks the Guard at its default address', async (_place, call) => {
    expect(shown(await call())).toBe('VIOLATION [SSN]');
    expect(adapter).toHaveBeenCalledTimes(1);
    expect(adapter).toHaveBeenCalledWith(SSN_TEXT, undefined);
  });

  it('on one argument leaves the address the other argument names', async () => {
    await comply({ content: SSN_TEXT, guardOptions: NULL }, { guardOptions: GUARD });
    await comply({ content: SSN_TEXT, guardOptions: GUARD }, { guardOptions: NULL });

    expect(adapter).toHaveBeenNthCalledWith(1, SSN_TEXT, GUARD);
    expect(adapter).toHaveBeenNthCalledWith(2, SSN_TEXT, GUARD);
  });

  it('on create() makes a session with no Guard address of its own', async () => {
    const session = await ClassificationSession.create({ guardOptions: NULL } as ClassificationSessionOptions);

    expect(shown(await session.comply({ content: SSN_TEXT, guardOptions: NULL }))).toBe('VIOLATION [SSN]');
    expect(adapter).toHaveBeenLastCalledWith(SSN_TEXT, undefined);
    await session.comply({ content: SSN_TEXT }, { guardOptions: GUARD });
    expect(adapter).toHaveBeenLastCalledWith(SSN_TEXT, GUARD);
  });

  it('on a session call leaves the address the session was created with', async () => {
    const session = await ClassificationSession.create({ guardOptions: GUARD });

    await session.comply({ content: SSN_TEXT, guardOptions: NULL });
    await session.comply({ content: SSN_TEXT }, { guardOptions: NULL });

    expect(adapter).toHaveBeenNthCalledWith(1, SSN_TEXT, GUARD);
    expect(adapter).toHaveBeenNthCalledWith(2, SSN_TEXT, GUARD);
  });

  it('does not ask the Guard when useGuard is false', async () => {
    await comply({ content: SSN_TEXT, useGuard: false, guardOptions: NULL }, { guardOptions: NULL });

    expect(adapter).not.toHaveBeenCalled();
  });
});

describe('sourcePackage: null', () => {
  it.each<[string, (cache: RegistryIntelligenceCache) => Promise<ComplyResult>]>([
    ['the first argument of comply()', (registryCache) => comply({ content: SSN_TEXT, sourcePackage: NULL, registryCache })],
    ['the second argument of comply()', (registryCache) => comply({ content: SSN_TEXT, registryCache }, { sourcePackage: NULL })],
    ['classifyDualLayer()', (registryCache) => classifyDualLayer(SSN_TEXT, { sourcePackage: NULL, registryCache })],
  ])('on %s runs no Registry lookup', async (_place, call) => {
    const result = await call(new RegistryIntelligenceCache());

    expect(shown(result)).toBe('VIOLATION [SSN]');
    expect(result.registrySignals).toBeUndefined();
    expect(lookup).not.toHaveBeenCalled();
  });

  it('runs no Registry lookup for empty content', async () => {
    const result = await comply({ content: '', sourcePackage: NULL, registryCache: new RegistryIntelligenceCache() });

    expect(shown(result)).toBe('CLEAN []');
    expect(result.registrySignals).toBeUndefined();
    expect(lookup).not.toHaveBeenCalled();
  });

  it('on a session call runs no Registry lookup, on either argument', async () => {
    const session = await ClassificationSession.create();

    const first = await session.comply({ content: SSN_TEXT, sourcePackage: NULL });
    const second = await session.comply({ content: SSN_TEXT }, { sourcePackage: NULL });

    expect([shown(first), shown(second)]).toEqual(['VIOLATION [SSN]', 'VIOLATION [SSN]']);
    expect(lookup).not.toHaveBeenCalled();
  });

  it('on the first argument leaves the name the second argument gives', async () => {
    const result = await comply(
      { content: 'hello world', sourcePackage: NULL, registryCache: new RegistryIntelligenceCache() },
      { sourcePackage: 'my-agent' },
    );

    expect(lookup).toHaveBeenCalledWith('my-agent');
    expect(result.registrySignals?.packageName).toBe('my-agent');
  });

  // onRegistryUnknown is new in 2.3.0, so no call written for 2.2.3 sets it;
  // a missing name must not skip the lookup such a call asks to fail closed on.
  it.each<[string, () => Promise<ComplyResult>]>([
    ['the first argument of comply()', () => comply({ content: 'hello world', sourcePackage: NULL, onRegistryUnknown: 'deny' })],
    ['the second argument of comply()', () => comply({ content: 'hello world' }, { sourcePackage: NULL, onRegistryUnknown: 'deny' })],
    ['one argument, with onRegistryUnknown on the other', () => comply({ content: 'hello world', onRegistryUnknown: 'violation' }, { sourcePackage: NULL })],
    ['empty content', () => comply({ content: '', sourcePackage: NULL }, { onRegistryUnknown: 'deny' })],
    ['classifyDualLayer()', () => classifyDualLayer('hello world', { sourcePackage: NULL, onRegistryUnknown: 'deny' })],
  ])('is still rejected on %s when the call sets onRegistryUnknown', async (_place, call) => {
    await expect(call()).rejects.toThrow(new TypeError('sourcePackage must be a string (got null)'));
  });
});

describe('loadPolicyPack(null)', () => {
  it('returns the default pack, as a call with no name does', () => {
    expect(loadPolicyPack(NULL)).toBe(loadPolicyPack());
    expect(loadPolicyPack(NULL).name).toBe('default');
  });
});

describe('GuardClient options of null', () => {
  let before: string | undefined;

  beforeEach(() => {
    before = process.env.MOCK_GUARD_SOCKET;
    delete process.env.MOCK_GUARD_SOCKET;
  });

  afterEach(() => {
    if (before !== undefined) process.env.MOCK_GUARD_SOCKET = before;
  });

  it('make a client with no path, as no options do', async () => {
    const client = new GuardClient({ socketPath: NULL, timeoutMs: NULL });

    expect(client.getSocketPath()).toBeUndefined();
    expect(client.getSocketPath()).toBe(new GuardClient().getSocketPath());
    expect(await client.isAvailable()).toBe(false);
    expect(await client.classify('hello')).toBeNull();
  });

  it('leave the MOCK_GUARD_SOCKET override in place, as no options do', () => {
    process.env.MOCK_GUARD_SOCKET = '/tmp/aicomply-null-options-test.sock';

    expect(new GuardClient({ socketPath: NULL }).getSocketPath()).toBe('/tmp/aicomply-null-options-test.sock');
  });
});

describe('where null is still refused', () => {
  it('is not a pack name: policyPack on the first argument of comply()', async () => {
    const options = { content: SSN_TEXT, policyPack: null } as unknown as ComplyOptions;

    await expect(comply(options)).rejects.toThrow(TypeError);
    await expect(comply(options, { policyPack: loadPolicyPack() })).rejects.toThrow(
      "comply: options.policyPack must name a built-in pack ('default'), got null",
    );
  });

  it.each([[false], [0], ['']])('reads only null as no pack: a policyPack of %p is rejected', async (value) => {
    const options = { policyPack: value } as unknown as DualLayerOptions;

    await expect(comply({ content: SSN_TEXT }, options)).rejects.toThrow(TypeError);
    await expect(classifyDualLayer(SSN_TEXT, options)).rejects.toThrow('is not a valid policy pack');
  });

  it('reads only null as no name: loadPolicyPack() rejects the empty string', () => {
    expect(() => loadPolicyPack('')).toThrow(TypeError);
  });

  it('reads only null as no path: GuardClient rejects an empty socketPath and a timeoutMs of 0', () => {
    expect(() => new GuardClient({ socketPath: '' })).toThrow(TypeError);
    expect(() => new GuardClient({ timeoutMs: 0 })).toThrow(TypeError);
  });

  it('is not a number: SessionVault rejects null for maxEntries and for ttlMs', () => {
    expect(() => new SessionVault(NULL)).toThrow(TypeError);
    expect(() => new SessionVault(1000, NULL)).toThrow(TypeError);
  });

  it.each<[string, ComplyOptions]>([
    ['useGuard', { content: 'hello world', useGuard: NULL }],
    ['onRegistryUnknown', { content: 'hello world', onRegistryUnknown: NULL }],
    ['content', { content: NULL }],
  ])('rejects %s: null', async (_option, options) => {
    await expect(comply(options)).rejects.toThrow(TypeError);
  });
});
