/**
 * ClassificationSession.create() and warmRegistryCache() take an options object
 * or no argument. Up to 2.3.8 null failed on a destructuring error of the
 * JavaScript engine in create(), and a string, a number or an array made a
 * session with every option at its default, without an error. Up to 2.3.9
 * warmRegistryCache() did the same: null failed on a property read, and the
 * others made a cache with every option at its default.
 */

import { ClassificationSession, comply, warmRegistryCache } from '..';
import type { ClassificationSessionOptions, ComplyOptions, RegistryCacheOptions } from '..';
import { RegistryIntelligenceCache } from '../registry';
import * as guardAdapter from '../classifier/guard-client/nanomind-adapter';

let warm: jest.SpiedFunction<RegistryIntelligenceCache['warm']>;

beforeEach(() => {
  jest.spyOn(guardAdapter, 'classifyWithNanoMindDaemon').mockResolvedValue(null);
  warm = jest.spyOn(RegistryIntelligenceCache.prototype, 'warm').mockResolvedValue(undefined);
});

afterEach(() => {
  jest.restoreAllMocks();
});

const refused: Array<[got: string, value: unknown]> = [
  ['null', null],
  ['string', 'x'],
  ['string', ''],
  ['number', 5],
  ['boolean', false],
  ['function', () => ({})],
  ['array', []],
  ['array', [{ name: 'a', type: 'mcp_server' }]],
  ['Buffer', Buffer.from('x')],
  ['String object', new String('x')],
  ['Map', new Map([['baseUrl', 'http://127.0.0.1:1']])],
  ['Promise (await it first)', Promise.resolve({})],
];

describe('ClassificationSession.create() with a value that is not an options object', () => {
  it.each(refused)('rejects a value it names %s, before the Registry is fetched', async (got, value) => {
    const created = ClassificationSession.create(value as ClassificationSessionOptions);

    await expect(created).rejects.toThrow(TypeError);
    await expect(created).rejects.toThrow(
      new TypeError(
        `ClassificationSession.create: options must be an object like { sourcePackages: [{ name, type }] }, got ${got}`,
      ),
    );
    expect(warm).not.toHaveBeenCalled();
  });

  it.each(refused.filter(([got]) => got !== 'string'))('names %s as comply() does', async (got, value) => {
    await expect(comply(value as ComplyOptions)).rejects.toThrow(new RegExp(`, got ${got.replace(/[()]/g, '\\$&')}$`));
  });
});

describe('ClassificationSession.create() with an options object, or none', () => {
  it('makes a session, from a class instance and an object with no prototype too', async () => {
    class Options {
      baseUrl = 'http://127.0.0.1:1';
    }

    for (const options of [undefined, {}, new Options(), Object.create(null) as ClassificationSessionOptions]) {
      expect(await ClassificationSession.create(options)).toBeInstanceOf(ClassificationSession);
    }
    expect(await ClassificationSession.create()).toBeInstanceOf(ClassificationSession);
    expect(warm).toHaveBeenCalledTimes(5);
  });
});

describe('warmRegistryCache() with a value that is not an options object', () => {
  it.each(refused)('rejects a value it names %s, before the Registry is fetched', async (got, value) => {
    const warmed = warmRegistryCache(value as RegistryCacheOptions);

    await expect(warmed).rejects.toThrow(TypeError);
    await expect(warmed).rejects.toThrow(
      new TypeError(`warmRegistryCache: options must be an object like { sourcePackages: [{ name, type }] }, got ${got}`),
    );
    expect(warm).not.toHaveBeenCalled();
  });
});

describe('warmRegistryCache() with an options object, or none', () => {
  it('warms a cache, from a class instance and an object with no prototype too', async () => {
    class Options {
      baseUrl = 'http://127.0.0.1:1';
    }

    for (const options of [undefined, {}, new Options(), Object.create(null) as RegistryCacheOptions]) {
      expect(await warmRegistryCache(options)).toBeInstanceOf(RegistryIntelligenceCache);
    }
    expect(await warmRegistryCache()).toBeInstanceOf(RegistryIntelligenceCache);
    expect(warm).toHaveBeenCalledTimes(5);
  });
});
