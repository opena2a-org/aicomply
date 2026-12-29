/**
 * ClassificationSession.create() takes an options object or no argument. Up to
 * 2.3.8 null failed on a destructuring error of the JavaScript engine, and a
 * string, a number or an array made a session with every option at its default,
 * without an error.
 */

import { ClassificationSession, comply } from '..';
import type { ClassificationSessionOptions, ComplyOptions } from '..';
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
