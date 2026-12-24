/**
 * Tests for the NanoMind-Guard IPC client.
 *
 * Each test spins up an in-process Unix-socket server bound to a temp
 * path, points the GuardClient at it via the `socketPath` option, and
 * exercises one wire-format path:
 *   - No socket path, or socket file missing → isAvailable=false,
 *     classify=null.
 *   - Valid response → mapped ClassifierResult.
 *   - Malformed JSON / wrong shape / a field out of range → classify=null
 *     (silent fallback).
 *   - Reply longer than the limit → classify=null before the timeout.
 *   - Read timeout (server accepts but never replies) → classify=null.
 *
 * Design constraint: the Guard socket binary is not shipped, so in a
 * real install GuardClient is an IPC stub that returns null unless its
 * caller names a live socket. The IPC layer is still fully wired and testable,
 * so a deployed socket is all a real Guard binary would need - no
 * code change.
 */

import net, { createServer, Socket } from 'node:net';
import fs, { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { GuardClient } from '../index';

interface MockServer {
  socketPath: string;
  close: () => Promise<void>;
}

function startMockServer(
  handler: (sock: Socket) => void,
  socketPath: string,
): Promise<MockServer> {
  return new Promise((resolve, reject) => {
    const liveSockets = new Set<Socket>();
    const server = createServer((sock) => {
      liveSockets.add(sock);
      sock.once('close', () => liveSockets.delete(sock));
      handler(sock);
    });
    server.on('error', reject);
    server.listen(socketPath, () => {
      resolve({
        socketPath,
        close: () =>
          new Promise<void>((res) => {
            // Forcibly tear down any still-open client connections so
            // server.close() doesn't hang on the silent-server test.
            for (const s of liveSockets) s.destroy();
            liveSockets.clear();
            server.close(() => res());
          }),
      });
    });
  });
}

describe('GuardClient', () => {
  let tmpDir: string;

  beforeEach(() => {
    tmpDir = mkdtempSync(join(tmpdir(), 'aicomply-guard-'));
  });

  afterEach(() => {
    try { rmSync(tmpDir, { recursive: true, force: true }); } catch { /* noop */ }
  });

  it('isAvailable=false when the socket path does not exist', async () => {
    const client = new GuardClient({ socketPath: join(tmpDir, 'missing.sock') });
    expect(await client.isAvailable()).toBe(false);
  });

  it('classify returns null when Guard is unavailable (silent fallback)', async () => {
    const client = new GuardClient({ socketPath: join(tmpDir, 'missing.sock') });
    const r = await client.classify('any content');
    expect(r).toBeNull();
  });

  it('reads MOCK_GUARD_SOCKET env var when no socketPath is supplied', () => {
    const prev = process.env.MOCK_GUARD_SOCKET;
    process.env.MOCK_GUARD_SOCKET = '/tmp/some-mock.sock';
    try {
      const c = new GuardClient();
      expect(c.getSocketPath()).toBe('/tmp/some-mock.sock');
    } finally {
      if (prev === undefined) delete process.env.MOCK_GUARD_SOCKET;
      else process.env.MOCK_GUARD_SOCKET = prev;
    }
  });

  it.each([['production'], [undefined], ['staging']])(
    'ignores MOCK_GUARD_SOCKET and has no socket without a socketPath when NODE_ENV=%s',
    async (nodeEnv) => {
      const prevSocket = process.env.MOCK_GUARD_SOCKET;
      const prevNodeEnv = process.env.NODE_ENV;
      process.env.MOCK_GUARD_SOCKET = '/tmp/some-mock.sock';
      if (nodeEnv === undefined) delete process.env.NODE_ENV;
      else process.env.NODE_ENV = nodeEnv;
      const connect = jest.spyOn(net, 'createConnection');
      const exists = jest.spyOn(fs, 'existsSync');
      try {
        const client = new GuardClient();
        expect(client.getSocketPath()).toBeUndefined();
        expect(await client.isAvailable()).toBe(false);
        expect(await client.classify('any content')).toBeNull();
        expect(connect).not.toHaveBeenCalled();
        expect(exists).not.toHaveBeenCalled();
        expect(new GuardClient({ socketPath: '/tmp/explicit.sock' }).getSocketPath()).toBe(
          '/tmp/explicit.sock',
        );
      } finally {
        connect.mockRestore();
        exists.mockRestore();
        if (prevSocket === undefined) delete process.env.MOCK_GUARD_SOCKET;
        else process.env.MOCK_GUARD_SOCKET = prevSocket;
        if (prevNodeEnv === undefined) delete process.env.NODE_ENV;
        else process.env.NODE_ENV = prevNodeEnv;
      }
    },
  );

  it('has no socket when MOCK_GUARD_SOCKET is empty', async () => {
    const prev = process.env.MOCK_GUARD_SOCKET;
    process.env.MOCK_GUARD_SOCKET = '';
    try {
      const client = new GuardClient();
      expect(client.getSocketPath()).toBeUndefined();
      expect(await client.classify('any content')).toBeNull();
    } finally {
      if (prev === undefined) delete process.env.MOCK_GUARD_SOCKET;
      else process.env.MOCK_GUARD_SOCKET = prev;
    }
  });

  it.each([
    ['', '""'],
    [42, '42'],
    [null, 'null'],
  ])('rejects a socketPath of %p', (socketPath, shown) => {
    const create = () => new GuardClient({ socketPath: socketPath as string });
    expect(create).toThrow(TypeError);
    expect(create).toThrow(`GuardClient: socketPath must be a non-empty string (got ${shown})`);
  });

  it.each([[0], [-1], [NaN], [Infinity], ['50'], [null]])('rejects a timeoutMs of %p', (timeoutMs) => {
    const create = () => new GuardClient({ timeoutMs: timeoutMs as number });
    expect(create).toThrow(TypeError);
    expect(create).toThrow('GuardClient: timeoutMs must be a finite number above 0');
  });

  it('shows a refused string on one line', () => {
    expect(() => new GuardClient({ timeoutMs: '5\n0' as unknown as number })).toThrow('(got "5\\n0")');
  });

  it('isAvailable=true when a server is listening on the socket', async () => {
    const sockPath = join(tmpDir, 'live.sock');
    const server = await startMockServer((sock) => sock.end(), sockPath);
    try {
      const client = new GuardClient({ socketPath: sockPath });
      expect(await client.isAvailable()).toBe(true);
    } finally {
      await server.close();
    }
  });

  it('classify returns a mapped ClassifierResult on a valid response', async () => {
    const sockPath = join(tmpDir, 'guard.sock');
    const response = {
      verdict: 'VIOLATION',
      violations: [
        { type: 'exfiltration_pattern', confidence: 0.92, start: 0, end: 20 },
      ],
      modelVersion: 'nanomind-guard-test-0',
      latencyMs: 1.5,
    };
    const server = await startMockServer((sock) => {
      sock.setEncoding('utf8');
      sock.on('data', () => {
        sock.write(JSON.stringify(response) + '\n');
        sock.end();
      });
    }, sockPath);
    try {
      const client = new GuardClient({ socketPath: sockPath });
      const result = await client.classify('look at this content');
      expect(result).not.toBeNull();
      expect(result?.classifier).toBe('guard');
      expect(result?.verdict).toBe('VIOLATION');
      expect(result?.violations).toEqual([
        {
          type: 'exfiltration_pattern',
          value: '***GUARD***',
          start: 0,
          end: 20,
          confidence: 0.92,
          classifier: 'guard',
        },
      ]);
    } finally {
      await server.close();
    }
  });

  it('classify returns null on malformed JSON (silent fallback, not throw)', async () => {
    const sockPath = join(tmpDir, 'broken.sock');
    const server = await startMockServer((sock) => {
      sock.on('data', () => {
        sock.write('this is not json\n');
        sock.end();
      });
    }, sockPath);
    try {
      const client = new GuardClient({ socketPath: sockPath });
      const result = await client.classify('anything');
      expect(result).toBeNull();
    } finally {
      await server.close();
    }
  });

  it('classify returns null on a response missing required fields', async () => {
    const sockPath = join(tmpDir, 'partial.sock');
    const server = await startMockServer((sock) => {
      sock.on('data', () => {
        sock.write(JSON.stringify({ verdict: 'CLEAN' }) + '\n');
        sock.end();
      });
    }, sockPath);
    try {
      const client = new GuardClient({ socketPath: sockPath });
      const result = await client.classify('anything');
      expect(result).toBeNull();
    } finally {
      await server.close();
    }
  });

  it('classify returns null on a response with an invalid verdict', async () => {
    const sockPath = join(tmpDir, 'bogus-verdict.sock');
    const server = await startMockServer((sock) => {
      sock.on('data', () => {
        sock.write(
          JSON.stringify({
            verdict: 'PROBABLY_FINE',
            violations: [],
            modelVersion: 'x',
            latencyMs: 0,
          }) + '\n',
        );
        sock.end();
      });
    }, sockPath);
    try {
      const client = new GuardClient({ socketPath: sockPath });
      const result = await client.classify('anything');
      expect(result).toBeNull();
    } finally {
      await server.close();
    }
  });

  // Written as text, so that a value JSON.stringify() cannot write is sent too.
  const CONTENT = 'look at this content';
  const entry = (fields: string): string => `{"type":"prompt_injection",${fields}}`;
  const reply = (violation: string, rest = '"modelVersion":"test","latencyMs":1'): string =>
    `{"verdict":"VIOLATION","violations":[${violation}],${rest}}`;
  const VALID_ENTRY = entry('"confidence":0.9,"start":0,"end":20');

  async function classifyWithReply(text: string) {
    const server = await startMockServer((sock) => {
      sock.on('data', () => sock.end(text + '\n'));
    }, join(tmpDir, 'reply.sock'));
    try {
      return await new GuardClient({ socketPath: server.socketPath }).classify(CONTENT);
    } finally {
      await server.close();
    }
  }

  it.each([
    ['a violation over the whole content', reply(VALID_ENTRY)],
    ['an empty span and the bounds of confidence', reply(
      `${entry('"confidence":0,"start":0,"end":0')},${entry('"confidence":1,"start":20,"end":20')}`,
    )],
    ['a latencyMs of 0', reply(VALID_ENTRY, '"modelVersion":"test","latencyMs":0')],
  ])('classify accepts %s', async (_name, text) => {
    expect((await classifyWithReply(text))?.verdict).toBe('VIOLATION');
  });

  it.each([
    ['another type', '{"type":"other","confidence":0.9,"start":0,"end":20}'],
    ['an empty type', '{"type":"","confidence":0.9,"start":0,"end":20}'],
    ['no type', '{"confidence":0.9,"start":0,"end":20}'],
    ['a confidence of 2', entry('"confidence":2,"start":0,"end":20')],
    ['a negative confidence', entry('"confidence":-0.1,"start":0,"end":20')],
    ['a confidence of NaN', entry('"confidence":NaN,"start":0,"end":20')],
    ['a confidence of null', entry('"confidence":null,"start":0,"end":20')],
    ['a negative start', entry('"confidence":0.9,"start":-1,"end":20')],
    ['an end below start', entry('"confidence":0.9,"start":5,"end":4')],
    ['an end beyond the content', entry('"confidence":0.9,"start":0,"end":21')],
    ['a fraction as start', entry('"confidence":0.9,"start":0.5,"end":20')],
    ['a fraction as end', entry('"confidence":0.9,"start":0,"end":19.5')],
    ['no start', entry('"confidence":0.9,"end":20')],
    ['no fields: the entry is null', 'null'],
    ['a valid entry before a bad one', `${VALID_ENTRY},null`],
  ])('classify returns null on a violation with %s', async (_name, violation) => {
    expect(await classifyWithReply(reply(violation))).toBeNull();
  });

  it.each([
    ['an empty modelVersion', '"modelVersion":"","latencyMs":1'],
    ['a negative latencyMs', '"modelVersion":"test","latencyMs":-1'],
    ['a latencyMs that is not finite', '"modelVersion":"test","latencyMs":1e999'],
  ])('classify returns null on %s', async (_name, rest) => {
    expect(await classifyWithReply(reply(VALID_ENTRY, rest))).toBeNull();
  });

  it.each([
    ['no line end', ''],
    ['a line end after the limit', '\n'],
  ])('classify returns null before the timeout on a reply over the limit with %s', async (_name, end) => {
    // A valid reply but for its length: the padding is JSON whitespace. The
    // server leaves the connection open, so only the limit ends the read.
    const text = reply(VALID_ENTRY) + ' '.repeat(1 << 20) + end;
    const server = await startMockServer((sock) => {
      sock.on('error', () => { /* the client closes while this side writes */ });
      sock.on('data', () => sock.write(text));
    }, join(tmpDir, 'long.sock'));
    try {
      const client = new GuardClient({ socketPath: server.socketPath, timeoutMs: 10_000 });
      const start = Date.now();
      expect(await client.classify(CONTENT)).toBeNull();
      expect(Date.now() - start).toBeLessThan(5000);
    } finally {
      await server.close();
    }
  });

  it('classify reads a reply that arrives in pieces', async () => {
    const text = reply(VALID_ENTRY);
    const server = await startMockServer((sock) => {
      sock.on('data', () => {
        sock.write(text.slice(0, 30));
        setTimeout(() => sock.write(text.slice(30) + '\nanother line'), 20);
      });
    }, join(tmpDir, 'pieces.sock'));
    try {
      const client = new GuardClient({ socketPath: server.socketPath });
      expect((await client.classify(CONTENT))?.violations).toHaveLength(1);
    } finally {
      await server.close();
    }
  });

  it('collects nothing the server sends after the read timeout', async () => {
    let serverSide: Socket | undefined;
    const server = await startMockServer((sock) => {
      sock.on('error', () => { /* the client has closed */ });
      serverSide = sock;
    }, join(tmpDir, 'late.sock'));
    const connect = jest.spyOn(net, 'createConnection');
    try {
      const client = new GuardClient({ socketPath: server.socketPath, timeoutMs: 50 });
      expect(await client.classify(CONTENT)).toBeNull();
      const socket = connect.mock.results[0]?.value as Socket;
      expect(socket.destroyed).toBe(true);
      expect(socket.listenerCount('data')).toBe(0);

      expect(serverSide).toBeDefined();
      serverSide?.write(reply(VALID_ENTRY) + '\n');
      await new Promise((resolve) => setTimeout(resolve, 50));
      expect(socket.bytesRead).toBe(0);
    } finally {
      connect.mockRestore();
      await server.close();
    }
  });

  it('classify returns null on read timeout (server accepts but never replies)', async () => {
    const sockPath = join(tmpDir, 'silent.sock');
    const server = await startMockServer(() => {
      // accept; do nothing. The connection stays open silently.
    }, sockPath);
    try {
      const client = new GuardClient({ socketPath: sockPath, timeoutMs: 50 });
      const start = Date.now();
      const result = await client.classify('anything');
      const elapsed = Date.now() - start;
      expect(result).toBeNull();
      // Node starts a timer from the event loop's cached clock, which can lag
      // Date.now() by a millisecond or so, so a 50 ms timer can measure 49.
      // The bound allows for that and still fails a timeout that fires early.
      expect(elapsed).toBeGreaterThanOrEqual(45);
      expect(elapsed).toBeLessThan(1000);
    } finally {
      await server.close();
    }
  });

  it('passes the verdict through directly: DENY response → DENY result', async () => {
    const sockPath = join(tmpDir, 'deny.sock');
    const server = await startMockServer((sock) => {
      sock.on('data', () => {
        sock.write(
          JSON.stringify({
            verdict: 'DENY',
            violations: [{ type: 'prompt_injection', confidence: 0.99, start: 0, end: 7 }],
            modelVersion: 'test',
            latencyMs: 2,
          }) + '\n',
        );
        sock.end();
      });
    }, sockPath);
    try {
      const client = new GuardClient({ socketPath: sockPath });
      const result = await client.classify('content');
      expect(result?.verdict).toBe('DENY');
    } finally {
      await server.close();
    }
  });
});
