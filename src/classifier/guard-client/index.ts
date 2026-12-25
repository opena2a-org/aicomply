/**
 * NanoMind-Guard IPC client.
 *
 * Connects to a NanoMind-Guard process over a Unix domain socket and
 * exchanges newline-delimited JSON requests/responses. Frozen wire shape
 * is defined in `./types.ts`.
 *
 * Structural readiness (v1.0, 2026-05-28):
 *   - `isAvailable()` checks socket existence + reachability.
 *   - `classify()` performs the request/response round-trip with a
 *     bounded timeout and a bounded reply, validates every field of the
 *     response, and maps it to a ClassifierResult.
 *   - When there is no socket, or it is unreachable, both methods fail
 *     closed (false / null) so the dual-layer classifier silently
 *     falls back to regex-only.
 *
 * There is no default socket path. The client connects only to the
 * `socketPath` its caller passes or, for tests and local development,
 * to the one the `MOCK_GUARD_SOCKET` env var names, which is honoured
 * only when NODE_ENV is `test` or `development`. With neither, the
 * client has no socket: `isAvailable()` is false and `classify()` is
 * null, and neither looks at the file system or opens a connection.
 *
 * The real Guard binary is intentionally NOT shipped with v1.0 - this
 * is a stub-with-real-IPC, not a stub-with-fake-classification. The
 * NanoMind model has shipped (tme-v0.5.0), but `@nanomind/daemon` serves
 * it over HTTP and the dual-layer classifier reaches it through
 * `./nanomind-adapter.ts`, not through this client. This client is
 * exported for callers that hold a socket of their own.
 */

import { existsSync } from 'node:fs';
import { createConnection } from 'node:net';
import { showString } from '../../show-string';
import type { ClassifierResult, Violation } from '../../types';
import { NON_EMPTY_ATTACK_CLASSES } from './nanomind-adapter';
import type {
  GuardClientOptions,
  GuardRequest,
  GuardResponse,
  NanoMindAttackClass,
} from './types';
import { readTestOverride } from './test-overrides';

const DEFAULT_TIMEOUT_MS = 5000;

/**
 * The most text, in UTF-16 code units, one reply may hold before its line
 * end. A longer reply is refused and the rest of it is not read.
 */
const MAX_REPLY_LENGTH = 1 << 20;

export class GuardClient {
  private readonly socketPath: string | undefined;
  private readonly timeoutMs: number;

  constructor(options: GuardClientOptions = {}) {
    assertSocketPath(options.socketPath);
    assertTimeoutMs(options.timeoutMs);
    // An override set to the empty string names no socket.
    // A socketPath or timeoutMs of null is not set, as undefined is.
    this.socketPath = options.socketPath ?? (readTestOverride('MOCK_GUARD_SOCKET') || undefined);
    this.timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  }

  /**
   * Is the Guard process reachable? Verifies the socket file exists and
   * accepts a connection within the configured timeout. Cheap (existsSync
   * + short TCP handshake-equivalent) so it can run before every classify
   * call without meaningful overhead. False when the client has no socket.
   */
  async isAvailable(): Promise<boolean> {
    if (this.socketPath === undefined || !existsSync(this.socketPath)) return false;
    let socket;
    try {
      socket = await this.openConnection(this.socketPath, Math.min(this.timeoutMs, 200));
    } catch {
      return false;
    }
    // Half-close + force-destroy so the fd is released immediately
    // (end() alone leaves the socket in FIN_WAIT until kernel reaps it,
    // which leaks fds under tight-loop readiness probing).
    socket.end();
    socket.destroy();
    return true;
  }

  /**
   * Classify content via Guard. Returns null when the client has no
   * socket, or when Guard is unavailable, unreachable, times out, or
   * returns an overlong or malformed payload - in which case the dual-layer classifier silently falls back to regex-only.
   * Returns a valid ClassifierResult on a successful round-trip.
   */
  async classify(content: string): Promise<ClassifierResult | null> {
    if (this.socketPath === undefined || !existsSync(this.socketPath)) return null;

    let socket;
    try {
      socket = await this.openConnection(this.socketPath, this.timeoutMs);
    } catch {
      return null;
    }

    try {
      const request: GuardRequest = { content };
      const responseText = await this.sendAndRead(socket, JSON.stringify(request));
      const parsed = this.parseResponse(responseText, content.length);
      if (parsed === null) return null;
      return this.toClassifierResult(parsed);
    } catch {
      return null;
    } finally {
      socket.end();
      socket.destroy();
    }
  }

  /**
   * Socket path for diagnostics. Undefined when the client has no socket.
   */
  getSocketPath(): string | undefined {
    return this.socketPath;
  }

  /**
   * Configured timeout for diagnostics.
   */
  getTimeoutMs(): number {
    return this.timeoutMs;
  }

  // ---- internals --------------------------------------------------------

  private openConnection(
    socketPath: string,
    timeoutMs: number,
  ): Promise<import('node:net').Socket> {
    return new Promise((resolve, reject) => {
      // Passed as `path`: a bare string of digits would be read as a TCP port.
      const socket = createConnection({ path: socketPath });
      const timer = setTimeout(() => {
        socket.destroy();
        reject(new Error('connect timeout'));
      }, timeoutMs);
      socket.once('connect', () => {
        clearTimeout(timer);
        resolve(socket);
      });
      socket.once('error', (err) => {
        clearTimeout(timer);
        reject(err);
      });
    });
  }

  private sendAndRead(
    socket: import('node:net').Socket,
    payload: string,
  ): Promise<string> {
    return new Promise((resolve, reject) => {
      let buf = '';

      // Every outcome stops the read, so nothing is kept after it.
      const stop = (): void => {
        clearTimeout(timer);
        socket.off('data', onData);
        socket.off('end', onEnd);
        socket.off('error', fail);
        // An error the socket still reports has no one left to tell.
        socket.on('error', () => {});
        socket.destroy();
      };
      const succeed = (text: string): void => {
        stop();
        resolve(text);
      };
      const fail = (err: Error): void => {
        stop();
        reject(err);
      };
      const onData = (chunk: string): void => {
        const nl = chunk.indexOf('\n');
        const lineLength = buf.length + (nl === -1 ? chunk.length : nl);
        if (lineLength > MAX_REPLY_LENGTH) {
          fail(new Error('reply too long'));
          return;
        }
        buf += nl === -1 ? chunk : chunk.slice(0, nl);
        if (nl !== -1) succeed(buf);
      };
      const onEnd = (): void => {
        if (buf.length > 0) succeed(buf);
        else fail(new Error('socket closed before response'));
      };
      const timer = setTimeout(() => fail(new Error('read timeout')), this.timeoutMs);

      socket.setEncoding('utf8');
      socket.on('data', onData);
      socket.on('end', onEnd);
      socket.on('error', fail);
      socket.write(payload + '\n');
    });
  }

  /**
   * The reply as a GuardResponse, or null when any field, or any field of
   * any violation, is not what the wire shape allows. `contentLength` is
   * the length of the content sent, which bounds the violations' offsets.
   */
  private parseResponse(raw: string, contentLength: number): GuardResponse | null {
    try {
      const parsed = JSON.parse(raw) as Partial<GuardResponse>;
      if (
        typeof parsed !== 'object' ||
        parsed === null ||
        typeof parsed.verdict !== 'string' ||
        !['CLEAN', 'VIOLATION', 'DENY'].includes(parsed.verdict) ||
        !Array.isArray(parsed.violations) ||
        !parsed.violations.every((entry) => isValidViolation(entry, contentLength)) ||
        typeof parsed.modelVersion !== 'string' ||
        parsed.modelVersion.length === 0 ||
        !isFiniteNumber(parsed.latencyMs) ||
        parsed.latencyMs < 0
      ) {
        return null;
      }
      return parsed as GuardResponse;
    } catch {
      return null;
    }
  }

  private toClassifierResult(response: GuardResponse): ClassifierResult {
    const violations: Violation[] = response.violations.map((v) => ({
      type: v.type,
      value: '***GUARD***',
      start: v.start,
      end: v.end,
      confidence: v.confidence,
      classifier: 'guard',
    }));
    return {
      classifier: 'guard',
      verdict: response.verdict,
      violations,
    };
  }
}

function assertSocketPath(value: unknown): void {
  if (value == null || (typeof value === 'string' && value !== '')) return;
  throw new TypeError(`GuardClient: socketPath must be a non-empty string (got ${describe(value)})`);
}

function assertTimeoutMs(value: unknown): void {
  if (value == null || (isFiniteNumber(value) && value > 0)) return;
  throw new TypeError(
    `GuardClient: timeoutMs must be a finite number above 0 (got ${describe(value)})`,
  );
}

/** A refused option value, as the error message shows it. */
function describe(value: unknown): string {
  if (typeof value === 'string') return showString(value, '"');
  if (typeof value === 'number') return String(value);
  return value === null ? 'null' : typeof value;
}

function isFiniteNumber(value: unknown): value is number {
  return typeof value === 'number' && Number.isFinite(value);
}

function isWholeNumber(value: unknown): value is number {
  return Number.isInteger(value);
}

/** Whether one entry of a reply's `violations` has every field in range. */
function isValidViolation(entry: unknown, contentLength: number): boolean {
  if (typeof entry !== 'object' || entry === null) return false;
  const { type, confidence, start, end } = entry as Record<string, unknown>;
  return (
    NON_EMPTY_ATTACK_CLASSES.has(type as NanoMindAttackClass) &&
    isFiniteNumber(confidence) &&
    confidence >= 0 &&
    confidence <= 1 &&
    isWholeNumber(start) &&
    isWholeNumber(end) &&
    start >= 0 &&
    start <= end &&
    end <= contentLength
  );
}
