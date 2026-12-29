/**
 * @opena2a/aicomply -- Dual-layer compliance classifier for AI agent communications.
 *
 * Public API: comply() is the main entry point. Pass content and optional
 * policy/risk context, get back a verdict with violations.
 */

export type {
  ComplyOptions,
  ClassificationSessionOptions,
  ComplyResult,
  ComplyLayer,
  PackIdentity,
  ClassifierResult,
  Violation,
  ViolationView,
  Verdict,
  RiskContext,
  PolicyPack,
  PolicyRule,
  RegistryCacheOptions,
  RegistryLookupStatus,
  RegistrySourcePackage,
  RegistryUnknownAction,
  NormalizationStep,
  NormalizationTransform,
  DecodedExtraction,
} from './types';

export { normalize } from './normalize';

export { classifyWithRegex } from './classifier/regex';
export { classifyDualLayer } from './classifier/dual-layer';
export { GuardClient } from './classifier/guard-client';
export {
  classifyWithNanoMindDaemon,
  isNanoMindDaemonAvailable,
  mapInferResponseToClassifierResult,
  DEFAULT_NANOMIND_DAEMON_URL,
  DEFAULT_NANOMIND_TIMEOUT_MS,
  NANOMIND_INFER_ENDPOINT,
  NANOMIND_DEFAULT_INTENT,
} from './classifier/guard-client/nanomind-adapter';
export type { NanoMindAdapterOptions } from './classifier/guard-client/nanomind-adapter';
export type {
  NanoMindAttackClass,
  NanoMindInferRequest,
  NanoMindInferResponse,
  NanoMindErrorResponse,
} from './classifier/guard-client/types';
export { SessionVault } from './vault';
export { loadPolicyPack, validatePolicyConfig } from './policy';
export { assembleRiskContext } from './risk';
export { RegistryIntelligenceCache } from './registry';
export { ArpClient, verifyClassification, CLASSIFICATION_MIN_TIER, ABSOLUTE_DENY_CLASSES } from './arp';
export type {
  NanoMindGuardResult,
  NanoMindGuardVerifyOptions,
  NanoMindGuardVerifyResult,
  NanoMindGuardVerifyErrorCode,
  CapabilityManifest,
  CapabilityTier,
  EncodedHybridPublicKey,
  EncodedHybridSignature,
} from './arp';
export { scanPatterns, scanEachPattern, luhnCheck } from './classifier/regex/patterns';
export type { PatternMatch, PatternScan, PatternType } from './classifier/regex/patterns';
export { PACK_VERSION, PACK_SHA256 } from './classifier/regex/pack';

import { types as utilTypes } from 'util';
import {
  classifyDualLayer,
  applyRegistryAndPolicy,
  assertDualLayerKeys,
  assertGuardOptions,
  assertPolicyPack,
  assertRegistryUnknownAction,
  assertSourcePackage,
  verifySuppliedGuard,
} from './classifier/dual-layer';
import { packIdentity } from './classifier/regex/pack';
import { RegistryIntelligenceCache } from './registry';
import { builtInPolicyPackNames, isBuiltInPolicyPackName, loadPolicyPack } from './policy';
import { assertNoMisspelledKeys } from './option-keys';
import { showString } from './show-string';
import type { ClassifiedResult, DualLayerOptions } from './classifier/dual-layer';
import type { NanoMindAdapterOptions } from './classifier/guard-client/nanomind-adapter';
import type {
  ClassificationSessionOptions,
  ComplyOptions,
  ComplyResult,
  RegistryCacheOptions,
  RegistrySourcePackage,
} from './types';

export type { DualLayerOptions } from './classifier/dual-layer';

/**
 * Run compliance classification on content.
 *
 * This is the primary entry point. It runs the dual-layer classifier
 * (regex + Guard when available) and returns a verdict.
 *
 * When guardResult and guardVerifyOptions are provided via dualLayerOptions,
 * the Guard classification is signature-verified (Ed25519+ML-DSA-44) before
 * being trusted. Invalid signatures trigger parse-to-deny (CR-001).
 *
 * When sourcePackage and registryCache are set on options, Registry L2 logic
 * runs after classification (fleet anomaly threshold + supply-chain hard block).
 * The cache must be warmed before calling comply() - use ClassificationSession
 * or warmRegistryCache() to ensure this (AC-005: no Registry network I/O in the
 * hot path).
 *
 * Unless a signed Guard result is supplied, each call with non-empty content
 * sends one POST carrying the content verbatim to the nanomind-daemon address
 * (`http://127.0.0.1:47200/v1/infer`) and falls back to regex-only when nothing
 * answers. Pass `useGuard: false` to make no such request.
 *
 * A package the Registry has no data for, or a Registry that could not be
 * reached, does not change the verdict by default: `registrySignals.status`
 * reports 'miss' or 'error' (AC-002), and 'partial' for a package with no
 * alert on a supply-chain alert page that is not complete for it. Set
 * `onRegistryUnknown` to 'violation' or 'deny' to have any of them decide
 * the verdict. For empty content, a supplied Guard result is verified and the
 * Registry step runs too, followed by the policy pack, and an empty
 * `sourcePackage` counts as a lookup error.
 *
 * `options.policyPack` names a built-in pack ('default' is the one there is);
 * a pack object goes on the second argument as `dualLayerOptions.policyPack`.
 * A name on the first argument takes the place of a pack on the second. Any
 * other value, and a pack whose rules the policy step cannot apply, is
 * rejected with a TypeError.
 *
 * The Guard layer calls the nanomind daemon at `http://127.0.0.1:47200` unless
 * `options.guardOptions.baseUrl` names another address.
 *
 * A misspelled option key on either argument, such as `policypack` or
 * `useGaurd`, is rejected with a TypeError that names the option it is close
 * to. A key that is not close to an option is ignored.
 *
 * @param options - Either a bare string to classify, or an options object with
 *   `content` plus optional policy/risk/registry context. `comply('text')` is
 *   shorthand for `comply({ content: 'text' })`. A `content` that is missing
 *   or not a string is rejected with a TypeError.
 * @param dualLayerOptions - Guard classification result and verification config
 * @returns Classification result with verdict and violations
 */
export async function comply(
  options: ComplyOptions | string,
  dualLayerOptions?: DualLayerOptions,
): Promise<ComplyResult> {
  const opts = toComplyOptions(options);
  // Reject non-string content explicitly so consumers can't silently bypass
  // classification by passing a number, object, or array as content, or by
  // leaving it out: a misspelled key such as `contents` reads as undefined.
  // An empty string is allowed: it skips classification, still gets the
  // Registry step, and carries populated audit fields.
  if (typeof opts.content !== 'string') {
    throw new TypeError(
      `comply: options.content must be a string (got ${typeof opts.content})`,
    );
  }
  assertDualLayerKeys(dualLayerOptions, 'comply: dualLayerOptions');
  // `useGuard: false` is how a caller keeps content off the Guard request, so
  // a near miss such as the string 'false' is rejected, not read as "attempt
  // it". The value on `options` wins over the one on `dualLayerOptions`.
  const useGuard = opts.useGuard !== undefined ? opts.useGuard : dualLayerOptions?.useGuard;
  if (useGuard !== undefined && typeof useGuard !== 'boolean') {
    throw new TypeError(`comply: useGuard must be a boolean (got ${typeof useGuard})`);
  }
  // Checked before the empty-content return so a mistyped action fails on
  // every call, not only on the ones that reach the Registry lookup. Both
  // arguments are checked because either one can carry the value.
  assertRegistryUnknownAction(opts.onRegistryUnknown);
  assertRegistryUnknownAction(dualLayerOptions?.onRegistryUnknown);
  // null is not a source package: it is read as not set, except on a call
  // that sets onRegistryUnknown, where it is rejected.
  const failsClosed = (opts.onRegistryUnknown ?? dualLayerOptions?.onRegistryUnknown) !== undefined;
  assertSourcePackage(opts.sourcePackage, failsClosed);
  assertSourcePackage(dualLayerOptions?.sourcePackage, failsClosed);
  assertGuardOptions(opts.guardOptions, 'comply: options.guardOptions');
  assertGuardOptions(dualLayerOptions?.guardOptions, 'comply: dualLayerOptions.guardOptions');
  // The first argument takes the name of a built-in pack, the second a pack
  // object. Anything else is rejected rather than replaced by the default
  // pack or read rule by rule until a field is missing.
  assertPolicyPackName(opts.policyPack);
  assertPolicyPack(dualLayerOptions?.policyPack, 'comply: dualLayerOptions.policyPack');

  // Merged once, ahead of the empty-content return, so both paths below act
  // on the same options.
  const mergedOptions: DualLayerOptions = {
    ...dualLayerOptions,
    ...(opts.sourcePackage != null && { sourcePackage: opts.sourcePackage }),
    ...(opts.registryCache !== undefined && { registryCache: opts.registryCache }),
    ...(opts.policyPack !== undefined && { policyPack: loadPolicyPack(opts.policyPack) }),
    ...(opts.riskContext !== undefined && { riskContext: opts.riskContext }),
    ...(opts.useGuard !== undefined && { useGuard: opts.useGuard }),
    ...(opts.onRegistryUnknown !== undefined && { onRegistryUnknown: opts.onRegistryUnknown }),
    ...(opts.guardOptions != null && { guardOptions: opts.guardOptions }),
  };

  if (opts.content === '') {
    // Empty content: nothing to classify, but a supplied Guard
    // result is still verified (CR-001), and the Registry lookup depends on
    // the source, not the content, so it still runs; the policy pack then
    // sees whatever violation those steps added. An invalid signature, a
    // caller who set onRegistryUnknown to fail closed, or a policy rule on a
    // Registry finding is not let through on empty input.
    // Populate the audit fields so consumers can rely on `originalContent` /
    // `normalizedContent` / `normalizations` being present in the result type
    // (per types.ts ComplyResult contract); a DENY drops the two content
    // fields, as classifyDualLayer() does for every DENY.
    const regex: ComplyResult['classifierResults']['regex'] = {
      classifier: 'regex',
      verdict: 'CLEAN',
      violations: [],
    };
    const classified: ClassifiedResult = (await verifySuppliedGuard('', regex, mergedOptions)) ?? {
      verdict: 'CLEAN',
      violations: [],
      classifierResults: { regex },
    };
    const result = applyRegistryAndPolicy<ComplyResult>(
      {
        ...classified,
        originalContent: '',
        normalizedContent: '',
        normalizations: [],
        pack: packIdentity(),
        // No layer ran on the content; an accepted Guard result is listed,
        // as classifyDualLayer() lists it.
        layers: classified.classifierResults.guard !== undefined ? ['guard'] : [],
      },
      mergedOptions,
    );
    if (result.verdict === 'DENY') {
      delete result.originalContent;
      delete result.normalizedContent;
    }
    return result;
  }

  return classifyDualLayer(opts.content, mergedOptions);
}

/** Every option of ComplyOptions but `content`: the compiler reports one that is missing. */
const COMPLY_OPTIONS: Readonly<Record<Exclude<keyof ComplyOptions, 'content'>, true>> = {
  policyPack: true,
  riskContext: true,
  sourcePackage: true,
  registryCache: true,
  useGuard: true,
  onRegistryUnknown: true,
  guardOptions: true,
};
const COMPLY_OPTION_NAMES = Object.keys(COMPLY_OPTIONS);

/**
 * The options object of a comply() call, as a new object. A bare string is
 * treated as { content: <string> } so `comply('text')` works without wrapping.
 * Anything that is neither a string nor an options object is a caller
 * mistake; name the expected shape rather than the unhelpful "options must be
 * an object".
 *
 * Each field is read by name, once. A spread copies own enumerable properties
 * only, so a `content` getter on a class instance or a `content` inherited
 * from a prototype would be dropped and the call would return CLEAN; and a
 * getter read more than once could answer the type check and the classifier
 * with different values.
 */
function toComplyOptions(options: ComplyOptions | string): ComplyOptions {
  if (typeof options === 'string') return { content: options };
  const got = notAnOptionsObject(options);
  if (got !== undefined) {
    throw new TypeError(
      `comply: expected a string or an options object like comply({ content: '...' }), got ${got}`,
    );
  }
  // `content` is not among the names: it is required, so a call that misspells
  // it is rejected for that, and a `context` beside it is no misspelling.
  assertNoMisspelledKeys(options, COMPLY_OPTION_NAMES, 'comply: options');
  const {
    content,
    policyPack,
    riskContext,
    sourcePackage,
    registryCache,
    useGuard,
    onRegistryUnknown,
    guardOptions,
  } = options;
  return {
    content,
    policyPack,
    riskContext,
    sourcePackage,
    registryCache,
    useGuard,
    onRegistryUnknown,
    guardOptions,
  };
}

/**
 * How to name `value` in the error when it is not an options object, or
 * undefined when it is one. An array, binary data (a Buffer, a typed array,
 * an ArrayBuffer), a boxed primitive such as `new String('...')`, a promise
 * and the other built-in objects that hold data somewhere other than their
 * own properties (a Map, a Set, a Date, a RegExp, an Error, an arguments
 * object, an iterator) are objects, but none of them carries an option: read
 * as options, one passed to comply() has no `content` to classify, and one
 * passed to ClassificationSession.create() or warmRegistryCache() sets nothing.
 * A class instance with the options as properties is an options object.
 */
function notAnOptionsObject(value: unknown): string | undefined {
  if (value === null) return 'null';
  if (typeof value !== 'object') return typeof value;
  if (Array.isArray(value)) return 'array';
  if (Buffer.isBuffer(value)) return 'Buffer';
  if (utilTypes.isArrayBufferView(value) || utilTypes.isAnyArrayBuffer(value)) {
    return builtInTag(value);
  }
  if (utilTypes.isBoxedPrimitive(value)) return `${builtInTag(value)} object`;
  if (utilTypes.isPromise(value)) return 'Promise (await it first)';
  if (utilTypes.isArgumentsObject(value)) return 'arguments object';
  if (value instanceof Error) return 'Error';
  if (
    utilTypes.isMap(value) ||
    utilTypes.isSet(value) ||
    utilTypes.isWeakMap(value) ||
    utilTypes.isWeakSet(value) ||
    utilTypes.isDate(value) ||
    utilTypes.isRegExp(value) ||
    utilTypes.isMapIterator(value) ||
    utilTypes.isSetIterator(value) ||
    utilTypes.isGeneratorObject(value)
  ) {
    return builtInTag(value);
  }
  return undefined;
}

/** 'Uint8Array' for a Uint8Array, 'String' for a boxed string, and so on. */
function builtInTag(value: object): string {
  return Object.prototype.toString.call(value).slice('[object '.length, -1);
}

/**
 * Reject a value that is not an options object where the options of the
 * Registry cache are taken. `caller` is the function that was given it.
 */
function assertRegistryOptionsObject(value: unknown, caller: string): void {
  const got = notAnOptionsObject(value);
  if (got === undefined) return;
  throw new TypeError(
    `${caller}: options must be an object like { sourcePackages: [{ name, type }] }, got ${got}`,
  );
}

/**
 * Reject an options.policyPack that is not the name of a built-in pack. It
 * used to be ignored: any value, a pack object included, applied the default
 * pack and replaced a pack passed on the second argument.
 */
function assertPolicyPackName(value: unknown): void {
  if (value === undefined || isBuiltInPolicyPackName(value)) return;
  const got = typeof value === 'string'
    ? showString(value, '"')
    : value === null ? 'null' : Array.isArray(value) ? 'array' : typeof value;
  throw new TypeError(
    `comply: options.policyPack must name a built-in pack (${builtInPolicyPackNames()}), got ${got}. ` +
      `Pass a pack object on the second argument: comply({ content }, { policyPack })`,
  );
}

/**
 * Create and warm a RegistryIntelligenceCache.
 *
 * Use this when you manage the cache lifecycle yourself (e.g., one warm-start
 * per request handler). For long-lived processes with multiple comply() calls,
 * prefer ClassificationSession which owns the full lifecycle.
 *
 * `options` is an options object or left out. As with
 * ClassificationSession.create(), null, a string, a number, an array and the
 * other values comply() does not take for an options object are rejected with a
 * TypeError before the Registry is fetched: read by name, they set no option,
 * and the cache would list no package and use the default Registry address
 * without a word.
 *
 * @example
 * const cache = await warmRegistryCache({ baseUrl: 'https://api.oa2a.org' });
 * const result = await comply({ content, sourcePackage: 'my-agent', registryCache: cache });
 */
export async function warmRegistryCache(
  options?: RegistryCacheOptions,
): Promise<RegistryIntelligenceCache> {
  if (options !== undefined) assertRegistryOptionsObject(options, 'warmRegistryCache');
  const cache = new RegistryIntelligenceCache(options);
  await cache.warm();
  return cache;
}

/** Every option of ClassificationSessionOptions: the compiler reports one that is missing. */
const SESSION_OPTIONS: Readonly<Record<keyof ClassificationSessionOptions, true>> = {
  baseUrl: true,
  cacheTtlMs: true,
  timeoutMs: true,
  sourcePackages: true,
  guardOptions: true,
};
const SESSION_OPTION_NAMES = Object.keys(SESSION_OPTIONS);

/**
 * Session-scoped compliance classifier that owns the registry cache lifecycle.
 *
 * Warms the cache once on construction and exposes comply() for repeated calls
 * against the same warmed cache. Use refreshCache() to trigger a background
 * refresh when the TTL has expired.
 *
 * Prefer this over warmRegistryCache() when the same cache instance services
 * multiple comply() calls (e.g., an agent session or a request batch).
 *
 * @example
 * const session = await ClassificationSession.create({
 *   baseUrl: 'https://api.oa2a.org',
 *   guardOptions: { baseUrl: 'http://10.0.0.5:47200' }, // optional; Guard daemon address
 * });
 * const result = await session.comply({ content, sourcePackage: 'my-agent' });
 * session.refreshCache(); // non-blocking; call when convenient
 */
export class ClassificationSession {
  private readonly cache: RegistryIntelligenceCache;
  private readonly guardOptions: NanoMindAdapterOptions | undefined;

  private constructor(cache: RegistryIntelligenceCache, guardOptions?: NanoMindAdapterOptions) {
    this.cache = cache;
    this.guardOptions = guardOptions;
  }

  /**
   * Create a session with a warmed registry cache.
   * Resolves after warm() completes (both fleet and supply-chain endpoints
   * fetched, and the fleet signal of each package in `options.sourcePackages`).
   * `options.guardOptions` sets the Guard daemon address for every comply() call
   * that does not pass its own. A `guardOptions` that is not an object is
   * rejected here, before the Registry is fetched, and so is a misspelled
   * option key, such as `sourcePackage` or `gaurdOptions`: read by name, the
   * option it stands for would be not set, and the session would list no
   * package or use the default Guard address without a word. For the same
   * reason `options` itself is an options object or left out: null, a string,
   * a number, an array and the other values comply() does not take for an
   * options object are rejected with a TypeError.
   */
  static async create(options: ClassificationSessionOptions = {}): Promise<ClassificationSession> {
    assertRegistryOptionsObject(options, 'ClassificationSession.create');
    assertNoMisspelledKeys(options, SESSION_OPTION_NAMES, 'ClassificationSession.create: options');
    const { guardOptions, ...registryOptions } = options;
    assertGuardOptions(guardOptions, 'ClassificationSession.create: options.guardOptions');
    const cache = new RegistryIntelligenceCache(registryOptions);
    await cache.warm();
    return new ClassificationSession(cache, guardOptions ?? undefined);
  }

  /**
   * Run compliance classification, applying L2 registry logic when sourcePackage
   * is provided. Uses the session's warmed cache - no Registry network I/O in
   * the hot path. The Guard attempt still runs unless `useGuard: false` is set.
   * Guard daemon settings passed on this call, on either argument, take
   * precedence over the session's, as does a `registryCache` on `options`. A
   * `registryCache` on `dualLayerOptions` does not: the session's cache is
   * used in its place.
   * As with the comply() function, `options` is an options object or a bare
   * string to classify, and anything else is rejected with a TypeError, as is
   * a misspelled option key on either argument.
   */
  async comply(
    options: ComplyOptions | string,
    dualLayerOptions?: DualLayerOptions,
  ): Promise<ComplyResult> {
    // Resolved before the spread below, which copies own enumerable
    // properties only: spread as it is, a string becomes an object of its
    // characters and a class instance loses a `content` getter, and the call
    // would return CLEAN without classifying anything. toComplyOptions()
    // returns a plain object with each field read by name.
    const opts = toComplyOptions(options);
    // Checked before the value is copied onto `opts` below, so the error
    // names the parameter the caller passed it on.
    assertGuardOptions(dualLayerOptions?.guardOptions, 'comply: dualLayerOptions.guardOptions');
    const guardOptions = opts.guardOptions ?? dualLayerOptions?.guardOptions ?? this.guardOptions;
    // Set on `opts`, the session's cache takes the place of a registryCache
    // on `dualLayerOptions` in comply(); only one on `opts` replaces it.
    const optionsWithCache: ComplyOptions = {
      ...opts,
      registryCache: opts.registryCache ?? this.cache,
      ...(guardOptions != null && { guardOptions }),
    };
    return comply(optionsWithCache, dualLayerOptions);
  }

  /**
   * List packages first seen after create() in the session's cache, and
   * request the fleet anomaly signal of each by name and type, as create()
   * does for `options.sourcePackages`; a refresh requests them from then on.
   * Resolves once each request has been answered or has failed, so comply()
   * calls made after it look the packages up as packages listed in
   * `options.sourcePackages`. The requests are made here, not by comply()
   * (AC-005). See RegistryIntelligenceCache.addSourcePackages() for the
   * packages it does not request again and the lists it rejects.
   *
   * @example
   * await session.addSourcePackages([{ name: 'other-agent', type: 'ai_tool' }]);
   * const result = await session.comply({ content, sourcePackage: 'other-agent' });
   */
  addSourcePackages(sourcePackages: readonly RegistrySourcePackage[]): Promise<void> {
    return this.cache.addSourcePackages(sourcePackages);
  }

  /**
   * Trigger a background refresh of the registry cache if stale.
   * Non-blocking - returns immediately and does not affect in-flight classifies.
   */
  refreshCache(): void {
    this.cache.refreshIfStale();
  }
}
