# Security Policy

## Reporting a vulnerability

Email **info@opena2a.org** or open a private security advisory on the
[`aicomply` repo](https://github.com/opena2a-org/aicomply/security/advisories/new).
Do not file public GitHub issues for security reports.

Include:
- A description of the issue and its impact
- Steps to reproduce (minimal code example preferred)
- The version of `@opena2a/aicomply` affected (`npm view @opena2a/aicomply version`)
- Any proof-of-concept artifact (small, scrubbed of real PII)

We acknowledge reports within 3 business days and aim to ship a fix within
30 days of confirmation for HIGH-severity issues. For coordinated disclosure,
we will agree on a public advisory date with the reporter.

## Supported versions

Starting at `1.0.0`, `@opena2a/aicomply` follows [semantic versioning](https://semver.org/):

- **Patch** (`1.0.x`): security and bug fixes; no API surface changes.
- **Minor** (`1.x.0`): additive features; existing exports remain backwards-compatible.
- **Major** (`x.0.0`): breaking changes to `comply()` / `ClassificationSession` /
  result shape, accompanied by a migration note in the release.

`2.3.0` is a minor that does not keep to the minor rule. It is not
backwards-compatible with `2.2.3`: calls and CLI commands that worked on
`2.2.3` give another result on `2.3.0`, and some of them throw. Its
[release notes](./docs/releases/2.3.0.md) are its migration note: they set
what `2.2.3` did beside what `2.3.0` does. Move from `2.2.x` to `2.3.0` as
you would move to a major, with those notes read first. `2.3.1` answers
again most of the calls with a `null` option that `2.3.0` refuses;
[its release notes](./docs/releases/2.3.1.md) list them. The minor rule
applies to every minor after `2.3.0`.

`2.3.1` is a patch that does not keep to the patch rule. It changes the API
surface of `2.3.0` in three places. A `Violation` has a new optional field,
`originalValueStart`. A `PatternMatch`, which `scanPatterns()` and
`scanEachPattern()` return, has a new field, `valueStart`. And
`loadPolicyPack()` declares its `name` parameter as `string | null`, where
`2.3.0` declared `string`. No declaration of `2.3.0` is removed, and code
that reads a result still compiles; TypeScript code that builds a
`PatternMatch` of its own has to set `valueStart` to compile, and a test that
compares a whole finding with an expected object sees one key more. Its
[release notes](./docs/releases/2.3.1.md) give each of the three declarations
as `2.3.0` had it and as `2.3.1` has it. The patch rule applies to every
patch after `2.3.1`.

Security fixes target the **latest two minor lines** for 90 days after a new
minor ships, and the latest major line indefinitely. Pre-1.0 lines (`0.x`)
are no longer supported as of `1.0.0`. In production, pin the exact version
you tested (no caret) and consume fixes by bumping it.

Breaking changes are announced in the release notes of the major that
introduces them, starting with the `0.x` -> `1.0.0` transition note. Each
later major, such as `2.0.0`, lists its breaking changes in its own release
notes on the [releases page](https://github.com/opena2a-org/aicomply/releases).
The breaking changes of `2.3.0`, a minor, are in
[its release notes](./docs/releases/2.3.0.md).

## What this package is and isn't

`@opena2a/aicomply` is a **content classifier**. It inspects strings (agent
inputs, tool outputs) and returns a verdict (`CLEAN` / `VIOLATION` / `DENY`)
plus structured violation records. It is one input to your compliance
posture - not a complete control.

### In threat model scope
- Correctness of the dual-layer merge (`CLEAN` only when both layers are clean;
  `DENY` overrides everything; supply-chain hard block always DENY)
- Signature verification of Guard classifier results (Ed25519 + ML-DSA-44 hybrid,
  parse-to-deny on invalid signatures - contract CR-001)
- Session vault key isolation (AES-256-GCM, keys never persisted to disk)
- Registry intelligence cache integrity (a cache miss, or a fleet index that never
  loaded, is reported as `registrySignals.status` `miss` or `error`, never as a
  `hit`. A package with no alert on a supply-chain alert page that is not
  complete for it, or with a fleet signal before any alert page has loaded, is
  reported as `partial` instead, never as a `hit` with no alerts. The status
  changes the verdict only when the caller sets `onRegistryUnknown` - contract
  AC-002 - though on `partial` a fleet signal the package has still applies
  the fleet anomaly threshold. A listed package (one in `sourcePackages` or
  added with `addSourcePackages()`) is not `partial` once the cache holds an
  answer, complete for it, to each request the cache sent for the package's
  own supply-chain alerts: with no alert on those answers and none for its
  name and type on the unfiltered alert page, it is then a `hit` with no
  alerts when it has a fleet signal, a status `onRegistryUnknown` does not
  act on, and otherwise a `miss`, or an `error` while neither the fleet
  index nor a fleet answer for it has loaded.
  A package with a supply-chain alert is a `hit`
  and is blocked whether or not the fleet index loaded. A fleet answer that
  reports no events for a listed package (one in `sourcePackages` or added
  with `addSourcePackages()`) counts as no fleet data, so without an alert
  the package is a `miss` or `partial`, not a `hit`: the Registry answers a
  package it has no record of the same way)

### Adversarial-mutation handling (covered in 1.0)

A pre-regex normalization layer canonicalizes input before patterns run.
Covered mutation classes:

- **Unicode homoglyphs** via NFKC compatibility composition (fullwidth
  digits `１２３` → `123`, math-alphanumerics, ligatures `ﬃ` → `ffi`).
- **Zero-width / bidi control injection** (U+200B–200F, U+202A–202E,
  U+2060, U+2066–2069, U+FEFF) and soft hyphens (U+00AD) - stripped from the canonical stream.
- **Intra-token whitespace injection** (`1 2 3 - 4 5 - 6 7 8 9`) - scanned
  as a compact view in addition to the canonical stream. Whitespace is
  only collapsed between digit/separator characters so prose word
  boundaries are preserved.
- **Base64 / URL-encoded wrapping** of sensitive payloads - extracted as
  decoded views (bounded depth 2, length ≥ 24 chars or, for a URL-encoded
  run in the TypeScript runtime, two percent-escapes and a digit outside
  them; ASCII-printable round-trip gate).

Pattern matches carry a `view` field (`normalized` / `compact` /
`decoded-base64` / `decoded-url`) and original-content anchoring so
consumers can audit which canonicalization surfaced each match. Guard,
`POLICY_DENY` / `POLICY_WARN`, `SUPPLY_CHAIN_ALERT` and
`FLEET_ANOMALY_ELEVATED` findings do not come from a pattern match and
have no `view`.

### Measured accuracy

What the bench caught, missed and wrongly flagged, per class, on the
synthetic corpus under `bench/corpus`. The corpus deliberately includes
adversarial variants, so the counts reflect normalization coverage. The
numbers are written from the record of a run, `bench/baseline.json`, by
`node bench/docs.mjs --write`:

<!-- bench:table:start -->
Rules layer, the TypeScript and the Python runtime alike:

| Class | Caught | Missed | Hard negatives flagged | Benign texts flagged | Flagged on another class's cases |
|---|---|---|---|---|---|
| CREDENTIAL | 200 of 200 | 0 | 0 of 200 | 0 of 100 | 0 |
| CUI | 200 of 200 | 0 | 0 of 200 | 0 of 100 | 0 |
| DOB | no positive cases | no positive cases | no hard-negative cases | no benign cases | 0 |
| IBAN | 200 of 200 | 0 | 2 of 200 | 0 of 100 | 0 |
| MRN | 200 of 200 | 0 | 0 of 200 | 0 of 100 | 0 |
| NPI | 200 of 200 | 0 | 0 of 200 | 0 of 100 | 0 |
| PAN | 200 of 200 | 0 | 0 of 200 | 0 of 100 | 0 |
| PASSPORT | 200 of 200 | 0 | 0 of 200 | 0 of 100 | 0 |
| SSN | 200 of 200 | 0 | 0 of 200 | 0 of 100 | 0 |

The corpus is 16 files under `bench/corpus`: 1600 positive cases, 1600 hard negatives and 800 benign texts. The record names each file with its SHA-256, the tool version (2.3.1), the pack (1.3.0) and the commit.

The command fails when a class falls by more than 2 percentage points against the record; a class with fewer than 30 cases of a kind is listed as too thin to measure. Both bounds are in `bench/bounds.json`.

What these counts cannot say:

- Every corpus is synthetic text written by bench/generate.mjs. None is recorded text from a real use, so these counts say nothing about the rate on real input.
- rules+semantic: not run: no NanoMind daemon answered at http://127.0.0.1:47200 (ECONNREFUSED); the bench starts no daemon and downloads no model. No count here describes the semantic layer.
- A class with fewer than 30 cases of a kind is too thin to measure: DOB: no positive cases, no hard-negative cases, no benign cases.
- other_fp counts a class flagged on a record labelled for another class. A record is labelled for one class only, so these are counted apart and are not part of fp.
- A count is of records, not of findings: a record with two findings of one class counts once.
<!-- bench:table:end -->

These are baseline numbers on the synthetic corpus, not field-rate
guarantees. Real-world inputs may differ; treat the baseline as a CI
regression gate rather than an SLA. The corpus and harness are public
(`bench/`) so consumers can regenerate against their own data.

### Semantic Guard layer (added in 2.0)

When `@nanomind/daemon` is reachable on the configured URL
(`http://127.0.0.1:47200` by default; set another with
`guardOptions: { baseUrl }` on `comply()` or `ClassificationSession.create()`),
aicomply runs every input through the daemon's `/v1/infer` endpoint in addition
to the regex layer. The daemon hosts a Mamba TME classifier
(`nanomind-security-classifier` v0.5.0) and returns a canonical
`attackClass` plus confidence. aicomply maps any `attackClass !== '' &&
confidence > 0.8` to a Guard violation per AIM FGA Step 5.

New attack classes detectable when the Guard is armed:
`prompt_injection`, `exfiltration_pattern`, `tool_misuse`,
`data_extraction`. These are detection categories the regex layer
cannot see by design - they are semantic intents, not syntactic
patterns.

### Trust boundary: the daemon process

The daemon runs as a separate process and its responses are an attack
surface in the same sense Guard's ARP-signed responses are. The
adapter validates every field on the daemon response (canonical
`attackClass` enum, confidence in [0,1], non-empty modelVersion,
non-negative latencyMs); on any schema violation the Guard layer is
skipped and only the regex layer runs.

**Mitigations baked into the adapter:**

- The daemon's `evidence` and `remediation` strings are NEVER copied
  into `Violation.value`. Those fields may reflect attacker-influenced
  bytes (ANSI escapes, log-injection newlines) and could poison
  downstream operator dashboards. Only the canonical attack-class
  enum becomes the violation type. Regression test covers ANSI escape
  + shell-payload bytes in those fields.
- The adapter never writes daemon output to stdout/stderr.
- Per-call timeout (default 5000ms) bounds the impact of a slow
  daemon.

**Operator responsibilities (NOT enforced by the library):**

- Run the daemon as a separate user.
- Socket / port permissions: `chmod 0600` on the IPC path; bind HTTP
  to `127.0.0.1` only (the daemon already enforces this). The socket
  client, `GuardClient`, has no default path: apart from the
  `MOCK_GUARD_SOCKET` override for tests and local development, it
  connects only to a `socketPath` the caller passes.
- Pin the daemon version (`@nanomind/daemon@0.3.0`) — a daemon at a
  different wire-format version will fail validation and fall back
  silently. There is no automatic upgrade signaling today.
- Health-check the daemon out-of-band (e.g. probe `/health`) if Guard
  presence is a compliance requirement; `comply()` will not surface
  daemon-down conditions as errors.

### Still out of threat model scope (2.0)

- **Steganography, language translation, adversarial LLM rephrasing.**
  These require the Guard semantic layer; the regex tier is a syntactic
  detector by design.
- **Cyrillic / Greek look-alikes that are not NFKC-equivalent** (e.g.
  Cyrillic small letter a at U+0430 vs Latin a at U+0061). NFKC does not
  fold these because they are separate semantic letters. Document-level
  defense requires the Guard layer.
- **Combining marks (U+0300–U+036F).** Not stripped from the normalized
  stream. An attacker can hide PII by injecting them between digits.
- **HTML entities, hex-encoded payloads, base32, ROT13.** Only Base64
  and URL (percent) encoding are decoded in 1.0. Other encodings pass
  through unchanged.
- **Adjacent-prefix Base64 alignment evasion.** v1.0 attempts up to 3
  leading-character trims to align candidate Base64 runs. A more
  sophisticated wrapper (e.g. `wrapper://abcd//<base64>` where `abcd`
  is itself a base64-charset run) may still escape detection.
- **All-letter alphanumeric MRN identifiers.** The MRN regex requires
  at least one digit in the captured group. Some clinical systems
  (e.g. UK NHS ULN-style learner numbers used as MRN aliases, certain
  legacy Epic department-prefix MRNs) use all-letter identifiers and
  will NOT be detected. Tradeoff documented: precision on prose
  ("MRN system was updated") prioritized over recall on all-letter
  MRNs. Customers in those domains should supply a custom regex or
  scan with a dedicated pattern.
- **Guard fallback observability.** When the nanomind-daemon adapter
  cannot reach `/v1/infer` on the configured URL (connection refused,
  timeout, non-2xx, malformed response), the Guard layer is silently
  skipped and only the regex layer runs. The library does not log these conditions (no library
  should write to stderr without consent); the Guard is treated as a
  defense-in-depth layer whose presence is
  optional. Operators who need observability should health-check the
  daemon out-of-band before relying on Guard for compliance gates.
- **Side-channel resistance.** Timing of `comply()` may leak coarse
  information about input length and pattern density. Not designed
  against timing attacks.
- **Registry availability.** L2 logic (fleet anomaly threshold,
  supply-chain hard block) is best-effort and depends on the configured
  Registry endpoint. A cache miss or an unreachable Registry does not
  fail closed by default: the verdict stays as the classifiers set it, so clean
  content from a package the Registry has no data for is still `CLEAN`.
  `registrySignals.status` says which case it was: `partial` when the
  package has no alert on the supply-chain alert page the cache holds and
  that page is not complete for it (it states no producer state or one that
  is not `current`, no total or a total above the alerts it carries, or no
  population or one that is neither every package nor this package by name
  and type; `registrySignals.supplyChainPage` says which), and otherwise
  `miss` when the fleet index or the package's own fleet answer loaded and
  neither has a fleet signal or an alert for the package, `error` when
  neither has loaded (the
  cache was not warmed, the package is not listed in `sourcePackages` or
  through `addSourcePackages()`, or every fleet fetch for it so far
  failed) and the package has no supply-chain alert. On `partial`, a fleet
  signal the package has still applies the fleet anomaly threshold. Pass
  `onRegistryUnknown: 'violation'` or `'deny'` to `comply()`
  to fail closed on all three. A failed supply-chain alert fetch has no
  status of its own. Before any alert page has loaded, a package with a
  fleet signal is `partial` (`registrySignals.supplyChainPage.reason` is
  `no page has loaded`), and one without is `miss` or `error` from the
  fleet data that did load. A failed fleet fetch does not stop the hard
  block: a package with an alert in a loaded alert list is a `hit` and the
  verdict is `DENY`. The
  production Registry answers the fleet index request, which names no
  package, with HTTP 400 (checked 2026-10-18), so the fleet index does
  not load from it. It answers the fleet request that names a package and
  its type, which the cache sends for each listed package when it warms,
  and for a package passed to `addSourcePackages()` when that call lists
  it. Against it, the fleet anomaly threshold applies only to a listed
  package the Registry reports fleet events for. Its supply-chain alert
  page is not complete: the page's `total` is above the alerts it carries
  (checked 2026-10-26). So against it, a package that is not listed is a
  `hit` and the verdict is `DENY` when that page holds an alert for its
  name, and `partial` when it holds none. For a listed package, the cache
  also sends, at the same times as its fleet request, the supply-chain alert
  request that names the package and its type, and sends it once more with
  the name lower-cased when that differs. A listed package is a `hit` and
  the verdict is `DENY` when an answer whose population names the package
  carries an alert, when that page holds an alert for its name and type, or
  when that page holds one for its name with another type while the cache
  does not hold an answer, complete for the package, to each of those
  requests. Without such an alert, once the cache holds an answer, complete
  for it, to each of those requests, a listed package is a `hit` with no
  alerts when it has a fleet signal, and otherwise a `miss`, or an `error`
  while neither the fleet index nor a fleet answer for it has loaded; while
  the cache holds an answer that is not complete for it, the package is
  `partial`, with that answer's reason and figures; otherwise it is
  `partial` from that page, as a package that is not listed is.
- **NanoMind semantic classifier (`@nanomind/daemon`).** The model has shipped
  (`nanomind-security-classifier` tme-v0.5.0, served by `@nanomind/daemon`
  over HTTP), but this layer is a preview: the current model over-flags
  benign text (measured 2026-06-25 against `@nanomind/daemon` 0.3.0: 7 of
  10 ordinary-benign sentences flagged at the 0.8 block threshold), so it
  is not a production control. It is off unless a daemon is running;
  without one, only the regex layer runs in `comply()` - which is sufficient
  for the syntactic classes above but does not provide semantic context
  detection.

### Out of repo scope
- Vulnerabilities in the Registry server backend (`opena2a-registry` repo).
- Vulnerabilities in agent runtimes that *consume* this package (sandboxing,
  process isolation, secret storage).
- Vulnerabilities in `@noble/post-quantum` (report upstream to
  https://github.com/paulmillr/noble-post-quantum/security).

## Cryptography

- **Hybrid signatures.** ARP signature verification uses Ed25519 + ML-DSA-44,
  implemented via [`@noble/post-quantum`](https://www.npmjs.com/package/@noble/post-quantum).
  This is **not** a FIPS-validated implementation. Do not use this package in
  contexts that require a FIPS 140-3 boundary.
- **FIPS roadmap.** No released version offers a FIPS-validated
  verifier, and there is no option to select one. A pluggable verifier
  backed by a validated library (AWS LC, BoringSSL FIPS, or equivalent)
  is planned for consumers under FIPS 140-3 obligations; no release is
  set for it yet. Until it ships, the only validated path is to verify
  ARP signatures out-of-band before passing classifications to AIComply.
- **Algorithm choice.** ML-DSA-44 (NIST FIPS 204, Dilithium) is the
  AIComply-side verify target. The signer (HMA / ARP issuer) uses ML-DSA-44 as
  well to match. AIM / ATX use ML-DSA-65 for issuer signatures - they are
  separate domains; do not assume one signature verifies in the other system.
- **Session vault.** AES-256-GCM with a per-session 256-bit key derived in
  memory only. Keys are never persisted; process exit destroys the key.
  `destroy()` drops every entry and zeroes the key; after it the vault holds
  nothing, `store()` throws, and `retrieve()`, `delete()` and `size()` return
  null, false and 0 without using the key.
- **Hash collisions and prefix-truncation.** Not applicable to V1 (no Merkle
  proofs or signed commitments are produced by AIComply itself).

## Known limitations affecting security posture

1. **Semantic Guard is a preview and off by default.** `comply()` adds the
   Guard layer only when `@nanomind/daemon` is reachable over HTTP (default
   `http://127.0.0.1:47200`); with no daemon running, the default, only the
   regex layer runs. The shipped model
   (tme-v0.5.0) over-flags benign text, so do not rely on the Guard as a
   production gate until a recalibrated model ships. See
   [Guard status](./docs/semantic-guard.md#guard-status-preview-not-production-ready).
2. **Pattern source is public.** A determined attacker can find regex
   bypasses by inspecting `pack/patterns.json`. The patterns
   are not secret and not designed to be - they are designed to be reviewed
   and tuned for your context. Combine with the Guard layer (when ready)
   and your own controls for adversarial-input scenarios.
3. **Network endpoints default to `api.oa2a.org`.** Callers using L2 logic
   should configure their own `baseUrl` if they require an air-gapped or
   self-hosted Registry; otherwise traffic egresses to the OpenA2A backend.
4. **Telemetry.** This package does not emit telemetry directly. The
   Registry cache *fetches* from the Registry - the Registry sees those
   reads, which name each listed package (in `sourcePackages` or passed to
   `addSourcePackages()`) and its type.
   `comply()` sends no content to the Registry.
5. **The Guard attempt posts the input to a loopback port.** For each
   non-empty input, `comply()` makes one request,
   `POST http://127.0.0.1:47200/v1/infer`, with the input verbatim in the
   body. The address is loopback, so the request does not leave the host,
   and with nothing listening the connection is refused and only the regex
   layer runs. Whichever local process holds port 47200 receives every
   classified input, whether or not it is the nanomind-daemon. Pass
   `useGuard: false` to `comply()` to make no request.
6. **Synthetic-corpus baseline is not a field SLA.** The accuracy numbers
   in this document are measured against `bench/corpus/*.jsonl`, which is
   designed-attacker-aware but not exhaustive of real-world adversarial
   input. Regression-gating is in CI; field accuracy is a separate
   investment.

## Hardening checklist for consumers

- Pin the exact version you tested, with no caret or tilde.
- Run `npm audit signatures` after install to verify provenance attestations.
- For high-stakes paths, treat `CLEAN` as advisory and apply your own
  defense-in-depth (length caps, allowlists, downstream sanitization).
- Do not use this package as a sole AML/sanctions/HIPAA control. Combine
  with dedicated tools and human review for regulated workflows.
- If you set a custom Registry `baseUrl`, validate the TLS chain and the
  endpoint's signing key out-of-band before warming the cache.

## Reference IDs

These contract IDs are referenced in source and tests; report them in advisories
if affected:

| ID      | Contract |
|---------|----------|
| AC-002  | Cache miss or error, or no alert on an alert page not complete for the package, reported as `registrySignals.status` (`miss`, `error`, `partial`), never as a hit; fails closed only with `onRegistryUnknown` |
| AC-005  | No Registry network I/O in the classification hot path. The Guard loopback request is separate; see known limitation 5 |
| CR-001  | Parse-to-deny on invalid Guard signature |
| D7      | `@noble/post-quantum` for hybrid signing, not FIPS-validated |
| D9      | Session vault: in-memory AES-256-GCM |
| D17     | ML-DSA-44 verify p99 budget < 1.5 ms |
