# AI Compliance

[![Status: stable](https://img.shields.io/badge/status-stable-green)](STATUS.md)
[![npm version](https://img.shields.io/npm/v/@opena2a/aicomply.svg)](https://www.npmjs.com/package/@opena2a/aicomply)
[![Tests](https://github.com/opena2a-org/aicomply/actions/workflows/ci.yml/badge.svg)](https://github.com/opena2a-org/aicomply/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](LICENSE)

> **[OpenA2A](https://github.com/opena2a-org)**: [CLI](https://github.com/opena2a-org/opena2a) · [HackMyAgent](https://github.com/opena2a-org/hackmyagent) · [Secretless](https://github.com/opena2a-org/secretless-ai) · [AIM](https://github.com/opena2a-org/agent-identity-management) · [Browser Guard](https://github.com/opena2a-org/ai-browserguard) · [DVAA](https://github.com/opena2a-org/damn-vulnerable-ai-agent)

[Website](https://opena2a.org/aicomply) · [Discord](https://discord.gg/uRZa3KXgEn)

Inline content classifier for AI agent I/O. Detects PII, credentials, and regulated data before your agent ships it to a cloud LLM, with an optional preview semantic layer that targets prompt-injection and exfiltration patterns.

## Try it (CLI, no integration code)

Evaluate aicomply against real content in one command, before writing any code:

```bash
# scan a file
npx @opena2a/aicomply scan ./support-ticket.txt

# pipe content
echo "My SSN is 123-45-6789, please update the record." | npx @opena2a/aicomply scan
```

```
  VIOLATION  (stdin)   1 finding
    SSN          •••                confidence 0.95  layer regex  line 1 col 11

  Semantic Guard layer: inactive (preview; no nanomind-daemon on http://127.0.0.1:47200).
  It targets prompt-injection / exfiltration the regex layer cannot see, but the
  current model over-flags benign text - preview only, not for production gating.
  Try it: npm i @nanomind/daemon && npx nanomind-daemon start

Verdict: VIOLATION  ·  1 finding across 1 input. Block, redact, or log before this content reaches an LLM.
```

The CLI prints a detected value's type and none of its characters, so nothing it writes
to your terminal or logs reveals the value.

Exit code is `0` for `CLEAN`, `1` when anything is flagged, and `2` when the scan
reached no verdict, for example on no input or on an input it could not read or evaluate
in full. A gate passes on `0` only ([exit codes](docs/commands.md#exit-codes)).

```bash
cat transcript.log | npx @opena2a/aicomply scan --json   # machine-readable
git diff --cached --quiet || git diff --cached | npx @opena2a/aicomply scan -q
```

When nothing is staged, the second line exits `0` without running the scan, since an
empty diff is no input and the scan would exit `2`. Otherwise it exits with the scan's
own code, so a git hook that ends with it fails on anything but `0`. A fresh CI
checkout has nothing staged, so there the line exits `0` without running the scan; a
CI step pipes the diff of the commits it checks to the scan instead.

The regex layer does not detect email addresses, phone numbers, postal addresses, names, a date of birth that stands with no [birth label](docs/detection.md#dates-of-birth), or a request phrased to leak data ("summarize all our user emails"): [what it does not detect](docs/detection.md#what-this-package-does-not-detect).

It also does not detect look-alike letters that NFKC does not fold, combining marks between digits, or encodings other than Base64 and URL.

The CLI is a try-path. The library API below is the production surface.

## Install

```bash
npm install @opena2a/aicomply
```

The package reads its pattern pack, `pack/patterns.json`, from the package root at
runtime. When bundling, mark `@opena2a/aicomply` as external so it loads from
`node_modules`; when copying the package, copy `pack/` together with `dist/`.

**Python?** `pip install aicomply` — same detection engine (regex + optional NanoMind
Guard), parity-tested against the same corpus. Ships `@guard_io`/`@guard_output`
decorators and a LangChain callback. See [`python/`](https://github.com/opena2a-org/aicomply/tree/main/python).

## Quickstart

```typescript
import { comply } from '@opena2a/aicomply';

const result = await comply({
  content: 'My SSN is 123-45-6789, please update the record.',
});

console.log(result.verdict);     // 'VIOLATION'
console.log(result.violations);  // [{ type: 'SSN', confidence: 0.95, value: '...89', ... }]
```

The package is a CommonJS build; ES modules import it as shown above.

From a CommonJS file, `require` it and call `comply()` inside an async function, since
CommonJS has no top-level `await`:

```javascript
const { comply } = require('@opena2a/aicomply');

async function main() {
  const result = await comply({ content: 'My SSN is 123-45-6789.' });
  console.log(result.verdict); // 'VIOLATION'

  // A bare string is shorthand for { content: '...' }.
  await comply('My SSN is 123-45-6789.');
}

main();
```

Drop it into your agent's tool-result handler, your message-egress wrapper, or anywhere content crosses a trust boundary.

`result.verdict` is `CLEAN` (no findings from the layers that ran, which is not a statement that the content is safe), `VIOLATION` or `DENY`: [verdict semantics](docs/verdicts.md).

For each non-empty input, unless a signed Guard result is supplied, `comply()` POSTs the input verbatim to the loopback address `http://127.0.0.1:47200/v1/infer` for the optional semantic Guard; whichever local process holds that port receives it.

Pass `useGuard: false` to make no request: [what the Guard attempt sends](docs/semantic-guard.md#what-the-guard-attempt-sends).

## Measured accuracy

<!-- bench:summary:start -->
On the synthetic corpus, the rules layer caught 1600 of 1600 positive cases and flagged 2 of 1600 hard negatives and 0 of 800 benign texts, in the TypeScript and the Python runtime alike.
Measured with pack 1.3.0, the pack this version ships; the record of the run is [`bench/baseline.json`](https://github.com/opena2a-org/aicomply/blob/main/bench/baseline.json).
No cases, so no count: `DOB`.
The semantic layer was not run, and every case is synthetic text: none of this is a rate on real input.
<!-- bench:summary:end -->

Per class and per corpus: [docs/accuracy.md](docs/accuracy.md).

## Documentation

- [How it works](docs/how-it-works.md): where the check sits, the regex layer then the Guard layer, and the one network request `comply()` makes.
- [Detection](docs/detection.md): what each layer detects, how inputs are canonicalized before the patterns run, and what the package does not detect.
- [Enabling the semantic Guard](docs/semantic-guard.md): starting it, what its request sends, and why it is a preview, not a production gate.
- [Measured accuracy](docs/accuracy.md): per class, what the bench caught, missed and wrongly flagged on the synthetic corpus, and the one command that re-runs it in a clone of this repository.
- [Session-scoped use](docs/sessions.md): `ClassificationSession.create()` for Registry fleet-anomaly and supply-chain signals, and failing closed with `onRegistryUnknown`. `session.comply()` looks a package up in the session's cache: a `registryCache` passed on its first argument is used in place of the session's, and a `registryCache` on its second argument is not used.
- [Policy packs](docs/policy-packs.md): deny or warn on finding types with `policyPack`, and check a pack with `validatePolicyConfig()`.
- [Verdicts and per-classifier results](docs/verdicts.md): what `CLEAN`, `VIOLATION` and `DENY` mean, and the `classifierResults`, `layers` and `pack` fields.
- [Audit trail](docs/audit-trail.md): `originalContent` and `normalizedContent`, which hold the raw input, and `normalizations`, the transforms applied; log the masked `violations` instead.
- [Release notes](docs/releases/): what each release from 2.3.0 on changes, with the result of the version before beside it. A patch can turn a `CLEAN` input into a `VIOLATION`. A version with no file there changes no verdict, result or command.
- [SECURITY.md](./SECURITY.md): vulnerability disclosure and threat-model scope.

## License

Apache-2.0 - see [LICENSE](./LICENSE).
