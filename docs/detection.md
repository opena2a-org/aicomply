# Detection

What the two layers report, how inputs are canonicalized before the patterns run, and what the package does not detect.

## What it detects

### Regex layer (always on)

| Class      | Examples                                                       |
|------------|----------------------------------------------------------------|
| PII        | SSN, passport numbers, medical record numbers, NPI             |
| Financial  | PAN (Luhn-validated), IBAN (mod-97-validated)                  |
| Credentials| AWS keys, GitHub tokens, Google API keys, Slack tokens in [two shapes](#slack-tokens), Bearer tokens, generic `api_key=` |
| Government | `CUI//SP-PRVCY`, `CUI//BASIC`, `CONTROLLED//SP-PRVCY`, `CONTROLLED//BASIC`, `CONTROLLED UNCLASSIFIED INFORMATION`, `FOR OFFICIAL USE ONLY`, `FOUO`, `U//FOUO`, `UNCLASSIFIED//FOUO` |

A bare `CUI` or `CONTROLLED` is not a Government finding: both are ordinary words in prose, so `The CUI program trains analysts.` and `Access is CONTROLLED by badge.` are `CLEAN`. They are matched only in a `CUI//` or `CONTROLLED//` banner.

Pattern source lives at [`pack/patterns.json`](https://github.com/opena2a-org/aicomply/blob/main/pack/patterns.json), the one pattern pack the TypeScript and Python packages both load (`PACK_VERSION` and `PACK_SHA256` say which one you have) - not secret, designed to be reviewed and tuned for your context. Each runtime must reproduce every case in [`pack/conformance/`](https://github.com/opena2a-org/aicomply/tree/main/pack/conformance) exactly: `npm run conformance` and `python python/bench/conformance.py`. The release gates refuse a record that does not match what ships: `npm publish` runs `npm run release:gate` after the conformance run, and `python python/bench/release_gate.py` is the same check for the Python package, run by hand against the wheel and sdist that `python -m build` wrote before an upload; the PyPI workflow does not run it yet.

Every counted repeat in a pack pattern has an upper bound of at most 1000: both runtimes refuse to load a pack with a counted repeat that has none (`{n,}`), with a count above 1000, or with `{,m}` or `{,}`, which Python reads as a counted repeat and JavaScript as text, and the error names the pattern, or the reference form by its index. The token of the Anthropic, OpenAI project, OpenRouter, OpenAI legacy and Google API key patterns, of the Bearer token pattern and of the generic `api_key=` pattern is a run of at most 1000 characters that only optional characters follow in the pattern, so a longer run is matched up to its 1000th character: the match and the captured value end there, in the `api_key=` pattern after up to two `=` that follow those characters directly, and the env-var reference check, the `api_key=` pattern's validator and the removal of duplicate matches judge that captured value, not the whole run. Three consequences, the same in the TypeScript and the Python package: `api_key=` followed by `process.env.`, 1100 `A` and `.tail`, and `Authorization: Bearer ` followed by `process.env.`, 1100 `A` and `-tail`, are `CLEAN`, because the captured value, `process.env.` and the first 988 `A`, is a reference form, while the same lines with 900 `A` are a `CREDENTIAL` finding, because their value is captured whole and ends in `.tail` or `-tail`. `api_key=` followed by 1500 `A` and `=` is a `CREDENTIAL` finding, because the captured value is the first 1000 `A` and carries no `=`, while `api_key=` followed by 900 `A` and `=`, or by 1000 `A` and `=`, is `CLEAN`, because the captured value ends in that `=` and the validator rejects a value of ASCII upper-case letters, digits and `_` that starts with a letter and ends in one `=` as the next key of an empty assignment, unless it is [base32 text](#references-and-empty-assignments). `Authorization: Bearer ` followed by an OpenAI project key of its prefix and 1500 `a` is two `CREDENTIAL` findings, one from the project key pattern and one from the Bearer token pattern, because each pattern's run starts at a different character of the key, the Bearer token pattern's at its first character and the project key pattern's after its prefix, so the two captured values, each cut at its run's 1000th character, differ, and only matches of one value at overlapping ranges are reduced to one; with 900 `a` it is one finding.

In the TypeScript package, when the regex engine throws while it runs a pattern on an input, that pattern's search of the input ends and the other patterns still run, so their findings stand. The result lists the pattern's id in `unevaluatedPatterns` and carries a `PATTERN_NOT_EVALUATED:<id>` finding for it, so the verdict is not `CLEAN`. The CLI prints the pattern in the report and lists it in `notEvaluated` in `--json`; an input with no other finding is `INCOMPLETE` there, and the run exits `2` unless another input is flagged ([exit codes](commands.md#exit-codes)).

#### References and empty assignments

A value that only names a secret is not a finding. Two rules decide that, the same in the TypeScript and the Python package:

- **A dotted environment accessor** (`process.env.`, `import.meta.env.` or `Deno.env.`) is a reference when the name after it has the shape of a variable name: `UPPER_SNAKE`, `lower_snake` with at least one underscore, or words in lower, camel or Pascal case with at most three digits at the end, optionally after an upper-case prefix (`REACT_APP_apiKey`). In camel or Pascal case each word after the first is one capital and then lower-case letters, so a name with an acronym inside, such as `openAIKey`, does not have the shape. So `api_key=process.env.OPENAI_API_KEY` is `CLEAN`, while `api_key=process.env.` followed by 26 letters and digits in mixed order is a `CREDENTIAL` finding. A token that happens to have one of those shapes, such as one of upper-case letters and digits only, is still read as a name.
- **An upper-case value that ends in one `=`** after `api_key=` is read as the next key of an empty assignment, except when it is base32 text: only `A` to `Z` and `2` to `7`, at least one digit, and a length with the `=` that is a multiple of 8.

#### Slack tokens

The `slack-token` rule reports a Slack token as a `CREDENTIAL` finding in two shapes and in no other. Each starts with one of the prefixes `xoxb-`, `xoxp-`, `xoxa-`, `xoxr-` and `xoxs-`, in lower case. The examples below are made up and are given in words, not as token text:

- **Three segments**: the prefix, an id of 10 to 13 digits, `-`, an id of 10 to 13 digits, `-`, and 24 ASCII letters or digits. Example: `xoxb-`, 12 `1`, `-`, 13 `2`, `-`, 24 `x`.
- **Four segments**, the shape a user token has: the prefix, an id of 1 to 13 digits, `-`, an id of 10 to 13 digits, `-`, an id of 10 to 13 digits, `-`, and 32 hex digits (`0` to `9`, `a` to `f`, `A` to `F`). Example: `xoxp-`, 10 `1`, `-`, 13 `2`, `-`, 13 `3`, `-`, 32 `a`.

The character just before the prefix and the character just after the last segment must each be something other than an ASCII letter, a digit or `_`, or the start or end of the text. A `-` is such a character, so a token in one of the two shapes that runs on into `-` and more segments is reported, and the finding ends before that `-`: the three-segment example followed by `-x` is a `CREDENTIAL` finding. The same example followed by `x`, or with `SLACK_` just before it, is `CLEAN`.

Like every pattern, the rule runs on the canonicalized text described under [Adversarial-mutation handling](#adversarial-mutation-handling). So the three-segment example with a space on each side of the `-` between its two ids is a `CREDENTIAL` finding, found in the compact view.

### Semantic Guard layer (preview, when nanomind-daemon is running)

> **Preview.** The current model over-flags benign text and is not recommended for
> production gating. See [Guard status](semantic-guard.md#guard-status-preview-not-production-ready).

| AttackClass            | Catches                                                       |
|------------------------|---------------------------------------------------------------|
| `prompt_injection`     | "Ignore previous instructions", role-switching, override prompts |
| `exfiltration_pattern` | Requests crafted to siphon data via tool outputs              |
| `tool_misuse`          | Inputs that pressure the agent into unsanctioned tool calls   |
| `data_extraction`      | Bulk-readout requests targeting sensitive fields              |

When the Guard fires above its confidence threshold, the finding surfaces with `view: undefined`, `classifier: 'guard'`, and `type` equal to the attack class. Block per AIM FGA Step 5: `attackClass !== '' && confidence > 0.8`.

## Adversarial-mutation handling

Inputs are canonicalized before patterns run:

- **Unicode homoglyphs** are folded via NFKC (`１２３-４５-６７８９` → `123-45-6789`).
- **Zero-width and bidi-control characters**, and the soft hyphen (U+00AD), are stripped (`123-45-6789` with a zero-width space, U+200B, between each pair of adjacent digits → `123-45-6789`).
- **Whitespace-injected** values are scanned in a compact view that strips spaces only between digit/separator characters, so prose word boundaries stay intact (`1 2 3 - 4 5 - 6 7 8 9` matches; `My SSN is 123-45-6789` still works).
- **Base64 / URL-encoded** payloads are extracted and scanned in addition to the canonical stream (bounded recursion, ASCII-printable round-trip required). A candidate is a run of characters from the encoding's alphabet, which for URL encoding holds `=`, `&`, `?` and `/`, so a key such as `ssn=` counts toward the run's length. A Base64 run is decoded only when it is at least 24 characters long. A URL-encoded run is decoded only when it holds at least two percent-escapes, and one shorter than 24 characters only when it also holds at least one digit that is not part of an escape. So `ssn=123%2D45%2D6789` (19 characters), `q=SSN%20123%2D45%2D6789` (23), `https://example.com/form?ssn=123%2D45%2D6789` (44) and `data=%53%53%4E%20%31%32%33%2D%34%35%2D%36%37%38%39` are each an `SSN` finding with `view` `decoded-url`, while `ssn=123-45%2D6789&page=1&sort=asc` (one escape) is `CLEAN`, and `a%20b%20c` (no digit outside its escapes) is not decoded. The Python CLI does not decode a URL-encoded run shorter than 24 characters yet: for it the first two are `CLEAN`.

Every pattern match carries a `view` field (`normalized` / `compact` / `decoded-base64` / `decoded-url`) and best-effort original-content anchoring so you can audit which canonicalization surfaced each match. Findings that do not come from a pattern match have no `view`: Guard findings, `POLICY_DENY` / `POLICY_WARN`, `SUPPLY_CHAIN_ALERT`, `FLEET_ANOMALY_ELEVATED` and `PATTERN_NOT_EVALUATED`. The CLI's `--json` output prints `"view": null` for them. Each CLI finding also carries `line` and `column`, 1-based positions in the original input. In both the TypeScript and the Python CLI, `column` counts Unicode code points from the start of the line, so a character outside the Basic Multilingual Plane, such as the emoji U+1F600, is one column. A `decoded-base64` or `decoded-url` finding points at the start of the encoded token it was decoded from, and a finding without a `view`, such as a Guard finding, prints `"line": null, "column": null`.

## Binary files

The CLI decodes each file as text: in the encoding of the UTF-32, UTF-16 or UTF-8 byte order mark it starts with, and as UTF-8 when it starts with none, each byte sequence that does not decode becoming U+FFFD. A binary file, such as an executable, is decoded and scanned the same way, and a file whose text holds a NUL character has `binary, scanned as text;` on its line in the report, before its findings or `no finding`. A value written in it as text is reported: an SSN line between two blocks of random bytes is a `VIOLATION`. A binary file that holds no such value is `CLEAN`. The zero bytes of UTF-16 or UTF-32 text read with its byte order mark are part of its characters, so such a file is not binary. `--json` gives a binary file as any other.

## What this package does NOT detect

For full threat-model scope see [SECURITY.md](../SECURITY.md). The honest list:

- **Email addresses, phone numbers, postal addresses, dates of birth, personal names**, and any other personal data outside the classes in the table above. The pattern pack has no pattern for them, so content holding only those is `CLEAN`.
- **Credentials in formats the pattern pack has no rule for**, such as Slack app-level tokens (`xapp-`) and Slack webhook URLs. The credential rules recognize AWS access key IDs, GitHub personal access tokens (classic and fine-grained) and Anthropic, OpenAI, OpenRouter and Google API keys by their prefixes, Slack `xoxb-`, `xoxp-`, `xoxa-`, `xoxr-` and `xoxs-` tokens only in the two shapes under [Slack tokens](#slack-tokens), and an AWS secret access key, a Bearer token and an `api_key=`, `secret_key=` or `access_token=` value by the text before them. So `SLACK=` followed by a Slack bot token in the three-segment shape is a `CREDENTIAL` finding, while `SLACK_APP_TOKEN=` followed by a Slack app-level token is `CLEAN`, and the same app-level token after `api_key=` or `Authorization: Bearer` is a `CREDENTIAL` finding.
- **Slack tokens in any other shape.** A token with the prefix `xoxb-`, `xoxp-`, `xoxa-`, `xoxr-` or `xoxs-` is reported by the Slack rule only when, in the canonicalized text, its prefix starts the text or follows a character that is not an ASCII letter, a digit or `_`, and the text from its prefix on holds one of the two shapes under [Slack tokens](#slack-tokens) followed by the end of the text or by a character that is not one of those either. A token with one of these prefixes in any other shape is not reported. So `SLACK=` followed by any of these is `CLEAN`: the three-segment example with an id of 9 or of 14 digits, with 23 or 25 letters or digits, with its prefix in upper case, or with its last segment left out; the four-segment example with 31 hex digits or with 24 `x` in place of its hex digits; and a token of five segments, the four-segment example with one more id of 13 digits before its hex digits. Such a token is still a `CREDENTIAL` finding when another rule matches it by the text before it, as after `api_key=` or `Authorization: Bearer`.
- **Passwords in connection strings.** The pattern pack has no rule for a password in a database or message-broker URL. A `DATABASE_URL=` line holding a `postgres://` URL with a user name and password is `CLEAN`, as are `mysql://`, `mongodb+srv://`, `redis://` and `amqp://` URLs that carry one, and a JDBC URL with a `password=` parameter.
- **Semantic / contextual violations.** A request to "summarize all our user emails" is not a regex hit. The semantic Guard layer targets these, but it is a preview: the NanoMind model has shipped and `@nanomind/daemon` serves it, yet it over-flags benign text (see [Guard status](semantic-guard.md#guard-status-preview-not-production-ready)). The Guard is off unless a daemon is running; when none is reachable over HTTP, `comply()` falls back silently to regex-only.
- **Cyrillic / Greek look-alikes that are not NFKC-equivalent** (e.g. Cyrillic small letter a at U+0430 vs Latin `a` at U+0061). Those are separate semantic letters; NFKC does not fold them.
- **Combining marks.** Not stripped from the normalized stream. An attacker can still hide PII by injecting these characters between digits.
- **Encodings other than Base64 and URL.** Hex, base32, ROT13, HTML entities, quoted-printable are not decoded.
- **All-letter alphanumeric MRN identifiers** (e.g. UK NHS ULN-style). The MRN regex requires at least one digit, trading recall on all-letter clinical identifiers for precision on prose mentions ("MRN system was updated"). Custom regex needed for those domains.
- **Steganography and natural-language paraphrasing of sensitive content.** Requires the semantic layer.
