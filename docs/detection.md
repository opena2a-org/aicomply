# Detection

What the two layers report, how inputs are canonicalized before the patterns run, and what the package does not detect.

## What it detects

### Regex layer (always on)

| Class      | Examples                                                       |
|------------|----------------------------------------------------------------|
| PII        | SSN, passport numbers, medical record numbers and NPI in [these forms](#ssn-passport-medical-record-and-npi-numbers), dates of birth [under a birth label](#dates-of-birth) |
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

#### SSN, passport, medical record and NPI numbers

An SSN written `123-45-6789` is an `SSN` finding with or without a label. An SSN written as nine digits, a passport number, a medical record number and an NPI look like many other numbers, so each is a finding only directly after its label. The TypeScript and the Python package give the same finding for the same input. The numbers in the examples are made up.

| Class | Pattern | Label | Value |
|-------|---------|-------|-------|
| `SSN` | `ssn` | none needed | three, two and four digits joined by `-` |
| `SSN` | `ssn-labelled` | `SSN`, `social security` | nine digits |
| `PASSPORT` | `passport` | `passport`, `travel document` | one or two letters and then 6 to 9 digits, or nine digits |
| `MRN` | `mrn` | `MRN`, or `medical record` or `medical records` with a number word or `#` after it | 6 to 12 letters and digits, at least one of them a digit |
| `NPI` | `npi` | `NPI`, `national provider identifier`, `national provider identification`, `national provider id` | ten digits whose check digit is right |

An SSN of either pattern is reported only when its first three digits are not `000`, `666` or `900` to `999`, its middle two are not `00` and its last four are not `0000`. No letter, digit or `_` may follow a value directly.

A match is a label, optional words, separator characters and a value, in that order:

- **The label** is read in upper or lower case. Its words are joined by at most four characters, each a space, a tab, a line break, `_` or `-`, or by nothing (the two words of `travel document` by any number of them), so `social_security` and `medicalRecordNumber` hold labels. `SSN`, `MRN` and `NPI` are labels only where the character before them is not an ASCII letter or a digit: `patient_mrn` ends in a label, and `patientMrn` does not.
- **Optional words**: at most two number words, each `number`, `num`, `nbr`, `no`, `nr`, `id` or `identifier`, with or without a `.` after it, and then the word `is`. At most four spaces, tabs or line breaks stand before each word, and `_` or `-` may stand there too before a number word.
- **The separator characters** are white space and `:` `=` `#` `|` `>` `"` `'` `\` `(` `)` `*` `-`, in any number. Nothing else stands between the label and the value.

Each of these is a finding of the class its label names:

- `Passport No. A12345678`
- `Passport Number A12345678`
- `Passport ID: A12345678`
- `Passport: 123456789`, nine digits and no letter
- `passport_number=A12345678`
- `{"passportNumber":"A12345678"}`
- `**Passport No.:** A12345678`
- `travel document number: AB1234567`
- `medical record number: 12345678`
- `Medical Record #12345678`
- `Medical Record Number (MRN): 12345678`, a label with its short form in brackets
- `patient_mrn=A1234567`
- `{"mrn": "A1234567"}`
- `NPI number: 1234567893`
- `National Provider Identifier (NPI): 1234567893`
- `| NPI | 1234567893 |`, a table row
- `SSN: 123456789`
- `My SSN is 123456789.`
- `Social Security Number: 123456789`
- `<ssn>123456789</ssn>`

Each of these is `CLEAN`:

- `Order 123456789 shipped.`, `A12345678` and `Provider 1234567893`: no label
- `Passport office 123456789`, `Passport No. of the holder: A12345678`, `SSN on file: 123456789` and `<td>SSN</td><td>123456789</td>`: other words, or tags, stand between the label and the value
- `123456789 is her SSN.`: the value stands before the label
- `patientSsn: 123456789`, `patientMrn: 12345678`, `SSNs: 123456789` and `Reisepass: A12345678`: no label the rules know
- `Medical record: 12345678`: `medical record` with no number word and no `#`
- `Passport: 12345678`, `Passport: 12AB34567` and `Passport: A 1234567`: a passport number in another format
- `MRN: 12345` and `MRN: 123-456-789`: a record number shorter than 6 characters, or with `-` inside
- `NPI: 1234567890`: the check digit is wrong
- `SSN: 000456789` and `SSN: 987654321`: numbers that are not issued as SSNs

White space is a separator, so a label at the end of one line is read with a value at the start of the next. The rules run on the canonicalized text described under [Adversarial-mutation handling](#adversarial-mutation-handling), in each of its views, so `SSN: 123 45 6789` is an `SSN` finding, found in the compact view.

#### Dates of birth

The `date-of-birth` rule reports a date as a `DOB` finding when it stands directly after a birth label, and in no other place: the label is the only thing that tells a date of birth from any other date. The TypeScript and the Python package give the same finding for the same input. The dates in the examples are made up.

A match is a label, a separator and a date, in that order:

- **The label**, in upper or lower case, is `dob`, `d.o.b.` (with or without its last `.`), `born`, `born on`, `date of birth` or `birth date`. Between `born` and `on` stands one space, tab or `_`. The words of `date of birth` and of `birth date` are joined by one space, `_` or `-`, or by nothing, so `date_of_birth`, `dateOfBirth`, `birth-date` and `birthdate` are labels, and each is a label at the end of a longer name too, as in `patientBirthDate`. `dob`, `d.o.b.` and `born` are labels only where the character before them is not an ASCII letter or a digit, or where the text starts: `patient_dob` ends in a label, and `patientDob`, `Adobe` and `newborn` do not. `birthday` is not a label. A label may carry a format hint in brackets, as in `Date of Birth (MM/DD/YYYY)`: at most two spaces or tabs, `(`, 4 to 12 characters that are each `d`, `m` or `y` in either case, `/`, `.`, `-` or a space, and `)`.
- **The separator** is 1 to 40 characters, each of them a space, a tab, a line break or one of `:` `=` `|` `>` `"` `'` `\` `-`. Nothing else stands between the label and the date, except the word `the` with one or two spaces or tabs after it, directly before the date.
- **The date** has one of four forms. Year, month and day, the year first with four digits and `-`, `/` or `.` between the numbers: `1984-03-07`. Eight digits, read as year, month and day: `19840307`. Two numbers of one or two digits and then the year, with `-`, `/` or `.` between: `03/07/1984`. A day, an English month name and a four-digit year, in that order or with the month first: `7 March 1984`, `7th of March, 1984`, `07-Mar-1984`, `March 7th, 1984`; the month is written in full or as its first three letters, or as `Sept`, with or without a `.` after it. The character after the date is not an ASCII letter, a digit or `_`, or the text ends there, or a `T` or `t` and a digit follow, as in the timestamp `1984-03-07T00:00:00Z`.

The date is a finding only when the calendar has that day, and a four-digit year only from 1900 to 2099, which leaves out placeholder dates such as `9999-12-31`. The range is fixed and the rule does not read the clock, so a date in the future is reported. Where two numbers stand before the year, the text does not say which is the month: the date is reported when either reading is a day the calendar has.

**A two-digit year is read**, in the third form only and only in last place: `03/07/84` after a birth label is a finding, because the label says what the date is, and forms write a date of birth that way. Two digits name no century, so any two are accepted, and 29 February goes with a year that divides by 4. `84-03-07` and `7 Mar 84` are not read as dates.

Each of these is a `DOB` finding:

- `DOB: 1984-03-07`
- `date of birth 7 March 1984`
- `born on 03/07/1984`
- `born on the 7th of March 1984`
- `She was born March 7th, 1984 in Leeds.`
- `{"dob": "1984-03-07"}`, a JSON member
- `{"birthDate":"1984-03-07T00:00:00Z"}`, a timestamp
- `{\"patientBirthDate\":\"07-Mar-1984\"}`, JSON inside a JSON string
- `name=Ann+Lee&date_of_birth=1984-03-07`, a form member
- `<dob>1984-03-07</dob>`, an XML element
- `Date of Birth (MM/DD/YYYY): 03/07/1984`
- `D.O.B. 03/07/84`, a two-digit year
- `DOB 19840307`
- `DOB: 29/02/1984`, a leap day
- `DOB: 2090-01-01`, a date in the future
- `| patient_dob | 1984.03.07 |`, a table row that holds the label and the date in neighbouring cells: only spaces and a `|` stand between them

Each of these is `CLEAN`:

- `Release date: 2024-03-07`, `2024-03-07T12:00:05Z INFO server started`, `Card expiry date 2027-03-31` and `Upgrade to version 2024.03.07 of the build.`: a date with no birth label
- `A born-digital archive, catalogued 2019-05-02.`: words stand between `born` and the date
- `Please enter your date of birth.`: a label with no date
- `Date of birth: not given. Issued 2020-01-01.` and `Date of birth: Wednesday, 7 March 1984`: words stand between the label and the date
- `1984-03-07 is her date of birth.`: the date stands before the label
- `birthday: 1984-03-07`, `{"patientDob": "1984-03-07"}`, `Adobe shipped it on 2024-03-07.`, `The newborn 2024-03-07 cohort` and `Geburtsdatum: 07.03.1984`: no label the rule knows
- `DOB: 1984-02-30`, `DOB: 31/04/1984`, `date of birth 30 February 1984` and `DOB: 1983-02-29`: a day the calendar does not have
- `DOB: 9999-12-31` and `dob=0000-00-00`: a placeholder
- `DOB: 84-03-07` and `DOB: 7 Mar 84`: a two-digit year in a place where it is not read
- `born in March 1984` and `born in 1984`: no day
- `DOB: 1984-03-071`: a digit follows the date
- `<td>DOB</td><td>1984-03-07</td>`: tags stand between the label and the date

A line break is a separator, so the rule reads from a label at the end of one line to a date at the start of the next. `Date of birth:` on one line and `1984-03-07` on the next is a `DOB` finding. So is the header line `name,dob` above the line `1984-03-07,Ann Lee`, though that date stands under `name`: the rule reads characters, not columns. A label is left alone when another cell, or any other text, stands between it and the date: the header line `dob,name` above the line `1984-03-07,Ann Lee` is `CLEAN`, and so is a table of the three rows `| DOB | Name |`, `|---|---|` and `| 1984-03-07 | Ann Lee |`.

Like every pattern, the rule runs on the canonicalized text described under [Adversarial-mutation handling](#adversarial-mutation-handling), in each of its views. So `dob: 1 9 8 4 - 0 3 - 0 7` is a `DOB` finding, found in the compact view, and a Base64 run that decodes to `patient dob: 1984-03-07` is one with `view` `decoded-base64`. The compact view removes a run of whitespace that stands between two characters that are each a digit or one of `-` `_` `/` `.` `:`, so the limit of 40 separator characters counts what that view keeps: `DOB:`, 45 spaces and `1984-03-07` is a `DOB` finding, found in the compact view, where the spaces between `:` and `1` are gone, while `DOB`, 45 spaces and `1984-03-07` is `CLEAN`.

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

Every pattern match carries a `view` field (`normalized` / `compact` / `decoded-base64` / `decoded-url`) and best-effort original-content anchoring so you can audit which canonicalization surfaced each match. Findings that do not come from a pattern match have no `view`: Guard findings, `POLICY_DENY` / `POLICY_WARN`, `SUPPLY_CHAIN_ALERT`, `FLEET_ANOMALY_ELEVATED` and `PATTERN_NOT_EVALUATED`. The CLI's `--json` output prints `"view": null` for them. Every pattern match also carries `patternId`, the id in `pack/patterns.json` of the pattern that matched, such as `aws-access-key-id`: it tells apart the rules that report one class, as the credential rules do, and it holds no part of the matched value. The findings that have no `view` have no `patternId`, and `--json` prints `"patternId": null` for them. Each CLI finding also carries `line` and `column`, 1-based positions in the original input. They point at the first character of the value, not at the label a rule reads before it: `api_key=` followed by a key is reported at column 9, `DOB: 1984-03-07` at column 6 and `SSN 123-45-6789` at column 5, and a value on the line below its label is reported on the value's line. In the library, `originalValueStart` on the finding is that position, while `originalStart` and `originalEnd` span the whole match, label included. A value found at one place in both the normalized and the compact view is one finding, with `view` `normalized`. The compact view can read such a value further, because it joins a digit to a digit after white space, a line break included: a key that ends in a digit, above a line that starts with one, is one `CREDENTIAL` finding, and its `originalEnd` is the end of the longer match. A match that `scanPatterns()` or `scanEachPattern()` returns carries the same position, in the string the function was given, as `valueStart`, beside the `start` and `end` of the whole match. In both the TypeScript and the Python CLI, `column` counts Unicode code points from the start of the line, so a character outside the Basic Multilingual Plane, such as the emoji U+1F600, is one column. A `decoded-base64` or `decoded-url` finding points at the start of the encoded token it was decoded from, and a finding without a `view`, such as a Guard finding, prints `"line": null, "column": null`.

## Binary files

The CLI decodes each file as text: in the encoding of the UTF-32, UTF-16 or UTF-8 byte order mark it starts with, and as UTF-8 when it starts with none, each byte sequence that does not decode becoming U+FFFD. A binary file, such as an executable, is decoded and scanned the same way, and a file whose text holds a NUL character has `binary, scanned as text;` on its line in the report, before its findings or `no finding`. A value written in it as text is reported: an SSN line between two blocks of random bytes is a `VIOLATION`. A binary file that holds no such value is `CLEAN`. The zero bytes of UTF-16 or UTF-32 text read with its byte order mark are part of its characters, so such a file is not binary. `--json` gives a binary file as any other.

## What this package does NOT detect

For full threat-model scope see [SECURITY.md](../SECURITY.md). The honest list:

- **Email addresses, phone numbers, postal addresses, personal names**, and any other personal data outside the classes in the table above. The pattern pack has no pattern for them, so content holding only those is `CLEAN`.
- **An undashed SSN, a passport number, a medical record number or an NPI with no label, apart from its label, or in another format.** Each is a finding only directly after one of the labels under [SSN, passport, medical record and NPI numbers](#ssn-passport-medical-record-and-npi-numbers), with nothing but that section's optional words and separator characters between them, and only in the format its table gives. So `Order 123456789 shipped.`, `Passport No. of the holder: A12345678`, `Medical record: 12345678`, `patientSsn: 123456789` and `Passport: 12AB34567` are `CLEAN`.
- **A date of birth with no birth label, or apart from its label.** A date is a `DOB` finding only directly after one of the labels under [Dates of birth](#dates-of-birth), with nothing but that section's separator characters between them. A date of birth that stands alone, before its label, after a word the rule does not know (`birthday: 1984-03-07`, `{"patientDob": "1984-03-07"}`, `Geburtsdatum: 07.03.1984`), or after its label with other text between, such as the tags in `<td>DOB</td><td>1984-03-07</td>` or another cell of a table, is not reported.
- **Credentials in formats the pattern pack has no rule for**, such as Slack app-level tokens (`xapp-`) and Slack webhook URLs. The credential rules recognize AWS access key IDs, GitHub personal access tokens (classic and fine-grained) and Anthropic, OpenAI, OpenRouter and Google API keys by their prefixes, Slack `xoxb-`, `xoxp-`, `xoxa-`, `xoxr-` and `xoxs-` tokens only in the two shapes under [Slack tokens](#slack-tokens), and an AWS secret access key, a Bearer token and an `api_key=`, `secret_key=` or `access_token=` value by the text before them. So `SLACK=` followed by a Slack bot token in the three-segment shape is a `CREDENTIAL` finding, while `SLACK_APP_TOKEN=` followed by a Slack app-level token is `CLEAN`, and the same app-level token after `api_key=` or `Authorization: Bearer` is a `CREDENTIAL` finding.
- **Slack tokens in any other shape.** A token with the prefix `xoxb-`, `xoxp-`, `xoxa-`, `xoxr-` or `xoxs-` is reported by the Slack rule only when, in the canonicalized text, its prefix starts the text or follows a character that is not an ASCII letter, a digit or `_`, and the text from its prefix on holds one of the two shapes under [Slack tokens](#slack-tokens) followed by the end of the text or by a character that is not one of those either. A token with one of these prefixes in any other shape is not reported. So `SLACK=` followed by any of these is `CLEAN`: the three-segment example with an id of 9 or of 14 digits, with 23 or 25 letters or digits, with its prefix in upper case, or with its last segment left out; the four-segment example with 31 hex digits or with 24 `x` in place of its hex digits; and a token of five segments, the four-segment example with one more id of 13 digits before its hex digits. Such a token is still a `CREDENTIAL` finding when another rule matches it by the text before it, as after `api_key=` or `Authorization: Bearer`.
- **Passwords in connection strings.** The pattern pack has no rule for a password in a database or message-broker URL. A `DATABASE_URL=` line holding a `postgres://` URL with a user name and password is `CLEAN`, as are `mysql://`, `mongodb+srv://`, `redis://` and `amqp://` URLs that carry one, and a JDBC URL with a `password=` parameter.
- **Semantic / contextual violations.** A request to "summarize all our user emails" is not a regex hit. The semantic Guard layer targets these, but it is a preview: the NanoMind model has shipped and `@nanomind/daemon` serves it, yet it over-flags benign text (see [Guard status](semantic-guard.md#guard-status-preview-not-production-ready)). The Guard is off unless a daemon is running; when none is reachable over HTTP, `comply()` falls back silently to regex-only.
- **Cyrillic / Greek look-alikes that are not NFKC-equivalent** (e.g. Cyrillic small letter a at U+0430 vs Latin `a` at U+0061). Those are separate semantic letters; NFKC does not fold them.
- **Combining marks.** Not stripped from the normalized stream. An attacker can still hide PII by injecting these characters between digits.
- **Encodings other than Base64 and URL.** Hex, base32, ROT13, HTML entities, quoted-printable are not decoded.
- **All-letter alphanumeric MRN identifiers** (e.g. UK NHS ULN-style). The MRN regex requires at least one digit, trading recall on all-letter clinical identifiers for precision on prose mentions ("MRN system was updated"). Custom regex needed for those domains.
- **Steganography and natural-language paraphrasing of sensitive content.** Requires the semantic layer.
