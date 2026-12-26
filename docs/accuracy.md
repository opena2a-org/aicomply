# Measured accuracy

One command measures every corpus and writes one record:

```bash
npm run bench
```

It builds the package, runs every `*.jsonl` file under [`bench/corpus/`](https://github.com/opena2a-org/aicomply/tree/main/bench/corpus) through each layer and each runtime that can run on your machine, prints the top-line counts, and writes the record of the run to `bench/run/record.json`. The record names the tool version, the pack version and its SHA-256, the commit, the SHA-256 of each corpus, and per class and per corpus what was caught, missed and wrongly flagged. A corpus file or a class added later is measured with no change to the command.

The committed record is [`bench/baseline.json`](https://github.com/opena2a-org/aicomply/blob/main/bench/baseline.json). Every count on this page is read from it, and a test fails when a count here, in the README, in `STATUS.md` or in `SECURITY.md` differs from it.

## The regex layer, per class

The regex layer alone (`useGuard: false`), in the TypeScript and the Python runtime; the two give the same counts. In total it caught 1600 of 1600 positives, flagged 2 of 1600 hard negatives, and flagged 0 of 600 benign records.

<!-- bench:classes -->
| Class | Positives | Caught | Missed | Hard negatives | Flagged | Benign records | Flagged | Records of another class | Flagged |
|---|---|---|---|---|---|---|---|---|---|
| CREDENTIAL | 200 | 200 | 0 | 200 | 0 | 600 | 0 | 2800 | 0 |
| CUI | 200 | 200 | 0 | 200 | 0 | 600 | 0 | 2800 | 0 |
| DOB | no positive cases |  |  | no hard negatives |  | 600 | 0 | 3200 | 0 |
| IBAN | 200 | 200 | 0 | 200 | 2 | 600 | 0 | 2800 | 0 |
| MRN | 200 | 200 | 0 | 200 | 0 | 600 | 0 | 2800 | 0 |
| NPI | 200 | 200 | 0 | 200 | 0 | 600 | 0 | 2800 | 0 |
| PAN | 200 | 200 | 0 | 200 | 0 | 600 | 0 | 2800 | 0 |
| PASSPORT | 200 | 200 | 0 | 200 | 0 | 600 | 0 | 2800 | 0 |
| SSN | 200 | 200 | 0 | 200 | 0 | 600 | 0 | 2800 | 0 |
<!-- /bench:classes -->

- **Positives** hold a value of the class. Half are in canonical form and half are adversarial variants (fullwidth digits, zero-width characters, spaced digits and, for some classes, Base64 or URL encoding).
- **Hard negatives** are built to sit just outside the class's rules: a failed checksum, a wrong length, a prose mention.
- **Benign records** are ordinary text with no value of any class: requests and small talk, dates and prices and versions, log lines and code. They have their own corpora under `bench/corpus/benign/`, and whatever is flagged on one is counted against the class that was flagged. A class with no benign cases is written as "no benign cases", never as a count of zero.
- **Records of another class** are the positives and hard negatives of the other classes; a flag of this class on one of them is wrong too.

The record holds the same counts for each corpus apart, under `byCorpus`.

## What the record cannot say

- **Classes too thin to measure.** A class with fewer than 30 positive cases is listed in the record as too thin, and no caught or missed figure is stated for it. Today that is `DOB`: it has no corpus of its own, so the record holds only what was wrongly flagged as `DOB` on other records. Its cases are the ones in [`pack/conformance/dob-cases.jsonl`](https://github.com/opena2a-org/aicomply/blob/main/pack/conformance/dob-cases.jsonl), which both runtimes reproduce.
- **Synthetic, not recorded, text.** Every record is written by `bench/generate.mjs` from a fixed seed. None is text recorded from real use, so these counts are not field rates and not an SLA.
- **Layers not run.** The record lists the semantic Guard layer as not run: the bench starts no daemon and downloads no model, so there is no Guard figure on this page or elsewhere in these docs. To measure it, start a `nanomind-daemon` yourself and name it: `AICOMPLY_BENCH_GUARD_URL=http://127.0.0.1:47200 npm run bench`. The run then adds a `rules+semantic` layer for the TypeScript runtime, or says why it could not. The Python runtime has no Guard run in the bench.
- **A runtime that is missing.** Without a Python interpreter the Python runtime is listed as not run and is not compared.

## The gate

`npm run bench` compares its run with `bench/baseline.json` and prints the difference per class. It exits `1` when a class falls beyond a bound, and `2` when it could not measure. The bounds are in one file, [`bench/bounds.json`](https://github.com/opena2a-org/aicomply/blob/main/bench/bounds.json): the share of positives caught, and the precision (the positives among what was flagged on a class's own cases), may fall by at most `0.02`, and the share of benign records, and of records of another class, that are flagged may rise by at most `0.02`. CI runs the gate on each pull request that touches the source, the pack or the bench, and `python bench/measure.py` holds the Python runtime to the same record and bounds.

After an intended change to the rules or the corpora, write a new baseline and commit it: `npm run bench -- --update-baseline`. `npm run accuracy:generate` rewrites the corpora from `bench/generate.mjs`.
