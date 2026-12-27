# Measured accuracy

What the bench caught, missed and wrongly flagged, per class, on the synthetic corpus at [`bench/corpus/`](https://github.com/opena2a-org/aicomply/tree/main/bench/corpus). Every number on this page is written from the record of a run, [`bench/baseline.json`](https://github.com/opena2a-org/aicomply/blob/main/bench/baseline.json), by `node bench/docs.mjs --write`, and a test fails when one differs from the record.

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
- rules+semantic: not run: the semantic layer needs the NanoMind daemon and its model on this machine, and the bench neither starts a daemon nor downloads a model. No count here describes the semantic layer.
- A class with fewer than 30 cases of a kind is too thin to measure: DOB: no positive cases, no hard-negative cases, no benign cases.
- other_fp counts a class flagged on a record labelled for another class. A record is labelled for one class only, so these are counted apart and are not part of fp.
- A count is of records, not of findings: a record with two findings of one class counts once.
<!-- bench:table:end -->

## The command

In a clone of this repository:

```bash
npm run accuracy:measure
```

It builds the package, runs every `*.jsonl` file under `bench/corpus` through the rules layer in the TypeScript and the Python runtime, writes the record of the run to `bench/run/record.json`, prints the difference from `bench/baseline.json` per class, and exits non-zero when a class falls beyond the bound in `bench/bounds.json`. The Python runtime is run with `$AICOMPLY_BENCH_PYTHON`, else `.venv/bin/python`, else `python3`; where none starts, the record says that the runtime was not run.

The record holds the tool version, the pack version and its SHA-256, the commit, the SHA-256 of each corpus file, and per corpus and per class the counts of true and false positives and negatives (`tp`, `fn`, `fp`, `tn`), of benign texts and those flagged (`benign`), and of flags on a record labelled for another class (`other_fp`). A second run on the same commit writes the same record but for its `time`.

## The corpus

A corpus file is one JSON object per line: `class`, `label`, `text`, `variant`. The label is `positive` (the text holds a value of the class), `negative` (a hard negative: a near miss of the class) or `benign` (ordinary text in the subject area of the class that holds nothing to detect). Benign text has its own files, under `bench/corpus/benign/`, and its own count; a class with no benign text is reported as "no benign cases", never as zero.

A corpus file or a class added later is measured with no change to the command. `npm run accuracy:generate` writes the corpus again, byte for byte, from `bench/generate.mjs`; every value in it is made up.

## After a change that is meant to move the numbers

```bash
npm run accuracy:update-baseline
```

It measures, writes the record to `bench/baseline.json` and writes the numbers on this page, in the README, in STATUS.md and in SECURITY.md from it. Commit the record with the change that moved it.
