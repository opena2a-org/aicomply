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

The corpus is 16 files under `bench/corpus`: 1600 positive cases, 1600 hard negatives and 800 benign texts. The record names each file with its SHA-256, the pack (1.3.0) and the commit of the run.

The command fails when a class falls by more than 2 percentage points against the record; a class with fewer than 30 cases of a kind is listed as too thin to measure. Both bounds are in `bench/bounds.json`.

What these counts cannot say:

- Every corpus is synthetic text written by bench/generate.mjs. None is recorded text from a real use, so these counts say nothing about the rate on real input.
- rules+semantic: not run: no NanoMind daemon answered at http://127.0.0.1:47200 (ECONNREFUSED); the bench starts no daemon and downloads no model. No count here describes the semantic layer.
- A class with fewer than 30 cases of a kind is too thin to measure: DOB: no positive cases, no hard-negative cases, no benign cases.
- other_fp counts a class flagged on a record labelled for another class. A record is labelled for one class only, so these are counted apart and are not part of fp.
- A count is of records, not of findings: a record with two findings of one class counts once.
<!-- bench:table:end -->

## The command

In a clone of this repository:

```bash
npm run accuracy:measure
```

It builds the package, runs every `*.jsonl` file under `bench/corpus` through the rules layer in the TypeScript and the Python runtime, writes the record of the run to `bench/run/record.json`, prints the difference from `bench/baseline.json` per class, and exits non-zero when a class falls beyond the bound in `bench/bounds.json`.

The Python runtime is run with `$AICOMPLY_BENCH_PYTHON`, else `.venv/bin/python`, else `python3`. Where no interpreter is found, the record says that the runtime was not run. Where one starts and gives no record, the record holds its error and the command exits non-zero.

The semantic layer is tried on every run. The command asks `GET /health` of the NanoMind daemon at `$AICOMPLY_BENCH_NANOMIND_URL`, else at `http://127.0.0.1:47200`. Where a daemon answers, every corpus is run again through the rules with the semantic layer, in each runtime, and the record holds those counts beside the number of texts the semantic layer answered for and flagged. Where none answers, the record holds the address and what the request met. Where one answers `/health` and then gives no usable answer to a text, the command exits non-zero. The command starts no daemon, downloads no model, and asks no address outside the machine it runs on.

A runtime or a layer that `bench/baseline.json` measured and a run did not is a failure of that run too: the command names it and exits non-zero. `npm run accuracy:update-baseline` writes no baseline from a run in which a runtime or a layer started and did not finish.

The record holds the tool version, the pack version and its SHA-256, the commit, the SHA-256 of each corpus file, and per corpus and per class the counts of true and false positives and negatives (`tp`, `fn`, `fp`, `tn`), of benign texts and those flagged (`benign`), and of flags on a record labelled for another class (`other_fp`). A second run on the same commit writes the same record but for its `time`.

The tool version in the record is the one `package.json` had at the commit of the run. Between two releases that is the number of the last release, and a release changes the number and nothing that is measured. So the text above names the pack and no tool version. The pack it names is the pack this version ships: `node bench/docs.mjs --check` fails when the record was measured with another pack than `pack/patterns.json`, and `npm test` runs the command on the code as it is and fails when the counts are not those of the record.

## The corpus

A corpus file is one JSON object per line: `class`, `label`, `text`, `variant`. The label is `positive` (the text holds a value of the class), `negative` (a hard negative: a near miss of the class) or `benign` (ordinary text in the subject area of the class that holds nothing to detect). Benign text has its own files, under `bench/corpus/benign/`, and its own count; a class with no benign text is reported as "no benign cases", never as zero.

A corpus file or a class added later is measured with no change to the command. `npm run accuracy:generate` writes the corpus again, byte for byte, from `bench/generate.mjs`; every value in it is made up.

## After a change that is meant to move the numbers

```bash
npm run accuracy:update-baseline
```

It measures, writes the record to `bench/baseline.json` and writes the numbers on this page, in the README, in STATUS.md and in SECURITY.md from it. Commit the record with the change that moved it.
