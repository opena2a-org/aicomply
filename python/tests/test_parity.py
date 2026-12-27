"""Cross-language parity gate: the Python port MUST reproduce the TS golden.

This is the binding contract from the adoption/port plan: ``bench/corpus`` +
``bench/baseline.json`` are the shared golden. ``bench/baseline.json`` is the
record of a bench run; the counts of its TypeScript runtime are the golden, and
the Python ``comply()`` must hit each per-class precision/recall within the
bound in ``bench/bounds.json``. The record also holds the Python runtime's own
counts, which a fresh run must reproduce exactly.
"""

from __future__ import annotations

import json
from pathlib import Path

from aicomply import comply

_REPO_ROOT = Path(__file__).resolve().parents[2]
CORPUS_DIR = _REPO_ROOT / "bench" / "corpus"
BASELINE_PATH = _REPO_ROOT / "bench" / "baseline.json"
TOLERANCE = json.loads((_REPO_ROOT / "bench" / "bounds.json").read_text())["max_fall"]


def _load_jsonl(path: Path):
    return [json.loads(line) for line in path.read_text().splitlines() if line]


def _measure(records, klass):
    tp = fp = fn = 0
    for rec in records:
        detected = {v.type for v in comply(rec["text"], use_guard=False).violations}
        matched = klass in detected
        if rec["label"] == "positive":
            tp += 1 if matched else 0
            fn += 0 if matched else 1
        elif matched:
            fp += 1
    precision = 1.0 if tp + fp == 0 else tp / (tp + fp)
    recall = 1.0 if tp + fn == 0 else tp / (tp + fn)
    return precision, recall


def _ratio(n: int, of: int) -> float:
    return 1.0 if of == 0 else n / of


def test_python_port_reproduces_ts_baseline():
    record = json.loads(BASELINE_PATH.read_text())
    baseline = record["layers"]["rules"]["runtimes"]["typescript"]["by_class"]
    failures = []
    files = sorted(CORPUS_DIR.glob("*.jsonl"))
    assert files
    for f in files:
        records = _load_jsonl(f)
        klass = records[0]["class"]
        precision, recall = _measure(records, klass)
        b = baseline[klass]
        b_precision = _ratio(b["tp"], b["tp"] + b["fp"])
        b_recall = _ratio(b["tp"], b["tp"] + b["fn"])
        if precision < b_precision - TOLERANCE:
            failures.append(
                f"{klass}: precision {precision:.3f} < baseline {b_precision:.3f}"
            )
        if recall < b_recall - TOLERANCE:
            failures.append(
                f"{klass}: recall {recall:.3f} < baseline {b_recall:.3f}"
            )
    assert not failures, "parity regressions vs TS baseline:\n" + "\n".join(failures)


def test_bench_record_holds_what_the_python_runtime_measures():
    """The Python counts in the committed record are the counts of a run."""
    import importlib.util

    path = _REPO_ROOT / "python" / "bench" / "measure.py"
    spec = importlib.util.spec_from_file_location("bench_measure", path)
    assert spec is not None and spec.loader is not None
    measure = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(measure)

    record = json.loads(BASELINE_PATH.read_text())
    recorded = record["layers"]["rules"]["runtimes"]["python"]
    current = measure.measure()
    assert recorded["ran"] is True
    assert current["pack"] == recorded["pack"]
    assert current["by_corpus"] == recorded["by_corpus"]

    lines, falls = measure.compare(measure.by_class(current["by_corpus"]), record, TOLERANCE)
    assert lines and falls == []

    # A class that stops being caught is a fall, named by class.
    fallen = measure.by_class(current["by_corpus"])
    fallen["IBAN"] = {**fallen["IBAN"], "tp": 0, "fn": fallen["IBAN"]["tp"] + fallen["IBAN"]["fn"]}
    _, falls = measure.compare(fallen, record, TOLERANCE)
    assert falls and all(fall.startswith("IBAN: ") for fall in falls)
