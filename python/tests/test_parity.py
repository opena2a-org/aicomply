"""Cross-language parity gate: the Python port MUST reproduce the TS golden.

This is the binding contract from the adoption/port plan: ``bench/corpus`` +
``bench/baseline.json`` are the shared golden produced by the TS implementation.
The Python ``comply()`` must hit each per-class precision/recall within 2pp.
"""

from __future__ import annotations

import json
from pathlib import Path

from aicomply import comply

_REPO_ROOT = Path(__file__).resolve().parents[2]
CORPUS_DIR = _REPO_ROOT / "bench" / "corpus"
BASELINE_PATH = _REPO_ROOT / "bench" / "baseline.json"
BOUNDS_PATH = _REPO_ROOT / "bench" / "bounds.json"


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


def _baseline_rates(entry):
    """Precision and recall of one class entry of the record's TypeScript run."""
    tp = entry["positives"]["caught"]
    fn = entry["positives"]["missed"]
    negatives = entry["negatives"]
    fp = negatives["wronglyFlagged"] if isinstance(negatives, dict) else 0
    return tp / (tp + fp), tp / (tp + fn)


def test_python_port_reproduces_ts_baseline():
    record = json.loads(BASELINE_PATH.read_text())
    baseline = record["layers"]["rules"]["runtimes"]["typescript"]["classes"]
    bounds = json.loads(BOUNDS_PATH.read_text())
    failures = []
    # The per-class corpora sit at the top of bench/corpus; the benign corpora
    # below it name no class and are compared by bench/measure.py.
    for f in sorted(CORPUS_DIR.glob("*.jsonl")):
        records = _load_jsonl(f)
        klass = records[0]["class"]
        precision, recall = _measure(records, klass)
        b_precision, b_recall = _baseline_rates(baseline[klass])
        if precision < b_precision - bounds["precisionFall"]:
            failures.append(
                f"{klass}: precision {precision:.3f} < baseline {b_precision:.3f}"
            )
        if recall < b_recall - bounds["recallFall"]:
            failures.append(
                f"{klass}: recall {recall:.3f} < baseline {b_recall:.3f}"
            )
    assert not failures, "parity regressions vs TS baseline:\n" + "\n".join(failures)


def test_python_counts_equal_the_record():
    """The record's Python counts are what this runtime gives on the corpora."""
    import importlib.util

    spec = importlib.util.spec_from_file_location(
        "bench_measure", _REPO_ROOT / "python" / "bench" / "measure.py"
    )
    measure = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(measure)
    record = json.loads(BASELINE_PATH.read_text())
    recorded = record["layers"]["rules"]["runtimes"]["python"]["classes"]
    counts = measure.count(CORPUS_DIR, measure.detect(CORPUS_DIR))
    for klass, own in counts.items():
        entry = recorded[klass]
        assert own["caught"] == entry["positives"]["caught"], klass
        assert own["positives"] == entry["positives"]["cases"], klass
        assert own["negatives_flagged"] == entry["negatives"]["wronglyFlagged"], klass
        assert own["benign_flagged"] == entry["benign"]["wronglyFlagged"], klass
        assert own["benign"] == entry["benign"]["cases"], klass
    assert measure.falls(counts, record, json.loads(BOUNDS_PATH.read_text())) == []


def test_a_fall_beyond_the_bound_is_reported():
    """A class that loses more of its positives than the bound allows fails."""
    import importlib.util

    spec = importlib.util.spec_from_file_location(
        "bench_measure", _REPO_ROOT / "python" / "bench" / "measure.py"
    )
    measure = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(measure)
    record = json.loads(BASELINE_PATH.read_text())
    bounds = json.loads(BOUNDS_PATH.read_text())
    counts = measure.count(CORPUS_DIR, measure.detect(CORPUS_DIR))
    counts["SSN"]["caught"] -= 10
    failures = measure.falls(counts, record, bounds)
    assert len(failures) == 1 and failures[0].startswith("SSN: recall moved -0.0500")
