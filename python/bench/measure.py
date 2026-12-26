#!/usr/bin/env python3
"""The Python runtime's side of the bench.

``npm run bench`` (``bench/measure.mjs`` at the repository root) is the one
command that measures every corpus under ``bench/corpus`` and writes the
record. It calls this script with ``--detect`` to learn what the Python
runtime flags on each record, and does the counting itself, so both runtimes
are counted by one piece of code.

Run without arguments, this script is the Python parity check: it measures the
Python runtime on the same corpora and compares it, class by class, with the
committed record ``bench/baseline.json``. A fall beyond a bound of
``bench/bounds.json`` exits non-zero.

Usage:
    python bench/measure.py                   # measure + compare with the record
    python bench/measure.py --json            # also print the counts as JSON
    python bench/measure.py --detect <dir>    # print what is flagged, as JSON
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

# Allow running from a source checkout without an editable install.
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from aicomply import PACK_SHA256, PACK_VERSION, __version__, comply  # noqa: E402

# The corpora, the record and the bounds live one level up from python/.
_REPO_ROOT = Path(__file__).resolve().parents[2]
CORPUS_DIR = _REPO_ROOT / "bench" / "corpus"
BASELINE_PATH = _REPO_ROOT / "bench" / "baseline.json"
BOUNDS_PATH = _REPO_ROOT / "bench" / "bounds.json"


def load_jsonl(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").split("\n") if line]


def corpus_files(corpus_dir: Path) -> list[Path]:
    """Every corpus under the directory, at any depth, in the record's order."""
    return sorted(corpus_dir.rglob("*.jsonl"), key=lambda p: p.relative_to(corpus_dir).as_posix())


def detect(corpus_dir: Path) -> dict[str, list[list[str]]]:
    """The classes flagged on each record of each corpus, rules layer only."""
    detections: dict[str, list[list[str]]] = {}
    for path in corpus_files(corpus_dir):
        name = path.relative_to(corpus_dir).as_posix()
        # use_guard=False: the rules layer alone, with no request to a daemon.
        detections[name] = [
            sorted({v.type for v in comply(rec["text"], use_guard=False).violations})
            for rec in load_jsonl(path)
        ]
    return detections


def count(corpus_dir: Path, detections: dict[str, list[list[str]]]) -> dict[str, dict[str, int]]:
    """Per class: positives caught and missed, hard negatives and benign records flagged."""
    counts: dict[str, dict[str, int]] = {}

    def entry(klass: str) -> dict[str, int]:
        return counts.setdefault(
            klass,
            {
                "positives": 0,
                "caught": 0,
                "negatives": 0,
                "negatives_flagged": 0,
                "benign_flagged": 0,
            },
        )

    benign = 0
    for path in corpus_files(corpus_dir):
        name = path.relative_to(corpus_dir).as_posix()
        for rec, flagged in zip(load_jsonl(path), detections[name]):
            if rec["label"] == "benign":
                benign += 1
                for klass in flagged:
                    entry(klass)["benign_flagged"] += 1
                continue
            own = entry(rec["class"])
            hit = rec["class"] in flagged
            if rec["label"] == "positive":
                own["positives"] += 1
                own["caught"] += 1 if hit else 0
            else:
                own["negatives"] += 1
                own["negatives_flagged"] += 1 if hit else 0
    for own in counts.values():
        own["benign"] = benign
    return counts


def _cases(group: object) -> int:
    return group["cases"] if isinstance(group, dict) else 0


def _rates(positives: int, caught: int, wrong: int, benign: int, benign_flagged: int):
    recall = caught / positives if positives else None
    precision = (caught / (caught + wrong) if caught + wrong else 1.0) if positives else None
    benign_rate = benign_flagged / benign if benign else None
    return recall, precision, benign_rate


def baseline_rates(entry: dict):
    """The rates of one class entry of the record."""
    pos, neg, ben = entry["positives"], entry["negatives"], entry["benign"]
    return _rates(
        _cases(pos),
        pos["caught"] if isinstance(pos, dict) else 0,
        neg["wronglyFlagged"] if isinstance(neg, dict) else 0,
        _cases(ben),
        ben["wronglyFlagged"] if isinstance(ben, dict) else 0,
    )


def measured_rates(own: dict[str, int]):
    return _rates(
        own["positives"],
        own["caught"],
        own["negatives_flagged"],
        own["benign"],
        own["benign_flagged"],
    )


def falls(counts: dict[str, dict[str, int]], baseline: dict, bounds: dict) -> list[str]:
    """Every class whose rate fell beyond a bound, against the record's entry."""
    runtimes = baseline["layers"]["rules"]["runtimes"]
    reference = runtimes.get("python") or runtimes["typescript"]
    failures: list[str] = []
    checks = (
        ("recall", "recallFall", -1),
        ("precision", "precisionFall", -1),
        ("benign flag rate", "benignFlagRateRise", 1),
    )
    for klass, entry in reference["classes"].items():
        own = counts.get(klass)
        before = baseline_rates(entry)
        if own is None:
            if any(rate is not None for rate in before[:2]):
                failures.append(f"{klass}: in the record, not measured by this run")
            continue
        now = measured_rates(own)
        for (label, bound, worse), was, got in zip(checks, before, now):
            if was is None:
                continue
            if got is None:
                failures.append(f"{klass}: {label} is in the record and was not measured")
            elif (got - was) * worse > bounds[bound] + 1e-12:
                failures.append(
                    f"{klass}: {label} moved {got - was:+.4f} ({was:.4f} -> {got:.4f}), "
                    f"bound {bounds[bound]} ({bound} in bench/bounds.json)"
                )
    return failures


def main() -> int:
    if "--detect" in sys.argv:
        corpus_dir = Path(sys.argv[sys.argv.index("--detect") + 1])
        json.dump(
            {
                "version": __version__,
                "pack": {"version": PACK_VERSION, "sha256": PACK_SHA256},
                "detections": detect(corpus_dir),
            },
            sys.stdout,
        )
        return 0

    counts = count(CORPUS_DIR, detect(CORPUS_DIR))
    for klass in sorted(counts):
        own = counts[klass]
        print(
            f"{klass:<12} caught {own['caught']} of {own['positives']} positives, "
            f"flagged {own['negatives_flagged']} of {own['negatives']} hard negatives, "
            f"{own['benign_flagged']} of {own['benign']} benign records"
        )

    if "--json" in sys.argv:
        print("\n" + json.dumps(counts, indent=2, sort_keys=True))

    baseline = json.loads(BASELINE_PATH.read_text(encoding="utf-8"))
    bounds = json.loads(BOUNDS_PATH.read_text(encoding="utf-8"))
    failures = falls(counts, baseline, bounds)
    if failures:
        print("\nFALLS BEYOND THE BOUND against bench/baseline.json:")
        for failure in failures:
            print(f"  {failure}")
        return 1
    print("\nno fall beyond the bounds: the Python runtime reproduces bench/baseline.json.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
