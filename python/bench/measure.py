#!/usr/bin/env python3
"""The Python runtime's part of the bench.

Runs ``comply()`` over every corpus under ``bench/corpus`` (every ``*.jsonl``,
in any folder below it), with the rules layer alone, and counts per corpus and
per class what was caught, missed and wrongly flagged. The counting is the
same as in ``bench/measure.mjs``, which starts this file with ``--record`` and
writes both runtimes into one record.

Usage:
    python bench/measure.py            # measure, print the difference from
                                       # bench/baseline.json per class, exit 1
                                       # on a fall beyond bench/bounds.json
    python bench/measure.py --record   # print this runtime's counts as JSON
    python bench/measure.py --record --semantic URL
                                       # as above, and the counts of the rules
                                       # with the semantic layer, asked of the
                                       # NanoMind daemon at URL
    python bench/measure.py --json     # as the first, and print the counts

The one command that measures every runtime and writes the record is
``npm run accuracy:measure`` at the repository root.
"""

from __future__ import annotations

import json
import sys
from collections.abc import Callable
from pathlib import Path

# Allow running from a source checkout without an editable install.
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from aicomply import (  # noqa: E402
    PACK_SHA256,
    PACK_VERSION,
    NanoMindAdapterOptions,
    __version__,
    comply,
)

_REPO_ROOT = Path(__file__).resolve().parents[2]
CORPUS_DIR = _REPO_ROOT / "bench" / "corpus"
BASELINE_PATH = _REPO_ROOT / "bench" / "baseline.json"
BOUNDS_PATH = _REPO_ROOT / "bench" / "bounds.json"

NO_BENIGN = "no benign cases"
_KEYS = ("tp", "fn", "fp", "tn", "benign_cases", "benign_fp", "other_fp")


def corpus_files() -> list[Path]:
    return sorted(CORPUS_DIR.rglob("*.jsonl"), key=lambda p: p.relative_to(CORPUS_DIR).as_posix())


def load_jsonl(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").split("\n") if line]


def _empty() -> dict[str, int]:
    return {key: 0 for key in _KEYS}


class NoAnswer(Exception):
    """The daemon gave no usable answer to a text: no count of the layer is kept."""


def _rules(text: str) -> set[str]:
    # use_guard=False makes no request to a daemon: the rules layer alone.
    return {v.type for v in comply(text, use_guard=False).violations}


def count_corpus(
    records: list[dict], detect: Callable[[str], set[str]] = _rules
) -> dict[str, dict[str, int]]:
    """Counts for one corpus, as bench/measure.mjs countCorpus counts them."""
    cells: dict[str, dict[str, int]] = {}
    for rec in records:
        detected = detect(rec["text"])
        klass = rec["class"]
        hit = klass in detected
        own = cells.setdefault(klass, _empty())
        label = rec["label"]
        if label == "positive":
            own["tp" if hit else "fn"] += 1
        elif label == "negative":
            own["fp" if hit else "tn"] += 1
        elif label == "benign":
            own["benign_cases"] += 1
            if hit:
                own["benign_fp"] += 1
        else:
            raise ValueError(
                f"corpus record has label {label!r}: expected positive, negative or benign"
            )
        for other in detected:
            if other != klass:
                cells.setdefault(other, _empty())["other_fp"] += 1
    return cells


def measure() -> dict:
    by_corpus = {
        path.relative_to(CORPUS_DIR).as_posix(): count_corpus(load_jsonl(path))
        for path in corpus_files()
    }
    return {
        "version": __version__,
        "pack": {"version": PACK_VERSION, "sha256": PACK_SHA256},
        "by_corpus": by_corpus,
    }


def _semantic_corpus(
    name: str, records: list[dict], address: str
) -> tuple[dict[str, dict[str, int]], dict[str, int]]:
    """One corpus through the rules with the semantic layer, and what the daemon said."""
    options = NanoMindAdapterOptions(base_url=address)
    guard = {"answered": 0, "flagged": 0}

    def detect(text: str) -> set[str]:
        result = comply(text, guard_options=options)
        if text.strip():  # comply() sends no blank text to the daemon
            answer = result.classifier_results.get("guard")
            if answer is None:
                raise NoAnswer(
                    f"the daemon at {address} gave the Python runtime no usable answer "
                    f"to a text of {name}"
                )
            guard["answered"] += 1
            if answer.verdict == "VIOLATION":
                guard["flagged"] += 1
        return {v.type for v in result.violations}

    return count_corpus(records, detect), guard


def measure_semantic(address: str) -> dict:
    """The rules with the semantic layer, or the error that stopped the run."""
    by_corpus: dict[str, dict[str, dict[str, int]]] = {}
    guard: dict[str, dict[str, int]] = {}
    try:
        for path in corpus_files():
            name = path.relative_to(CORPUS_DIR).as_posix()
            by_corpus[name], guard[name] = _semantic_corpus(name, load_jsonl(path), address)
    except NoAnswer as error:
        return {"error": str(error)}
    return {"by_corpus": by_corpus, "guard": guard}


def by_class(by_corpus: dict[str, dict[str, dict[str, int]]]) -> dict[str, dict[str, int]]:
    totals: dict[str, dict[str, int]] = {}
    for cells in by_corpus.values():
        for klass, cell in cells.items():
            total = totals.setdefault(klass, _empty())
            for key in _KEYS:
                total[key] += cell[key]
    return dict(sorted(totals.items()))


def _rate(n: int, of: int) -> float | None:
    return None if of == 0 else n / of


def _baseline_cell(cell: dict) -> dict[str, int]:
    """A class of the committed record, in the shape by_class() gives."""
    benign = cell["benign"]
    cases, fp = (0, 0) if benign == NO_BENIGN else (benign["cases"], benign["fp"])
    counts = {key: cell[key] for key in ("tp", "fn", "fp", "tn")}
    return {**counts, "benign_cases": cases, "benign_fp": fp}


def compare(
    current: dict[str, dict[str, int]], baseline: dict, max_fall: float
) -> tuple[list[str], list[str]]:
    """The difference per class from the committed record, and the falls beyond the bound."""
    runtimes = baseline["layers"]["rules"]["runtimes"]
    was = runtimes["python"] if runtimes.get("python", {}).get("ran") else runtimes["typescript"]
    measures = (
        ("caught", lambda x: (x["tp"], x["tp"] + x["fn"]), 1),
        ("right among flagged", lambda x: (x["tp"], x["tp"] + x["fp"]), 1),
        ("hard negatives flagged", lambda x: (x["fp"], x["fp"] + x["tn"]), -1),
        ("benign flagged", lambda x: (x["benign_fp"], x["benign_cases"]), -1),
    )
    lines: list[str] = []
    falls: list[str] = []
    for klass in sorted(set(was["by_class"]) | set(current)):
        if klass not in was["by_class"]:
            lines.append(f"  {klass:<11} new class, no baseline entry")
            continue
        b = _baseline_cell(was["by_class"][klass])
        c = current.get(klass, _empty())
        parts = []
        for label, of, good in measures:
            bn, bd = of(b)
            cn, cd = of(c)
            br, cr = _rate(bn, bd), _rate(cn, cd)
            none = NO_BENIGN if label == "benign flagged" else "no cases"
            diff = "n/a" if br is None or cr is None else f"{(cr - br) * 100:+.2f}pp"
            before = none if bd == 0 else f"{bn}/{bd}"
            after = none if cd == 0 else f"{cn}/{cd}"
            parts.append(f"{label} {before} -> {after} ({diff})")
            if br is not None and cr is None:
                falls.append(
                    f"{klass}: {label} was measured in the baseline and has no cases in this run"
                )
            elif br is not None and cr is not None and (cr - br) * good < -max_fall:
                falls.append(
                    f"{klass}: {label} {bn}/{bd} -> {cn}/{cd}, {diff}, "
                    f"beyond the bound of {max_fall * 100:.2f}pp"
                )
        lines.append(f"  {klass:<11} " + "; ".join(parts))
    return lines, falls


def main() -> int:
    record = measure()
    if "--record" in sys.argv:
        if "--semantic" in sys.argv:
            record["semantic"] = measure_semantic(sys.argv[sys.argv.index("--semantic") + 1])
        print(json.dumps(record))
        return 0

    current = by_class(record["by_corpus"])
    print(f"aicomply {record['version']} (Python), pack {record['pack']['version']}, rules layer")
    for klass, c in current.items():
        benign = NO_BENIGN
        if c["benign_cases"] > 0:
            benign = f"benign flagged {c['benign_fp']}/{c['benign_cases']}"
        print(
            f"  {klass:<11} caught {c['tp']}/{c['tp'] + c['fn']}, missed {c['fn']}, "
            f"hard negatives flagged {c['fp']}/{c['fp'] + c['tn']}, {benign}, "
            f"flagged on other classes' records {c['other_fp']}"
        )

    bounds = json.loads(BOUNDS_PATH.read_text(encoding="utf-8"))
    baseline = json.loads(BASELINE_PATH.read_text(encoding="utf-8"))
    lines, falls = compare(current, baseline, bounds["max_fall"])
    print("\nDifference from bench/baseline.json: baseline -> this run (difference)")
    for line in lines:
        print(line)

    if "--json" in sys.argv:
        print("\n" + json.dumps(current, indent=2))

    if falls:
        print(f"\nFALLS beyond the bound in bench/bounds.json (max_fall {bounds['max_fall']}):")
        for fall in falls:
            print(f"  {fall}")
        return 1
    print("\nno fall beyond the bound in bench/bounds.json.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
