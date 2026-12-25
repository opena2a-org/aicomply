"""The line and column of a finding are where its value starts.

A rule that reads a label before the value, such as ``api_key=`` or ``DOB:``,
reported the label, and a rule that reads none the value. The TypeScript tests
read the same cases (src/__tests__/finding-location.test.ts).
"""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

from aicomply.classifier.regex import classify_with_regex, scan_patterns
from aicomply.cli import run
from aicomply.conformance import load_conformance_cases

_REPO_ROOT = Path(__file__).resolve().parents[2]
_CASES = json.loads(
    (_REPO_ROOT / "src" / "__tests__" / "fixtures" / "finding-locations.json").read_text(
        encoding="utf-8"
    )
)["cases"]


@pytest.mark.parametrize("case", _CASES, ids=[c["name"] for c in _CASES])
def test_a_finding_is_located_at_its_value(case, tmp_path, capsys):
    f = tmp_path / "input.txt"
    f.write_bytes((case["before"] + "".join(case["value"]) + case["after"]).encode("utf-8"))
    assert run(["scan", str(f), "--json"]) == 1
    findings = json.loads(capsys.readouterr().out)[0]["findings"]
    assert [(x["type"], x["view"], x["line"], x["column"]) for x in findings] == [
        (case["type"], case["view"], case["line"], case["column"])
    ]
    assert run(["scan", str(f)]) == 1
    row = rf"\n {{4}}{case['type']} .* line {case['line']} col {case['column']}\n"
    assert re.search(row, capsys.readouterr().out)


def test_value_start_is_where_the_value_stands_for_every_match_in_the_conformance_inputs():
    labelled = set()
    for case in load_conformance_cases(_REPO_ROOT / "pack" / "conformance"):
        for m in scan_patterns(case["input"]):
            assert m.value_start >= m.start, (case["id"], m.pattern_id)
            assert case["input"].startswith(m.value, m.value_start), (case["id"], m.pattern_id)
            if m.value_start > m.start:
                labelled.add(m.pattern_id)
    assert labelled >= {"date-of-birth", "mrn", "npi", "passport"}


def test_the_range_of_the_whole_match_keeps_its_label():
    v = classify_with_regex("DOB: 1984-03-07").violations[0]
    assert (v.original_start, v.original_end, v.original_value_start) == (0, 15, 5)
    assert v.to_dict()["originalValueStart"] == 5
