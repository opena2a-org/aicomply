"""Per-case conformance: the Python port reproduces every stored outcome exactly.

The aggregate parity gate (test_parity.py) passes while individual inputs
diverge between runtimes; an env-var reference returned CREDENTIAL here and no
finding in TypeScript, and the corpus held no such input. This suite compares
every case's verdict and violations field by field.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

import aicomply
from aicomply.classifier.regex.pack import PACK_SHA256, PACK_VERSION
from aicomply.classifier.regex.patterns import PATTERNS
from aicomply.conformance import conformance_outcome, load_conformance_cases, run_conformance

_REPO_ROOT = Path(__file__).resolve().parents[2]
CASES_DIR = _REPO_ROOT / "pack" / "conformance"

_RECORD = run_conformance(CASES_DIR)

_CORPUS_ORIGIN = re.compile(r"^bench/corpus/([^/:]+)\.jsonl:(\d+)$")


def _is_seeded(case: dict) -> bool:
    """Whether ``case`` claims a corpus origin. The seed script writes every
    origin as a string, so a missing, null or other non-string origin marks a
    case that was not seeded from the corpus."""
    origin = case.get("origin")
    return isinstance(origin, str) and origin.startswith("bench/corpus/")


def _seeded(cases: list[dict]) -> list[dict]:
    return [c for c in cases if _is_seeded(c)]


def _seed_drift(root: Path) -> list[str]:
    """Every corpus-seeded case under ``root`` that no longer matches what
    ``scripts/conformance.mjs --seed`` would write for it: a file not named
    ``<class>-cases.jsonl`` after its corpus file, or an input that differs from
    the text of the corpus record its ``origin`` names. Line numbers count
    non-empty lines, as the seed script does."""
    corpus: dict[str, list[str]] = {}
    drift: list[str] = []
    for path in sorted((root / "pack" / "conformance").glob("*.jsonl")):
        for line in path.read_text(encoding="utf-8").split("\n"):
            if line.strip() == "":
                continue
            case = json.loads(line)
            if not _is_seeded(case):
                continue
            origin = case["origin"]
            match = _CORPUS_ORIGIN.match(origin)
            if match is None:
                drift.append(f"{case['id']}: origin {origin} does not name a corpus line")
                continue
            klass, line_number = match.group(1), int(match.group(2))
            if path.name != f"{klass}-cases.jsonl":
                drift.append(f"{case['id']}: in {path.name}, not {klass}-cases.jsonl")
            if klass not in corpus:
                text = (root / "bench" / "corpus" / f"{klass}.jsonl").read_text(encoding="utf-8")
                corpus[klass] = [rec for rec in text.split("\n") if rec != ""]
            records = corpus[klass]
            in_range = 1 <= line_number <= len(records)
            if not in_range or json.loads(records[line_number - 1]).get("text") != case["input"]:
                drift.append(f"{case['id']}: text differs from {origin}")
    return drift


_STORE_NAME = re.compile(r"^\.?(credentials?|secrets?|passwords?)(\.[^.]+)*$", re.IGNORECASE)


def _store_named_case_files(cases_dir: Path) -> list[str]:
    """Every ``*.jsonl`` case file in ``cases_dir`` named like a credential
    store: a leaf of ``credential``, ``secret`` or ``password`` plus
    extensions (any characters but ``.``, so ``secrets.v1-old.jsonl``
    counts), which secret-file name rules refuse on sight whatever the file
    holds. Checked over every case file, not only the corpus-seeded ones
    ``_seed_drift`` reads."""
    return sorted(p.name for p in cases_dir.glob("*.jsonl") if _STORE_NAME.match(p.name))


def test_passes_every_case_against_the_loaded_pack():
    assert [f["id"] for f in _RECORD["failures"]] == []
    assert _RECORD["passed"] == _RECORD["cases"]


def test_records_the_pack_it_ran_against():
    assert _RECORD["runtime"] == "python"
    assert _RECORD["runtimeVersion"] == aicomply.__version__
    assert _RECORD["packVersion"] == PACK_VERSION
    assert _RECORD["packSha256"] == PACK_SHA256


def test_covers_the_full_corpus_plus_the_regression_cases():
    ids = [c["id"] for c in load_conformance_cases(CASES_DIR)]
    assert len(ids) == _RECORD["cases"]
    written = ("regression-", "mrn-containsdigit-", "dob-", "label-")
    corpus = [i for i in ids if not i.startswith(written)]
    assert len(corpus) == 3200
    assert len([i for i in ids if i.startswith("dob-")]) == 51
    assert len([i for i in ids if i.startswith("label-")]) == 42
    for required in (
        "regression-19-process-env",
        "regression-19-bearer-reference",
        "regression-19-control-literal-beside-reference",
        "regression-20-empty-key-next-line",
        "regression-20-env-example-template",
        "regression-20-control-next-line-value",
        "regression-182-google-api-key-short",
    ):
        assert required in ids


def test_marks_every_corpus_seeded_case_as_fake_fixture_text():
    # The seeded text carries token-shaped strings; the marker on the same
    # line is what lets a credential scan over the file pass them.
    seeded = _seeded(load_conformance_cases(CASES_DIR))
    assert len(seeded) == 3200
    assert [c["id"] for c in seeded if "FAKE" not in c.get("fixture", "")] == []


def test_holds_each_corpus_class_in_its_cases_file_with_the_corpus_text():
    # The suffix keeps every class clear of secret-file name rules (a bare
    # `credential.jsonl` or `secrets.jsonl` is refused on sight). The input
    # check fails a corpus regeneration that was not followed by a re-seed,
    # which would otherwise keep passing on the old text.
    assert _seed_drift(_REPO_ROOT) == []
    case_files = {p.name for p in CASES_DIR.glob("*.jsonl")}
    corpus_classes = sorted(p.stem for p in (_REPO_ROOT / "bench" / "corpus").glob("*.jsonl"))
    assert [k for k in corpus_classes if f"{k}-cases.jsonl" not in case_files] == []


def test_names_no_case_file_like_a_credential_store():
    assert (CASES_DIR / "credential-cases.jsonl").is_file()
    assert _store_named_case_files(CASES_DIR) == []


def test_reports_a_store_named_case_file_whose_cases_are_not_corpus_seeded(tmp_path):
    # _seed_drift skips cases without a bench/corpus origin, so a regression
    # case moved into `secrets.jsonl` passes it; the name check still fails.
    cases_dir = tmp_path / "pack" / "conformance"
    cases_dir.mkdir(parents=True)
    clean = {"types": [], "verdict": "CLEAN", "violations": []}
    names = ("secrets.jsonl", ".Passwords.jsonl", "credential-cases.jsonl", "regressions.jsonl")
    for i, name in enumerate(names):
        case = {
            "id": f"regression-{i}",
            "input": "x",
            "expect": clean,
            "origin": "pull request #19",
        }
        (cases_dir / name).write_text(json.dumps(case) + "\n", encoding="utf-8")
    assert _seed_drift(tmp_path) == []
    assert _store_named_case_files(cases_dir) == [".Passwords.jsonl", "secrets.jsonl"]


def test_reports_a_store_named_case_file_whose_extension_holds_a_dash_or_underscore(tmp_path):
    names = (
        "secrets.v1-old.jsonl",
        "Credentials.old_copy.jsonl",
        "credential-cases.jsonl",
        "secretsanta.jsonl",
    )
    for name in names:
        (tmp_path / name).write_text("", encoding="utf-8")
    assert _store_named_case_files(tmp_path) == [
        "Credentials.old_copy.jsonl",
        "secrets.v1-old.jsonl",
    ]


def test_reports_a_seeded_case_filed_under_its_corpus_name_or_holding_stale_text(tmp_path):
    (tmp_path / "bench" / "corpus").mkdir(parents=True)
    (tmp_path / "pack" / "conformance").mkdir(parents=True)
    (tmp_path / "bench" / "corpus" / "secrets.jsonl").write_text(
        '{"text":"regenerated"}\n{"text":"kept"}\n', encoding="utf-8"
    )
    clean = {"types": [], "verdict": "CLEAN", "violations": []}
    origin = "bench/corpus/secrets.jsonl"
    stale = {"id": "secrets-0001", "input": "old", "expect": clean, "origin": f"{origin}:1"}
    kept = {"id": "secrets-0002", "input": "kept", "expect": clean, "origin": f"{origin}:2"}
    (tmp_path / "pack" / "conformance" / "secrets.jsonl").write_text(
        json.dumps(stale) + "\n" + json.dumps(kept) + "\n", encoding="utf-8"
    )
    assert _seed_drift(tmp_path) == [
        "secrets-0001: in secrets.jsonl, not secrets-cases.jsonl",
        "secrets-0001: text differs from bench/corpus/secrets.jsonl:1",
        "secrets-0002: in secrets.jsonl, not secrets-cases.jsonl",
    ]


@pytest.mark.parametrize("origin", [None, 7])
def test_skips_a_case_whose_origin_is_not_a_string(tmp_path, origin):
    # The case is not corpus-seeded (the seed script writes every origin as a
    # string), so the drift check passes over it as the TypeScript twin does.
    (tmp_path / "pack" / "conformance").mkdir(parents=True)
    case = {
        "id": "x",
        "input": "t",
        "expect": {"types": [], "verdict": "CLEAN", "violations": []},
        "origin": origin,
    }
    (tmp_path / "pack" / "conformance" / "x-cases.jsonl").write_text(
        json.dumps(case) + "\n", encoding="utf-8"
    )
    assert _seed_drift(tmp_path) == []
    assert _seeded([case]) == []


@pytest.mark.parametrize(
    "text",
    [
        "const apiKey = process.env.OPENAI_API_KEY;",
        "Authorization: Bearer process.env.GITHUB_ACCESS_TOKEN",
        "OPENAI_API_KEY=\nBAR=your-key-here\n",
    ],
)
def test_env_reference_and_empty_assignment_report_nothing(text):
    # The divergence this suite was built to catch, stated directly.
    assert conformance_outcome(text) == {"types": [], "verdict": "CLEAN", "violations": []}


def _write_cases(directory: Path, cases: list) -> Path:
    (directory / "cases.jsonl").write_text("".join(json.dumps(c) + "\n" for c in cases))
    return directory


def test_stores_every_case_as_id_input_and_expect_with_sorted_distinct_types():
    for case in load_conformance_cases(CASES_DIR):
        assert list(case)[:3] == ["id", "input", "expect"]
        assert list(case["expect"]) == ["types", "verdict", "violations"]
        assert case["expect"]["types"] == sorted(set(case["expect"]["types"]))


def test_reports_the_distinct_violation_types_sorted():
    outcome = conformance_outcome("SSN 123-45-6788 card 4111 1111 1111 1111 and SSN 219-09-9999")
    found = [v["type"] for v in outcome["violations"]]
    assert len(found) == 3
    # The types first appear out of order, so dropping the sort changes the result.
    assert list(dict.fromkeys(found)) != outcome["types"]
    assert outcome["types"] == ["PAN", "SSN"]


def test_fails_a_case_whose_stored_outcome_differs(tmp_path):
    # The suite is not vacuous: one wrong field in one case turns it red.
    text = "const apiKey = process.env.OPENAI_API_KEY;"
    outcome = conformance_outcome("SSN 123-45-6788")
    shifted = [{**v, "start": v["start"] + 1} for v in outcome["violations"]]
    result = run_conformance(
        _write_cases(
            tmp_path,
            [
                {"id": "good", "input": text, "expect": conformance_outcome(text)},
                {
                    "id": "bad-types",
                    "input": "SSN 123-45-6788",
                    "expect": {"types": [], "verdict": "VIOLATION", "violations": []},
                },
                {
                    "id": "bad-offset",
                    "input": "SSN 123-45-6788",
                    "expect": {**outcome, "violations": shifted},
                },
            ],
        )
    )
    assert result["cases"] == 3
    assert result["passed"] == 1
    assert [f["id"] for f in result["failures"]] == ["bad-types", "bad-offset"]
    assert result["failures"][0]["expect"]["types"] == []


def test_names_on_every_stored_violation_a_pattern_of_the_pack_whose_class_is_its_type():
    class_of = {p.id: p.type for p in PATTERNS}
    stored = [
        (case["id"], v["type"], v.get("patternId"))
        for case in load_conformance_cases(CASES_DIR)
        for v in case["expect"].get("violations", [])
    ]
    assert len(stored) > 1600
    assert [s for s in stored if class_of.get(s[2]) != s[1]] == []


def test_fails_a_case_whose_stored_violation_names_no_pattern_or_another_pattern(tmp_path):
    text = "SSN 123-45-6788"
    outcome = conformance_outcome(text)
    assert [v["patternId"] for v in outcome["violations"]] == ["ssn"]
    without = [{k: x for k, x in v.items() if k != "patternId"} for v in outcome["violations"]]

    def naming(pattern_id: object) -> dict:
        return {**outcome, "violations": [{**v, "patternId": pattern_id} for v in without]}

    result = run_conformance(
        _write_cases(
            tmp_path,
            [
                {"id": "good", "input": text, "expect": outcome},
                {"id": "no-pattern", "input": text, "expect": {**outcome, "violations": without}},
                {"id": "null-pattern", "input": text, "expect": naming(None)},
                {"id": "other-pattern", "input": text, "expect": naming("pan")},
            ],
        )
    )
    assert [f["id"] for f in result["failures"]] == ["no-pattern", "null-pattern", "other-pattern"]


def test_runs_a_case_that_states_only_types_and_verdict(tmp_path):
    result = run_conformance(
        _write_cases(
            tmp_path,
            [
                {
                    "id": "ssn",
                    "input": "SSN 123-45-6788",
                    "expect": {"types": ["SSN"], "verdict": "VIOLATION"},
                },
                {
                    "id": "clean",
                    "input": "nothing here",
                    "expect": {"types": [], "verdict": "CLEAN"},
                },
                {
                    "id": "wrong",
                    "input": "SSN 123-45-6788",
                    "expect": {"types": ["PAN"], "verdict": "VIOLATION"},
                },
            ],
        )
    )
    assert result["cases"] == 3
    assert [f["id"] for f in result["failures"]] == ["wrong"]


@pytest.mark.parametrize(
    "case,message",
    [
        (
            {"id": "old", "text": "x", "expected": {"verdict": "CLEAN", "violations": []}},
            "needs id, input and expect",
        ),
        (
            {
                "id": "c",
                "input": "x",
                "expect": {"types": ["SSN", "CREDENTIAL"], "verdict": "VIOLATION"},
            },
            "sorted and distinct",
        ),
        (
            {"id": "c", "input": "x", "expect": {"types": ["SSN", "SSN"], "verdict": "VIOLATION"}},
            "sorted and distinct",
        ),
        ({"id": "c", "input": "x", "expect": {"types": []}}, r"expect\.verdict"),
        (
            {
                "id": "c",
                "input": "x",
                "expect": {
                    "types": ["PAN"],
                    "verdict": "VIOLATION",
                    "violations": [{"type": "SSN"}],
                },
            },
            r"expect\.types does not match expect\.violations",
        ),
    ],
)
def test_refuses_a_case_that_breaks_the_case_contract(tmp_path, case, message):
    with pytest.raises(ValueError, match=message):
        load_conformance_cases(_write_cases(tmp_path, [case]))


def test_refuses_a_duplicate_case_id(tmp_path):
    case = {"id": "same", "input": "x", "expect": {"types": [], "verdict": "CLEAN"}}
    with pytest.raises(ValueError, match="duplicate case id same"):
        load_conformance_cases(_write_cases(tmp_path, [case, case]))


@pytest.mark.parametrize("origin", [None, 7, ["bench/corpus/ssn.jsonl:1"]])
def test_refuses_a_case_whose_origin_is_not_a_string(tmp_path, origin):
    # The drift check passes over such a case, so the loader is where it is reported.
    clean = {"types": [], "verdict": "CLEAN", "violations": []}
    case = {"id": "x", "input": "t", "expect": clean, "origin": origin}
    (tmp_path / "a.jsonl").write_text("\n" + json.dumps(case) + "\n", encoding="utf-8")
    with pytest.raises(ValueError, match="a.jsonl:2: origin must be a string"):
        load_conformance_cases(tmp_path)
