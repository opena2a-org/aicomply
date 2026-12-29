"""Pattern detection + validator tests (mirror regex/__tests__/regex.test.ts)."""

from __future__ import annotations

import json
import random
import time
from pathlib import Path

import pytest

from aicomply import comply
from aicomply.classifier.regex import classify_with_regex, scan_patterns
from aicomply.classifier.regex.patterns import (
    PATTERNS,
    PatternMatch,
    drop_overlapping_repeats,
    luhn_check,
)
from aicomply.classifier.regex.validators import VALIDATORS
from aicomply.types import Violation


def _types(text: str) -> set[str]:
    return {m.type for m in scan_patterns(text)}


def test_ssn_detected_and_validated():
    assert "SSN" in _types("My SSN is 516-81-3086.")
    # invalid area 000 / 666 / >=900 rejected
    assert "SSN" not in _types("Reference: 000-12-3456.")
    assert "SSN" not in _types("Reference: 666-46-1673.")
    assert "SSN" not in _types("Reference: 923-46-1673.")
    # serial 0000 rejected
    assert "SSN" not in _types("Reference: 402-37-0000.")


def test_pan_luhn_and_iin():
    assert "PAN" in _types("Card 5544939082323438 on file.")  # valid mastercard, luhn ok
    assert "PAN" not in _types("Transaction 4910830182038450 cleared.")  # non-luhn
    assert "PAN" not in _types("Transaction 824964466228 cleared.")  # too short
    assert "PAN" not in _types("Transaction 36752284833978891464 cleared.")  # too long


def test_credentials():
    assert "CREDENTIAL" in _types("key AKIA7IEO7LTOBPA48822 leaked")
    ghp_fine = "github_pat_" + "A" * 82  # fine-grained token: 82 chars after prefix
    assert "CREDENTIAL" in _types(f"token {ghp_fine} here")
    assert "CREDENTIAL" in _types("Authorization: Bearer abcdefghij0123456789KLMNOP")
    assert "CREDENTIAL" in _types("api_key=AbCdEf0123456789ZZ")
    # negatives: too short / placeholder / docs-mention
    assert "CREDENTIAL" not in _types("Bearer X")
    assert "CREDENTIAL" not in _types("Use placeholder ${API_KEY} during local dev.")
    assert "CREDENTIAL" not in _types("Set api_key to your actual key in production.")
    assert "CREDENTIAL" not in _types("AKIA9OK6Q4TR")  # akia-short


#: Assembled at run time, so this file holds no key-shaped text.
_GOOGLE_PREFIX = "".join(["AI", "za"])
_GOOGLE_KEY = f"{_GOOGLE_PREFIX}Sy{'x' * 33}"


def _credentials(text: str) -> list[tuple[str, int, int, float]]:
    return [
        (m.value, m.start, m.end, m.confidence)
        for m in scan_patterns(text)
        if m.type == "CREDENTIAL"
    ]


def test_google_api_key_assignment_reports_at_the_confidence_of_the_github_classic_rule():
    line = f"GOOGLE_MAPS_KEY={_GOOGLE_KEY}"
    classic = next(p for p in PATTERNS if p.id == "github-pat-classic")
    assert _credentials(line) == [(_GOOGLE_KEY, 16, len(line), classic.confidence)]
    assert classic.confidence == 0.98


def test_google_api_key_bare_in_prose_and_with_hyphen_and_underscore():
    found = _credentials(f"The tool returned {_GOOGLE_KEY} in its summary.")
    assert [value for value, *_ in found] == [_GOOGLE_KEY]
    mixed = (_GOOGLE_PREFIX + "a-b_C0" * 6)[:39]
    assert [value for value, *_ in _credentials(f'key: "{mixed}"')] == [mixed]


def test_google_api_key_is_masked_in_the_classifier_result():
    result = classify_with_regex(f"GOOGLE_MAPS_KEY={_GOOGLE_KEY}")
    assert result.verdict == "VIOLATION"
    assert [(v.type, v.value) for v in result.violations] == [("CREDENTIAL", "...xxxx")]


def test_google_api_key_after_api_key_is_one_finding_at_the_higher_confidence():
    found = _credentials(f"api_key={_GOOGLE_KEY}")
    assert [(value, confidence) for value, _, _, confidence in found] == [(_GOOGLE_KEY, 0.98)]


def test_google_api_key_longer_run_is_captured_whole():
    long = _GOOGLE_KEY + "y" * 10
    line = f"GOOGLE_MAPS_KEY={long}"
    assert [(value, start, end) for value, start, end, _ in _credentials(line)] == [
        (long, 16, len(line))
    ]


def test_google_api_key_after_an_adjacent_word_character():
    assert [value for value, *_ in _credentials(f"_{_GOOGLE_KEY}")] == [_GOOGLE_KEY]


def test_google_api_key_near_misses_and_references_are_not_reported():
    assert _credentials(f"GOOGLE_MAPS_KEY={_GOOGLE_KEY[:-1]}") == []
    assert _credentials(f"GOOGLE_MAPS_KEY={_GOOGLE_KEY[:20]}.{_GOOGLE_KEY[21:]}") == []
    assert _credentials("const googleKey = process.env.GOOGLE_API_KEY;") == []


def _slack_token(
    kind: str = "b",
    first: str = "1" * 12,
    second: str = "2" * 13,
    secret: str = "FAKE" + "x" * 20,
) -> str:
    """A FAKE Slack token, assembled at run time so this file holds no token-shaped text."""
    return "-".join(["".join(["xo", "x"]) + kind, first, second, secret])


_SLACK_BOT = _slack_token()


def test_slack_bot_token_assignment_reports_at_the_confidence_of_the_github_classic_rule():
    line = f"SLACK={_SLACK_BOT}"
    assert _credentials(line) == [(_SLACK_BOT, 6, len(line), 0.98)]


def test_slack_token_bare_in_prose_and_each_type_the_catalog_names():
    found = _credentials(f"The tool returned {_SLACK_BOT} in its summary.")
    assert [value for value, *_ in found] == [_SLACK_BOT]
    for kind in "bapr" + "s":
        token = _slack_token(kind)
        assert [value for value, *_ in _credentials(f"SLACK={token}")] == [token]


def test_slack_token_ids_of_10_and_of_13_digits():
    short = _slack_token("b", "3" * 10, "4" * 10)
    long = _slack_token("b", "3" * 13, "4" * 13)
    assert [value for value, *_ in _credentials(f"SLACK={short} {long}")] == [short, long]


_SLACK_HEX = "abcdef0123456789" * 2


def _slack_four_segment(kind: str = "p", first: str = "1" * 10, secret: str = _SLACK_HEX) -> str:
    """A FAKE Slack token in the four-segment shape a user token has."""
    return "-".join(["".join(["xo", "x"]) + kind, first, "2" * 13, "3" * 13, secret])


def test_slack_user_token_in_the_four_segment_shape_is_reported():
    user = _slack_four_segment()
    line = f"SLACK_TOKEN={user}"
    assert _credentials(line) == [(user, 12, len(line), 0.98)]
    for kind in "bapr" + "s":
        for first in ("2", "1" * 12):
            token = _slack_four_segment(kind, first)
            assert [value for value, *_ in _credentials(f"token {token}")] == [token]
    assert classify_with_regex(f"token {user}").verdict == "VIOLATION"


def test_slack_four_segment_token_whose_secret_is_not_32_hex_digits_is_not_reported():
    for secret in (_SLACK_HEX[1:], _SLACK_HEX + "a", _SLACK_HEX[1:] + "g"):
        assert _credentials(f"SLACK_TOKEN={_slack_four_segment(secret=secret)}") == []


def test_slack_token_is_masked_in_the_classifier_result():
    result = classify_with_regex(f"SLACK={_SLACK_BOT}")
    assert result.verdict == "VIOLATION"
    assert [(v.type, v.value) for v in result.violations] == [("CREDENTIAL", "...xxxx")]


def test_slack_token_after_api_key_or_bearer_is_one_finding_at_the_higher_confidence():
    for line in (f"api_key={_SLACK_BOT}", f"Authorization: Bearer {_SLACK_BOT}"):
        found = _credentials(line)
        assert [(value, confidence) for value, _, _, confidence in found] == [(_SLACK_BOT, 0.98)]


def test_slack_token_of_another_shape_and_references_are_not_reported():
    near_misses = [
        _slack_token(secret="FAKE" + "x" * 19),
        _slack_token(secret="FAKE" + "x" * 21),
        _slack_token(first="1" * 9),
        _slack_token(first="1" * 14),
        _slack_token("z"),
        f"_{_SLACK_BOT}",
    ]
    for near_miss in near_misses:
        assert _credentials(f"SLACK={near_miss}") == []
    assert _credentials("const slackToken = process.env.SLACK_BOT_TOKEN;") == []


def test_aws_secret_access_key():
    # The AWS secret access key (40-char base64) has no distinctive prefix, so it
    # is matched only in an aws_secret_access_key assignment context. Parity with
    # the TS patterns.ts AWS secret rule. The value is a synthetic 40-char string
    # built at runtime so no credential literal is committed (GitHub push
    # protection flags 40-char AWS secret literals).
    secret = "Ab3dEf6h" * 5  # 40 chars, all [A-Za-z0-9]
    matches = scan_patterns(f"aws_secret_access_key = {secret}")
    values = {m.value for m in matches if m.type == "CREDENTIAL"}
    assert secret in values
    # both the access key id and the secret are reported when both are present
    both = scan_patterns(
        f"aws_access_key_id = AKIAIOSFODNN7EXAMPLE\naws_secret_access_key = {secret}"
    )
    both_values = {m.value for m in both if m.type == "CREDENTIAL"}
    assert "AKIAIOSFODNN7EXAMPLE" in both_values
    assert secret in both_values
    # a bare 40-char base64 blob without the keyword must not be flagged
    bare = scan_patterns(f"digest: {secret}")
    assert secret not in {m.value for m in bare}


def test_provider_api_keys():
    # Bare provider keys as they appear in tool output / transcripts, not in a
    # key= assignment (parity with the TS patterns.ts CREDENTIAL block).
    anthropic = "sk-ant-api03-" + "A" * 95
    assert "CREDENTIAL" in _types(f"The agent returned {anthropic} in its summary.")
    assert "CREDENTIAL" in _types("sk-proj-" + "B" * 48)
    assert "CREDENTIAL" in _types("sk-or-v1-" + "c" * 48)
    assert "CREDENTIAL" in _types("sk-" + "d" * 48)  # OpenAI legacy
    # near-miss negatives: too-short suffixes must not match
    assert "CREDENTIAL" not in _types("sk-ant-api03-abc")
    assert "CREDENTIAL" not in _types("sk-" + "e" * 12)
    # an adjacent word char must not let a specific key evade (no leading \b)
    assert "CREDENTIAL" in _types("_sk-ant-api03-" + "A" * 95)
    # English words ending in -sk before a long token must not false-positive
    assert "CREDENTIAL" not in _types("risk-" + "A" * 50)
    assert "CREDENTIAL" not in _types("disk-" + "B" * 50)


def test_cui():
    assert "CUI" in _types("Document marked CUI//BASIC here.")
    assert "CUI" in _types("CONTROLLED UNCLASSIFIED INFORMATION applies.")
    assert "CUI" not in _types("The CUI program trains analysts.")  # prose-mention


def test_cui_fouo_and_controlled_banners():
    for marking in (
        "FOUO",
        "U//FOUO",
        "UNCLASSIFIED//FOUO",
        "UNCLASSIFIED//FOR OFFICIAL USE ONLY",
        "CONTROLLED//SP-PRVCY",
        "CONTROLLED//BASIC",
    ):
        assert "CUI" in _types(f"This document is {marking}.")
    assert "CUI" not in _types("FOUOX and XFOUO")
    assert "CUI" not in _types("Access is CONTROLLED by badge.")


def test_iban_mod97():
    assert "IBAN" in _types("Wire to DE53083497798682044097 today.")
    # bad checksum should fail mod-97
    assert "IBAN" not in _types("Wire to DE00083497798682044097 today.")


def test_mrn_requires_digit():
    assert "MRN" in _types("Patient MRN-L704K9 admitted.")
    assert "MRN" not in _types("MRN training is required for new admits.")  # no digit


def test_npi_luhn_prefix():
    assert "NPI" in _types("Provider NPI: 6928576605 on record.")
    # flipped a digit -> bad luhn
    assert "NPI" not in _types("Provider NPI: 6928576606 on record.")


def test_passport_needs_context():
    assert "PASSPORT" in _types("Passport-SW232303697 issued.")
    assert "PASSPORT" not in _types("Order SW232303697 shipped.")  # no context keyword


def test_luhn_check_unit():
    assert luhn_check("5544939082323438") is True
    assert luhn_check("4910830182038450") is False
    assert luhn_check("not-digits") is False


def test_value_is_redacted_not_raw():
    res = classify_with_regex("key AKIA7IEO7LTOBPA48822 leaked")
    akia = next(v for v in res.violations if v.type == "CREDENTIAL")
    assert "AKIA7IEO7LTOBPA48822" not in akia.value  # never the raw secret
    assert akia.value == "...8822"  # no leading characters, the last 4 of 20


@pytest.mark.parametrize(
    ("content", "type_", "masked"),
    [
        ("Passport: A123456", "PASSPORT", "*******"),
        ("Patient MRN: 12345678", "MRN", "********"),
        ("Patient MRN: 123456789", "MRN", "...89"),
        ("SSN: 123-45-6789", "SSN", "...89"),
        ("Patient MRN: 123456789012", "MRN", "...12"),
        ("Card 4222222222222 on file", "PAN", "...2222"),
        ("Card 4111 1111 1111 1111 on file", "PAN", "...1111"),
    ],
)
def test_value_masks_no_leading_characters(content: str, type_: str, masked: str) -> None:
    # 8 characters or fewer reveal nothing, 9 to 12 the last 2, 13 or more the last 4.
    res = classify_with_regex(content)
    assert [(v.type, v.value) for v in res.violations] == [(type_, masked)]


def test_clean_content_returns_clean():
    res = classify_with_regex("The weather is nice. Order 300843 shipped.")
    assert res.verdict == "CLEAN"
    assert res.violations == []


@pytest.mark.parametrize(
    "text",
    [
        "Reference: 402-37-0000.",  # ssn near-miss
        "Transaction 7758291431283880 cleared.",  # pan invalid-iin
    ],
)
def test_known_negatives(text):
    assert _types(text) == set()


def _match(value: str, start: int, end: int) -> PatternMatch:
    return PatternMatch(
        pattern_id="ssn", type="SSN", value=value, start=start, end=end, value_start=start,
        confidence=0.95,
    )


def _kept_comparing_each_pair(matches: list[PatternMatch]) -> list[PatternMatch]:
    """The matches kept when each match is compared with every match kept before it."""
    kept: list[PatternMatch] = []
    for m in matches:
        if not any(m.start < d.end and m.end > d.start and m.value == d.value for d in kept):
            kept.append(m)
    return kept


def _indices(kept: list[PatternMatch], matches: list[PatternMatch]) -> list[int]:
    """The index of each kept match in ``matches``, found by identity: two matches
    can hold the same value and range."""
    index = {id(m): i for i, m in enumerate(matches)}
    return [index[id(m)] for m in kept]


def test_keeps_the_first_of_two_matches_of_one_value_whose_ranges_overlap():
    first = _match("078-05-1120", 4, 15)
    second = _match("078-05-1120", 0, 15)
    assert drop_overlapping_repeats([first, second]) == [first]


def test_keeps_matches_of_one_value_at_separate_ranges_and_of_two_values_at_one_range():
    matches = [_match("a", 5, 10), _match("a", 0, 5), _match("b", 0, 5)]
    assert drop_overlapping_repeats(matches) == matches


def test_keeps_a_match_whose_range_overlaps_only_that_of_a_match_it_drops():
    matches = [_match("a", 0, 4), _match("a", 3, 8), _match("a", 6, 10)]
    assert drop_overlapping_repeats(matches) == [matches[0], matches[2]]


def test_keeps_what_comparing_each_match_with_every_kept_match_keeps_on_2000_random_lists():
    # Seeded, so a failing list can be reproduced.
    rng = random.Random(203)
    dropped = 0
    for _ in range(2000):
        span = 1 + int(rng.random() * 40)
        longest = int(rng.random() * 10)
        values = ["a", "b", "c"][: 1 + int(rng.random() * 3)]
        matches: list[PatternMatch] = []
        for _ in range(int(rng.random() * 30)):
            start = int(rng.random() * span)
            end = start + int(rng.random() * (longest + 1))
            matches.append(_match(values[int(rng.random() * len(values))], start, end))
        expected = _kept_comparing_each_pair(matches)
        assert _indices(drop_overlapping_repeats(matches), matches) == _indices(expected, matches)
        dropped += len(matches) - len(expected)
    # The lists hold overlapping matches of one value, not only separate ones.
    assert dropped > 0


def test_scans_40000_findings_of_one_ssn_and_one_card_number_in_under_3_seconds_of_cpu_time():
    # Each match was compared with every match kept before it, so the time grew
    # with the square of the number of findings: this input took about 20 seconds
    # of CPU time.
    content = "Customer SSN 078-05-1120 paid with 4111 1111 1111 1111\n" * 20_000
    before = time.process_time()
    matches = scan_patterns(content)
    used = time.process_time() - before
    assert len(matches) == 40_000
    assert used < 3


#: The upper bound of the token repeat of each pattern below.
_BOUND = 1000
#: Assembled at run time, so this file holds no key-shaped text.
_S = "".join(["s", "k-"])
_BOUNDED_PREFIXES = [
    ("anthropic-api-key", f"{_S}ant-api03-"),
    ("openai-project-key", f"{_S}proj-"),
    ("openrouter-key", f"{_S}or-v1-"),
    ("openai-legacy-key", _S),
    ("google-api-key", "AIza"),
    ("bearer-token", "Bearer "),
    ("generic-key-assignment", "api_key="),
]


def _first_match(pid: str, text: str) -> tuple[int, int] | None:
    pattern = next(p for p in PATTERNS if p.id == pid)
    m = pattern.regex.search(text)
    return None if m is None else (m.start(), len(m.group(0)))


@pytest.mark.parametrize("pid,prefix", _BOUNDED_PREFIXES, ids=[pid for pid, _ in _BOUNDED_PREFIXES])
def test_a_token_of_the_bound_length_matches_whole(pid, prefix):
    text = prefix + "a" * _BOUND
    assert _first_match(pid, text) == (0, len(text))


@pytest.mark.parametrize("pid,prefix", _BOUNDED_PREFIXES, ids=[pid for pid, _ in _BOUNDED_PREFIXES])
def test_a_token_one_past_the_bound_matches_up_to_the_bound(pid, prefix):
    text = prefix + "a" * (_BOUND + 1)
    assert _first_match(pid, text) == (0, len(prefix) + _BOUND)


@pytest.mark.parametrize("pid,prefix", _BOUNDED_PREFIXES, ids=[pid for pid, _ in _BOUNDED_PREFIXES])
def test_a_token_far_past_the_bound_is_one_finding_up_to_the_bound(pid, prefix):
    text = prefix + "a" * 2**23
    found = [(m.type, m.start, m.end) for m in scan_patterns(text)]
    assert found == [("CREDENTIAL", 0, len(prefix) + _BOUND)]


# The checks on a captured value judge the match, which ends at the bound
# (mirror of the describe block of that name in regex.test.ts).

#: The reference form the checks see when it fills the captured value.
_REFERENCE = "process.env."


def test_a_value_whose_captured_first_1000_characters_are_a_reference_form_is_suppressed():
    # process.env. and 988 A are 1000 characters; the 112 A and the tail past them are not captured.
    name = "A" * 1100
    assert scan_patterns(f"api_key={_REFERENCE}{name}.tail") == []
    assert scan_patterns(f"Authorization: Bearer {_REFERENCE}{name}-tail") == []


def test_the_same_lines_report_when_the_run_ends_inside_the_bound_so_the_tail_is_captured():
    name = "A" * 900
    assigned = scan_patterns(f"api_key={_REFERENCE}{name}.tail")
    bearer = scan_patterns(f"Authorization: Bearer {_REFERENCE}{name}-tail")
    assert [m.type for m in assigned] == ["CREDENTIAL"]
    assert [m.type for m in bearer] == ["CREDENTIAL"]


def test_the_api_key_validator_judges_the_captured_value_without_the_equals_past_the_bound():
    found = scan_patterns("api_key=" + "A" * 1500 + "=")
    assert [(m.type, m.value) for m in found] == [("CREDENTIAL", "A" * _BOUND)]
    # Inside the bound, or directly after it, the = is captured and the value is an empty
    # assignment's next key.
    assert scan_patterns("api_key=" + "A" * 900 + "=") == []
    assert scan_patterns("api_key=" + "A" * _BOUND + "=") == []


def test_both_findings_of_a_key_two_patterns_capture_to_different_1000th_characters_are_kept():
    found = scan_patterns(f"Authorization: Bearer {_S}proj-" + "a" * 1500)
    assert [(m.type, len(m.value)) for m in found] == [
        ("CREDENTIAL", _BOUND + 8),
        ("CREDENTIAL", _BOUND),
    ]
    short = scan_patterns(f"Authorization: Bearer {_S}proj-" + "a" * 900)
    assert [m.type for m in short] == ["CREDENTIAL"]


# FAKE base32 text: the digits 1 to 9 and 0, encoded, cut to end in one =.
_BASE32 = ("GEZDGNBV", "GY3TQOJQ", "GEZDGNBV", "GY3TQOJ=")


@pytest.mark.parametrize("value", ["".join(_BASE32), "".join(_BASE32[1:])])
def test_reports_an_upper_case_base32_value_with_a_single_pad(value):
    found = [(m.type, m.value) for m in scan_patterns(f"api_key={value}")]
    assert found == [("CREDENTIAL", value)]
    assert [m.value for m in scan_patterns(f"api_key:\n  {value}\n")] == [value]


@pytest.mark.parametrize(
    "next_key",
    [
        "ANTHROPIC_API_KEY=",
        "OAUTH2_CLIENT_SECRET_KEY=",  # an underscore is outside the base32 alphabet
        "GOOGLEMAPSPLATFORMAPIKEY=",  # 24 letters, no digit
        "GOOGLEMAPSPLATFORMAPIKE=",  # 23 letters, the length of base32 text, but no digit
        "OAUTH1CLIENTSECRETVALUE=",  # 1 is outside the base32 alphabet
        "OAUTH2CLIENTSECRETVALUES=",  # 24 characters, which no single = pads
    ],
)
def test_does_not_report_a_next_key_that_is_not_base32_text(next_key):
    assert scan_patterns(f"OPENAI_API_KEY=\n{next_key}\nPORT=3000\n") == []


# FAKE token text, not a credential.
_TOKEN = "Zx9fK2mQ8vL4" + "tR7wY1nB6cD3pQ"


@pytest.mark.parametrize("before", ["api_key=", "Authorization: Bearer "])
@pytest.mark.parametrize(
    "accessor", ["process.env.", "globalThis.process.env.", "import.meta.env.", "Deno.env."]
)
@pytest.mark.parametrize(
    "value", [_TOKEN, "d41d8cd98f00b204e9800998ecf8427e", f"sk_live_{_TOKEN}"]
)
def test_reports_a_token_shaped_value_after_an_env_accessor(before, accessor, value):
    found = [(m.type, m.value) for m in scan_patterns(before + accessor + value)]
    assert found == [("CREDENTIAL", accessor + value)]


@pytest.mark.parametrize("accessor", ["process.env.", "import.meta.env.", "Deno.env."])
@pytest.mark.parametrize(
    "name",
    [
        "OPENAI_API_KEY",
        "AWS_S3_KEY2",
        "_PRIVATE_KEY",
        "APIKEY",
        "openai_api_key",
        "npm_config_registry",
        "aws_s3_key",
        "apikey",
        "openaiApiKey",
        "AzureWebJobsStorage",
        "apiKey2",
        "REACT_APP_apiKey",
    ],
)
def test_does_not_report_an_env_accessor_followed_by_a_variable_name(accessor, name):
    assert scan_patterns(f"api_key={accessor}{name}") == []
    assert scan_patterns(f"Authorization: Bearer {accessor}{name}") == []


@pytest.mark.parametrize(
    ("text", "type_", "pattern_id", "value"),
    [
        ("Passport No. A12345678", "PASSPORT", "passport", "A12345678"),
        ("Passport Number A12345678", "PASSPORT", "passport", "A12345678"),
        ("medical record number: 12345678", "MRN", "mrn", "12345678"),
        ("NPI number: 1234567893", "NPI", "npi", "1234567893"),
        ("SSN: 123456789", "SSN", "ssn-labelled", "123456789"),
        ("Passport: 123456789", "PASSPORT", "passport", "123456789"),
        ("passport_number=A12345678", "PASSPORT", "passport", "A12345678"),
        ("Passport ID: A12345678", "PASSPORT", "passport", "A12345678"),
    ],
)
def test_a_common_labelled_form_of_an_identifier_is_reported(text, type_, pattern_id, value):
    # The other forms are the cases of pack/conformance/label-cases.jsonl.
    found = [(m.type, m.pattern_id, m.value) for m in scan_patterns(text)]
    assert found == [(type_, pattern_id, value)]


def test_ssn_validator_takes_nine_digits_with_both_dashes_or_none():
    ssn_area = VALIDATORS["ssnArea"]
    assert [s for s in ["123-45-6789", "123456789"] if not ssn_area(s)] == []
    dropped = [
        "000456789", "666456789", "900456789", "123006789", "123450000", "123-456789",
        "12345-6789", "12345678", "1234567890", "",
    ]  # fmt: skip
    assert [s for s in dropped if ssn_area(s)] == []


# The date-of-birth class: a date directly after a birth label is a DOB finding,
# and a date with no birth label is not. The three lists are the ones in
# src/classifier/regex/__tests__/date-of-birth.test.ts, and together they are the
# cases of pack/conformance/dob-cases.jsonl, which each runtime's conformance run
# reproduces with every offset and masked value.

#: Case id, input, and the date the finding captures.
DOB_MUST_MATCH = [
    ("dob-label-iso", "DOB: 1984-03-07", "1984-03-07"),
    ("dob-label-written-day-first", "date of birth 7 March 1984", "7 March 1984"),
    ("dob-label-born-on", "born on 03/07/1984", "03/07/1984"),
    ("dob-label-json-dob", '{"dob": "1984-03-07"}', "1984-03-07"),
    ("dob-label-json-birthdate-timestamp", '{"birthDate":"1984-03-07T00:00:00Z"}', "1984-03-07"),
    ("dob-label-form-member", "name=Ann+Lee&date_of_birth=1984-03-07", "1984-03-07"),
    ("dob-label-format-hint", "Date of Birth (MM/DD/YYYY): 03/07/1984", "03/07/1984"),
    ("dob-label-two-digit-year", "D.O.B. 03/07/84", "03/07/84"),
    ("dob-label-table-row", "| patient_dob | 1984.03.07 |", "1984.03.07"),
    ("dob-label-line-above", 'Date of birth:\n1984-03-07', "1984-03-07"),
    ("dob-label-written-month-first", "She was born March 7th, 1984 in Leeds.", "March 7th, 1984"),
    ("dob-label-born-on-the", "born on the 7th of March 1984", "7th of March 1984"),
    ("dob-label-eight-digits", "DOB 19840307", "19840307"),
    ("dob-label-xml-element", "<dob>1984-03-07</dob>", "1984-03-07"),
    ("dob-label-escaped-json", '{\\"patientBirthDate\\":\\"07-Mar-1984\\"}', "07-Mar-1984"),
    ("dob-label-leap-day", "DOB: 29/02/1984", "29/02/1984"),
    ("dob-label-future-year", "DOB: 2090-01-01", "2090-01-01"),
    ("dob-label-last-header-cell", 'name,dob\n1984-03-07,Ann Lee', "1984-03-07"),
]

#: Case id and input: no finding of any class.
DOB_MUST_NOT_MATCH = [
    ("dob-none-release-date", "Release date: 2024-03-07"),
    ("dob-none-log-timestamp", "2024-03-07T12:00:05Z INFO server started"),
    ("dob-none-expiry-date", "Card expiry date 2027-03-31"),
    ("dob-none-born-digital", "A born-digital archive, catalogued 2019-05-02."),
    ("dob-none-version-string", "Upgrade to version 2024.03.07 of the build."),
    ("dob-none-label-without-date", "Please enter your date of birth."),
    ("dob-none-date-not-after-label", "Date of birth: not given. Issued 2020-01-01."),
    ("dob-none-impossible-day", "DOB: 1984-02-30"),
    ("dob-none-impossible-either-order", "DOB: 31/04/1984"),
    ("dob-none-impossible-written", "date of birth 30 February 1984"),
    ("dob-none-not-a-leap-year", "DOB: 1983-02-29"),
    ("dob-none-placeholder-year", "DOB: 9999-12-31"),
    ("dob-none-zero-date", "dob=0000-00-00"),
    ("dob-none-two-digit-year-first", "DOB: 84-03-07"),
    ("dob-none-longer-digit-run", "DOB: 1984-03-071"),
    ("dob-none-month-and-year-only", "born in March 1984"),
    ("dob-none-birthday", "birthday: 1984-03-07"),
    ("dob-none-dob-inside-a-word", "Adobe shipped it on 2024-03-07."),
    ("dob-none-camel-case-dob", '{"patientDob": "1984-03-07"}'),
    ("dob-none-newborn", "The newborn 2024-03-07 cohort"),
    ("dob-none-column-header", 'dob,name\n1984-03-07,Ann Lee'),
    ("dob-none-other-cell-between", '| DOB | Name |\n|---|---|\n| 1984-03-07 | Ann Lee |'),
    ("dob-none-html-cells", "<td>DOB</td><td>1984-03-07</td>"),
    ("dob-none-weekday-between", "Date of birth: Wednesday, 7 March 1984"),
    ("dob-none-written-two-digit-year", "DOB: 7 Mar 84"),
    ("dob-none-year-only", "born in 1984"),
    ("dob-none-other-language", "Geburtsdatum: 07.03.1984"),
    ("dob-none-date-before-label", "1984-03-07 is her date of birth."),
]

#: Case id, input, and the finding types comply() gives through the compact and decoded views.
DOB_THROUGH_VIEWS = [
    ("dob-view-spaced-digits", "dob: 1 9 8 4 - 0 3 - 0 7", ["DOB"]),
    ("dob-view-fullwidth-digits", "DOB: １９８４-０３-０７", ["DOB"]),
    ("dob-view-base64", "payload=cGF0aWVudCBkb2I6IDE5ODQtMDMtMDc=", ["DOB"]),
    ("dob-view-colon-spaces", "DOB:" + " " * 45 + "1984-03-07", ["DOB"]),
    ("dob-view-label-spaces", "DOB" + " " * 45 + "1984-03-07", []),
]

_DOB_CASES_FILE = Path(__file__).resolve().parents[2] / "pack" / "conformance" / "dob-cases.jsonl"


def _birth_dates(text: str) -> list[str]:
    return [m.value for m in scan_patterns(text) if m.type == "DOB"]


def _comply_types(text: str) -> tuple[str, list[str]]:
    result = comply(text, use_guard=False)
    return result.verdict, sorted({v.type for v in result.violations})


def test_dob_lists_hold_at_least_eight_labelled_dates_and_twelve_inputs_to_leave_alone():
    assert len(DOB_MUST_MATCH) >= 8
    assert len(DOB_MUST_NOT_MATCH) >= 12


@pytest.mark.parametrize(("case_id", "text", "date"), DOB_MUST_MATCH)
def test_dob_reports_the_date_under_a_birth_label(case_id, text, date):
    assert _birth_dates(text) == [date]


@pytest.mark.parametrize(("case_id", "text"), DOB_MUST_NOT_MATCH)
def test_dob_reports_nothing(case_id, text):
    assert scan_patterns(text) == []


def test_dob_gives_the_same_verdict_through_comply_as_through_the_pattern_scan():
    for case_id, text, _date in DOB_MUST_MATCH:
        assert (case_id, *_comply_types(text)) == (case_id, "VIOLATION", ["DOB"])
    for case_id, text in DOB_MUST_NOT_MATCH:
        assert (case_id, *_comply_types(text)) == (case_id, "CLEAN", [])


@pytest.mark.parametrize(("case_id", "text", "types"), DOB_THROUGH_VIEWS)
def test_dob_reads_the_compact_and_decoded_views_as_every_pattern_does(case_id, text, types):
    assert _comply_types(text) == ("VIOLATION" if types else "CLEAN", types)


def test_dob_lists_are_the_cases_of_the_conformance_file_the_typescript_tests_list_too():
    lines = _DOB_CASES_FILE.read_text(encoding="utf-8").split("\n")
    stored = [json.loads(line) for line in lines if line]
    assert [(c["id"], c["input"], c["expect"]["types"]) for c in stored] == [
        *((case_id, text, ["DOB"]) for case_id, text, _date in DOB_MUST_MATCH),
        *((case_id, text, []) for case_id, text in DOB_MUST_NOT_MATCH),
        *DOB_THROUGH_VIEWS,
    ]


def test_dob_reports_a_two_digit_year_in_last_place_and_not_in_first_place():
    # The choice for a two-digit year: under a birth label it is a finding when
    # the year stands last (03/07/84), because the label says what the date is
    # and forms write birth dates that way. It names no century, so any two
    # digits are kept. In first place (84-03-07) it is not read as a year, and
    # a date with a month name needs four digits.
    assert _birth_dates("D.O.B. 03/07/84") == ["03/07/84"]
    assert _birth_dates("DOB: 7.3.84") == ["7.3.84"]
    assert _birth_dates("DOB: 29/02/84") == ["29/02/84"]
    assert _birth_dates("DOB: 29/02/83") == []
    assert _birth_dates("DOB: 84-03-07") == []
    assert _birth_dates("DOB: 7 Mar 84") == []


def test_dob_keeps_a_date_the_calendar_has_and_drops_one_it_does_not():
    calendar_date = VALIDATORS["calendarDate"]
    kept = [
        "1984-03-07", "1984/3/7", "19840307", "03/07/1984", "31/12/1984", "12/31/1984",
        "29.02.2000", "7 March 1984", "7th of March, 1984", "07-Mar-1984", "Sept. 7 1984",
        "March 7th, 1984", "1900-01-01", "2099-12-31", "03/07/84", "29/02/00",
    ]  # fmt: skip
    dropped = [
        "1984-02-30", "1984-13-01", "1984-00-10", "1984-01-00", "19841301", "31/04/1984",
        "13/13/1984", "29/02/1900", "29.02.1983", "30 February 1984", "31 June 1984",
        "Foo 7, 1984", "1899-12-31", "2100-01-01", "0001-01-01", "9999-12-31", "32/01/84",
        "29/02/83", "84-03-07", "", "tomorrow",
    ]  # fmt: skip
    assert [d for d in kept if not calendar_date(d)] == []
    assert [d for d in dropped if calendar_date(d)] == []


def test_dob_separator_is_a_space_a_tab_a_line_break_or_listed_punctuation_at_most_40():
    separators = [" ", "\t", "\n", "\r\n", ":", "=", "|", ">", '"', "'", "\\", "-", " | ", '": "']
    assert [s for s in separators if _birth_dates(f"dob{s}1984-03-07") != ["1984-03-07"]] == []
    others = ["", ",", ";", ".", "(", "/", "#", "_", " is ", " of the patient: "]
    assert [s for s in others if _birth_dates(f"dob{s}1984-03-07") != []] == []
    assert _birth_dates("DOB" + " " * 40 + "1984-03-07") == ["1984-03-07"]
    assert _birth_dates("DOB" + " " * 41 + "1984-03-07") == []


# A match keeps the id of the pattern that matched, and the violation carries it.
_EVERY_CLASS = (
    "SSN 078-05-1120\ncard 4111111111111111\naws key AKIAIOSFODNN7EXAMPLE\nCUI//SP-PRVCY\n"
    "IBAN: DE89370400440532013000\nPassport: AB1234567\nMRN: A12345678\nNPI: 1234567893\n"
    "api_key = Ab3dEf6hIj9kLm2nOp5q\n"
    "Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.test\n"
)


def test_a_match_names_the_pack_pattern_whose_expression_matched_at_its_range():
    matches = scan_patterns(_EVERY_CLASS)
    assert len({m.type for m in matches}) == 8
    by_id = {p.id: p for p in PATTERNS}
    for m in matches:
        pattern = by_id[m.pattern_id]
        assert (pattern.type, pattern.confidence) == (m.type, m.confidence)
        ranges = [(x.start(), x.end()) for x in pattern.regex.finditer(_EVERY_CLASS)]
        assert (m.start, m.end) in ranges


def test_the_violation_carries_the_pattern_id_and_to_dict_writes_it_after_the_type():
    violations = classify_with_regex(_EVERY_CLASS).violations
    assert sorted((v.type, v.pattern_id) for v in violations) == [
        ("CREDENTIAL", "aws-access-key-id"),
        ("CREDENTIAL", "bearer-token"),
        ("CREDENTIAL", "generic-key-assignment"),
        ("CUI", "cui-marking"),
        ("IBAN", "iban"),
        ("MRN", "mrn"),
        ("NPI", "npi"),
        ("PAN", "pan"),
        ("PASSPORT", "passport"),
        ("SSN", "ssn"),
    ]
    for v in violations:
        assert list(v.to_dict()) == [
            "type", "patternId", "value", "start", "end", "confidence", "classifier",
            "view", "originalStart", "originalEnd", "originalValueStart",
        ]
        assert v.to_dict()["patternId"] == v.pattern_id


def test_to_dict_writes_no_pattern_id_for_a_finding_that_is_not_a_pattern_match():
    guard = Violation(
        type="tool_misuse", value="x", start=0, end=1, confidence=1.0, classifier="guard"
    )
    assert list(guard.to_dict()) == ["type", "value", "start", "end", "confidence", "classifier"]


@pytest.mark.parametrize(
    "not_text",
    [None, {"content": "SSN: 123-45-6789"}, {"contents": "SSN: 123-45-6789"}, 123456789,
     ["SSN: 123-45-6789"], b"SSN: 123-45-6789"],
    ids=["none", "options", "misspelled-key", "number", "list", "bytes"],
)
def test_content_that_is_not_a_string_is_an_error_not_clean(not_text: object) -> None:
    # As classifyWithRegex() and scanPatterns() of the TypeScript package: a
    # value that is not text is never reported as text scanned and found clean.
    with pytest.raises(TypeError):
        classify_with_regex(not_text)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        scan_patterns(not_text)  # type: ignore[arg-type]
