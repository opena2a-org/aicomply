"""Normalization layer tests (mirror normalize/__tests__/normalize.test.ts)."""

from __future__ import annotations

import base64
from array import array
from urllib.parse import quote

from aicomply.normalize import normalize, normalize_for_scan
from aicomply.normalize.encoded import extract_encoded
from aicomply.normalize.nfkc import normalize_nfkc
from aicomply.normalize.whitespace import build_compact_form
from aicomply.normalize.zero_width import strip_zero_width


def test_nfkc_folds_fullwidth_digits():
    r = normalize_nfkc("２０６")  # fullwidth 2 0 6
    assert r.output == "206"
    assert r.changed_count == 3
    assert len(r.offset_map) == len(r.output)


def test_nfkc_preserves_distinct_cyrillic():
    # Cyrillic 'а' (U+0430) is NOT folded by NFKC.
    r = normalize_nfkc("аbc")
    assert r.output == "аbc"
    assert r.changed_count == 0


def test_strip_zero_width():
    r = strip_zero_width("7​9​6")
    assert r.output == "796"
    assert r.removed_count == 2


def test_strip_soft_hyphen():
    r = strip_zero_width("1\u00ad2\u00ad3\u00ad-45-6789")
    assert r.output == "123-45-6789"
    assert r.removed_count == 3


def test_compact_form_strips_intra_token_whitespace_only():
    r = build_compact_form("1 0 9-8 9-7 2 6 2")
    assert r.compact == "109-89-7262"
    # prose whitespace between words must be preserved (both neighbors non-token)
    r2 = build_compact_form("My SSN here")
    assert r2.compact == "My SSN here"
    assert r2.removed_count == 0


def test_normalize_records_steps():
    res = normalize("２０６-０１-３７５９")
    transforms = {s.transform for s in res.steps}
    assert "nfkc" in transforms
    assert res.normalized_content == "206-01-3759"


def test_extract_base64_payload():
    inner = "Record holds value=899-80-8983 verified"
    blob = base64.b64encode(inner.encode()).decode()
    exts = extract_encoded(f"payload: {blob}")
    assert any(e.source == "decoded-base64" and "899-80-8983" in e.decoded for e in exts)


def test_extract_url_encoded_payload():
    raw = "record = 082-34-7249; type = sensitive"
    encoded = quote(raw)
    exts = extract_encoded(f"data: {encoded}")
    assert any(e.source == "decoded-url" and "082-34-7249" in e.decoded for e in exts)


def test_base64_rejects_non_roundtrip_garbage():
    # Random prose-shaped base64 that is not valid utf-8 round-trips is rejected.
    exts = extract_encoded("short")  # below MIN_CANDIDATE_LENGTH
    assert exts == []


def test_url_decode_rejects_malformed_escape_matching_ts():
    # decodeURIComponent throws on a bare/incomplete '%' -> TS yields no decoded
    # view (CLEAN). The Python port must match, not over-detect via lenient unquote.
    exts = extract_encoded("data %ZZ%20api_key%3Dabcdef1234567890ABCDEF more")
    # the bare/invalid '%ZZ' makes the whole run a malformed-escape -> no url view
    assert not any(e.source == "decoded-url" for e in exts)


def test_url_decode_rejects_invalid_utf8_matching_ts():
    # %E0%A4 is a syntactically-valid but incomplete UTF-8 sequence;
    # decodeURIComponent throws -> TS CLEAN. Python must return no decoded-url view.
    exts = extract_encoded("x %E0%A4api_key%3Dabcdef1234567890ABCDEF end")
    assert not any(e.source == "decoded-url" for e in exts)


def test_url_decode_accepts_well_formed():
    raw = "record = 082-34-7249; type = sensitive data here"
    encoded = quote(raw)
    exts = extract_encoded(f"data: {encoded}")
    assert any(e.source == "decoded-url" and "082-34-7249" in e.decoded for e in exts)


def test_normalize_full_pipeline_through_comply_views():
    # End-to-end: an SSN hidden behind zero-width chars is caught on normalized view.
    res = normalize("SSN 5​1​6-​8​1-​3​0​8​6")
    assert "516-81-3086" in res.normalized_content


# Each stage copies the text it does not change as slices and holds its offset
# map as an array('I'), allocated only once a character of its output comes
# from another index of its input (mirror of the TS normalize tests).
def test_offset_map_when_only_the_last_character_is_stripped():
    # NFKC turns U+FB01 into "fi", both from index 0; the trailing U+200B goes.
    r = normalize("\N{LATIN SMALL LIGATURE FI}le 078-05-1120\N{ZERO WIDTH SPACE}")
    assert r.normalized_content == "file 078-05-1120"
    assert r.offset_map == [0, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14]


def test_normalize_for_scan_holds_no_offset_map_for_content_no_stage_changes():
    content = "Customer SSN 078-05-1120 on file\n" * 1000
    r = normalize_for_scan(content)
    assert r.normalized_content is content
    assert r.offset_map == range(len(content))
    assert r.decoded_extractions == []


def test_normalize_for_scan_holds_the_offset_maps_of_normalize_as_arrays():
    text = "\N{FULLWIDTH DIGIT ONE} 2 3-45-6789 \N{LATIN SMALL LIGATURE FI}le\N{ZERO WIDTH SPACE}"
    scan = normalize_for_scan(text)
    full = normalize(text)
    assert isinstance(scan.offset_map, array) and scan.offset_map.typecode == "I"
    assert list(scan.offset_map) == full.offset_map
    [compact] = [e for e in scan.decoded_extractions if e.source == "compact"]
    [full_compact] = [e for e in full.decoded_extractions if e.source == "compact"]
    assert isinstance(compact.offset_map, array) and compact.offset_map.typecode == "I"
    assert list(compact.offset_map) == full_compact.offset_map
    # normalize() returns lists, as before.
    assert type(full.offset_map) is list and type(full_compact.offset_map) is list
