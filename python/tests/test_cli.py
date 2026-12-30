"""CLI tests (mirror __tests__/cli.test.ts). run() is pure and returns exit codes."""

from __future__ import annotations

import base64
import contextlib
import errno
import hashlib
import io
import itertools
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tracemalloc
from collections.abc import Iterator
from importlib.resources import files as package_files
from pathlib import Path
from typing import IO

import pytest

import aicomply
from aicomply.classifier.regex import classify_with_regex
from aicomply.classifier.regex.pack import PACK_SHA256, PACK_VERSION, PATTERN_TYPES
from aicomply.classifier.regex.patterns import PATTERNS
from aicomply.cli import (
    _files_glob,
    _locate,
    _not_evaluated_lines,
    _render_human,
    _render_json,
    _Source,
    _terminal_line,
    _terminal_text,
    _verdict_line,
    main,
    run,
)
from aicomply.types import ClassifierResult, ComplyResult, Violation

_REPO_ROOT = Path(__file__).resolve().parents[2]

# What the line about inputs of 0 bytes ends with: what to pass, a command to run
# and where the help is.
_NO_INPUT_NEXT = (
    "Pass a file with content, as in 'aicomply scan ./file.txt', or pipe content to"
    " 'aicomply scan'. Try 'aicomply --help'."
)

# What every input object of --json says about the package and the pattern pack.
_IDENTITY = {
    "aicomplyVersion": aicomply.__version__,
    "pack": {"version": PACK_VERSION, "sha256": PACK_SHA256},
}


def _pipe_stdin(monkeypatch, data: bytes) -> None:
    """Serve ``data`` as stdin from a pipe, not a terminal."""
    monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(io.BytesIO(data), encoding="utf-8"))


def test_version(capsys):
    assert run(["--version"]) == 0
    assert capsys.readouterr().out.strip() == __import__("aicomply").__version__


def test_help(capsys):
    assert run(["--help"]) == 0
    out = capsys.readouterr().out
    assert "USAGE" in out
    # Top-level help leads with the generic banner, not the scan synopsis.
    assert out.lstrip().startswith("aicomply --")


def test_scan_help_is_scan_scoped(capsys):
    assert run(["scan", "--help"]) == 0
    out = capsys.readouterr().out
    # Scan help must lead with a scan-scoped synopsis (parity with the TS CLI),
    # not fall through to the generic top-level banner.
    assert out.lstrip().startswith("aicomply scan")
    assert "--json" in out
    assert "--quiet" in out
    assert "stdin" in out.lower()


# ``aicomply help`` was rejected as an unknown command (mirror of the TS CLI tests).
@pytest.mark.parametrize(
    ("argv", "same"),
    [
        (["help"], ["--help"]),
        (["help", "help"], ["--help"]),
        (["help", "--help"], ["--help"]),
        (["help", "scan"], ["scan", "--help"]),
    ],
)
def test_help_command_prints_what_the_option_prints(capsys, argv, same):
    assert run(same) == 0
    expected = capsys.readouterr()
    assert expected.err == ""
    assert run(argv) == 0
    assert capsys.readouterr() == expected


def test_help_with_an_unknown_command_exits_2_and_names_it(capsys):
    assert run(["help", "frobnicate"]) == 2
    captured = capsys.readouterr()
    assert (captured.out, captured.err) == (
        "",
        "aicomply: unknown command 'frobnicate'. Try 'aicomply --help'.\n",
    )


# ``aicomply help scan extra`` printed the help of scan and exited 0.
@pytest.mark.parametrize(
    ("argv", "says"),
    [
        (["help", "scan", "extra"], "unexpected argument 'extra' after 'help scan'"),
        (["help", "scan", "extra", "more"], "unexpected argument 'extra' after 'help scan'"),
        (["help", "scan", "extra", "--help"], "unexpected argument 'extra' after 'help scan'"),
        (["help", "scan", "scan"], "unexpected argument 'scan' after 'help scan'"),
        (["help", "help", "extra"], "unexpected argument 'extra' after 'help help'"),
        (["help", "frobnicate", "extra"], "unknown command 'frobnicate'"),
    ],
)
def test_help_with_an_extra_argument_exits_2_and_names_it(capsys, argv, says):
    assert run(argv) == 2
    captured = capsys.readouterr()
    assert (captured.out, captured.err) == ("", f"aicomply: {says}. Try 'aicomply --help'.\n")


# ``aicomply --help bogus``, ``aicomply scan --help extra`` and
# ``aicomply --version extra`` left the argument out and exited 0 (mirror of the
# TS CLI tests).
@pytest.mark.parametrize(
    ("argv", "says"),
    [
        (["--help", "bogus"], "unknown command 'bogus'"),
        (["bogus", "--help"], "unknown command 'bogus'"),
        (["-h", "bogus"], "unknown command 'bogus'"),
        (["bogus", "extra", "--help"], "unknown command 'bogus'"),
        (["--version", "extra"], "unknown command 'extra'"),
        (["bogus", "--version"], "unknown command 'bogus'"),
        (["bogus", "-V"], "unknown command 'bogus'"),
        (["help", "bogus", "--version"], "unknown command 'bogus'"),
        (["scan", "--help", "extra"], "unexpected argument 'extra' with --help"),
        (["scan", "extra", "--help"], "unexpected argument 'extra' with --help"),
        (["--help", "scan", "extra", "more"], "unexpected argument 'extra' with --help"),
        (["scan", "-h", "-"], "unexpected argument '-' with --help"),
        (["scan", "--help", "--", "--json"], "unexpected argument '--json' with --help"),
        (["scan", "--version", "extra"], "unexpected argument 'extra' with --version"),
        (["scan", "extra", "-V"], "unexpected argument 'extra' with --version"),
        (["scan", "--help", "--version", "extra"], "unexpected argument 'extra' with --version"),
        (["scan", "--help", "a\nb"], "unexpected argument 'a\\nb' with --help"),
    ],
)
def test_help_or_version_with_an_extra_argument_exits_2_and_names_it(capsys, argv, says):
    assert run(argv) == 2
    captured = capsys.readouterr()
    assert (captured.out, captured.err) == ("", f"aicomply: {says}. Try 'aicomply --help'.\n")


# An option is not such an argument, and neither is the one command.
@pytest.mark.parametrize(
    ("argv", "same"),
    [
        (["--help", "--json"], ["--help"]),
        (["--help", "scan"], ["scan", "--help"]),
        (["scan", "-q", "--help"], ["scan", "--help"]),
        (["help", "scan", "--help"], ["scan", "--help"]),
        (["help", "scan", "--json"], ["scan", "--help"]),
        (["-V"], ["--version"]),
        (["scan", "--version"], ["--version"]),
        (["--version", "--help"], ["--version"]),
        (["help", "--version"], ["--version"]),
        (["help", "scan", "--version"], ["--version"]),
    ],
)
def test_help_or_version_with_an_option_or_the_command_still_prints(capsys, argv, same):
    assert run(same) == 0
    expected = capsys.readouterr()
    assert expected.out != "" and expected.err == ""
    assert run(argv) == 0
    assert capsys.readouterr() == expected


def test_scan_help_scans_a_file_called_help(tmp_path, monkeypatch, capsys):
    (tmp_path / "help").write_text("SSN 078-05-1120\n")
    monkeypatch.chdir(tmp_path)
    assert run(["scan", "--json", "help"]) == 1
    payload = json.loads(capsys.readouterr().out)
    assert [(p["source"], p["verdict"]) for p in payload] == [("help", "VIOLATION")]


def test_no_command_prints_help_exit_2(capsys):
    assert run([]) == 2
    assert "USAGE" in capsys.readouterr().out


# ``aicomply --json`` printed the help on stdout and exited 2 with nothing on
# stderr: a script got neither JSON nor a message (mirror of the TS CLI tests).
@pytest.mark.parametrize(
    ("argv", "given", "example"),
    [
        (["--json"], "--json", "--json"),
        (["--quiet"], "--quiet", "--quiet"),
        (["-q"], "--quiet", "--quiet"),
        (["--json", "--quiet"], "--json and --quiet", "--json"),
        (["-q", "--json"], "--json and --quiet", "--json"),
        (["--json", "--"], "--json", "--json"),
    ],
)
def test_an_output_option_with_no_command_exits_2_and_says_so(capsys, argv, given, example):
    assert run(argv) == 2
    captured = capsys.readouterr()
    assert (captured.out, captured.err) == (
        "",
        f"aicomply: no command given with {given}; the one command is scan,"
        f" as in 'aicomply scan {example}'. Try 'aicomply --help'.\n",
    )


# No option asks for another output there, so the help is still the answer.
@pytest.mark.parametrize("argv", [[], ["--"]])
def test_no_command_and_no_output_option_still_prints_the_help(capsys, argv):
    assert run(["--help"]) == 0
    the_help = capsys.readouterr().out
    assert run(argv) == 2
    captured = capsys.readouterr()
    assert (captured.out, captured.err) == (the_help, "")


def test_unknown_command_exit_2(capsys):
    assert run(["frobnicate"]) == 2
    assert "unknown command" in capsys.readouterr().err


# ``aicomply clean.txt`` and ``aicomply --json -`` named the input as an unknown
# command and did not say that scan was the command left out (mirror of the TS
# CLI tests).
# Names with a character outside ASCII: the first six read the same in a shell
# as they are written, the last four hold a character that is not seen as what
# it is (a no-break space, an ideographic space, a zero-width joiner, a
# right-to-left override).
OUTSIDE_ASCII = [
    "é.txt",
    "e\u0301.txt",
    "-é.txt",
    "日本語.txt",
    "📊.txt",
    "«a»—b….txt",
    "a\u00a0b.txt",
    "a\u3000b.txt",
    "a\u200db.txt",
    "a\u202eb.txt",
]

# Names with a character that the Unicode tables call a letter, a mark or a
# symbol and that shows as blank or as nothing: the Hangul filler, the Braille
# blank, the combining grapheme joiner, a Hangul choseong filler, a variation
# selector after a heart, the halfwidth Hangul filler and the object
# replacement character.
UNSEEN = [
    "a\u3164b.txt",
    "a\u2800b.txt",
    "a\u034fb.txt",
    "a\u115fb.txt",
    "\u2764\ufe0f.txt",
    "a\uffa0b.txt",
    "a\ufffcb.txt",
]


@pytest.fixture
def no_scan_dir(tmp_path, monkeypatch):
    for name in ["clean.txt", "-notes.txt", "my notes.txt", "\u2764.txt", *OUTSIDE_ASCII, *UNSEEN]:
        (tmp_path / name).write_text("hello\n", encoding="utf-8")
    (tmp_path / "reports").mkdir()
    monkeypatch.chdir(tmp_path)
    return tmp_path


@pytest.mark.parametrize(
    ("argv", "word", "example"),
    [
        (["clean.txt"], "clean.txt", "aicomply scan clean.txt"),
        (["--json", "clean.txt"], "clean.txt", "aicomply scan clean.txt"),
        (["clean.txt", "other.txt", "-q"], "clean.txt", "aicomply scan clean.txt"),
        (["./clean.txt"], "./clean.txt", "aicomply scan ./clean.txt"),
        (["clean.txt", "--help"], "clean.txt", "aicomply scan clean.txt"),
        (["-"], "-", "aicomply scan -"),
        (["--json", "-"], "-", "aicomply scan -"),
        (["--", "-"], "-", "aicomply scan -"),
        # After --, where a name that starts with - is an input.
        (["--", "-notes.txt"], "-notes.txt", "aicomply scan -- -notes.txt"),
        # A shell would read this name as two words, so the line does not print it as one.
        (["my notes.txt"], "my notes.txt", "aicomply scan <file>"),
        # A character outside ASCII has no meaning to a shell: a letter, with its
        # mark or as one character, a digit, a punctuation sign or a symbol is printed.
        (["é.txt"], "é.txt", "aicomply scan é.txt"),
        (["--json", "é.txt"], "é.txt", "aicomply scan é.txt"),
        (["./é.txt"], "./é.txt", "aicomply scan ./é.txt"),
        (["e\u0301.txt"], "e\u0301.txt", "aicomply scan e\u0301.txt"),
        (["--", "-é.txt"], "-é.txt", "aicomply scan -- -é.txt"),
        (["日本語.txt"], "日本語.txt", "aicomply scan 日本語.txt"),
        (["📊.txt"], "📊.txt", "aicomply scan 📊.txt"),
        (["«a»—b….txt"], "«a»—b….txt", "aicomply scan «a»—b….txt"),
        # One that is not seen as what it is, a space or a format character, is not.
        (["a\u00a0b.txt"], "a\u00a0b.txt", "aicomply scan <file>"),
        (["a\u3000b.txt"], "a\u3000b.txt", "aicomply scan <file>"),
        (["a\u200db.txt"], "a\u200db.txt", "aicomply scan <file>"),
        (["a\u202eb.txt"], "a\\u202eb.txt", "aicomply scan <file>"),
        # Nor is one that the tables call a letter, a mark or a symbol and that
        # shows as blank or as nothing: the name would look as if it held a
        # space, or nothing, in its place.
        *[([name], name, "aicomply scan <file>") for name in UNSEEN],
        (["--json", "a\u3164b.txt"], "a\u3164b.txt", "aicomply scan <file>"),
        (["./a\u2800b.txt"], "./a\u2800b.txt", "aicomply scan <file>"),
        # The heart with no variation selector after it is a symbol that is seen.
        (["\u2764.txt"], "\u2764.txt", "aicomply scan \u2764.txt"),
    ],
)
def test_an_input_in_the_place_of_the_command_names_scan(no_scan_dir, capsys, argv, word, example):
    assert run(argv) == 2
    captured = capsys.readouterr()
    assert (captured.out, captured.err) == (
        "",
        f"aicomply: unknown command '{word}'; the one command is scan,"
        f" as in '{example}'. Try 'aicomply --help'.\n",
    )


# No input there: a word that names no file, a directory, which scan does not
# read, and the topic of help, which was not given to be scanned.
@pytest.mark.parametrize(
    ("argv", "word"),
    [
        (["missing.txt"], "missing.txt"),
        (["frobnicate"], "frobnicate"),
        (["reports"], "reports"),
        (["help", "clean.txt"], "clean.txt"),
        (["help", "-"], "-"),
        (["a\0b"], "a\\u0000b"),
    ],
)
def test_a_word_that_is_no_input_is_still_an_unknown_command(no_scan_dir, capsys, argv, word):
    assert run(argv) == 2
    captured = capsys.readouterr()
    assert (captured.out, captured.err) == (
        "",
        f"aicomply: unknown command '{word}'. Try 'aicomply --help'.\n",
    )


# Each character that is not seen although its category is that of a letter, a
# mark or a symbol: those a display leaves out by default
# (Default_Ignorable_Code_Point, which the TS CLI reads from the tables of
# Node.js) and the four blanks that are none of those.
NOT_SEEN = [
    0x034F,
    0x115F,
    0x1160,
    0x17B4,
    0x17B5,
    0x180B,
    0x180C,
    0x180D,
    0x180F,
    0x3164,
    *range(0xFE00, 0xFE10),
    0xFFA0,
    *range(0xE0100, 0xE01F0),
    0x2800,
    0xFFFC,
    0x16FE4,
    0x1D159,
]


def test_a_name_with_a_character_that_is_not_seen_is_not_a_plain_name():
    from aicomply.cli import _is_plain_name

    assert [f"U+{cp:04X}" for cp in NOT_SEEN if _is_plain_name(f"a{chr(cp)}b.txt")] == []
    assert [f"U+{cp:04X}" for cp in NOT_SEEN if _is_plain_name(chr(cp))] == []


# The characters beside them in the tables are seen, and are still printed: a
# combining mark, Hangul letters, Khmer vowel signs, a Braille pattern with a
# dot, a halfwidth Hangul letter, the replacement character.
@pytest.mark.parametrize(
    "cp", [0x034E, 0x0350, 0x1100, 0x1161, 0x17B6, 0x2801, 0x3165, 0x3163, 0xFFA1, 0xFFFD, 0x1D15A]
)
def test_a_character_beside_one_that_is_not_seen_is_part_of_a_plain_name(cp):
    from aicomply.cli import _is_plain_name

    assert _is_plain_name(f"a{chr(cp)}b.txt")


def test_scan_added_as_the_line_says_scans_a_name_outside_ascii(no_scan_dir, capsys):
    assert run(["scan", "--json", "é.txt"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert [(p["source"], p["verdict"]) for p in payload] == [("é.txt", "CLEAN")]


def test_scan_added_as_the_line_says_scans_the_input(no_scan_dir, capsys):
    assert run(["scan", "--json", "clean.txt"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert [(p["source"], p["verdict"]) for p in payload] == [("clean.txt", "CLEAN")]


def test_unknown_option_exit_2(capsys):
    assert run(["scan", "--bogus"]) == 2
    assert "unknown option" in capsys.readouterr().err


def test_unknown_option_points_to_help_as_unknown_command_does(tmp_path, capsys):
    card = tmp_path / "card.txt"
    card.write_text("x\n")
    assert run(["scan", "--bogus", str(card)]) == 2
    captured = capsys.readouterr()
    assert (captured.out, captured.err) == (
        "",
        "aicomply: unknown option '--bogus'. Try 'aicomply --help'.\n",
    )


def test_scan_clean_file_exit_0(tmp_path, capsys):
    f = tmp_path / "clean.txt"
    f.write_text("The weather is nice. Order 300843 shipped.")
    assert run(["scan", str(f)]) == 0
    out = capsys.readouterr().out
    assert "CLEAN" in out


# CLEAN states what the layers that ran found. It is also the verdict for an
# input the README lists as not detected, so it must never read as a statement
# that the content is safe.
def test_clean_verdict_states_what_was_checked(tmp_path, capsys):
    f = tmp_path / "clean.txt"
    f.write_text("The weather is nice today.")
    assert run(["scan", str(f)]) == 0
    out = capsys.readouterr().out
    assert out.rstrip().splitlines()[-1] == (
        "Verdict: CLEAN  ·  no findings from the layers that ran."
    )


def test_soft_hyphen_ssn_is_not_called_safe(tmp_path, capsys):
    f = tmp_path / "soft-hyphen.txt"
    f.write_text("SSN 12­3-45-6789\n", encoding="utf-8")
    run(["scan", str(f)])
    verdict_line = capsys.readouterr().out.rstrip().splitlines()[-1]
    assert verdict_line.startswith("Verdict: ")
    assert "safe" not in verdict_line.lower()


# The pattern pack has no class for an email address, a phone number, a postal
# address, a date or a name, so content holding only those is CLEAN. The
# per-input line names what was checked, not "no PII".
def test_clean_input_names_the_pattern_classes_checked(tmp_path, capsys):
    email = "@".join(["jane.doe", "example.com"])
    phone = "(303) 555-0142"
    f = tmp_path / "contact.txt"
    f.write_text(f"Reach me at {email} or {phone}\n")
    assert run(["scan", str(f)]) == 0
    out = capsys.readouterr().out
    line = next((ln for ln in out.splitlines() if str(f) in ln), "")
    assert "CLEAN" in line
    assert "PII" not in line
    assert f" {len(PATTERN_TYPES)} pattern classes " in line
    assert "safe" not in line.lower()


def test_help_names_the_pattern_classes_and_links_what_is_not_detected(capsys):
    for argv in (["--help"], ["scan", "--help"]):
        assert run(argv) == 0
        out = capsys.readouterr().out
        assert "docs/detection.md" in out
        assert "Detects PII," not in out
        assert "(PII, credentials, regulated data)" not in out
    # The per-input CLEAN line says `aicomply --help` lists the classes.
    assert run(["--help"]) == 0
    out = capsys.readouterr().out
    for t in PATTERN_TYPES:
        assert re.search(rf"^  {t} +\S", out, re.MULTILINE), t
    assert re.search(r"e-?mail addresses", out, re.IGNORECASE)
    assert "phone numbers" in out


def test_help_describes_exit_code_0_as_what_was_checked(capsys):
    for argv in (["--help"], ["scan", "--help"]):
        assert run(argv) == 0
        out = capsys.readouterr().out
        assert "  0  CLEAN          no findings from the layers that ran\n" in out
        assert "safe" not in out.lower()


def test_scan_pii_file_exit_1(tmp_path, capsys):
    f = tmp_path / "pii.txt"
    f.write_text("SSN 516-81-3086 and AKIA7IEO7LTOBPA48822")
    assert run(["scan", str(f)]) == 1
    out = capsys.readouterr().out
    assert "VIOLATION" in out
    # never prints the raw secret
    assert "AKIA7IEO7LTOBPA48822" not in out


def test_scan_json_output(tmp_path, capsys):
    f = tmp_path / "pii.txt"
    f.write_text("card 4111111111111111 here")
    assert run(["scan", str(f), "--json"]) == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload[0]["verdict"] == "VIOLATION"
    assert payload[0]["findings"][0]["type"] == "PAN"
    assert "maskedValue" in payload[0]["findings"][0]
    assert "4111111111111111" not in json.dumps(payload)
    assert payload[0]["findings"][0]["view"] == "normalized"


# json.dumps escaped the masked value as "•••"; the TS CLI's
# JSON.stringify prints the characters themselves.
def test_json_prints_the_masked_value_unescaped(tmp_path, capsys):
    f = tmp_path / "pii.txt"
    f.write_text("SSN 078-05-1120\n")
    assert run(["scan", str(f), "--json"]) == 1
    out = capsys.readouterr().out
    assert '"maskedValue": "•••"' in out
    assert "\\u" not in out


_TS_CLI = _REPO_ROOT / "dist" / "cli.js"


@pytest.mark.skipif(
    shutil.which("node") is None or not _TS_CLI.is_file(),
    reason="needs node and the built TS CLI (npm run build)",
)
def test_json_bytes_match_the_ts_cli_on_a_file_with_a_finding(tmp_path):
    (tmp_path / "f.txt").write_bytes("SSN 078-05-1120\né\n".encode())
    ts = subprocess.run(
        ["node", str(_TS_CLI), "scan", "--json", "f.txt"],
        capture_output=True,
        cwd=tmp_path,
        timeout=60,
        check=False,
    )
    py = subprocess.run(
        [sys.executable, "-m", "aicomply", "scan", "--json", "f.txt"],
        capture_output=True,
        cwd=tmp_path,
        env={**os.environ, "PYTHONPATH": _PACKAGE_PARENT, "PYTHONIOENCODING": "utf-8"},
        timeout=60,
        check=False,
    )
    assert (ts.returncode, py.returncode) == (1, 1)
    assert b'"maskedValue": "\xe2\x80\xa2\xe2\x80\xa2\xe2\x80\xa2"' in ts.stdout
    # Each package names its own version, on the one line where the bytes may
    # differ; every other byte, the pack and the pattern id with them, is equal.
    ts_version = json.loads((_REPO_ROOT / "package.json").read_text(encoding="utf-8"))["version"]
    ts_line = f'    "aicomplyVersion": "{ts_version}",\n'.encode()
    py_line = f'    "aicomplyVersion": "{aicomply.__version__}",\n'.encode()
    assert (ts.stdout.count(ts_line), py.stdout.count(py_line)) == (1, 1)
    assert py.stdout.replace(py_line, ts_line) == ts.stdout
    assert b'"patternId": "ssn"' in py.stdout
    assert f'"sha256": "{PACK_SHA256}"'.encode() in py.stdout


# The report was written as text to sys.stdout, which encodes in the locale's
# encoding or PYTHONIOENCODING's. ascii, latin-1, cp932 and KOI8-R have no code
# for the "•" of the masked value, so --json printed nothing and the run exited
# 2; cp1252 wrote it as the byte 0x95. The TS CLI prints UTF-8 under a latin-1
# locale as well, so each of these gets the bytes a UTF-8 stdout gets.
_NOT_UTF8_STDOUT_ENCODINGS = ["ascii", "latin-1", "cp1252", "cp932", "koi8-r"]


@pytest.mark.parametrize("flags", [["--json"], []], ids=["json", "human"])
@pytest.mark.parametrize("encoding", _NOT_UTF8_STDOUT_ENCODINGS)
def test_report_is_the_utf8_bytes_on_a_stdout_in_another_encoding(
    tmp_path, capsys, encoding, flags
):
    f = tmp_path / "f.txt"
    f.write_text("SSN 078-05-1120\n")
    assert run(["scan", str(f), *flags]) == 1
    utf8 = capsys.readouterr().out.encode("utf-8")
    assert "•••".encode() in utf8
    stdout = io.TextIOWrapper(io.BytesIO(), encoding=encoding)
    with contextlib.redirect_stdout(stdout):
        assert run(["scan", str(f), *flags]) == 1
    stdout.flush()
    assert stdout.buffer.getvalue() == utf8


def test_json_under_pythonioencoding_ascii_or_latin1_prints_the_utf8_report(tmp_path):
    (tmp_path / "f.txt").write_text("SSN 078-05-1120\n")

    def scan(encoding: str) -> subprocess.CompletedProcess[bytes]:
        return subprocess.run(
            [sys.executable, "-m", "aicomply", "scan", "--json", "f.txt"],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            cwd=tmp_path,
            env={**os.environ, "PYTHONPATH": _PACKAGE_PARENT, "PYTHONIOENCODING": encoding},
            timeout=60,
            check=False,
        )

    utf8 = scan("utf-8")
    assert (utf8.returncode, utf8.stderr) == (1, b"")
    assert b'"maskedValue": "\xe2\x80\xa2\xe2\x80\xa2\xe2\x80\xa2"' in utf8.stdout
    for encoding in ("ascii", "latin-1"):
        result = scan(encoding)
        assert (result.returncode, result.stderr, result.stdout) == (1, b"", utf8.stdout)


def test_json_prints_null_view_for_a_finding_without_one(capsys):
    # A Guard finding does not come from a content view; the JSON used to
    # default it to "normalized", claiming a canonicalization that never ran.
    guard = Violation(
        type="tool_misuse", value="***GUARD***", start=0, end=1,
        confidence=1.0, classifier="guard",
    )
    result = ComplyResult(
        verdict="VIOLATION",
        violations=[guard],
        classifier_results={
            "regex": ClassifierResult(classifier="regex", verdict="CLEAN"),
            "guard": ClassifierResult(classifier="guard", verdict="VIOLATION", violations=[guard]),
        },
    )
    _render_json([_Source(label="x.txt", content="c", byte_count=1)], [result])
    payload = json.loads(capsys.readouterr().out)
    assert "view" in payload[0]["findings"][0]
    assert payload[0]["findings"][0]["view"] is None


# Each finding of a pattern match names the pack pattern that matched, and each
# input object the package version and the pack (mirror of the TS CLI tests).
_VALUES = [
    "078-05-1120",
    "4111111111111111",
    "AKIAIOSFODNN7EXAMPLE",
    "CUI//SP-PRVCY",
    "DE89370400440532013000",
    "AB1234567",
    "A12345678",
    "1234567893",
    "Ab3dEf6hIj9kLm2nOp5q",
]
_MIXED = (
    f"SSN {_VALUES[0]}\ncard {_VALUES[1]}\naws key {_VALUES[2]}\n{_VALUES[3]}\n"
    f"IBAN: {_VALUES[4]}\nPassport: {_VALUES[5]}\nMRN: {_VALUES[6]}\nNPI: {_VALUES[7]}\n"
    f"api_key = {_VALUES[8]}\n"
)


def _assert_pack_pattern(finding: dict) -> None:
    """Fails for a finding of a pattern match that names no pattern of the pack,
    or one of another class."""
    class_of = {p.id: p.type for p in PATTERNS}
    assert isinstance(finding.get("patternId"), str)
    assert finding["patternId"] in class_of
    assert class_of[finding["patternId"]] == finding["type"]


def test_json_names_on_each_finding_of_a_pattern_match_the_pack_pattern(tmp_path, capsys):
    f = tmp_path / "pattern-ids.txt"
    f.write_text(_MIXED)
    assert run(["scan", str(f), "--json"]) == 1
    out = capsys.readouterr().out
    payload = json.loads(out)
    assert isinstance(payload, list)
    matches = [x for x in payload[0]["findings"] if x["view"] is not None]
    for finding in matches:
        _assert_pack_pattern(finding)
    assert sorted((x["type"], x["patternId"]) for x in matches) == [
        ("CREDENTIAL", "aws-access-key-id"),
        ("CREDENTIAL", "generic-key-assignment"),
        ("CUI", "cui-marking"),
        ("IBAN", "iban"),
        ("MRN", "mrn"),
        ("NPI", "npi"),
        ("PAN", "pan"),
        ("PASSPORT", "passport"),
        ("SSN", "ssn"),
    ]
    # The id names the pattern; the value stays masked, with no part of it printed.
    for value in _VALUES:
        assert value not in out
    assert {x["maskedValue"] for x in payload[0]["findings"]} == {"•••"}


def test_json_names_the_pattern_on_a_finding_from_a_decoded_view(tmp_path, capsys):
    f = tmp_path / "b64.txt"
    f.write_text("note\n" + base64.b64encode(b"My SSN is 078-05-1120").decode() + "\n")
    assert run(["scan", str(f), "--json"]) == 1
    matches = [
        x for x in json.loads(capsys.readouterr().out)[0]["findings"] if x["view"] is not None
    ]
    assert [(x["type"], x["patternId"], x["view"]) for x in matches] == [
        ("SSN", "ssn", "decoded-base64")
    ]


def test_json_prints_null_pattern_id_for_a_finding_that_is_not_a_pattern_match(capsys):
    guard = Violation(
        type="tool_misuse", value="***GUARD***", start=0, end=1,
        confidence=1.0, classifier="guard",
    )
    result = ComplyResult(
        verdict="VIOLATION",
        violations=[guard],
        classifier_results={
            "regex": ClassifierResult(classifier="regex", verdict="CLEAN"),
            "guard": ClassifierResult(classifier="guard", verdict="VIOLATION", violations=[guard]),
        },
    )
    _render_json([_Source(label="x.txt", content="c", byte_count=1)], [result])
    finding = json.loads(capsys.readouterr().out)[0]["findings"][0]
    assert "patternId" in finding
    assert finding["patternId"] is None


@pytest.mark.parametrize("pattern_id", [None, "ssn-v2", "pan", 7])
def test_the_check_on_a_finding_fails_for_a_missing_or_unknown_pattern_id(pattern_id):
    finding = {"type": "SSN", "view": "normalized", "classifier": "regex"}
    _assert_pack_pattern({**finding, "patternId": "ssn"})
    with pytest.raises(AssertionError):
        _assert_pack_pattern(finding)
    with pytest.raises(AssertionError):
        _assert_pack_pattern({**finding, "patternId": pattern_id})


def test_json_names_the_package_version_and_the_pack_on_every_input_object(tmp_path, capsys):
    dirty = tmp_path / "dirty.txt"
    dirty.write_text("SSN 078-05-1120\n")
    clean = tmp_path / "clean.txt"
    clean.write_text("nothing sensitive here\n")
    empty = tmp_path / "empty.txt"
    empty.write_text("")
    missing = tmp_path / "missing.txt"
    assert run(["scan", str(dirty), str(clean), str(empty), str(missing), "--json"]) == 1
    payload = json.loads(capsys.readouterr().out)
    assert isinstance(payload, list)
    assert [x["verdict"] for x in payload] == ["VIOLATION", "CLEAN", "EMPTY", "UNREADABLE"]

    # Read here from the pack file itself, apart from the loader's constants.
    pack_bytes = (package_files("aicomply") / "pack" / "patterns.json").read_bytes()
    sha256 = hashlib.sha256(pack_bytes).hexdigest()
    assert re.fullmatch(r"[0-9a-f]{64}", sha256)
    for entry in payload:
        assert entry["aicomplyVersion"] == aicomply.__version__
        assert entry["pack"] == {
            "version": json.loads(pack_bytes)["packVersion"],
            "sha256": sha256,
        }


# The value is masked, so a finding's location is the only thing a user can
# search for in a long log or a staged diff (mirror of the TS CLI tests).
_LINE3 = "ticket: SSN 078-05-1120 on file"
_LOCATED = f"line one\nline two\n{_LINE3}\n"
_COLUMN = _LINE3.index("078-05-1120") + 1


def test_finding_line_ends_with_line_and_column(tmp_path, capsys):
    f = tmp_path / "located.txt"
    f.write_text(_LOCATED)
    assert run(["scan", str(f)]) == 1
    lines = capsys.readouterr().out.split("\n")
    finding = next(line for line in lines if line.startswith("    SSN "))
    assert finding.endswith(f"layer regex  line 3 col {_COLUMN}")


def test_json_finding_carries_line_and_column(tmp_path, capsys):
    f = tmp_path / "located.txt"
    f.write_text(_LOCATED)
    assert run(["scan", str(f), "--json"]) == 1
    finding = json.loads(capsys.readouterr().out)[0]["findings"][0]
    assert finding["type"] == "SSN"
    assert finding["line"] == 3
    assert finding["column"] == _COLUMN
    assert list(finding) == [
        "type", "patternId", "maskedValue", "confidence", "classifier", "view", "line", "column",
    ]


def test_json_prints_null_location_for_a_finding_without_one(capsys):
    guard = Violation(
        type="tool_misuse", value="***GUARD***", start=0, end=1,
        confidence=1.0, classifier="guard",
    )
    result = ComplyResult(
        verdict="VIOLATION",
        violations=[guard],
        classifier_results={
            "regex": ClassifierResult(classifier="regex", verdict="CLEAN"),
            "guard": ClassifierResult(classifier="guard", verdict="VIOLATION", violations=[guard]),
        },
    )
    _render_json([_Source(label="x.txt", content="line one\nline two\n", byte_count=18)], [result])
    finding = json.loads(capsys.readouterr().out)[0]["findings"][0]
    assert finding["line"] is None
    assert finding["column"] is None


# The column counts code points, as the TS CLI does: a character outside the
# Basic Multilingual Plane is one column (mirror of the TS CLI tests).
_EMOJI = "\U0001F600"


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        (f"{_EMOJI}{_EMOJI} SSN 078-05-1120", (1, 8)),
        (f"{_EMOJI}{_EMOJI}\nSSN 078-05-1120", (2, 5)),
        # A lone high surrogate, then an emoji.
        (f"\ud83d{_EMOJI} SSN 078-05-1120", (1, 8)),
    ],
)
def test_locate_counts_the_column_in_code_points(text, expected):
    assert _locate(text, text.index("078-05-1120")) == expected


@pytest.mark.parametrize(
    ("data", "expected"),
    [
        # A lone CR is not a line break: it stays the last character of line 1.
        (b"ab\rSSN 078-05-1120\n", (1, 8)),
        (b"ab\r\nSSN 078-05-1120\n", (2, 5)),
    ],
)
def test_named_file_and_stdin_locate_a_finding_after_a_cr_alike(
    tmp_path, capsys, monkeypatch, data, expected
):
    f = tmp_path / "cr.txt"
    f.write_bytes(data)
    assert run(["scan", str(f), "--json"]) == 1
    named = json.loads(capsys.readouterr().out)[0]["findings"][0]
    _pipe_stdin(monkeypatch, data)
    assert run(["scan", "--json"]) == 1
    piped = json.loads(capsys.readouterr().out)[0]["findings"][0]
    assert (named["line"], named["column"]) == expected
    assert (piped["line"], piped["column"]) == expected


def test_column_counts_a_character_outside_the_bmp_once(tmp_path, capsys):
    f = tmp_path / "located-emoji.txt"
    f.write_text(f"{_EMOJI}{_EMOJI} SSN 078-05-1120\n", encoding="utf-8")
    assert run(["scan", str(f), "--json"]) == 1
    finding = json.loads(capsys.readouterr().out)[0]["findings"][0]
    assert (finding["type"], finding["line"], finding["column"]) == ("SSN", 1, 8)
    assert run(["scan", str(f)]) == 1
    lines = capsys.readouterr().out.split("\n")
    finding_line = next(line for line in lines if line.startswith("    SSN "))
    assert finding_line.endswith("layer regex  line 1 col 8")


# The human output printed the findings of an input in the order comply() gives
# them, highest confidence first: lines 3, 2, 7, 4, 6, 5 and 1 of the file below.
# A finding line also had room for a type of 12 characters, which a Guard class
# such as exfiltration_pattern (20) overflowed (mirror of the TS CLI tests).
def _finding_lines(out: str) -> list[str]:
    return [line for line in out.split("\n") if re.match(r" {4}\S", line)]


def test_human_output_prints_the_findings_of_an_input_by_line_then_column(tmp_path, capsys):
    f = tmp_path / "seven.txt"
    f.write_text(
        "Record: Passport-SW232303697.\n"
        "Record: SSN 078-05-1120.\n"
        "Record: CUI//BASIC.\n"
        "Record: MRN-L704K9.\n"
        "Record: NPI: 6928576605.\n"
        "Record: DE53083497798682044097.\n"
        "Record: card 4111 1111 1111 1111, SSN 219-09-9999.\n"
    )
    assert run(["scan", str(f)]) == 1
    printed = []
    for line in _finding_lines(capsys.readouterr().out):
        m = re.match(r" {4}(\S+) .* line (\d+) col (\d+)$", line)
        assert m, line
        printed.append((m.group(1), int(m.group(2)), int(m.group(3))))
    assert printed == [
        ("PASSPORT", 1, 18),
        ("SSN", 2, 13),
        ("CUI", 3, 9),
        ("MRN", 4, 13),
        ("NPI", 5, 14),
        ("IBAN", 6, 9),
        ("PAN", 7, 14),
        ("SSN", 7, 39),
    ]


_ORDER_CONTENT = "line one\nSSN 078-05-1120\n"
_ORDER_SSN = Violation(
    type="SSN", value="078-...20", start=13, end=24, confidence=0.95, classifier="regex",
    view="normalized", original_start=13, original_end=24,
)


def _guard_violation(attack_class: str) -> Violation:
    return Violation(
        type=attack_class, value=attack_class, start=0, end=len(_ORDER_CONTENT),
        confidence=0.9, classifier="guard",
    )


def _render_violations(violations: list[Violation]) -> list[str]:
    result = ComplyResult(
        verdict="VIOLATION",
        violations=violations,
        classifier_results={
            "regex": ClassifierResult(classifier="regex", verdict="VIOLATION"),
            "guard": ClassifierResult(classifier="guard", verdict="VIOLATION"),
        },
    )
    source = _Source(label="x.txt", content=_ORDER_CONTENT, byte_count=len(_ORDER_CONTENT))
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        _render_human([source], [result])
    return _finding_lines(out.getvalue())


def test_human_output_prints_a_finding_without_a_location_after_the_located_ones():
    lines = _render_violations([_guard_violation("tool_misuse"), _ORDER_SSN])
    assert [line.split()[0] for line in lines] == ["SSN", "tool_misuse"]
    assert lines[0].endswith("layer regex  line 2 col 5")
    assert lines[1].endswith("layer guard")


def test_human_output_widens_the_type_column_to_the_longest_type_printed():
    lines = _render_violations(
        [_ORDER_SSN, _guard_violation("exfiltration_pattern"), _guard_violation("prompt_injection")]
    )
    assert len(lines) == 3
    assert re.match(r" {4}SSN {18}••• ", lines[0])
    assert re.match(r" {4}exfiltration_pattern ••• ", lines[1])
    assert re.match(r" {4}prompt_injection {5}••• ", lines[2])


# A file of 50,000 SSN lines printed 50,010 lines: one per finding (mirror of
# the TS CLI tests).
_SSN_LINE = "My SSN is 123-45-6789\n"
_CARD_LINE = "card 4111111111111111\n"


def _type_and_line(line: str) -> tuple[str, str] | None:
    m = re.match(r" {4}(\S+) .* line (\d+) col \d+$", line)
    return (m.group(1), m.group(2)) if m else None


def test_human_output_lists_the_first_50_findings_and_counts_the_rest_by_type(tmp_path, capsys):
    # After the first 50 come 2 SSNs, then 3 card numbers.
    f = tmp_path / "fifty-five.txt"
    f.write_text(_SSN_LINE * 52 + _CARD_LINE * 3)
    assert run(["scan", str(f)]) == 1
    out = capsys.readouterr().out
    assert f"  VIOLATION  {f}   55 findings\n" in out
    lines = _finding_lines(out)
    assert len(lines) == 51
    assert [_type_and_line(line) for line in lines[:50]] == [("SSN", str(i)) for i in range(1, 51)]
    assert lines[50] == "    ... 5 more (PAN 3, SSN 2); use --json for all"
    assert re.match(
        r"Verdict: VIOLATION {2}· {2}55 findings across 1 input\. ", out.rstrip().split("\n")[-1]
    )

    assert run(["scan", str(f), "--json"]) == 1
    assert len(json.loads(capsys.readouterr().out)[0]["findings"]) == 55


def test_human_output_names_types_of_equal_count_in_the_order_they_first_appear(tmp_path, capsys):
    f = tmp_path / "fifty-four.txt"
    f.write_text(_SSN_LINE * 52 + _CARD_LINE * 2)
    assert run(["scan", str(f)]) == 1
    lines = _finding_lines(capsys.readouterr().out)
    assert lines[-1] == "    ... 4 more (SSN 2, PAN 2); use --json for all"


def test_human_output_lists_all_of_50_findings_and_the_first_50_of_each_input(tmp_path, capsys):
    fifty = tmp_path / "fifty.txt"
    fifty.write_text(_SSN_LINE * 50)
    more = tmp_path / "fifty-one.txt"
    more.write_text(_SSN_LINE * 51)
    assert run(["scan", str(fifty), str(more)]) == 1
    lines = _finding_lines(capsys.readouterr().out)
    assert len(lines) == 101
    first_50 = [("SSN", str(i)) for i in range(1, 51)]
    assert [_type_and_line(line) for line in lines[:50]] == first_50
    assert [_type_and_line(line) for line in lines[50:100]] == first_50
    assert lines[100] == "    ... 1 more (SSN 1); use --json for all"


def test_scan_help_says_how_many_findings_of_an_input_the_report_lists(capsys):
    assert run(["scan", "--help"]) == 0
    assert (
        "The report lists the first 50 findings of each input and counts the rest by\n"
        "type; --json lists every finding.\n"
    ) in capsys.readouterr().out


@pytest.mark.skipif(
    shutil.which("node") is None or not _TS_CLI.is_file(),
    reason="needs node and the built TS CLI (npm run build)",
)
def test_human_output_lists_the_findings_the_ts_cli_lists_on_a_file_of_55(tmp_path):
    (tmp_path / "f.txt").write_text(_SSN_LINE * 52 + _CARD_LINE * 3)
    ts = subprocess.run(
        ["node", str(_TS_CLI), "scan", "f.txt"],
        capture_output=True,
        cwd=tmp_path,
        timeout=60,
        check=False,
    )
    py = subprocess.run(
        [sys.executable, "-m", "aicomply", "scan", "f.txt"],
        capture_output=True,
        cwd=tmp_path,
        env={**os.environ, "PYTHONPATH": _PACKAGE_PARENT, "PYTHONIOENCODING": "utf-8"},
        timeout=60,
        check=False,
    )
    assert (ts.returncode, py.returncode) == (1, 1)
    ts_lines = _finding_lines(ts.stdout.decode())
    assert len(ts_lines) == 51
    assert _finding_lines(py.stdout.decode()) == ts_lines


#: Assembled at run time, so this file holds no key-shaped text.
_GOOGLE_KEY = "".join(["AI", "za"]) + "Sy" + "x" * 33
_GOOGLE_LINE = f"GOOGLE_MAPS_KEY={_GOOGLE_KEY}\n".encode()


def test_scan_quiet_of_a_line_assigning_a_google_api_key_on_stdin(monkeypatch, capsys):
    _pipe_stdin(monkeypatch, _GOOGLE_LINE)
    assert run(["scan", "-q"]) == 1
    captured = capsys.readouterr()
    assert (captured.out, captured.err) == ("VIOLATION\n", "")


def test_scan_json_of_a_line_assigning_a_google_api_key_masks_the_value(monkeypatch, capsys):
    _pipe_stdin(monkeypatch, _GOOGLE_LINE)
    assert run(["scan", "--json"]) == 1
    out = capsys.readouterr().out
    assert _GOOGLE_KEY not in out
    (report,) = json.loads(out)
    assert (report["source"], report["verdict"]) == ("(stdin)", "VIOLATION")
    (finding,) = report["findings"]
    assert (finding["type"], finding["confidence"]) == ("CREDENTIAL", 0.98)
    assert (finding["line"], finding["column"]) == (1, 17)
    assert "x" not in finding["maskedValue"]


def test_scan_report_of_a_line_assigning_a_google_api_key_has_one_credential_row(
    monkeypatch, capsys
):
    _pipe_stdin(monkeypatch, _GOOGLE_LINE)
    assert run(["scan"]) == 1
    out = capsys.readouterr().out
    assert _GOOGLE_KEY not in out
    assert len([row for row in out.splitlines() if row.lstrip().startswith("CREDENTIAL")]) == 1
    assert "safe to forward" not in out


#: A FAKE Slack bot token, assembled at run time from fragments, so this file
#: holds no token-shaped text: xoxb, a 12-digit id, a 13-digit id and 24 letters.
_SLACK_TOKEN = "-".join(["".join(["xo", "xb"]), "1" * 12, "2" * 13, "FAKE" + "x" * 20])
_SLACK_LINE = f"SLACK={_SLACK_TOKEN}\n".encode()


def test_scan_quiet_of_a_line_assigning_a_slack_bot_token_on_stdin(monkeypatch, capsys):
    _pipe_stdin(monkeypatch, _SLACK_LINE)
    assert run(["scan", "-q"]) == 1
    captured = capsys.readouterr()
    assert (captured.out, captured.err) == ("VIOLATION\n", "")


def test_scan_json_of_a_line_assigning_a_slack_bot_token_masks_the_value(monkeypatch, capsys):
    _pipe_stdin(monkeypatch, _SLACK_LINE)
    assert run(["scan", "--json"]) == 1
    out = capsys.readouterr().out
    assert _SLACK_TOKEN not in out
    assert "FAKE" not in out
    (report,) = json.loads(out)
    assert (report["source"], report["verdict"]) == ("(stdin)", "VIOLATION")
    (finding,) = report["findings"]
    assert (finding["type"], finding["confidence"]) == ("CREDENTIAL", 0.98)
    assert (finding["line"], finding["column"]) == (1, 7)
    assert not set("x12") & set(finding["maskedValue"])


def test_scan_report_of_a_line_assigning_a_slack_bot_token_has_one_credential_row(
    monkeypatch, capsys
):
    _pipe_stdin(monkeypatch, _SLACK_LINE)
    assert run(["scan"]) == 1
    out = capsys.readouterr().out
    assert _SLACK_TOKEN not in out
    assert "FAKE" not in out
    assert len([row for row in out.splitlines() if row.lstrip().startswith("CREDENTIAL")]) == 1
    assert "safe to forward" not in out


def test_scan_quiet(tmp_path, capsys):
    f = tmp_path / "pii.txt"
    f.write_text("SSN 516-81-3086")
    assert run(["scan", str(f), "--quiet"]) == 1
    assert capsys.readouterr().out.strip() == "VIOLATION"


# --json printed its report and dropped --quiet without a word.
@pytest.mark.parametrize("flags", [["--json", "--quiet"], ["-q", "--json"]])
def test_json_with_quiet_prints_the_json_and_says_json_takes_precedence(tmp_path, capsys, flags):
    f = tmp_path / "pii.txt"
    f.write_text("SSN 078-05-1120\n")
    assert run(["scan", str(f), *flags]) == 1
    captured = capsys.readouterr()
    assert captured.err == (
        "aicomply: --json takes precedence over --quiet;"
        " drop --json to print only the verdict line\n"
    )
    payload = json.loads(captured.out)
    assert [(p["source"], p["verdict"]) for p in payload] == [(str(f), "VIOLATION")]

    assert run(["scan", "--help"]) == 0
    assert (
        "  --quiet, -q   Print only the verdict line (CLEAN / VIOLATION / DENY);\n"
        "                --json takes precedence when both are given\n"
    ) in capsys.readouterr().out


# comply() runs no layer on empty content and returns CLEAN, so a stdin that was
# never connected, or an empty file, must not pass the gate as CLEAN (mirror of
# the TS CLI tests).
_MODES = ([], ["--json"], ["--quiet"])


def test_stdin_of_0_bytes_exits_2_with_no_input(monkeypatch, capsys):
    for mode in _MODES:
        _pipe_stdin(monkeypatch, b"")
        assert run(["scan", *mode]) == 2, mode
        captured = capsys.readouterr()
        assert captured.out == "", mode
        assert captured.err == (
            f"aicomply: no input: (stdin) delivered 0 bytes. {_NO_INPUT_NEXT}\n"
        ), mode


def test_file_of_0_bytes_exits_2_with_no_input(tmp_path, capsys):
    f = tmp_path / "empty.txt"
    f.write_bytes(b"")
    for mode in _MODES:
        assert run(["scan", str(f), *mode]) == 2, mode
        captured = capsys.readouterr()
        assert captured.out == "", mode
        assert captured.err == f"aicomply: no input: {f} is 0 bytes. {_NO_INPUT_NEXT}\n", mode


def test_no_input_names_each_input_of_0_bytes(tmp_path, monkeypatch, capsys):
    a = tmp_path / "empty-a.txt"
    b = tmp_path / "empty-b.txt"
    a.write_bytes(b"")
    b.write_bytes(b"")
    _pipe_stdin(monkeypatch, b"")
    assert run(["scan", str(a), "-", str(b)]) == 2
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err == (
        f"aicomply: no input: {a} is 0 bytes, {b} is 0 bytes, (stdin) delivered 0 bytes."
        f" {_NO_INPUT_NEXT}\n"
    )


def test_whitespace_only_input_is_scanned_and_json_gives_bytes_and_layers(monkeypatch, capsys):
    _pipe_stdin(monkeypatch, b"\n")
    assert run(["scan", "--json"]) == 0
    captured = capsys.readouterr()
    assert captured.err == ""
    [entry] = json.loads(captured.out)
    assert list(entry) == [
        "source", "bytes", "verdict", "guardActive", "layers", "aicomplyVersion", "pack",
        "findings",
    ]
    assert entry == {
        "source": "(stdin)",
        "bytes": 1,
        "verdict": "CLEAN",
        "guardActive": False,
        "layers": ["normalize", "regex"],
        **_IDENTITY,
        "findings": [],
    }


# Bytes that are not valid UTF-8 become U+FFFD and the rest is scanned, as Node's
# Buffer.toString('utf8') does in the TS CLI: 0xff 0xfe are two replacement
# characters, so the SSN starts at column 18 in both CLIs.
_NOT_UTF8 = b"bad \xff\xfe bytes SSN 078-05-1120\n"


def _assert_not_utf8_entry_is_scanned(entry: dict, source: str) -> None:
    assert entry["source"] == source
    assert entry["bytes"] == len(_NOT_UTF8)
    assert entry["verdict"] == "VIOLATION"
    assert entry["layers"] == ["normalize", "regex"]
    [finding] = entry["findings"]
    assert (finding["type"], finding["line"], finding["column"]) == ("SSN", 1, 18)


def test_stdin_that_is_not_utf8_is_scanned_with_replacement_characters(monkeypatch, capsys):
    _pipe_stdin(monkeypatch, _NOT_UTF8)
    assert run(["scan", "--json"]) == 1
    captured = capsys.readouterr()
    assert captured.err == ""
    [entry] = json.loads(captured.out)
    _assert_not_utf8_entry_is_scanned(entry, "(stdin)")

    _pipe_stdin(monkeypatch, _NOT_UTF8)
    assert run(["scan"]) == 1
    out = capsys.readouterr().out
    assert "CLEAN" not in out
    assert "layer regex  line 1 col 18" in out


def test_file_that_is_not_utf8_is_scanned_with_replacement_characters(tmp_path, capsys):
    f = tmp_path / "not-utf8.txt"
    f.write_bytes(_NOT_UTF8)
    assert run(["scan", str(f), "--json"]) == 1
    captured = capsys.readouterr()
    assert captured.err == ""
    [entry] = json.loads(captured.out)
    _assert_not_utf8_entry_is_scanned(entry, str(f))


# Text that starts with a UTF-32 or UTF-16 byte order mark is decoded in that
# encoding without the mark. Decoded as UTF-8 it reached the patterns with NUL
# characters between its letters and was reported CLEAN. The UTF-8 mark is
# dropped too: kept, it was column 1, so the SSN was at column 15 where an
# editor shows 14. The TS CLI tests check the same inputs.
_BOM_TEXT = "Customer SSN 078-05-1120 on file\n"
_BOM_INPUTS = {
    "utf-8": b"\xef\xbb\xbf" + _BOM_TEXT.encode("utf-8"),
    "utf-16-le": b"\xff\xfe" + _BOM_TEXT.encode("utf-16-le"),
    "utf-16-be": b"\xfe\xff" + _BOM_TEXT.encode("utf-16-be"),
    "utf-32-le": b"\xff\xfe\x00\x00" + _BOM_TEXT.encode("utf-32-le"),
    "utf-32-be": b"\x00\x00\xfe\xff" + _BOM_TEXT.encode("utf-32-be"),
}


def _assert_bom_entry_is_scanned(entry: dict, source: str, data: bytes) -> None:
    assert entry["source"] == source
    assert entry["bytes"] == len(data)
    assert entry["verdict"] == "VIOLATION"
    [finding] = entry["findings"]
    assert (finding["type"], finding["line"], finding["column"]) == ("SSN", 1, 14)


@pytest.mark.parametrize("encoding", sorted(_BOM_INPUTS))
def test_file_with_a_byte_order_mark_is_decoded_in_that_encoding(encoding, tmp_path, capsys):
    data = _BOM_INPUTS[encoding]
    f = tmp_path / f"{encoding}.txt"
    f.write_bytes(data)
    assert run(["scan", str(f), "--json"]) == 1
    captured = capsys.readouterr()
    assert captured.err == ""
    [entry] = json.loads(captured.out)
    _assert_bom_entry_is_scanned(entry, str(f), data)

    assert run(["scan", str(f), "--quiet"]) == 1
    assert capsys.readouterr().out == "VIOLATION\n"


@pytest.mark.parametrize("encoding", sorted(_BOM_INPUTS))
def test_stdin_with_a_byte_order_mark_is_decoded_in_that_encoding(encoding, monkeypatch, capsys):
    data = _BOM_INPUTS[encoding]
    _pipe_stdin(monkeypatch, data)
    assert run(["scan", "--json"]) == 1
    captured = capsys.readouterr()
    assert captured.err == ""
    [entry] = json.loads(captured.out)
    _assert_bom_entry_is_scanned(entry, "(stdin)", data)


def test_utf16_and_utf32_units_that_do_not_decode_become_replacement_characters(
    tmp_path, capsys
):
    # UTF-32LE: a surrogate unit, a unit above U+10FFFF and 2 bytes left over;
    # UTF-16BE: a lone high surrogate and 1 byte left over. Each becomes one
    # U+FFFD, so the number after "SSN " starts at column 7 and 6, as in the
    # TS CLI.
    ssn = "SSN 078-05-1120 "
    cases = {
        "utf-32-le": (
            b"\xff\xfe\x00\x00"
            + b"\x00\xd8\x00\x00\xff\xff\x11\x00"
            + ssn.encode("utf-32-le")
            + b"Z\x00",
            7,
        ),
        "utf-16-be": (b"\xfe\xff" + b"\xd8\x00" + ssn.encode("utf-16-be") + b"Z", 6),
    }
    for name, (data, column) in cases.items():
        f = tmp_path / f"bad-{name}.txt"
        f.write_bytes(data)
        assert run(["scan", str(f), "--json"]) == 1
        [entry] = json.loads(capsys.readouterr().out)
        [finding] = entry["findings"]
        assert (name, finding["type"], finding["column"]) == (name, "SSN", column)


def test_input_of_0_bytes_beside_others_is_reported_and_scanned_inputs_decide(tmp_path, capsys):
    empty = tmp_path / "empty.txt"
    clean = tmp_path / "clean.txt"
    dirty = tmp_path / "dirty.txt"
    empty.write_bytes(b"")
    clean.write_bytes(b"nothing here")
    dirty.write_bytes(b"card 4111111111111111")

    assert run(["scan", str(empty), str(clean)]) == 0
    lines = capsys.readouterr().out.rstrip().splitlines()
    assert f"  EMPTY      {empty}   0 bytes, nothing to classify" in lines
    assert lines[-1] == "Verdict: CLEAN  ·  no findings from the layers that ran."

    assert run(["scan", str(empty), str(clean), "--json"]) == 0
    empty_entry, clean_entry = json.loads(capsys.readouterr().out)
    assert (empty_entry["source"], empty_entry["bytes"]) == (str(empty), 0)
    assert (empty_entry["layers"], empty_entry["findings"]) == ([], [])
    assert (clean_entry["bytes"], clean_entry["layers"]) == (12, ["normalize", "regex"])

    assert run(["scan", str(empty), str(dirty), "--quiet"]) == 1
    assert capsys.readouterr().out == "VIOLATION\n"


# The report lists an input of 0 bytes as EMPTY, and --json gives it the same
# word. --json gave it "CLEAN", a verdict no layer reached, and then null (mirror
# of the TS CLI tests).
def test_json_gives_an_input_of_0_bytes_beside_others_the_verdict_the_report_prints(
    tmp_path, capsys
):
    empty = tmp_path / "empty-json.txt"
    dirty = tmp_path / "dirty-json.txt"
    empty.write_bytes(b"")
    dirty.write_bytes(b"SSN 078-05-1120\n")
    assert run(["scan", "--json", str(empty), str(dirty)]) == 1
    captured = capsys.readouterr()
    assert captured.err == ""
    empty_entry, dirty_entry = json.loads(captured.out)
    assert empty_entry == {
        "source": str(empty),
        "bytes": 0,
        "verdict": "EMPTY",
        "guardActive": False,
        "layers": [],
        **_IDENTITY,
        "findings": [],
    }
    assert (dirty_entry["source"], dirty_entry["verdict"]) == (str(dirty), "VIOLATION")

    assert run(["scan", str(empty), str(dirty)]) == 1
    [empty_line] = [line for line in capsys.readouterr().out.splitlines() if str(empty) in line]
    assert empty_line.split()[0] == empty_entry["verdict"]

    run(["scan", "--help"])
    assert (
        'listed as EMPTY, "0 bytes, nothing to classify" (--json: "bytes": 0,\n'
        '"verdict": "EMPTY", "layers": [])'
    ) in capsys.readouterr().out


def test_a_second_utf8_byte_order_mark_stays_in_the_text(tmp_path, capsys):
    # Only the mark at the start is dropped: the next U+FEFF is a character of
    # the text, so the SSN after it is at column 6.
    f = tmp_path / "two-marks.txt"
    f.write_bytes(b"\xef\xbb\xbf\xef\xbb\xbfSSN 078-05-1120\n")
    assert run(["scan", str(f), "--json"]) == 1
    [finding] = json.loads(capsys.readouterr().out)[0]["findings"]
    assert (finding["type"], finding["line"], finding["column"]) == ("SSN", 1, 6)


def test_help_gives_the_exit_code_for_no_input_and_for_no_verdict(capsys):
    for argv in (["--help"], ["scan", "--help"]):
        assert run(argv) == 0
        assert (
            "EXIT CODES\n"
            "  0  CLEAN          no findings from the layers that ran\n"
            "  1  VIOLATION/DENY findings present (usable as a CI gate)\n"
            "  2  usage error, no input, or no verdict"
            " (an input that cannot be read or is INCOMPLETE)\n"
            "     no input: stdin is a terminal or every input is 0 bytes\n"
        ) in capsys.readouterr().out


class _RaisingRegex:
    """Stands in for a pack pattern's compiled regex: raises on a text that holds
    ``marker``, as an error of the regex engine would, and searches as the
    pattern does on any other text."""

    def __init__(self, regex: re.Pattern[str], marker: str) -> None:
        self._regex = regex
        self._marker = marker

    def finditer(self, text: str) -> Iterator[re.Match[str]]:
        if self._marker in text:
            raise RecursionError("maximum recursion depth exceeded")
        return self._regex.finditer(text)

    def __getattr__(self, name: str) -> object:
        return getattr(self._regex, name)


# The scan of this port does not contain an error the regex engine raises for
# one pattern: the run ends on it before any verdict is printed, and main()
# exits 2, the code for a scan that reached no verdict, with the error on
# stderr. No input of the run is reported, CLEAN or flagged, so the run exits
# 2 when a flagged input was scanned before the error as well.
@pytest.mark.parametrize("flags", [["--quiet"], ["--json"], []], ids=["quiet", "json", "report"])
def test_a_pattern_error_ends_the_run_with_exit_2_and_no_verdict(
    tmp_path, monkeypatch, capsys, flags
):
    marker = "markerthepatterncannotrunon"
    pattern = next(p for p in PATTERNS if p.id == "bearer-token")
    monkeypatch.setattr(pattern, "regex", _RaisingRegex(pattern.regex, marker))
    clean = tmp_path / "clean.txt"
    clean.write_text("nothing sensitive in this line\n")
    flagged = tmp_path / "flagged.txt"
    flagged.write_text("Customer SSN 078-05-1120 on file\n")
    marked = tmp_path / "marked.txt"
    # The word the pattern needs, so that the literal prefilter does not skip it.
    marked.write_text(f"Bearer this line holds the {marker}\n")
    for files in ([clean, marked], [clean, flagged, marked]):
        monkeypatch.setattr(sys, "argv", ["aicomply", "scan", *map(str, files), *flags])
        with pytest.raises(SystemExit) as exited:
            main()
        captured = capsys.readouterr()
        assert (exited.value.code, captured.out, captured.err) == (
            2,
            "",
            "aicomply: maximum recursion depth exceeded\n",
        )


# The report's words for an input not evaluated in full, from the golden file
# the TS CLI's tests read too. The scan of this port ends the run on a pattern
# error (above), so its report has no such input to print; the two helpers that
# give these lines are held to the TS report's words here.
_NOT_EVALUATED_GOLDEN = json.loads(
    (_REPO_ROOT / "src" / "__tests__" / "fixtures" / "not-evaluated-lines.json").read_text(
        encoding="utf-8"
    )
)


@pytest.mark.parametrize(
    "entry",
    _NOT_EVALUATED_GOLDEN["notEvaluatedLines"],
    ids=lambda entry: f"{len(entry['ids'])}-ids",
)
def test_the_lines_naming_the_patterns_not_evaluated_are_the_golden_lines(entry):
    lines = _not_evaluated_lines(entry["ids"])
    assert lines == entry["lines"]
    assert all(len(line) <= 80 for line in lines)


def test_the_golden_lines_for_every_pattern_name_the_pack_in_pack_order():
    entry = _NOT_EVALUATED_GOLDEN["notEvaluatedLines"][-1]
    assert entry["ids"] == [p.id for p in PATTERNS]
    assert len(entry["lines"]) == 6


def test_an_input_every_pattern_ran_on_has_no_line_naming_patterns():
    assert _not_evaluated_lines([]) == []


@pytest.mark.parametrize(
    "entry",
    _NOT_EVALUATED_GOLDEN["incompleteVerdictLines"],
    ids=lambda entry: f"{entry['notEvaluatedInputs']}-not-evaluated",
)
def test_the_incomplete_verdict_line_is_the_golden_line(entry):
    m = entry["notEvaluatedInputs"]
    # The line counts the inputs not evaluated in full, not the inputs.
    for inputs in (m, m + 2):
        assert _verdict_line("INCOMPLETE", 0, inputs, m) == entry["line"]


@pytest.mark.parametrize(
    "entry",
    _NOT_EVALUATED_GOLDEN["flaggedVerdictLines"],
    ids=lambda entry: f"{entry['verdict']}-{entry['notEvaluatedInputs']}-not-evaluated",
)
def test_a_flagged_verdict_line_counts_the_inputs_not_evaluated_in_full(entry):
    line = _verdict_line(
        entry["verdict"], entry["findings"], entry["inputs"], entry["notEvaluatedInputs"]
    )
    assert line == entry["line"]


# With every pattern evaluated, the line is the one the report prints.
@pytest.mark.parametrize(
    ("content", "worst", "findings"),
    [
        ("nothing sensitive in this line\n", "CLEAN", 0),
        ("Customer SSN 078-05-1120 on file\nMRN: A1234567\n", "VIOLATION", 2),
    ],
    ids=["clean", "violation"],
)
def test_the_verdict_line_with_every_pattern_evaluated_is_the_reports_last_line(
    tmp_path, capsys, content, worst, findings
):
    empty = tmp_path / "empty.txt"
    empty.write_text("")
    scanned = tmp_path / "scanned.txt"
    scanned.write_text(content)
    other = tmp_path / "other.txt"
    other.write_text("nothing sensitive here either\n")
    assert run(["scan", str(empty), str(scanned), str(other)]) == (0 if worst == "CLEAN" else 1)
    last = capsys.readouterr().out.rstrip("\n").splitlines()[-1]
    assert last == _verdict_line(worst, findings, 3, 0)


def test_missing_file_exit_2(capsys):
    assert run(["scan", "/no/such/file.txt"]) == 2
    assert "cannot read" in capsys.readouterr().err


# A file the user may not read got the missing-file message, "check the path",
# though the path exists. Mode 000 does not stop root from reading it, and on
# Windows chmod sets only the read-only flag.
@pytest.mark.skipif(
    sys.platform == "win32" or (hasattr(os, "geteuid") and os.geteuid() == 0),
    reason="mode 000 does not stop this user reading the file",
)
def test_file_it_may_not_read_says_permission_denied(tmp_path, capsys):
    f = tmp_path / "no-read.txt"
    f.write_text("SSN 078-05-1120\n")
    f.chmod(0o000)
    try:
        assert run(["scan", str(f)]) == 2
    finally:
        f.chmod(0o644)
    captured = capsys.readouterr()
    assert (captured.out, captured.err) == (
        "",
        f"aicomply: cannot read '{f}': permission denied\n",
    )


def _sh(script: str) -> str:
    return subprocess.run(
        ["/bin/sh", "-c", script], capture_output=True, text=True, check=True
    ).stdout


# A directory used to get the missing-file message, "check the path", though the
# path exists.
def test_directory_argument_names_the_glob_for_the_files_in_it(tmp_path, capsys):
    d = tmp_path / "adir"
    d.mkdir()
    (d / "clean.txt").write_text("The weather is nice today.")
    # The temporary path holds no character the glob would quote.
    assert re.fullmatch(r"[A-Za-z0-9_@%+=:,./-]+", str(d))
    for arg in (str(d), f"{d}/"):
        assert run(["scan", arg]) == 2
        assert capsys.readouterr().err == (
            f"aicomply: '{arg}' is a directory, and directories are not scanned."
            f" Name the files in it:\n  aicomply scan {d}/*.txt\n"
        )

    # The printed glob, expanded by a shell, names the file in the directory,
    # and scanning it exits 0.
    files = _sh(f"printf '%s\\n' {_files_glob(str(d), '*.txt')}").splitlines()
    assert files == [str(d / "clean.txt")]
    assert run(["scan", *files]) == 0


# The command named *.txt whatever the directory held, so with no .txt file in
# it the command failed with "check the path". It then named *.txt when one file
# had such a name, so it left the others out without a word. The TS CLI tests
# check the same directories. A name that ends with / is a directory.
_LEFT_OUT = ", and each file whose name starts with a dot, which the command leaves out"


def _holding(parent, *names):
    d = parent / f"holding-{len(list(parent.iterdir()))}"
    d.mkdir()
    for name in names:
        if name.endswith("/"):
            (d / name).mkdir()
        else:
            (d / name).write_text("The weather is nice today.")
    return d


@pytest.mark.parametrize(
    ("names", "pattern", "matched", "left_out"),
    [
        (["a.md"], "*", ["a.md"], ""),
        (["a.md", "b.log", "README"], "*", ["README", "a.md", "b.log"], ""),
        (["a.txt", "b.txt"], "*.txt", ["a.txt", "b.txt"], ""),
        (["a.md", "b.txt"], "*", ["a.md", "b.txt"], ""),
        (["b.txt", "sub/"], "*", ["b.txt", "sub"], ""),
        (["a.md", "x.txt/"], "*", ["a.md", "x.txt"], ""),
        (["b.txt", "x.txt/"], "*.txt", ["b.txt", "x.txt"], ""),
        ([".b.txt", "a.md"], "*", ["a.md"], _LEFT_OUT),
        ([".env", "b.txt"], "*.txt", ["b.txt"], _LEFT_OUT),
        ([".git/", "b.txt"], "*.txt", ["b.txt"], ""),
    ],
)
def test_the_command_for_a_directory_names_files_that_are_in_it(
    tmp_path, monkeypatch, capsys, names, pattern, matched, left_out
):
    monkeypatch.setattr(aicomply.cli, "_unread_stdin", lambda: None)
    d = _holding(tmp_path, *names)
    assert run(["scan", str(d)]) == 2
    captured = capsys.readouterr()
    assert (captured.out, captured.err) == (
        "",
        f"aicomply: '{d}' is a directory, and directories are not scanned."
        f" Name the files in it{left_out}:\n  aicomply scan {d}/{pattern}\n",
    )
    # The printed command, expanded by a shell, scans the files.
    words = captured.err.splitlines()[1].strip().replace("aicomply scan ", "", 1)
    files = _sh(f"printf '%s\\n' {words}").splitlines()
    assert sorted(files) == sorted(str(d / name) for name in matched)
    directories = [name for name in matched if f"{name}/" in names]
    assert run(["scan", *files]) == (2 if directories else 0)
    out = capsys.readouterr().out
    for name in matched:
        verdict = "UNREADABLE" if name in directories else "CLEAN     "
        assert f"  {verdict} {d / name}   " in out


# The command matched the pipe, and running it waited with no output.
_ENDLESS = "and leave out each pipe and device in it: reading one can wait without end"
_needs_mkfifo = pytest.mark.skipif(
    not hasattr(os, "mkfifo"), reason="this system has no named pipes"
)


@_needs_mkfifo
@pytest.mark.parametrize(
    ("names", "pipe"),
    [
        (["a.txt", "b.md"], "p"),
        (["b.md"], "p"),
        (["a.txt"], "p.txt"),
        (["a.txt", "sub/"], "p"),
        ([".env", "b.md"], "p"),
    ],
)
def test_no_command_for_a_directory_that_would_read_a_pipe(
    tmp_path, monkeypatch, capsys, names, pipe
):
    monkeypatch.setattr(aicomply.cli, "_unread_stdin", lambda: None)
    d = _holding(tmp_path, *names)
    os.mkfifo(d / pipe)
    assert run(["scan", str(d)]) == 2
    captured = capsys.readouterr()
    assert (captured.out, captured.err) == (
        "",
        f"aicomply: '{d}' is a directory, and directories are not scanned."
        f" Name each file to scan, {_ENDLESS}.\n",
    )
    # The reason beside another input, in the report and in --json, says it too.
    reason = f"a directory, and directories are not scanned; name each file to scan, {_ENDLESS}"
    clean = _holding(tmp_path, "clean.txt") / "clean.txt"
    assert run(["scan", str(clean), str(d)]) == 2
    assert f"  UNREADABLE {d}   {reason}\n" in capsys.readouterr().out
    assert run(["scan", str(clean), str(d), "--json"]) == 2
    assert json.loads(capsys.readouterr().out)[1]["error"] == reason


@_needs_mkfifo
def test_no_command_for_a_directory_that_would_read_a_pipe_or_device_through_a_link(
    tmp_path, capsys
):
    os.mkfifo(tmp_path / "p")
    for target in (tmp_path / "p", "/dev/zero"):
        d = _holding(tmp_path, "a.txt", "b.md")
        (d / "linked").symlink_to(target)
        assert run(["scan", str(d)]) == 2
        assert f"Name each file to scan, {_ENDLESS}.\n" in capsys.readouterr().err


@_needs_mkfifo
def test_the_command_for_a_directory_is_printed_when_it_does_not_match_the_pipe(tmp_path, capsys):
    d = _holding(tmp_path, "a.txt")
    os.mkfifo(d / "p")
    os.mkfifo(d / ".p")
    assert run(["scan", str(d)]) == 2
    assert f"Name the files in it:\n  aicomply scan {d}/*.txt\n" in capsys.readouterr().err
    hidden = _holding(tmp_path, "a.txt", "b.md")
    os.mkfifo(hidden / ".p")
    assert run(["scan", str(hidden)]) == 2
    assert f"Name the files in it:\n  aicomply scan {hidden}/*\n" in capsys.readouterr().err
    # With no file in it there is none to name beside the pipe.
    pipes = _holding(tmp_path)
    os.mkfifo(pipes / "p")
    assert run(["scan", str(pipes)]) == 2
    assert "Name each file to scan.\n" in capsys.readouterr().err


# The name of the directory kept it from being looked into, so the message said
# nothing of the pipe. There is no command to leave the pipe out, so it is named
# beside only .txt files too. The TS CLI tests check the same directories.
@_needs_mkfifo
@pytest.mark.parametrize(
    ("names", "pipe", "said"),
    [
        (["a.md"], "pp", True),
        (["a.txt"], "pp", True),
        (["a.txt"], "p.txt", True),
        (["a.md"], ".p", False),
        ([], "pp", False),
    ],
)
def test_a_pipe_in_a_directory_whose_name_has_a_character_that_is_not_seen(
    tmp_path, monkeypatch, capsys, names, pipe, said
):
    monkeypatch.setattr(aicomply.cli, "_unread_stdin", lambda: None)
    d = _holding(tmp_path, *names).rename(tmp_path / "pin\u3164v")
    os.mkfifo(d / pipe)
    why = (
        f"{f', {_ENDLESS}' if said else ''}; no command is printed, as the directory's name has"
        " a character that is not seen as what it is: U+3164"
    )
    alone = (
        f"aicomply: '{d}' is a directory, and directories are not scanned."
        f" Name each file to scan{why}.\n"
    )
    assert run(["scan", str(d)]) == 2
    captured = capsys.readouterr()
    assert (captured.out, captured.err) == ("", alone)
    reason = f"a directory, and directories are not scanned; name each file to scan{why}"
    clean = _holding(tmp_path, "clean.txt") / "clean.txt"
    assert run(["scan", str(clean), str(d)]) == 2
    assert f"  UNREADABLE {d}   {reason}\n" in capsys.readouterr().out
    assert run(["scan", str(clean), str(d), "--json"]) == 2
    assert json.loads(capsys.readouterr().out)[1]["error"] == reason
    assert run(["scan", str(clean), str(d), "--quiet"]) == 2
    assert capsys.readouterr().err == alone


def test_the_command_for_a_directory_reports_a_file_beside_a_txt_file(
    tmp_path, monkeypatch, capsys
):
    monkeypatch.setattr(aicomply.cli, "_unread_stdin", lambda: None)
    d = _holding(tmp_path, "b.txt", ".env")
    (d / "a.md").write_text("SSN 078-05-1120\n")
    assert run(["scan", str(d)]) == 2
    words = capsys.readouterr().err.splitlines()[1].strip().replace("aicomply scan ", "", 1)
    assert run(["scan", *_sh(f"printf '%s\\n' {words}").splitlines()]) == 1
    assert f"  VIOLATION  {d / 'a.md'}   1 finding\n" in capsys.readouterr().out
    # The reason beside another input, in the report and in --json, names the
    # file the command leaves out too.
    reason = (
        "a directory, and directories are not scanned;"
        f" name the files in it{_LEFT_OUT}: aicomply scan {d}/*"
    )
    assert run(["scan", str(d / "b.txt"), str(d)]) == 2
    assert f"  UNREADABLE {d}   {reason}\n" in capsys.readouterr().out
    assert run(["scan", str(d / "b.txt"), str(d), "--json"]) == 2
    assert json.loads(capsys.readouterr().out)[1]["error"] == reason


@pytest.mark.parametrize("names", [[], ["sub/"], [".env"]])
def test_no_command_for_a_directory_with_no_file_a_glob_names(
    tmp_path, monkeypatch, capsys, names
):
    monkeypatch.setattr(aicomply.cli, "_unread_stdin", lambda: None)
    d = _holding(tmp_path, *names)
    assert run(["scan", str(d)]) == 2
    captured = capsys.readouterr()
    assert (captured.out, captured.err) == (
        "",
        f"aicomply: '{d}' is a directory, and directories are not scanned."
        " Name each file to scan.\n",
    )
    clean = tmp_path / "beside-a-directory.txt"
    clean.write_text("The weather is nice today.")
    reason = "a directory, and directories are not scanned; name each file to scan"
    assert run(["scan", str(clean), str(d)]) == 2
    assert f"  UNREADABLE {d}   {reason}\n" in capsys.readouterr().out
    assert run(["scan", str(clean), str(d), "--json"]) == 2
    assert json.loads(capsys.readouterr().out)[1]["error"] == reason


@pytest.mark.skipif(sys.platform == "win32", reason="a link needs a privilege there")
def test_the_command_for_a_directory_counts_a_link_to_a_file_as_a_file(tmp_path, capsys):
    d = _holding(tmp_path, "sub/")
    (d / "broken.txt").symlink_to("missing")
    (d / "linked.txt").symlink_to("sub")
    assert run(["scan", str(d)]) == 2
    assert "Name each file to scan." in capsys.readouterr().err
    (d / "file.md").symlink_to(_holding(tmp_path, "a.md") / "a.md")
    assert run(["scan", str(d)]) == 2
    assert f"  aicomply scan {d}/*\n" in capsys.readouterr().err

    texts = _holding(tmp_path, "b.txt")
    (texts / "broken.md").symlink_to("missing")
    (texts / ".broken").symlink_to("missing")
    named = "Name the files in it"
    assert run(["scan", str(texts)]) == 2
    assert f"{named}:\n  aicomply scan {texts}/*.txt\n" in capsys.readouterr().err
    (texts / ".linked").symlink_to("b.txt")
    assert run(["scan", str(texts)]) == 2
    assert f"{named}{_LEFT_OUT}:\n  aicomply scan {texts}/*.txt\n" in capsys.readouterr().err
    (texts / "linked").symlink_to(d)
    assert run(["scan", str(texts)]) == 2
    assert f"{named}{_LEFT_OUT}:\n  aicomply scan {texts}/*\n" in capsys.readouterr().err


@pytest.mark.skipif(
    sys.platform == "win32" or (hasattr(os, "geteuid") and os.geteuid() == 0),
    reason="mode 000 does not stop this user listing the directory",
)
def test_no_command_for_a_directory_it_may_not_list(tmp_path, capsys):
    d = _holding(tmp_path, "a.txt")
    d.chmod(0o000)
    try:
        assert run(["scan", str(d)]) == 2
    finally:
        d.chmod(0o755)
    assert capsys.readouterr().err == (
        f"aicomply: '{d}' is a directory, and directories are not scanned."
        " Name each file to scan.\n"
    )


# The open's own IsADirectoryError names the directory, so the message does not
# rest on the isdir that follows it.
def test_directory_argument_named_by_is_a_directory_error(tmp_path, monkeypatch, capsys):
    d = tmp_path / "eisdir"
    d.mkdir()
    (d / "clean.txt").write_text("nothing sensitive here\n")
    monkeypatch.setattr(os.path, "isdir", lambda _path: False)
    assert run(["scan", str(d)]) == 2
    assert capsys.readouterr().err == (
        f"aicomply: '{d}' is a directory, and directories are not scanned."
        f" Name the files in it:\n  aicomply scan {d}/*.txt\n"
    )


# A missing path still gets the missing-file message.
def test_missing_path_cannot_be_read(tmp_path, capsys):
    missing = tmp_path / "no-such-dir"
    assert run(["scan", str(missing)]) == 2
    assert capsys.readouterr().err == (
        f"aicomply: cannot read '{missing}' (check the path). Try 'aicomply --help'.\n"
    )


# A path that could not be read ended the run, so the files beside it were not
# reported: a gate over a batch that held one deleted file saw no finding in the
# others. The TS CLI tests check the same batches. stdin is left out of these
# runs, so the line that says a pipe on stdin was not read is not printed.
@pytest.fixture
def _batch(tmp_path, monkeypatch):
    monkeypatch.setattr(aicomply.cli, "_unread_stdin", lambda: None)
    clean = tmp_path / "batch-clean.txt"
    clean.write_text("nothing sensitive here\n")
    dirty = tmp_path / "batch-dirty.txt"
    dirty.write_text("SSN 078-05-1120\n")
    return str(clean), str(dirty), str(tmp_path / "batch-missing.txt")


def test_a_batch_with_a_missing_file_reports_the_other_files(_batch, capsys):
    clean, dirty, missing = _batch
    assert run(["scan", clean, missing, dirty]) == 1
    captured = capsys.readouterr()
    out = captured.out
    assert captured.err == ""
    assert f"  CLEAN      {clean}   " in out
    assert f"  UNREADABLE {missing}   cannot read (check the path)\n\n" in out
    assert f"  VIOLATION  {dirty}   1 finding\n" in out
    assert out.index(clean) < out.index(missing) < out.index(dirty)
    assert (
        "Verdict: VIOLATION  ·  1 finding across 2 inputs; 1 input could not be read. "
        "Block, redact, or log before this content reaches an LLM.\n"
    ) in out


def test_a_batch_with_no_findings_and_an_unreadable_input_exits_2(_batch, tmp_path, capsys):
    clean, _dirty, missing = _batch
    d = tmp_path / "batch-dir"
    d.mkdir()
    (d / "clean.txt").write_text("nothing sensitive here\n")
    assert run(["scan", clean, missing, str(d)]) == 2
    captured = capsys.readouterr()
    assert captured.err == ""
    assert f"  CLEAN      {clean}   " in captured.out
    assert (
        f"  UNREADABLE {d}   a directory, and directories are not scanned;"
        f" name the files in it: aicomply scan {d}/*.txt\n"
    ) in captured.out
    assert (
        "Verdict: INCOMPLETE  ·  no findings, but 2 inputs could not be read."
        " Scan the UNREADABLE inputs once they can be read.\n"
    ) in captured.out


def test_a_batch_lists_the_unreadable_input_in_json(_batch, capsys):
    _clean, dirty, missing = _batch
    assert run(["scan", missing, dirty, "--json"]) == 1
    payload = json.loads(capsys.readouterr().out)
    assert len(payload) == 2
    assert payload[0] == {
        "source": missing,
        "bytes": None,
        "verdict": "UNREADABLE",
        "error": "cannot read (check the path)",
        "guardActive": False,
        "layers": [],
        **_IDENTITY,
        "findings": [],
    }
    assert (payload[1]["source"], payload[1]["verdict"]) == (dirty, "VIOLATION")


def test_a_batch_with_quiet_names_the_unreadable_input_on_stderr(_batch, capsys):
    clean, dirty, missing = _batch
    not_read = f"aicomply: cannot read '{missing}' (check the path). Try 'aicomply --help'.\n"
    for files, verdict, code in (
        ([clean, missing], "INCOMPLETE", 2),
        ([clean, missing, dirty], "VIOLATION", 1),
    ):
        assert run(["scan", *files, "-q"]) == code
        captured = capsys.readouterr()
        assert (captured.out, captured.err) == (f"{verdict}\n", not_read)


def test_a_batch_none_of_which_could_be_scanned_names_each_input(_batch, tmp_path, capsys):
    _clean, _dirty, missing = _batch
    other = str(tmp_path / "batch-missing-too.txt")
    empty = tmp_path / "batch-empty.txt"
    empty.write_text("")
    for files, err in (
        (
            [missing, other],
            f"aicomply: cannot read '{missing}' (check the path). Try 'aicomply --help'.\n"
            f"aicomply: cannot read '{other}' (check the path). Try 'aicomply --help'.\n",
        ),
        (
            [missing, str(empty)],
            f"aicomply: cannot read '{missing}' (check the path). Try 'aicomply --help'.\n"
            f"aicomply: no input: {empty} is 0 bytes. {_NO_INPUT_NEXT}\n",
        ),
    ):
        assert run(["scan", *files, "--json"]) == 2
        captured = capsys.readouterr()
        assert (captured.out, captured.err) == ("", err)


# A name with a line break or another control character took several lines of the
# report. The expected text is in the golden file the TS CLI's tests read too, so
# the two tools print the same text for the same name.
_TERMINAL_GOLDEN = json.loads(
    (_REPO_ROOT / "src" / "__tests__" / "fixtures" / "terminal-text.json").read_text(
        encoding="utf-8"
    )
)
_CONTROL_NAME = _TERMINAL_GOLDEN["runs"][0]["name"]
_RAW = re.compile(
    r"[\u0000-\u0009\u000b-\u001f\u007f-\u009f\u061c\u200e\u200f\u2028-\u202e\u2066-\u2069]"
)
_STATE_CONTENT = {
    "clean": "nothing here\n",
    "flagged": "SSN 078-05-1120\n",
    "binary": "a\0b\n",
    "empty": "",
}


@pytest.fixture
def _run_with(tmp_path, monkeypatch, capsys):
    """Runs the CLI in a new directory that holds ok.txt and a name in a state.
    A directory holds a .txt file, so the command printed for it names *.txt.
    """
    monkeypatch.setattr(aicomply.cli, "_unread_stdin", lambda: None)

    def run_with(name: str, state: str, args: list[str]) -> tuple[int, str, str]:
        # A backslash parts the names of a path there.
        if state != "missing" and sys.platform == "win32" and (_RAW.search(name) or "\\" in name):
            pytest.skip("no file can be created with this name")
        work = tmp_path / f"names-{len(list(tmp_path.iterdir()))}"
        work.mkdir()
        (work / "ok.txt").write_text("nothing sensitive here\n")
        if state == "directory":
            (work / name).mkdir()
            (work / name / "in.txt").write_text("nothing here\n")
        elif state != "missing":
            (work / name).write_text(_STATE_CONTENT[state])
        monkeypatch.chdir(work)
        code = run([name if arg == "{name}" else arg for arg in args])
        captured = capsys.readouterr()
        return code, captured.out, captured.err

    return run_with


@pytest.mark.parametrize("golden", _TERMINAL_GOLDEN["runs"], ids=lambda golden: golden["title"])
def test_a_name_on_the_terminal_is_the_golden_text(_run_with, golden):
    code, out, err = _run_with(golden["name"], golden["state"], golden["args"])
    assert (code, err) == (golden["code"], golden["stderr"])
    if golden["line"] is None:
        assert out == ""
    else:
        assert golden["line"] in out.split("\n")
    assert _RAW.search(out + err) is None
    # An ordinary name in the same state gives the same exit code and as many lines.
    plain_code, plain_out, plain_err = _run_with("plain.txt", golden["state"], golden["args"])
    assert plain_code == code
    assert (out.count("\n"), err.count("\n")) == (plain_out.count("\n"), plain_err.count("\n"))


# The command held the escaped name in single quotes, 'nl\nx'/*, which a shell
# reads as a backslash and an n: the command named no file. The TS CLI tests
# check the same names.
@pytest.mark.skipif(sys.platform == "win32", reason="no file can be created with these names")
@pytest.mark.parametrize(
    ("name", "glob"),
    [
        ("nl\nx", r'''"$(printf 'nl\nx/')"*'''),
        ("tab\tx", r'''"$(printf 'tab\tx/')"*'''),
        ("ends\n", r'''"$(printf 'ends\n/')"*'''),
        ("-dash\n", r'''"$(printf './-dash\n/')"*'''),
        (
            "it's 100%\n\\n \"$HOME\" `x`!)",
            r'''"$(printf 'it\047s 100%%\n\\n "$HOME" `x`\041)/')"*''',
        ),
        (
            "\u00e9\u001b[2K\u202e7\u2028*",
            "\"$(printf '\u00e9\\033[2K\\342\\200\\2567\\342\\200\\250*/')\"*",
        ),
    ],
)
def test_the_command_for_a_directory_whose_name_is_escaped_finds_it(
    tmp_path, monkeypatch, capsys, name, glob
):
    monkeypatch.setattr(aicomply.cli, "_unread_stdin", lambda: None)
    (tmp_path / name).mkdir()
    (tmp_path / name / "a.md").write_text("SSN 078-05-1120\n")
    monkeypatch.chdir(tmp_path)
    assert run(["scan", "--", name]) == 2
    captured = capsys.readouterr()
    assert (captured.out, captured.err) == (
        "",
        f"aicomply: '{_terminal_text(name)}' is a directory, and directories are not scanned."
        f" Name the files in it:\n  aicomply scan {glob}\n",
    )
    words = captured.err.split("\n")[1].replace("  aicomply scan ", "", 1)
    file = f"{'./' if name.startswith('-') else ''}{name}/a.md"
    assert _sh(f"printf '%s\\0' {words}") == f"{file}\0"
    assert run(["scan", file, "-q"]) == 1
    captured = capsys.readouterr()
    assert (captured.out, captured.err) == ("VIOLATION\n", "")


# The command for a directory held the name of the directory with a character
# that is not seen in it, such as the Hangul filler, though the example of an
# unknown command leaves such a name out: the Hangul filler, the Braille blank,
# the combining grapheme joiner, a variation selector after a heart, a no-break
# space, an ideographic space and a zero-width joiner. The message then showed
# the name as it is and gave no reason, so it names each such character by its
# code point, once and in the order of the name; a line break is shown escaped
# and is not one of them. The TS CLI tests check the same names.
_ONE = (
    "; no command is printed, as the directory's name has"
    " a character that is not seen as what it is: "
)
_MORE = (
    "; no command is printed, as the directory's name has"
    " characters that are not seen as what they are: "
)
_NOT_SEEN = {
    "in\u3164v": f"{_ONE}U+3164",
    "a\u2800b": f"{_ONE}U+2800",
    "a\u034fb": f"{_ONE}U+034F",
    "\u2764\ufe0f": f"{_ONE}U+FE0F",
    "a\u00a0b": f"{_ONE}U+00A0",
    "a\u3000b": f"{_ONE}U+3000",
    "a\u200db": f"{_ONE}U+200D",
    "a\U000e0100b": f"{_ONE}U+E0100",
    "a\u3164b\u3164": f"{_ONE}U+3164",
    "\u2764\ufe0f\u200d\U0001f525": f"{_MORE}U+FE0F, U+200D",
    "a\nb\u3164": f"{_ONE}U+3164",
}


@pytest.mark.parametrize(
    "name", _NOT_SEEN, ids=lambda name: " ".join(f"U+{ord(ch):04X}" for ch in name)
)
def test_no_command_for_a_directory_whose_name_has_a_character_that_is_not_seen(_run_with, name):
    why = _NOT_SEEN[name]
    shown = _terminal_text(name)
    alone = (
        f"aicomply: '{shown}' is a directory, and directories are not scanned."
        f" Name each file to scan{why}.\n"
    )
    assert _run_with(name, "directory", ["scan", "{name}"]) == (2, "", alone)
    reason = f"a directory, and directories are not scanned; name each file to scan{why}"
    code, out, err = _run_with(name, "directory", ["scan", "ok.txt", "{name}"])
    assert (code, err) == (2, "")
    assert f"  UNREADABLE {shown}   {reason}" in out.split("\n")
    code, out, err = _run_with(name, "directory", ["scan", "ok.txt", "{name}", "--json"])
    payload = json.loads(out)[1]
    assert (payload["source"], payload["error"]) == (name, reason)
    code, out, err = _run_with(name, "directory", ["scan", "ok.txt", "{name}", "--quiet"])
    assert (code, err) == (2, alone)


# The name is the reason whatever the directory holds: one that is empty has no
# file to name either, and gets the reason all the same. The TS tests check the
# same directories.
@pytest.mark.parametrize(
    ("name", "file", "why"),
    [
        ("ein\u3164v", None, f"{_ONE}U+3164"),
        ("dot\u3164v", ".env", f"{_ONE}U+3164"),
        ("sub\u3164v", "docs/a.md", f"{_ONE}U+3164"),
        ("empty", None, ""),
    ],
    ids=["empty", "dot file", "directory", "empty, with a name that is seen"],
)
def test_the_name_is_the_reason_for_no_command_whatever_the_directory_holds(
    tmp_path, monkeypatch, capsys, name, file, why
):
    monkeypatch.setattr(aicomply.cli, "_unread_stdin", lambda: None)
    (tmp_path / name).mkdir()
    if file is not None:
        (tmp_path / name / file).parent.mkdir(exist_ok=True)
        (tmp_path / name / file).write_text("hello\n")
    monkeypatch.chdir(tmp_path)
    assert run(["scan", name]) == 2
    captured = capsys.readouterr()
    assert (captured.out, captured.err) == (
        "",
        f"aicomply: '{name}' is a directory, and directories are not scanned."
        f" Name each file to scan{why}.\n",
    )


# A character outside ASCII that is seen, and a space inside the quotes, stay in
# the command: a heart with no variation selector after it among them.
@pytest.mark.parametrize(
    "name", ["r\u00e9sum\u00e9", "\u65e5\u672c\u8a9e", "\u2764", "two words", "it's"]
)
def test_the_command_for_a_directory_whose_name_is_seen_as_it_is(_run_with, name):
    glob = _files_glob(name, "*.txt")
    assert glob == "'" + name.replace("'", "'\"'\"'") + "'/*.txt"
    assert _run_with(name, "directory", ["scan", "{name}"]) == (
        2,
        "",
        f"aicomply: '{name}' is a directory, and directories are not scanned."
        f" Name the files in it:\n  aicomply scan {glob}\n",
    )


@pytest.mark.parametrize("state", ["missing", "clean", "empty", "directory"])
def test_json_carries_the_exact_name(_run_with, state):
    code, out, _ = _run_with(_CONTROL_NAME, state, ["scan", "ok.txt", "{name}", "--json"])
    payload = json.loads(out)
    assert [entry["source"] for entry in payload] == ["ok.txt", _CONTROL_NAME]
    if state == "directory":
        # The command in it is the one the report prints, on one line.
        glob = _files_glob(_CONTROL_NAME, "*.txt")
        assert f"aicomply scan {glob}" in payload[1]["error"]
    assert code == (2 if state in ("missing", "directory") else 0)


@pytest.mark.skipif(
    sys.platform == "win32" or (hasattr(os, "geteuid") and os.geteuid() == 0),
    reason="mode 000 does not stop this user reading the file",
)
def test_the_name_of_a_file_it_may_not_read_is_escaped(tmp_path, capsys):
    f = tmp_path / "no\nread.txt"
    f.write_text("x\n")
    f.chmod(0o000)
    try:
        assert run(["scan", str(f)]) == 2
    finally:
        f.chmod(0o644)
    assert capsys.readouterr().err == (
        f"aicomply: cannot read '{tmp_path}/no\\nread.txt': permission denied\n"
    )


# Python gives a stray surrogate for each byte of a name that is not valid UTF-8,
# and UTF-8 has no code for one, so writing it raised.
@pytest.mark.skipif(sys.platform == "win32", reason="names are not bytes on Windows")
def test_a_name_that_is_not_utf8_is_reported(tmp_path):
    (tmp_path / "ok.txt").write_text("nothing sensitive here\n")
    name = os.fsdecode(b"bad\xff.txt")
    assert name == "bad\udcff.txt"

    def scan(*flags: str) -> tuple[int, str, str]:
        result = subprocess.run(
            [sys.executable, "-m", "aicomply", "scan", "ok.txt", b"bad\xff.txt", *flags],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            cwd=tmp_path,
            env={**os.environ, "PYTHONPATH": _PACKAGE_PARENT, "PYTHONUTF8": "1",
                 "PYTHONIOENCODING": "utf-8:strict"},
            timeout=60,
            check=False,
        )
        return result.returncode, result.stdout.decode(), result.stderr.decode()

    code, out, err = scan()
    assert (code, err) == (2, "")
    assert "  UNREADABLE bad\\udcff.txt   cannot read (check the path)" in out.split("\n")
    assert scan("-q") == (
        2,
        "INCOMPLETE\n",
        "aicomply: cannot read 'bad\\udcff.txt' (check the path). Try 'aicomply --help'.\n",
    )
    code, out, err = scan("--json")
    assert (code, err) == (2, "")
    assert '"source": "bad\\udcff.txt"' in out
    assert json.loads(out)[1]["source"] == name


# The command for such a directory held the escaped name, which a shell does not
# read as the directory. macOS refuses to create the name, so the open and the
# isdir are simulated. The TS CLI tests check the same line.
@pytest.mark.parametrize(("endless", "why"), [(set(), ""), ({"*"}, f", {_ENDLESS}")])
def test_no_command_for_a_directory_whose_name_is_not_utf8(monkeypatch, capsys, endless, why):
    monkeypatch.setattr(aicomply.cli, "_unread_stdin", lambda: None)
    monkeypatch.setattr(os.path, "isdir", lambda path: path == "\udce9")
    monkeypatch.setattr(
        aicomply.cli, "_directory_files", lambda _directory: ("*.txt", False, endless)
    )
    assert run(["scan", "\udce9"]) == 2
    assert capsys.readouterr().err == (
        "aicomply: '\\udce9' is a directory, and directories are not scanned."
        f" Name each file to scan{why}.\n"
    )


def test_the_message_of_an_unexpected_error_is_escaped(monkeypatch, capsys):
    def fail(_argv: list[str]) -> int:
        raise RuntimeError("cannot open 'a\nb\x1b[2K'")

    monkeypatch.setattr(aicomply.cli, "run", fail)
    with pytest.raises(SystemExit) as exited:
        main()
    assert exited.value.code == 2
    assert capsys.readouterr().err == "aicomply: cannot open 'a\\nb\\u001b[2K'\n"


@pytest.mark.parametrize("entry", _TERMINAL_GOLDEN["strings"], ids=lambda e: ascii(e["shown"]))
def test_terminal_text_is_the_golden_text(entry):
    assert _terminal_text(entry["value"]) == entry["shown"]


# A name that is the text \udce9.txt and a name with the byte E9 were both written
# \udce9.txt, as were the text a\nb and a name with a line break.
def test_terminal_text_writes_no_two_strings_alike():
    parts = ["", "\\", "n", "u", "dce9", "\n", "\udce9", "x"]
    values = {"".join(chosen) for chosen in itertools.product(parts, repeat=5)}
    names: dict[str, str] = {}
    alike = []
    for value in values:
        shown = _terminal_text(value)
        if shown in names:
            alike.append((ascii(names[shown]), ascii(value)))
        names[shown] = value
    assert alike == []
    assert len(names) > 5000


def test_terminal_line_leaves_each_backslash_as_it_is():
    assert _terminal_line("aicomply scan 'a\\nb'/*.txt") == "aicomply scan 'a\\nb'/*.txt"
    assert _terminal_line("open 'C:\\new\\u0041\n'") == "open 'C:\\new\\u0041\\n'"
    for entry in _TERMINAL_GOLDEN["strings"]:
        if "\\" not in entry["value"]:
            assert _terminal_line(entry["value"]) == entry["shown"]


# The release walk scanned a file whose name is the text \udce9.txt and one whose
# name is the byte E9 and .txt, and the report listed both as \udce9.txt. macOS
# refuses to create the second name, so its open is simulated.
@pytest.mark.skipif(sys.platform == "win32", reason="a backslash parts the names of a path")
def test_a_name_that_reads_as_an_escaped_byte_is_told_from_the_byte(
    tmp_path, monkeypatch, capsys
):
    monkeypatch.setattr(aicomply.cli, "_unread_stdin", lambda: None)
    monkeypatch.chdir(tmp_path)
    text, byte = "\\udce9.txt", "\udce9.txt"
    (tmp_path / text).write_text("SSN 078-05-1120\n")
    (tmp_path / "stand-in").write_text("hi\n")

    def open_it(file, *args, **kwargs):
        return open("stand-in" if file == byte else file, *args, **kwargs)

    monkeypatch.setattr(aicomply.cli, "open", open_it, raising=False)
    assert run(["scan", text, byte]) == 1
    out, err = capsys.readouterr()
    assert err == ""
    lines = out.split("\n")
    assert "  VIOLATION  \\\\udce9.txt   1 finding" in lines
    clean = [line for line in lines if line.startswith("  CLEAN ")]
    assert len(clean) == 1
    assert clean[0].startswith("  CLEAN      \\udce9.txt   no finding in the ")
    assert run(["scan", "--json", text, byte]) == 1
    assert [entry["source"] for entry in json.loads(capsys.readouterr().out)] == [text, byte]


def test_terminal_text_escapes_exactly_its_set_and_never_cuts():
    short = {8: "\\b", 9: "\\t", 10: "\\n", 12: "\\f", 13: "\\r"}
    escaped = {
        *range(0x20), *range(0x7F, 0xA0), 0x61C, 0x200E, 0x200F,
        *range(0x2028, 0x202F), *range(0x2066, 0x206A), *range(0xD800, 0xE000),
    }
    wrong = [
        hex(code)
        for code in range(0x11000)
        if _terminal_text(chr(code))
        != (short.get(code, f"\\u{code:04x}") if code in escaped else chr(code))
    ]
    assert wrong == []
    assert _terminal_text("i" * 1000) == "i" * 1000


# A read error on stdin gave empty text and a count of 0, so beside a named file
# stdin was listed as EMPTY, which does not decide the verdict, and the run
# could exit 0. stdin is now listed as UNREADABLE, as a named file that cannot
# be read is. The TS CLI tests check the same runs, with the same reason and
# message.
_STDIN_REASON = "cannot read: the read ended with an error"
_STDIN_MESSAGE = "cannot read (stdin): the read ended with an error"
_CLEAN_TEXT = b"nothing sensitive here\n"
_FLAGGED_TEXT = b"SSN 078-05-1120\n"
# The read fails after some clean text, and before the first byte.
_BEFORE = pytest.mark.parametrize(
    "before", [_CLEAN_TEXT, b""], ids=["after some clean text", "before the first byte"]
)
_INCOMPLETE_LINE = (
    "Verdict: INCOMPLETE  ·  no findings, but 1 input could not be read."
    " Scan the UNREADABLE input once it can be read.\n"
)


class _FailingRaw(io.RawIOBase):
    """A byte stream that delivers ``before``, then raises OSError on each read."""

    def __init__(self, before: bytes) -> None:
        self._left = before

    def readable(self) -> bool:
        return True

    def readinto(self, buffer) -> int:
        if not self._left:
            raise OSError(errno.EIO, "Input/output error")
        count = min(len(buffer), len(self._left))
        buffer[:count] = self._left[:count]
        self._left = self._left[count:]
        return count


def _fail_stdin(monkeypatch, before: bytes) -> None:
    """Serve ``before`` as stdin from a pipe, then fail the read."""
    stream = io.TextIOWrapper(io.BufferedReader(_FailingRaw(before)), encoding="utf-8")
    monkeypatch.setattr(sys, "stdin", stream)


def _broken_stdin_file(tmp_path, name: str, data: bytes) -> str:
    f = tmp_path / name
    f.write_bytes(data)
    return str(f)


@_BEFORE
def test_stdin_that_fails_as_the_only_input_ends_on_a_usage_error(before, monkeypatch, capsys):
    for mode in _MODES:
        _fail_stdin(monkeypatch, before)
        assert run(["scan", *mode]) == 2, mode
        captured = capsys.readouterr()
        assert (captured.out, captured.err) == ("", f"aicomply: {_STDIN_MESSAGE}\n"), mode
        assert "CLEAN" not in captured.err, mode


@_BEFORE
def test_stdin_that_fails_is_listed_as_unreadable_beside_a_clean_file(
    before, tmp_path, monkeypatch, capsys
):
    clean = _broken_stdin_file(tmp_path, "clean.txt", _CLEAN_TEXT)
    _fail_stdin(monkeypatch, before)
    assert run(["scan", clean, "-"]) == 2
    captured = capsys.readouterr()
    assert captured.err == ""
    assert f"  CLEAN      {clean}   " in captured.out
    assert f"  UNREADABLE (stdin)   {_STDIN_REASON}\n\n" in captured.out
    assert _INCOMPLETE_LINE in captured.out
    assert "EMPTY" not in captured.out


@_BEFORE
def test_stdin_that_fails_beside_a_flagged_file_exits_1(before, tmp_path, monkeypatch, capsys):
    dirty = _broken_stdin_file(tmp_path, "dirty.txt", _FLAGGED_TEXT)
    _fail_stdin(monkeypatch, before)
    assert run(["scan", dirty, "-"]) == 1
    captured = capsys.readouterr()
    assert captured.err == ""
    assert f"  VIOLATION  {dirty}   1 finding\n" in captured.out
    assert f"  UNREADABLE (stdin)   {_STDIN_REASON}\n\n" in captured.out
    assert (
        "Verdict: VIOLATION  ·  1 finding across 1 input; 1 input could not be read. "
        "Block, redact, or log before this content reaches an LLM.\n"
    ) in captured.out


@_BEFORE
def test_stdin_that_fails_is_listed_in_json_with_the_reason(before, tmp_path, monkeypatch, capsys):
    clean = _broken_stdin_file(tmp_path, "clean.txt", _CLEAN_TEXT)
    _fail_stdin(monkeypatch, before)
    assert run(["scan", clean, "-", "--json"]) == 2
    captured = capsys.readouterr()
    assert captured.err == ""
    payload = json.loads(captured.out)
    assert len(payload) == 2
    assert (payload[0]["source"], payload[0]["verdict"]) == (clean, "CLEAN")
    assert payload[1] == {
        "source": "(stdin)",
        "bytes": None,
        "verdict": "UNREADABLE",
        "error": _STDIN_REASON,
        "guardActive": False,
        "layers": [],
        **_IDENTITY,
        "findings": [],
    }


@_BEFORE
def test_stdin_that_fails_with_quiet_is_named_on_stderr(before, tmp_path, monkeypatch, capsys):
    clean = _broken_stdin_file(tmp_path, "clean.txt", _CLEAN_TEXT)
    dirty = _broken_stdin_file(tmp_path, "dirty.txt", _FLAGGED_TEXT)
    for f, verdict, code in ((clean, "INCOMPLETE", 2), (dirty, "VIOLATION", 1)):
        _fail_stdin(monkeypatch, before)
        assert run(["scan", f, "-", "-q"]) == code
        captured = capsys.readouterr()
        assert (captured.out, captured.err) == (f"{verdict}\n", f"aicomply: {_STDIN_MESSAGE}\n")


def test_stdin_that_fails_beside_a_file_of_0_bytes_names_both(tmp_path, monkeypatch, capsys):
    empty = _broken_stdin_file(tmp_path, "empty.txt", b"")
    _fail_stdin(monkeypatch, _CLEAN_TEXT)
    assert run(["scan", empty, "-"]) == 2
    captured = capsys.readouterr()
    assert (captured.out, captured.err) == (
        "",
        f"aicomply: {_STDIN_MESSAGE}\naicomply: no input: {empty} is 0 bytes. {_NO_INPUT_NEXT}\n",
    )


def test_text_that_would_be_flagged_before_the_failure_is_not_classified(
    tmp_path, monkeypatch, capsys
):
    _fail_stdin(monkeypatch, _FLAGGED_TEXT)
    assert run(["scan"]) == 2
    captured = capsys.readouterr()
    assert (captured.out, captured.err) == ("", f"aicomply: {_STDIN_MESSAGE}\n")

    clean = _broken_stdin_file(tmp_path, "clean.txt", _CLEAN_TEXT)
    _fail_stdin(monkeypatch, _FLAGGED_TEXT)
    assert run(["scan", clean, "-"]) == 2
    captured = capsys.readouterr()
    assert captured.err == ""
    assert f"  UNREADABLE (stdin)   {_STDIN_REASON}\n\n" in captured.out
    assert _INCOMPLETE_LINE in captured.out
    assert "VIOLATION" not in captured.out
    assert "SSN" not in captured.out
    assert "1 finding" not in captured.out

    _fail_stdin(monkeypatch, _FLAGGED_TEXT)
    assert run(["scan", clean, "-", "--json"]) == 2
    entry = json.loads(capsys.readouterr().out)[1]
    assert (entry["source"], entry["bytes"], entry["verdict"], entry["findings"]) == (
        "(stdin)",
        None,
        "UNREADABLE",
        [],
    )


def test_stdin_with_no_byte_stream_is_unreadable_not_a_traceback(tmp_path, monkeypatch, capsys):
    # An io.StringIO has no ``buffer``, so the read raises AttributeError.
    clean = _broken_stdin_file(tmp_path, "clean.txt", _CLEAN_TEXT)
    monkeypatch.setattr(sys, "stdin", io.StringIO("nothing sensitive here\n"))
    assert run(["scan", clean, "-", "-q"]) == 2
    captured = capsys.readouterr()
    assert (captured.out, captured.err) == ("INCOMPLETE\n", f"aicomply: {_STDIN_MESSAGE}\n")


def test_stdin_that_ends_in_the_normal_way_is_a_complete_input(tmp_path, monkeypatch, capsys):
    clean = _broken_stdin_file(tmp_path, "clean.txt", _CLEAN_TEXT)
    _pipe_stdin(monkeypatch, _CLEAN_TEXT)
    assert run(["scan", clean, "-"]) == 0
    captured = capsys.readouterr()
    assert captured.err == ""
    assert "  CLEAN      (stdin)   " in captured.out
    assert "UNREADABLE" not in captured.out

    _pipe_stdin(monkeypatch, _FLAGGED_TEXT)
    assert run(["scan", clean, "-"]) == 1
    captured = capsys.readouterr()
    assert captured.err == ""
    assert "  VIOLATION  (stdin)   1 finding\n" in captured.out


# The glob is pasted into a shell, so the shell has to read the directory's name
# back out of it.
def test_directory_glob_is_one_shell_word_that_names_the_directory():
    cases = [
        ("adir", "adir"),
        ("adir//", "adir"),
        ("it's a dir", "it's a dir"),
        ("$HOME and `x`", "$HOME and `x`"),
        ("-dash dir", "./-dash dir"),
        ("two\nlines", "two\nlines"),
        ("tab\tdir//", "tab\tdir"),
        ("ends\n", "ends\n"),
    ]
    for name, read in cases:
        # set -f stops the shell expanding the glob, so it prints the word itself.
        word = _sh(f"set -f; printf '%s\\n' {_files_glob(name, '*.txt')}")
        assert (name, word) == (name, f"{read}/*.txt\n")
    assert _files_glob("/", "*.txt") == "/*.txt"
    assert _files_glob("/", "*") == "/*"
    assert _files_glob("two words/", "*") == "'two words'/*"


# ``--`` ends the options (POSIX utility syntax guideline 10), so a file whose
# name starts with - can be scanned. It used to be an unknown option.
def test_file_named_after_double_dash_is_scanned(tmp_path, capsys):
    f = tmp_path / "after-dashes.txt"
    f.write_text("The weather is nice today.")
    assert run(["scan", "--", str(f)]) == 0
    captured = capsys.readouterr()
    assert captured.err == ""
    assert f"CLEAN      {f}" in captured.out


def test_each_argument_after_double_dash_is_a_file(tmp_path, monkeypatch, capsys):
    (tmp_path / "-dash.txt").write_text("The weather is nice today.")
    (tmp_path / "--json").write_text("SSN 078-05-1120")
    monkeypatch.chdir(tmp_path)
    assert run(["scan", "--", "-dash.txt", "--json"]) == 1
    captured = capsys.readouterr()
    assert captured.err == ""
    # Human output, so the --json after -- was a file and not the option.
    assert re.search(r"^ {2}CLEAN {6}-dash\.txt ", captured.out, re.M)
    assert re.search(r"^ {2}VIOLATION {2}--json ", captured.out, re.M)


def test_options_before_double_dash_still_apply(tmp_path, monkeypatch, capsys):
    (tmp_path / "-dash.txt").write_text("The weather is nice today.")
    monkeypatch.chdir(tmp_path)
    assert run(["scan", "--json", "--", "-dash.txt"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert [(p["source"], p["verdict"]) for p in payload] == [("-dash.txt", "CLEAN")]


def test_second_double_dash_is_a_file_name(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    assert run(["scan", "--", "--"]) == 2
    assert capsys.readouterr().err == (
        "aicomply: cannot read '--' (check the path). Try 'aicomply --help'.\n"
    )


# The help's example ``aicomply scan src/*.txt -q`` puts the option last, so
# ``aicomply scan -- -notes.txt -q`` is a first try; it said "check the path"
# about -q.
@pytest.mark.parametrize("option", ["-q", "--quiet", "--json", "-h", "--help", "-V", "--version"])
def test_option_name_after_double_dash_is_an_input_and_the_error_says_to_move_it(
    tmp_path, monkeypatch, capsys, option
):
    (tmp_path / "-notes.txt").write_text("SSN 078-05-1120\n")
    monkeypatch.chdir(tmp_path)
    assert run(["scan", "--", "-notes.txt", option]) == 2
    captured = capsys.readouterr()
    assert (captured.out, captured.err) == (
        "",
        f"aicomply: cannot read '{option}': after -- every argument is an input;"
        f" put {option} before --\n",
    )


def test_dash_argument_without_double_dash_is_still_an_option(tmp_path, monkeypatch, capsys):
    (tmp_path / "-dash.txt").write_text("The weather is nice today.")
    monkeypatch.chdir(tmp_path)
    assert run(["scan", "-dash.txt"]) == 2
    assert capsys.readouterr().err == (
        "aicomply: unknown option '-dash.txt'. Try 'aicomply --help'.\n"
    )


def test_help_documents_double_dash(capsys):
    for argv in (["--help"], ["scan", "--help"]):
        run(argv)
        assert (
            "  --            Ends the options; each later argument is an input, so a file\n"
            "                name can start with - (aicomply scan -- -notes.txt)\n"
        ) in capsys.readouterr().out


# A lone - after -- is stdin, as it is for cat and grep; the help said every
# argument after -- is an input and did not say how to name a file called -
# (mirror of the TS CLI tests).
def test_lone_dash_after_double_dash_reads_stdin(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    _pipe_stdin(monkeypatch, b"SSN 078-05-1120\n")
    assert run(["scan", "--json", "--", "-"]) == 1
    captured = capsys.readouterr()
    assert captured.err == ""
    payload = json.loads(captured.out)
    assert [(p["source"], p["verdict"]) for p in payload] == [("(stdin)", "VIOLATION")]


def test_file_called_dash_is_scanned_as_dot_slash_dash(tmp_path, monkeypatch, capsys):
    (tmp_path / "-").write_text("SSN 078-05-1120\n")
    monkeypatch.chdir(tmp_path)
    assert run(["scan", "--json", "./-"]) == 1
    captured = capsys.readouterr()
    assert captured.err == ""
    payload = json.loads(captured.out)
    assert [(p["source"], p["verdict"]) for p in payload] == [("./-", "VIOLATION")]


def test_help_says_a_lone_dash_after_double_dash_is_stdin(capsys):
    for argv in (["--help"], ["scan", "--help"]):
        run(argv)
        assert (
            "                name can start with - (aicomply scan -- -notes.txt)\n"
            "                A lone - is still stdin after --; name a file called - as ./-\n"
        ) in capsys.readouterr().out


# --quiet, -q and --help, -h had a space after the comma; --version,-V did not.
def test_help_puts_a_space_after_the_comma_of_each_short_form(capsys):
    run(["--help"])
    out = capsys.readouterr().out
    assert "  --version, -V Print version\n" in out
    assert ",-" not in out


# With files named and no ``-`` among them, stdin is not scanned. These tests run
# the CLI in a child process so its stdin is a real pipe, socket or file. The
# child imports the aicomply this test imports and inherits NODE_ENV and
# MOCK_NANOMIND_URL from the conftest fixture, so its Guard request goes to the
# closed port, as the tests' own do.
_NOT_READ = "aicomply: stdin not read because files were named; add - to scan it too\n"
_PACKAGE_PARENT = str(Path(aicomply.__file__).resolve().parents[1])


def _scan(
    args: list[str],
    cwd: Path,
    stdin: int | IO[bytes] | None = None,
    input_text: str | None = None,
) -> subprocess.CompletedProcess[str]:
    """``aicomply scan *args`` in a child process, given ``stdin`` or ``input_text``."""
    return subprocess.run(
        [sys.executable, "-m", "aicomply", "scan", *args],
        stdin=stdin,
        input=input_text,
        capture_output=True,
        text=True,
        cwd=cwd,
        env={**os.environ, "PYTHONPATH": _PACKAGE_PARENT},
        timeout=60,
        check=False,
    )


def _clean_file(tmp_path: Path) -> str:
    f = tmp_path / "clean.txt"
    f.write_text("The weather is nice today.")
    return str(f)


@pytest.mark.parametrize("flags", [[], ["--json"], ["--quiet"]], ids=["human", "json", "quiet"])
def test_files_named_pipe_is_not_read_and_one_stderr_line_says_so(tmp_path, flags):
    read_end, write_end = os.pipe()
    try:
        os.write(write_end, b"SSN 078-05-1120\n")
        # The write end stays open while the CLI runs, so a CLI that read
        # stdin would wait for an end of file that does not come.
        result = _scan([_clean_file(tmp_path), *flags], tmp_path, stdin=read_end)
    finally:
        os.close(read_end)
        os.close(write_end)
    assert result.returncode == 0
    assert result.stderr == _NOT_READ


def test_files_named_socket_keeps_the_exit_code_of_the_files(tmp_path):
    dirty = tmp_path / "dirty.txt"
    dirty.write_text("SSN 078-05-1120\n")
    ours, theirs = socket.socketpair()
    with ours, theirs:
        ours.sendall(b"The weather is nice today.\n")
        result = _scan([str(dirty), "--quiet"], tmp_path, stdin=theirs.fileno())
    assert result.returncode == 1
    assert result.stdout == "VIOLATION\n"
    assert result.stderr == _NOT_READ


def test_files_named_pipe_closed_with_nothing_written_prints_no_line(tmp_path):
    # ``true | aicomply scan clean.txt -q``: the writer is gone, so stdin
    # delivered no byte and there is nothing the notice could point to.
    read_end, write_end = os.pipe()
    os.close(write_end)
    try:
        result = _scan([_clean_file(tmp_path), "-q"], tmp_path, stdin=read_end)
    finally:
        os.close(read_end)
    assert result.returncode == 0
    assert result.stdout == "CLEAN\n"
    assert result.stderr == ""


def test_files_named_pipe_closed_after_a_write_still_prints_the_line(tmp_path):
    read_end, write_end = os.pipe()
    os.write(write_end, b"SSN 078-05-1120\n")
    os.close(write_end)
    try:
        result = _scan([_clean_file(tmp_path), "-q"], tmp_path, stdin=read_end)
    finally:
        os.close(read_end)
    assert result.returncode == 0
    assert result.stderr == _NOT_READ


def test_files_named_pipe_held_open_with_nothing_written_prints_the_line(tmp_path):
    read_end, write_end = os.pipe()
    try:
        result = _scan([_clean_file(tmp_path), "-q"], tmp_path, stdin=read_end)
    finally:
        os.close(read_end)
        os.close(write_end)
    assert result.returncode == 0
    assert result.stderr == _NOT_READ


# A run whose named files are all 0 bytes ends with no input before any report,
# and the pipe it left unread can hold the content meant for it.
@pytest.mark.parametrize("flags", [[], ["--json"], ["--quiet"]], ids=["human", "json", "quiet"])
def test_files_named_all_0_bytes_pipe_line_follows_no_input(tmp_path, flags):
    empty = tmp_path / "empty.txt"
    empty.write_bytes(b"")
    read_end, write_end = os.pipe()
    try:
        os.write(write_end, b"SSN 078-05-1120\n")
        result = _scan([str(empty), *flags], tmp_path, stdin=read_end)
    finally:
        os.close(read_end)
        os.close(write_end)
    assert result.returncode == 2
    assert result.stdout == ""
    assert result.stderr == (
        f"aicomply: no input: {empty} is 0 bytes. {_NO_INPUT_NEXT}\n" + _NOT_READ
    )


def test_files_named_all_0_bytes_socket_names_each_file_before_the_line(tmp_path):
    a = tmp_path / "empty-a.txt"
    b = tmp_path / "empty-b.txt"
    a.write_bytes(b"")
    b.write_bytes(b"")
    ours, theirs = socket.socketpair()
    with ours, theirs:
        ours.sendall(b"SSN 078-05-1120\n")
        result = _scan([str(a), str(b), "--quiet"], tmp_path, stdin=theirs.fileno())
    assert result.returncode == 2
    assert result.stdout == ""
    assert result.stderr == (
        f"aicomply: no input: {a} is 0 bytes, {b} is 0 bytes. {_NO_INPUT_NEXT}\n" + _NOT_READ
    )


@pytest.mark.parametrize("holds", ["/dev/null", "an empty file"])
def test_files_named_all_0_bytes_gives_only_no_input_when_stdin_holds_nothing(tmp_path, holds):
    empty = tmp_path / "empty.txt"
    empty.write_bytes(b"")
    with empty.open("rb") as stdin:
        source = subprocess.DEVNULL if holds == "/dev/null" else stdin
        result = _scan([str(empty)], tmp_path, stdin=source)
    assert result.returncode == 2
    assert result.stdout == ""
    assert result.stderr == f"aicomply: no input: {empty} is 0 bytes. {_NO_INPUT_NEXT}\n"


@pytest.mark.parametrize("flags", [[], ["--json"], ["--quiet"]], ids=["human", "json", "quiet"])
def test_files_named_file_with_content_on_stdin_is_a_usage_error(tmp_path, flags):
    redirected = tmp_path / "stdin.txt"
    redirected.write_text("SSN 078-05-1120\n")
    with redirected.open("rb") as stdin:
        result = _scan([_clean_file(tmp_path), *flags], tmp_path, stdin=stdin)
    assert result.returncode == 2
    assert result.stdout == ""
    assert "\n  aicomply scan - <files>\n" in result.stderr


@pytest.mark.parametrize("holds", ["/dev/null", "an empty file"])
def test_files_named_prints_nothing_about_stdin_that_holds_nothing(tmp_path, holds):
    empty = tmp_path / "empty.txt"
    empty.write_text("")
    with empty.open("rb") as stdin:
        source = subprocess.DEVNULL if holds == "/dev/null" else stdin
        result = _scan([_clean_file(tmp_path)], tmp_path, stdin=source)
    assert result.returncode == 0
    assert result.stderr == ""


def test_dash_among_files_reads_stdin_as_before(tmp_path):
    result = _scan(
        ["-", _clean_file(tmp_path), "--quiet"], tmp_path, input_text="SSN 078-05-1120\n"
    )
    assert result.returncode == 1
    assert result.stdout == "VIOLATION\n"
    assert result.stderr == ""


def test_scan_prints_no_characters_of_a_detected_value(tmp_path, capsys):
    # A 7-character passport or record number used to print 6 of its 7
    # characters (A123•••56) and an SSN 5 of its 9 digits (123-•••89).
    f = tmp_path / "short.txt"
    f.write_text("Passport: A123456\nMRN: 1234567\nSSN 123-45-6789\n")
    assert run(["scan", str(f)]) == 1
    out = capsys.readouterr().out
    pad = " " * 16
    assert f"    PASSPORT     •••{pad}confidence" in out
    assert f"    MRN          •••{pad}confidence" in out
    assert f"    SSN          •••{pad}confidence" in out
    for fragment in ("A123", "56 ", "1234", "67 ", "123-", "89 "):
        assert fragment not in out

    assert run(["scan", str(f), "--json"]) == 1
    payload = json.loads(capsys.readouterr().out)
    masked = {x["type"]: x["maskedValue"] for x in payload[0]["findings"]}
    assert masked == {"PASSPORT": "•••", "MRN": "•••", "SSN": "•••"}


def test_masked_value_comment_states_what_the_library_redaction_shows():
    # It said the library's redacted value keeps 6 of a 7-character passport
    # number's characters; the library masks all 7.
    source = Path(aicomply.__file__).with_name("cli.py").read_text(encoding="utf-8")
    lines = source.splitlines()
    at = lines.index('_MASKED_VALUE = "•••"')
    start = at
    while lines[start - 1].startswith("#"):
        start -= 1
    comment = " ".join(line.removeprefix("#").strip() for line in lines[start:at])
    assert not re.search(r"\bkeeps \d+ of its characters\b", comment)
    assert "still shows the last 2 or 4 characters of a value longer than 8 characters" in comment
    assert '``start``/``end`` can span a keyword such as "Passport:"' in comment

    def shown(content: str) -> list[tuple[str, str]]:
        found = classify_with_regex(content).violations
        return [(v.value, content[v.start : v.end]) for v in found]

    assert shown("Passport: A123456") == [("*******", "Passport: A123456")]
    assert shown("Passport: A12345678") == [("...78", "Passport: A12345678")]
    assert shown("card 4111111111111111") == [("...1111", "4111111111111111")]


# Normalization held a list entry and an int object for each character of each
# view of the content: about 250 bytes of Python objects for each byte of these
# lines, so 77,821 of them (18,988,324 bytes) reached a peak resident set of
# 5.0 GB. The views now share the text they did not change, and a stage holds
# an offset map, 4 bytes an entry, only once it moves a character.
_MEMORY_LINE = (
    "Customer SSN 078-05-1120 paid with 4111 1111 1111 1111 and asked for a receipt by"
    " mail; the agent confirmed the order, noted the delivery window and closed the ticket"
    " after the call ended without any further questions from the customer at all.\n"
)


def test_scan_holds_a_small_multiple_of_the_input_in_memory(tmp_path, capsys):
    f = tmp_path / "large.txt"
    f.write_text(_MEMORY_LINE * 2000)
    size = f.stat().st_size
    tracemalloc.start()
    try:
        code = run(["scan", "--json", str(f)])
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert code == 1
    assert len(json.loads(capsys.readouterr().out)[0]["findings"]) == 4000
    assert peak < 50 * size


# A binary input is decoded as text and scanned as any other input is. Its line
# in the report says so, so a CLEAN beside a PNG or an archive does not read as
# a statement about what the file holds in a compressed form.
_PNG_HEAD = b"\x89PNG\x00\x00\x00\x0d"


def test_binary_input_is_noted_on_its_clean_line(tmp_path, capsys):
    f = tmp_path / "binary-clean.bin"
    f.write_bytes(_PNG_HEAD + b" nothing sensitive\n")
    assert run(["scan", str(f)]) == 0
    assert (
        f"  CLEAN      {f}   binary, scanned as text; no finding in the "
        f"{len(PATTERN_TYPES)} pattern classes (aicomply --help lists them)\n"
    ) in capsys.readouterr().out


def test_binary_input_is_noted_on_its_flagged_line(tmp_path, capsys):
    f = tmp_path / "binary-flagged.bin"
    f.write_bytes(_PNG_HEAD + b" Customer SSN 078-05-1120 on file\n")
    assert run(["scan", str(f)]) == 1
    out = capsys.readouterr().out
    assert f"  VIOLATION  {f}   binary, scanned as text; 1 finding\n    SSN " in out


def test_binary_stdin_is_noted(monkeypatch, capsys):
    _pipe_stdin(monkeypatch, b"a\x00b Customer SSN 078-05-1120 on file\n")
    assert run(["scan"]) == 1
    assert "  VIOLATION  (stdin)   binary, scanned as text; 1 finding\n" in capsys.readouterr().out


def test_text_and_utf16_inputs_are_not_noted_as_binary(tmp_path, capsys):
    text = tmp_path / "text.txt"
    text.write_text("nothing sensitive\n")
    utf16 = tmp_path / "utf16.txt"
    utf16.write_bytes(b"\xff\xfe" + "nothing sensitive\n".encode("utf-16-le"))
    assert run(["scan", str(text), str(utf16)]) == 0
    out = capsys.readouterr().out
    assert "binary, scanned as text" not in out
    assert f"  CLEAN      {utf16}   no finding in the " in out


# ``aicomply scan - ok.txt -q <&-`` ended on "'NoneType' object has no attribute
# 'isatty'": Python starts with sys.stdin set to None when descriptor 0 is
# closed. A closed stdin is now listed as UNREADABLE, as stdin whose read fails
# is. The TS CLI tests check the same runs, with the same reason and message.
_CLOSED_REASON = "cannot read: it is closed"
_CLOSED_MESSAGE = "cannot read (stdin): it is closed"
_posix_shell = pytest.mark.skipif(sys.platform == "win32", reason="<&- is a POSIX shell's")


def _scan_redirected(args: list[str], cwd: Path, redirect: str) -> tuple[int, str, str]:
    """``aicomply scan *args <redirect>`` as a shell runs it.

    The redirection is the shell's own: ``<&-`` starts the CLI with descriptor 0
    closed. The arguments reach the CLI as the shell's positional parameters,
    not as its text.
    """
    done = subprocess.run(
        ["/bin/sh", "-c", f'exec "$@" {redirect}', "sh", sys.executable, "-m", "aicomply", "scan"]
        + args,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        encoding="utf-8",
        cwd=cwd,
        env={**os.environ, "PYTHONPATH": _PACKAGE_PARENT},
        timeout=60,
        check=False,
    )
    return done.returncode, done.stdout, done.stderr


@_posix_shell
def test_closed_stdin_beside_a_clean_file_is_incomplete_and_named_on_stderr(tmp_path):
    clean = _broken_stdin_file(tmp_path, "clean.txt", _CLEAN_TEXT)
    assert _scan_redirected(["-", clean, "-q"], tmp_path, "<&-") == (
        2,
        "INCOMPLETE\n",
        f"aicomply: {_CLOSED_MESSAGE}\n",
    )


@_posix_shell
def test_closed_stdin_beside_a_flagged_file_exits_1_and_is_named_on_stderr(tmp_path):
    dirty = _broken_stdin_file(tmp_path, "dirty.txt", _FLAGGED_TEXT)
    assert _scan_redirected(["-", dirty, "-q"], tmp_path, "<&-") == (
        1,
        "VIOLATION\n",
        f"aicomply: {_CLOSED_MESSAGE}\n",
    )


@_posix_shell
def test_closed_stdin_is_listed_as_unreadable_not_as_empty(tmp_path):
    clean = _broken_stdin_file(tmp_path, "clean.txt", _CLEAN_TEXT)
    code, out, err = _scan_redirected(["-", clean], tmp_path, "<&-")
    assert (code, err) == (2, "")
    assert f"  CLEAN      {clean}   " in out
    assert f"  UNREADABLE (stdin)   {_CLOSED_REASON}\n\n" in out
    assert _INCOMPLETE_LINE in out
    assert "EMPTY" not in out


@_posix_shell
def test_closed_stdin_gives_json_the_reason_and_no_byte_count(tmp_path):
    clean = _broken_stdin_file(tmp_path, "clean.txt", _CLEAN_TEXT)
    code, out, err = _scan_redirected(["-", clean, "--json"], tmp_path, "<&-")
    assert (code, err) == (2, "")
    payload = json.loads(out)
    assert len(payload) == 2
    assert (payload[0]["source"], payload[0]["verdict"]) == (clean, "CLEAN")
    assert payload[1] == {
        "source": "(stdin)",
        "bytes": None,
        "verdict": "UNREADABLE",
        "error": _CLOSED_REASON,
        "guardActive": False,
        "layers": [],
        **_IDENTITY,
        "findings": [],
    }


@_posix_shell
@pytest.mark.parametrize("files", [["-"], []], ids=["named with -", "no file named"])
def test_closed_stdin_as_the_only_input_ends_on_a_usage_error(files, tmp_path):
    for mode in _MODES:
        assert _scan_redirected([*files, *mode], tmp_path, "<&-") == (
            2,
            "",
            f"aicomply: {_CLOSED_MESSAGE}\n",
        ), mode


@_posix_shell
def test_closed_stdin_beside_a_file_of_0_bytes_names_both(tmp_path):
    empty = _broken_stdin_file(tmp_path, "empty.txt", b"")
    assert _scan_redirected(["-", empty], tmp_path, "<&-") == (
        2,
        "",
        f"aicomply: {_CLOSED_MESSAGE}\naicomply: no input: {empty} is 0 bytes. {_NO_INPUT_NEXT}\n",
    )


@_posix_shell
def test_closed_stdin_is_not_looked_for_when_files_are_named_without_a_dash(tmp_path):
    clean = _broken_stdin_file(tmp_path, "clean.txt", _CLEAN_TEXT)
    assert _scan_redirected([clean, "-q"], tmp_path, "<&-") == (0, "CLEAN\n", "")


@_posix_shell
@pytest.mark.parametrize("redirect", ["</dev/null", "0<>/dev/null"])
def test_stdin_from_dev_null_is_an_input_of_0_bytes_not_a_closed_one(redirect, tmp_path):
    clean = _broken_stdin_file(tmp_path, "clean.txt", _CLEAN_TEXT)
    assert _scan_redirected(["-", clean, "-q"], tmp_path, redirect) == (0, "CLEAN\n", "")
    code, out, err = _scan_redirected(["-", clean], tmp_path, redirect)
    assert (code, err) == (0, "")
    assert "  EMPTY      (stdin)   0 bytes, nothing to classify\n" in out
    assert "UNREADABLE" not in out
    assert _scan_redirected(["-"], tmp_path, redirect) == (
        2,
        "",
        f"aicomply: no input: (stdin) delivered 0 bytes. {_NO_INPUT_NEXT}\n",
    )


def test_stdin_that_is_none_is_closed_and_is_not_read(tmp_path, monkeypatch, capsys):
    clean = _broken_stdin_file(tmp_path, "clean.txt", _CLEAN_TEXT)
    monkeypatch.setattr(sys, "stdin", None)
    assert run(["scan", clean, "-", "-q"]) == 2
    captured = capsys.readouterr()
    assert (captured.out, captured.err) == ("INCOMPLETE\n", f"aicomply: {_CLOSED_MESSAGE}\n")
