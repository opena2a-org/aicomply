"""aicomply CLI -- a zero-integration try-path for the dual-layer classifier.

Port of the TS ``src/cli.ts``. The library API (``comply()``) is the production
surface; this CLI exists so a developer can evaluate aicomply against real content
in one command before writing integration code:

    python -m aicomply scan ./support-ticket.txt
    echo "My SSN is 123-45-6789" | aicomply scan
    aicomply scan src/*.log --json

Exit codes make it usable as a CI gate:
    0  CLEAN          - no findings
    1  VIOLATION/DENY - findings present
    2  usage error, no input, or no verdict (an input that cannot be read or is INCOMPLETE)
       no input: stdin is a terminal or every input is 0 bytes

Dependency-free by design (argv parsed by hand) to honor the org small-library
pattern and keep parity with the npm CLI's behaviour.
"""

from __future__ import annotations

import io
import json
import os
import re
import select
import shlex
import stat
import sys
import unicodedata
from bisect import bisect_left
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Literal

from . import __version__, comply
from .classifier.guard_client import DEFAULT_NANOMIND_DAEMON_URL
from .classifier.regex.pack import PATTERN_TYPES, pack_identity
from .types import ComplyResult, Violation


class _UsageError(Exception):
    """A recoverable usage error (exit code 2)."""


# Control characters, the two line separators, the direction controls (U+061C,
# U+200E, U+200F, U+202A to U+202E, U+2066 to U+2069) and the surrogates. A str
# holds a character above U+FFFF as one code point, so each surrogate in it is
# a stray one.
_TERMINAL_SPECIAL = re.compile(
    r"[\u0000-\u001f\u007f-\u009f\u061c\u200e\u200f\u2028-\u202e\u2066-\u2069\ud800-\udfff]"
)
_SURROGATE = re.compile(r"[\ud800-\udfff]")

_ESCAPES = {"\b": "\\b", "\t": "\\t", "\n": "\\n", "\f": "\\f", "\r": "\\r"}


def _escape(match: re.Match[str]) -> str:
    """The one character ``match`` holds, in JSON's escape notation."""
    character = match.group()
    return _ESCAPES.get(character) or f"\\u{ord(character):04x}"


# Each run of backslashes that the text after it would turn into an escape: one
# of the characters above, or text that reads as one of the escapes (b, t, n, f,
# r, or u and four hex digits).
_BACKSLASHES_READ_AS_ESCAPE = re.compile(
    r"\\+(?=[btnfr\u0000-\u001f\u007f-\u009f\u061c\u200e\u200f\u2028-\u202e\u2066-\u2069\ud800-\udfff]"
    r"|u[0-9A-Fa-f]{4})"
)


def _terminal_line(value: str) -> str:
    """Text the CLI writes to the terminal that is not one name: a message, or
    a command to run, which holds a name as the shell takes it.

    Control characters, line separators, direction controls and stray
    surrogates (Python gives one for each byte of a name that is not valid
    UTF-8) are written in JSON's escape notation; every other character is left
    as it is, a backslash too. The TS CLI's ``terminalLine()`` returns the same
    text.
    """
    return _TERMINAL_SPECIAL.sub(_escape, value)


def _terminal_text(value: str) -> str:
    r"""A string from the command line, such as a file name, as the CLI writes it
    to the terminal: whole, without quotes, on one line.

    Control characters, line separators, direction controls and stray
    surrogates are written in JSON's escape notation. A backslash of the string
    is written twice where one would read as the start of such an escape: before
    ``b``, ``t``, ``n``, ``f``, ``r``, before ``u`` and four hex digits, and
    before a character that is escaped, with each backslash that comes right
    before it. So no two strings are written alike: the name that is the text
    ``\udce9.txt`` is written ``\\udce9.txt``, and ``\udce9.txt`` is the name
    with the byte E9. Every other character is left as it is, a backslash before
    any other text too (``C:\Users\me``). The TS CLI's ``terminalText()``
    returns the same text.
    """
    return _terminal_line(_BACKSLASHES_READ_AS_ESCAPE.sub(lambda run: run.group() * 2, value))


@dataclass
class _ParsedArgs:
    command: str | None = None
    files: list[str] | None = None
    json: bool = False
    quiet: bool = False
    help: bool = False
    version: bool = False


def _parse_args(argv: list[str]) -> _ParsedArgs:
    parsed = _ParsedArgs(files=[])
    # ``--`` ends the options (POSIX utility syntax guideline 10): each later
    # argument is an operand, so a file whose name starts with - can be named.
    options_ended = False
    for arg in argv:
        if options_ended or not arg.startswith("-") or arg == "-":
            if parsed.command is None:
                parsed.command = arg
            else:
                parsed.files.append(arg)  # type: ignore[union-attr]
        elif arg == "--":
            options_ended = True
        elif arg == "--json":
            parsed.json = True
        elif arg in ("--quiet", "-q"):
            parsed.quiet = True
        elif arg in ("--help", "-h"):
            parsed.help = True
        elif arg in ("--version", "-V"):
            parsed.version = True
        else:
            raise _UsageError(f"unknown option '{_terminal_text(arg)}'. Try 'aicomply --help'.")
    return parsed


# The option spellings _parse_args reads. Before ``--`` each of them is an
# option, so an input with one of these names was named after ``--``.
_OPTION_NAMES = frozenset({"--json", "--quiet", "-q", "--help", "-h", "--version", "-V"})

# The report lists at most this many findings of an input, then one line that
# counts the rest by type; --json lists every finding.
_MAX_FINDING_LINES = 50

# The start of the first line that names the patterns not evaluated on an input.
_NOT_EVALUATED_LABEL = "    not evaluated: "

# The lines that name the patterns not evaluated on an input are at most this
# many columns wide, unless one id alone is wider: they break only between ids.
_NAMES_LINE_WIDTH = 80


HELP = """aicomply -- inline content classifier for AI agent I/O

Detects SSNs, card and bank account numbers, passport and medical record
numbers, provider identifiers (NPI), dates of birth under a birth label,
credentials and CUI markings before your agent ships content to a hosted LLM.
Runs a deterministic regex layer always, plus an optional semantic Guard layer
when a local nanomind-daemon is reachable.
Email addresses, phone numbers, postal addresses, names and dates with no
birth label are not detected (see PATTERN CLASSES).

USAGE
  aicomply scan [file...]      Scan files for sensitive content
  aicomply scan -              Read content from stdin
  echo "text" | aicomply scan  Pipe content from stdin
  aicomply help [scan]         This help, or the help of scan

OPTIONS
  --json        Machine-readable JSON output (verdict + findings)
  --quiet, -q   Print only the verdict line
  --version, -V Print version
  --help, -h    This help
  --            Ends the options; each later argument is an input, so a file
                name can start with - (aicomply scan -- -notes.txt)
                A lone - is still stdin after --; name a file called - as ./-

PATTERN CLASSES (regex layer)
  SSN         US Social Security numbers (with dashes, or nine digits after SSN)
  PAN         payment card numbers
  IBAN        bank account numbers
  PASSPORT    passport numbers under a label (Passport No., passport_number)
  MRN         medical record numbers under a label (MRN, medical record no.)
  NPI         US National Provider Identifiers under a label (NPI, NPI number)
  DOB         dates of birth under a birth label (DOB:, born on, date_of_birth)
  CREDENTIAL  API keys and access tokens
  CUI         Controlled Unclassified Information markings
  Content holding only other data, such as email addresses, phone numbers,
  postal addresses, names or a date with no birth label, is CLEAN. What is not
  detected:
  https://github.com/opena2a-org/aicomply/blob/main/docs/detection.md

EXIT CODES
  0  CLEAN          no findings from the layers that ran
  1  VIOLATION/DENY findings present (usable as a CI gate)
  2  usage error, no input, or no verdict (an input that cannot be read or is INCOMPLETE)
     no input: stdin is a terminal or every input is 0 bytes

EXAMPLES
  aicomply scan ./support-ticket.txt
  cat transcript.log | aicomply scan --json
  aicomply scan src/*.txt -q

The library API is the production surface: https://github.com/opena2a-org/aicomply
"""


SCAN_HELP = f"""aicomply scan -- scan files or piped stdin for sensitive content

Runs the deterministic regex layer over each input, plus the optional semantic
Guard layer when a local nanomind-daemon is reachable. Prints a verdict per
input and an overall verdict. An input of 0 bytes is not classified: it is
listed as EMPTY, "0 bytes, nothing to classify" (--json: "bytes": 0,
"verdict": "EMPTY", "layers": []), and the inputs that were scanned decide the
exit code.
A named file that cannot be read is listed as UNREADABLE with the reason
(--json: "verdict": "UNREADABLE", "error"); the other inputs are scanned, and
the run exits 2 unless one of them is flagged.
A binary input (one whose text holds a NUL byte) is decoded as text,
as any input is, and scanned; its line in the report says "binary, scanned
as text". A value stored compressed or encoded in it is not seen.
The report lists the first {_MAX_FINDING_LINES} findings of each input and counts the rest by
type; --json lists every finding.

The regex layer checks SSNs, card and bank account numbers, passport and
medical record numbers, provider identifiers (NPI), dates of birth under a
birth label, credentials and CUI markings (aicomply --help lists the classes).
It does not detect email addresses, phone numbers, postal addresses, names or
a date with no birth label:
  https://github.com/opena2a-org/aicomply/blob/main/docs/detection.md

USAGE
  aicomply scan [file...]      Scan one or more files
  aicomply scan -              Read content from stdin
  echo "text" | aicomply scan  Pipe content from stdin

OPTIONS
  --json        Machine-readable JSON output (verdict + findings, values masked;
                each finding carries the line and column its value starts at,
                and each input its size in bytes and the layers that ran)
  --quiet, -q   Print only the verdict line (CLEAN / VIOLATION / DENY);
                --json takes precedence when both are given
  --help, -h    This help
  --            Ends the options; each later argument is an input, so a file
                name can start with - (aicomply scan -- -notes.txt)
                A lone - is still stdin after --; name a file called - as ./-

EXIT CODES
  0  CLEAN          no findings from the layers that ran
  1  VIOLATION/DENY findings present (usable as a CI gate)
  2  usage error, no input, or no verdict (an input that cannot be read or is INCOMPLETE)
     no input: stdin is a terminal or every input is 0 bytes

EXAMPLES
  aicomply scan ./support-ticket.txt
  cat transcript.log | aicomply scan --json
  aicomply scan src/*.txt -q
"""


# What the CLI prints in place of a detected value. The library's redacted
# ``value`` still shows the last 2 or 4 characters of a value longer than 8
# characters, and a finding has no field for the matched value's length
# (``start``/``end`` can span a keyword such as "Passport:"), so no share of the
# value is printed.
_MASKED_VALUE = "•••"

# The verdict of an input of 0 bytes, in the report and in --json. No layer runs
# on such an input, so it gets this word in place of a layer's verdict.
_EMPTY_VERDICT = "EMPTY"

# The verdict of a named file that could not be read, in the report and in
# --json. It is not scanned, so no layer gives it a verdict.
_UNREADABLE_VERDICT = "UNREADABLE"


def _bom_encoding(data: bytes) -> str | None:
    """``utf-32``, ``utf-16`` or ``utf-8-sig`` when ``data`` starts with that
    encoding's byte order mark, else None. Each codec reads the mark and drops
    it; the first two pick the byte order from it. FF FE 00 00 is checked
    first: it is the UTF-32LE mark. Kept, the UTF-8 mark was column 1 of the
    first line, so each finding on that line was one column right of where an
    editor shows it.
    """
    if data.startswith((b"\xff\xfe\x00\x00", b"\x00\x00\xfe\xff")):
        return "utf-32"
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        return "utf-16"
    if data.startswith(b"\xef\xbb\xbf"):
        return "utf-8-sig"
    return None


def _is_binary(content: str) -> bool:
    """Whether decoded text is binary: it holds a NUL character, which text files
    do not and nearly every binary format does. The mark of a UTF-16 or UTF-32
    input is decoded first, so the zero bytes of its text do not count.
    """
    return "\x00" in content


# The note on the input line of a binary input. Its bytes were decoded as text,
# each sequence that does not decode as U+FFFD, and the patterns ran on that
# text, so a value stored in a compressed or encoded form is not seen.
_BINARY_NOTE = "binary, scanned as text;"


# Why stdin could not be read, when its read ended with an error. The TS CLI
# gives the same words.
_STDIN_READ_FAILED = "the read ended with an error"


# Why stdin could not be read, when the CLI was started with descriptor 0
# closed (``aicomply scan - <&-``). The TS CLI gives the same words.
_STDIN_CLOSED = "it is closed"


def _stdin_closed() -> bool:
    """True when the CLI was started with descriptor 0 closed.

    Python then starts with ``sys.stdin`` set to None. There is nothing to read
    from, which is not an input of 0 bytes.
    """
    return sys.stdin is None


def _read_stdin() -> tuple[str, int] | None:
    """The text on stdin and the number of bytes that delivered it, or None
    when the read ended with an error.

    Bytes that start with a UTF-32, UTF-16 or UTF-8 byte order mark are decoded
    in that encoding, without the mark, as in the TS CLI. Other bytes are decoded
    with the encoding of ``sys.stdin``, keeping line
    endings except on Windows, where they are translated as in universal-newlines
    mode. A byte sequence the encoding cannot decode becomes U+FFFD and the rest
    is scanned, as Node's ``Buffer.toString('utf8')`` does in the TS CLI.

    A read error is not the end of the input and not an empty input: it gives
    None, whether it came before the first byte or after many, and the caller
    lists stdin as unreadable. No byte read before the error is returned.
    """
    # Whatever the read raises is a failed read, not a traceback: an OSError
    # from the descriptor, or a stand-in ``sys.stdin`` with no byte stream.
    try:
        data = sys.stdin.buffer.read()
    except Exception:
        return None
    text = io.TextIOWrapper(
        io.BytesIO(data),
        encoding=_bom_encoding(data) or sys.stdin.encoding,
        errors="replace",
        newline=None if sys.platform == "win32" else "\n",
    ).read()
    return text, len(data)


def _stdin_requested(files: list[str]) -> bool:
    """stdin is scanned when no file is named or ``-`` is among the files."""
    return len(files) == 0 or "-" in files


_STDIN_NOT_READ = "stdin not read because files were named; add - to scan it too"

_QUIET_WITH_JSON = (
    "--json takes precedence over --quiet; drop --json to print only the verdict line"
)


def _unread_stdin() -> Literal["content", "stream"] | None:
    """What stdin holds when files are named without ``-``, so it is not scanned.

    Decided from fstat alone, never by reading: reading a pipe to its end waits
    until its writer closes it, so a writer that holds it open and never writes
    would hold up the scan.

    ``"content"``  a regular file with bytes (``aicomply scan a.txt < b.txt``)
    ``"stream"``   a pipe or socket that has bytes, or may still get some
    ``None``       anything else: a terminal or /dev/null (character devices),
                   an empty file, a pipe or socket whose writer has closed it
                   with nothing written (``true | aicomply scan a.txt``), or
                   no descriptor 0
    """
    try:
        st = os.fstat(0)
    except OSError:
        return None
    if stat.S_ISREG(st.st_mode):
        return "content" if st.st_size > 0 else None
    if stat.S_ISFIFO(st.st_mode) or stat.S_ISSOCK(st.st_mode):
        return None if _stream_at_end_of_file() else "stream"
    return None


def _stream_at_end_of_file() -> bool:
    """True when stdin is a pipe or socket that is at its end with no byte in it.

    Asked without blocking and without consuming a byte: a zero-timeout select
    says whether a read would return at once, and FIONREAD says how many bytes
    it would return. A read that would return at once with 0 bytes available is
    the end of file. A writer that holds the pipe open with nothing written yet
    is not readable, so it is not at its end. Where either call is missing
    (Windows) or fails, the answer is False.
    """
    try:
        import fcntl
        import struct
        import termios

        readable, _, _ = select.select([0], [], [], 0)
        if not readable:
            return False
        waiting = struct.unpack("i", fcntl.ioctl(0, termios.FIONREAD, b"\0\0\0\0"))[0]
    except (ImportError, OSError, ValueError, AttributeError):
        return False
    return waiting == 0


@dataclass
class _Unreadable:
    # What the report and --json give for the input. A name in it is escaped
    # already: both give the same text.
    reason: str
    # The usage error when no input could be scanned. The name in it is escaped
    # already, as the message can hold line breaks of its own.
    message: str


@dataclass
class _Source:
    # The name as it was given: --json prints it so, the report through
    # _terminal_text().
    label: str
    content: str
    # How many bytes the input delivered. An input of 0 bytes is not classified.
    byte_count: int
    # Set for a named file that could not be read, and for stdin whose read
    # ended with an error; neither is scanned.
    unreadable: _Unreadable | None = None
    # True when the decoded text holds a NUL character, as a binary file does.
    # Its bytes are still decoded as text and scanned; the report says so on
    # its input line.
    binary: bool = False


# Follows ``name the files in it`` when a file in the directory has a name that
# starts with a dot: a shell leaves such a name out of both patterns, so the
# command does not scan the file. The TS CLI gives the same words.
_DOT_FILES_LEFT_OUT = (
    ", and each file whose name starts with a dot, which the command leaves out"
)


# Follows ``name each file to scan`` when the pattern would match a pipe or a
# device: the command would read it, and a pipe with no writer gives neither a
# byte nor an end. The TS CLI gives the same words.
_ENDLESS_LEFT_OUT = (
    ", and leave out each pipe and device in it: reading one can wait without end"
)


def _is_endless(path: str) -> bool:
    """A pipe or a device: reading one can wait for bytes, or give them, without end."""
    try:
        mode = os.stat(path).st_mode
    except OSError:
        return False
    return stat.S_ISFIFO(mode) or stat.S_ISCHR(mode) or stat.S_ISBLK(mode)


def _directory_files(directory: str) -> tuple[str, bool, bool] | None:
    """The pattern for the files in ``directory``, whether one of them has a
    name that starts with a dot, which a shell leaves out of the pattern, and
    whether the pattern matches a pipe or a device, which no command printed
    here is to read.

    The pattern is ``*.txt``, as in the help's example, when it matches every
    other file and directory there, and ``*`` when it would leave one out: a
    scan of the files it matches would say nothing of the rest. A directory that
    ``*`` matches is listed as unreadable. None when neither matches a file, as
    in a directory that is empty or holds only directories or names that start
    with a dot, and when the directory cannot be listed. The TS CLI's
    ``directoryFiles()`` returns the same.
    """
    pattern = "*.txt"
    matched = False
    dot_file = False
    # The patterns that match a pipe or a device.
    endless = set()
    try:
        with os.scandir(directory) as entries:
            for entry in entries:
                is_file = os.path.isfile(entry.path)
                if entry.name.startswith("."):
                    dot_file = dot_file or is_file
                elif is_file or os.path.isdir(entry.path):
                    matched = matched or is_file
                    if not entry.name.endswith(".txt"):
                        pattern = "*"
                elif _is_endless(entry.path):
                    endless.add("*")
                    if entry.name.endswith(".txt"):
                        endless.add("*.txt")
    except OSError:
        return None
    return (pattern, dot_file, pattern in endless) if matched else None


# The escapes of a printf format that are shorter to read than octal bytes.
_PRINTF_ESCAPES = {
    "%": "%%",
    "\\": "\\\\",
    "\b": "\\b",
    "\t": "\\t",
    "\n": "\\n",
    "\f": "\\f",
    "\r": "\\r",
}


def _printf_format(text: str) -> str:
    """The format with which printf writes ``text``, to be put in single quotes.

    Each character that ``_terminal_text()`` escapes is an escape of printf, as
    are the single quote and ``!``, which an interactive shell can read as
    history. The TS CLI's ``printfFormat()`` returns the same.
    """
    return "".join(
        ch
        if ch not in "%\\'!" and _terminal_text(ch) == ch
        else _PRINTF_ESCAPES.get(ch) or "".join(f"\\{byte:03o}" for byte in ch.encode())
        for ch in text
    )


def _files_glob(directory: str, pattern: str) -> str:
    """The glob ``pattern`` for the files in ``directory``, as in the help's
    ``src/*.txt``.

    Written as one POSIX shell word: trailing slashes dropped, ``./`` put before
    a name that starts with -, and the name quoted by ``shlex.quote``. A name
    with a character that ``_terminal_line()`` escapes, such as a line break, is
    written by printf, as in ``"$(printf 'a\\nb/')"*``: in single quotes the
    shell would read the escape as a backslash and a letter. The slash is
    inside, as ``$(...)`` drops a line break at its end. A name with a backslash
    and no such character stays in single quotes, each backslash once.
    ``_terminal_line()`` leaves the word as it is.
    """
    trimmed = directory.rstrip("/")
    if not trimmed:
        return f"/{pattern}"
    name = f"./{trimmed}" if trimmed.startswith("-") else trimmed
    if _terminal_line(name) != name:
        return f"\"$(printf '{_printf_format(name)}/')\"{pattern}"
    return f"{shlex.quote(name)}/{pattern}"


def _unreadable_file(f: str, err: OSError) -> _Source:
    """Why the named file ``f`` could not be read, for the error ``err`` that
    reading it raised. Raises a usage error for an option name written after --.
    """
    shown = _terminal_text(f)
    # The path exists, so "check the path" would send the user the wrong way.
    # IsADirectoryError (EISDIR) is what opening a directory raises on
    # Linux and macOS; isdir covers a directory whose open raises another
    # error, as on Windows, where it is a PermissionError.
    if isinstance(err, IsADirectoryError) or os.path.isdir(f):
        # A name that is not valid UTF-8 holds a surrogate and cannot be printed
        # as it is, and one with a character that is not seen is not read as it
        # is, so a command that holds it would not name the directory.
        files = _directory_files(f) if _is_named_by_a_command(f) else None
        if files is None:
            why = _no_command_for(f)
            unreadable = _Unreadable(
                reason="a directory, and directories are not scanned;"
                f" name each file to scan{why}",
                message=f"'{shown}' is a directory, and directories are not scanned."
                f" Name each file to scan{why}.",
            )
        elif files[2]:
            unreadable = _Unreadable(
                reason="a directory, and directories are not scanned;"
                f" name each file to scan{_ENDLESS_LEFT_OUT}",
                message=f"'{shown}' is a directory, and directories are not scanned."
                f" Name each file to scan{_ENDLESS_LEFT_OUT}.",
            )
        else:
            pattern, dot_file, _ = files
            glob = _files_glob(f, pattern)
            rest = _DOT_FILES_LEFT_OUT if dot_file else ""
            unreadable = _Unreadable(
                reason="a directory, and directories are not scanned;"
                f" name the files in it{rest}: aicomply scan {glob}",
                message=f"'{shown}' is a directory, and directories are not scanned."
                f" Name the files in it{rest}:\n  aicomply scan {glob}",
            )
    # PermissionError covers EACCES and EPERM, the two codes the TS CLI checks.
    elif isinstance(err, PermissionError):
        unreadable = _Unreadable(
            reason="cannot read: permission denied",
            message=f"cannot read '{shown}': permission denied",
        )
    # The help's example ``aicomply scan src/*.txt -q`` puts the option
    # after the files, so it gets written after -- as well (``aicomply
    # scan -- -notes.txt -q``), where it is an input. That is a usage error,
    # not an input to list as unreadable: the scan would run without the
    # option.
    elif f in _OPTION_NAMES:
        raise _UsageError(
            f"cannot read '{shown}': after -- every argument is an input;"
            f" put {shown} before --"
        ) from None
    else:
        unreadable = _Unreadable(
            reason="cannot read (check the path)",
            message=f"cannot read '{shown}' (check the path). Try 'aicomply --help'.",
        )
    return _Source(label=f, content="", byte_count=0, unreadable=unreadable)


# What to do about inputs of 0 bytes, after the no-input line that names them.
_NO_INPUT_NEXT = (
    "Pass a file with content, as in 'aicomply scan ./file.txt', or pipe content to"
    " 'aicomply scan'. Try 'aicomply --help'."
)


def _collect_sources(files: list[str], pipe_unread: bool) -> list[_Source]:
    """Reads each named file, then stdin when it is requested.

    ``pipe_unread`` is true when stdin is a pipe or socket that is not read
    because files were named. A named file that cannot be read does not end
    the run: it is kept in its place as an unreadable source, and the other
    inputs are scanned. The same holds for stdin when its read ends with an
    error. When no input carries a byte to scan, the run ends on a usage error
    that says why for each input.
    """
    real_files = [f for f in files if f != "-"]
    sources: list[_Source] = []

    for f in real_files:
        try:
            with open(f, "rb") as fh:
                data = fh.read()
        except OSError as err:
            sources.append(_unreadable_file(f, err))
            continue
        # UTF-32, UTF-16 or UTF-8 without the mark when the file starts with
        # that byte order mark, else UTF-8, keeping line endings as they are: a
        # lone \r is not a line break, so it stays the last character of its
        # line, as in the TS CLI and on stdin. A byte sequence the encoding
        # cannot decode becomes U+FFFD and the rest is scanned, as in the TS CLI.
        content = io.TextIOWrapper(
            io.BytesIO(data),
            encoding=_bom_encoding(data) or "utf-8",
            errors="replace",
            newline="",
        ).read()
        sources.append(
            _Source(label=f, content=content, byte_count=len(data), binary=_is_binary(content))
        )

    if _stdin_requested(files) and _stdin_closed():
        # A closed stdin delivered nothing because there was nothing to read
        # from: it is listed as unreadable, as stdin whose read fails is, and
        # not as EMPTY.
        sources.append(
            _Source(
                label="(stdin)",
                content="",
                byte_count=0,
                unreadable=_Unreadable(
                    reason=f"cannot read: {_STDIN_CLOSED}",
                    message=f"cannot read (stdin): {_STDIN_CLOSED}",
                ),
            )
        )
    elif _stdin_requested(files):
        if sys.stdin.isatty():
            raise _UsageError(
                "no input. Pass a file or pipe content:\n"
                "  aicomply scan ./file.txt\n"
                '  echo "My SSN is 123-45-6789" | aicomply scan'
            )
        read = _read_stdin()
        if read is None:
            # A stream that broke is not a complete input, so nothing of it is
            # classified or counted: stdin is listed as unreadable, as a named
            # file that cannot be read is.
            sources.append(
                _Source(
                    label="(stdin)",
                    content="",
                    byte_count=0,
                    unreadable=_Unreadable(
                        reason=f"cannot read: {_STDIN_READ_FAILED}",
                        message=f"cannot read (stdin): {_STDIN_READ_FAILED}",
                    ),
                )
            )
        else:
            content, byte_count = read
            sources.append(
                _Source(
                    label="(stdin)",
                    content=content,
                    byte_count=byte_count,
                    binary=_is_binary(content),
                )
            )

    # comply() runs no layer on empty content and returns CLEAN, so a run in
    # which no input carried a byte would print a verdict nothing reached. An
    # input that could not be read carries none either. Each such input gets
    # its own line, then the inputs that were read get the no-input line, which
    # says what to pass in their place. Files come first in ``sources``, then
    # stdin. A pipe or socket left unread can hold the content meant for the
    # scan, so the line that says stdin was not read follows the error, as it
    # follows a report.
    if all(s.byte_count == 0 for s in sources):
        lines = [s.unreadable.message for s in sources if s.unreadable]
        empty = [
            f"{_terminal_text(s.label)} is 0 bytes"
            if i < len(real_files)
            else f"{s.label} delivered 0 bytes"
            for i, s in enumerate(sources)
            if not s.unreadable
        ]
        if empty:
            lines.append("no input: " + ", ".join(empty) + ". " + _NO_INPUT_NEXT)
        if pipe_unread:
            lines.append(_STDIN_NOT_READ)
        raise _UsageError("\naicomply: ".join(lines))

    return sources


def _guard_active(result: ComplyResult) -> bool:
    return "guard" in result.classifier_results


# The renderers locate every finding of one input in turn, so the newline
# offsets of the last content are kept instead of recounted per finding: a
# large log can carry thousands of findings.
_newline_cache: tuple[str, list[int]] | None = None


def _newline_offsets(content: str) -> list[int]:
    global _newline_cache
    if _newline_cache is None or _newline_cache[0] is not content:
        offsets: list[int] = []
        i = content.find("\n")
        while i != -1:
            offsets.append(i)
            i = content.find("\n", i + 1)
        _newline_cache = (content, offsets)
    return _newline_cache[1]


def _locate(content: str, original_start: int | None) -> tuple[int, int] | None:
    """(line, column), 1-based, of a position in the original content.

    ``line`` is one plus the number of ``\\n`` before ``original_start`` and
    ``column`` is one plus the number of code points between the last of them
    and ``original_start``, the count the TypeScript CLI prints. A Python
    string is indexed by code point, so ``column`` is ``original_start`` minus
    the index of that ``\\n`` (taken as -1 on the first line). Only ``\\n``
    ends a line, so a ``\\r`` stays the last character of its line. None when
    there is no position to locate.
    """
    if original_start is None or original_start < 0 or original_start > len(content):
        return None
    offsets = _newline_offsets(content)
    before = bisect_left(offsets, original_start)
    last_newline = offsets[before - 1] if before else -1
    return before + 1, original_start - last_newline


def _locate_finding(content: str, v: Violation) -> tuple[int, int] | None:
    # Only a pattern match comes from a content view and carries original
    # positions. The location is where the value starts, not the label some
    # patterns read before it: the value is masked, so its place is what a
    # reader has to find it by. For a decoded-base64 / decoded-url match the
    # position is the enclosing encoded token, so that is what it names.
    if v.view is None:
        return None
    start = v.original_start if v.original_value_start is None else v.original_value_start
    return _locate(content, start)


def _in_input_order(
    content: str, violations: list[Violation]
) -> list[tuple[Violation, tuple[int, int] | None]]:
    """The findings of one input in the order they appear in it: by line, then
    by column. A finding without a location, such as a Guard finding, follows
    the located ones. ``list.sort`` is stable, so findings at the same place
    keep the order comply() gave them.
    """
    located = [(v, _locate_finding(content, v)) for v in violations]
    located.sort(key=lambda pair: (pair[1] is None, pair[1] or (0, 0)))
    return located


class _Utf8Stdout:
    """Writes text to stdout encoded as UTF-8, as the TS CLI does, not in the
    encoding of ``sys.stdout``.

    ``sys.stdout`` encodes in the locale's encoding or PYTHONIOENCODING's, and
    ascii, latin-1, cp932 and KOI8-R have no code for the "•" of the masked
    value: the write raised and the run exited 2. cp1252 has one, the byte
    0x95, which is not UTF-8. So the text is encoded here, with the error
    handler of ``sys.stdout``, and written to the byte stream under it, after
    the text still pending in ``sys.stdout``. The bytes skip its newline
    translation as well. A ``sys.stdout`` with no byte stream under it, such
    as an ``io.StringIO`` a caller put there, is given the text.
    """

    def __init__(self) -> None:
        self._stdout = sys.stdout
        self._buffer = getattr(self._stdout, "buffer", None)
        self._errors = getattr(self._stdout, "errors", None) or "strict"
        if self._buffer is not None:
            self._stdout.flush()

    def write(self, text: str) -> None:
        if self._buffer is None:
            self._stdout.write(text)
        else:
            self._buffer.write(text.encode("utf-8", self._errors))


def _not_listed_line(rest: list[tuple[Violation, tuple[int, int] | None]]) -> str:
    """The line after the first _MAX_FINDING_LINES findings of an input: how
    many ``rest`` holds and how many of them are of each type, the most frequent
    type first and, at equal counts, in the order the types first appear in
    ``rest``, as in the TS CLI.
    """
    by_type: dict[str, int] = {}
    for v, _ in rest:
        by_type[v.type] = by_type.get(v.type, 0) + 1
    # sorted() is stable, so equal counts keep the dict's insertion order.
    counts = ", ".join(
        f"{t} {n}" for t, n in sorted(by_type.items(), key=lambda item: -item[1])
    )
    return f"... {len(rest)} more ({counts}); use --json for all"


# The two helpers below give the report's lines for an input on which the regex
# engine could not run a pattern, in the TS CLI's words. The scan of this port
# ends the run on such an error, so _render_human has no such input to print.


def _not_evaluated_lines(ids: Sequence[str]) -> list[str]:
    """The lines under an input's row that name the patterns the regex engine
    could not run on it, in the order given, joined by ", ", as in the TS CLI.
    A line breaks only between ids, before an id that would take it past
    _NAMES_LINE_WIDTH columns, and the next line starts at the column of the
    first id; every line but the last ends with the comma. Every id is named.
    None when ``ids`` is empty.
    """
    indent = " " * len(_NOT_EVALUATED_LABEL)
    lines: list[str] = []
    line = ""
    for i, pattern_id in enumerate(ids):
        name = pattern_id if i == len(ids) - 1 else f"{pattern_id},"
        if not line:
            line = _NOT_EVALUATED_LABEL + name
        elif len(line) + 1 + len(name) > _NAMES_LINE_WIDTH:
            lines.append(line)
            line = indent + name
        else:
            line += f" {name}"
    if line:
        lines.append(line)
    return lines


def _verdict_line(
    worst: str,
    total_findings: int,
    input_count: int,
    not_evaluated_inputs: int,
    unreadable_inputs: int = 0,
) -> str:
    """The report's last line, as in the TS CLI: ``worst`` is the verdict of
    the run, ``input_count`` the number of inputs that were read,
    ``not_evaluated_inputs`` the number of them with a pattern the regex
    engine could not run, and ``unreadable_inputs`` the number of inputs that
    could not be read; each of the last two is given whenever it is not 0.
    """
    if worst == "CLEAN":
        # CLEAN is also the verdict for an input no layer detects, so the line
        # states what was checked and makes no claim about the content.
        return "Verdict: CLEAN  ·  no findings from the layers that ran."
    m = not_evaluated_inputs
    u = unreadable_inputs
    not_read = f"{u} input{'' if u == 1 else 's'} could not be read"
    if worst == "INCOMPLETE":
        parts = []
        if m:
            parts.append(f"{m} input{' was' if m == 1 else 's were'} not evaluated in full")
        if u:
            parts.append(not_read)
        if m == 0:
            review = ""
        elif m == 1:
            review = (
                " Review it for the patterns named above, or block it, before it reaches an LLM."
            )
        else:
            review = (
                " Review them for the patterns named above, or block them,"
                " before they reach an LLM."
            )
        rescan = (
            ""
            if u == 0
            else f" Scan the {_UNREADABLE_VERDICT} input{'' if u == 1 else 's'}"
            f" once {'it' if u == 1 else 'they'} can be read."
        )
        return f"Verdict: INCOMPLETE  ·  no findings, but {' and '.join(parts)}.{review}{rescan}"
    not_evaluated = "" if m == 0 else f"; {m} input{'' if m == 1 else 's'} not evaluated in full"
    not_read_part = "" if u == 0 else f"; {not_read}"
    return (
        f"Verdict: {worst}  ·  {total_findings} "
        f"finding{'' if total_findings == 1 else 's'} across {input_count} "
        f"input{'' if input_count == 1 else 's'}{not_evaluated}{not_read_part}. "
        "Block, redact, or log before this content reaches an LLM."
    )


def _overall_verdict(results: list[ComplyResult], unreadable: int) -> str:
    """The verdict of the run, for the results of the inputs that were scanned
    and the number of inputs that could not be read, as in the TS CLI: the
    worst verdict, but INCOMPLETE in place of CLEAN when an input could not be
    read, as the scan reached no verdict on it.
    """
    if any(r.verdict == "DENY" for r in results):
        return "DENY"
    if any(r.verdict == "VIOLATION" for r in results):
        return "VIOLATION"
    return "INCOMPLETE" if unreadable else "CLEAN"


def _render_human(sources: list[_Source], results: list[ComplyResult]) -> None:
    out = _Utf8Stdout()
    any_guard = False
    total_findings = 0
    unreadable = sum(1 for src in sources if src.unreadable)
    worst = _overall_verdict(
        [res for src, res in zip(sources, results) if src.byte_count > 0], unreadable
    )

    # The findings of each flagged input in input order; an empty or CLEAN
    # input lists none. Each input lists its first _MAX_FINDING_LINES.
    ordered = [
        []
        if src.byte_count == 0 or res.verdict == "CLEAN"
        else _in_input_order(src.content, res.violations)
        for src, res in zip(sources, results)
    ]

    # The type column is as wide as the longest type printed, and at least 12
    # characters: a Guard class such as exfiltration_pattern (20 characters) is
    # longer than any pattern class.
    type_width = max(
        [12]
        + [len(v.type) for findings in ordered for v, _ in findings[:_MAX_FINDING_LINES]]
    )

    out.write("\n")
    for src, res, findings in zip(sources, results, ordered):
        label = _terminal_text(src.label)
        if src.unreadable:
            # It was not scanned, so it gets no layer's verdict and adds none to
            # the total; the verdict line counts it.
            out.write(
                f"  {_UNREADABLE_VERDICT:<10} {label}"
                f"   {_terminal_line(src.unreadable.reason)}\n\n"
            )
            continue
        if src.byte_count == 0:
            # No layer ran on it, so it gets no layer's verdict and adds none to
            # the total.
            out.write(f"  {_EMPTY_VERDICT:<10} {label}   0 bytes, nothing to classify\n\n")
            continue
        if _guard_active(res):
            any_guard = True
        total_findings += len(res.violations)

        tag = {
            "CLEAN": "CLEAN     ",
            "DENY": "DENY      ",
            "VIOLATION": "VIOLATION ",
        }[res.verdict]
        out.write(f"  {tag} {label}" + (f"   {_BINARY_NOTE}" if src.binary else ""))
        gap = " " if src.binary else "   "
        if res.verdict == "CLEAN":
            out.write(
                f"{gap}no finding in the {len(PATTERN_TYPES)} pattern classes"
                " (aicomply --help lists them)\n\n"
            )
            continue
        n = len(res.violations)
        out.write(f"{gap}{n} finding{'' if n == 1 else 's'}\n")
        for v, loc in findings[:_MAX_FINDING_LINES]:
            view = f"  view {v.view}" if v.view and v.view != "normalized" else ""
            where = f"  line {loc[0]} col {loc[1]}" if loc else ""
            out.write(
                f"    {v.type:<{type_width}} {_MASKED_VALUE:<18} confidence {v.confidence:.2f}  "
                f"layer {v.classifier}{view}{where}\n"
            )
        if len(findings) > _MAX_FINDING_LINES:
            out.write(f"    {_not_listed_line(findings[_MAX_FINDING_LINES:])}\n")
        out.write("\n")

    if not any_guard:
        out.write(
            f"  Semantic Guard layer: inactive (preview; no nanomind-daemon on "
            f"{DEFAULT_NANOMIND_DAEMON_URL}).\n"
            "  It targets prompt-injection / exfiltration the regex layer cannot see, but the\n"
            "  current model over-flags benign text - preview only, not for production gating.\n"
            "  The daemon ships on npm (not PyPI); it is a local HTTP server this client calls.\n"
            "  Try it: npm i -g @nanomind/daemon && nanomind-daemon start\n\n"
        )

    out.write(
        _verdict_line(worst, total_findings, len(sources) - unreadable, 0, unreadable) + "\n"
    )


def _json_finding(content: str, v: Violation) -> dict:
    loc = _locate_finding(content, v)
    return {
        "type": v.type,
        # The pack id of the pattern that matched. Only a pattern match has
        # one; any other finding prints null. It names the pattern and holds
        # no part of the matched value.
        "patternId": v.pattern_id,
        "maskedValue": _MASKED_VALUE,
        "confidence": v.confidence,
        "classifier": v.classifier,
        # Only pattern matches come from a content view; a Guard
        # finding has none and prints null.
        "view": v.view,
        # The value is masked, so its place in the input is what a user
        # searches for; null for a finding with no position there.
        "line": loc[0] if loc else None,
        "column": loc[1] if loc else None,
    }


def _render_json(sources: list[_Source], results: list[ComplyResult]) -> None:
    # Every input object names the version of this package and the pattern pack
    # it loaded, by version and by the SHA-256 of the pack file's bytes, so an
    # object kept apart from the others still says what produced it.
    payload: list[dict] = [
        {
            "source": src.label,
            # A named file that could not be read was not scanned: its
            # "verdict" is UNREADABLE, the word the report prints for it,
            # "bytes" is null as no input was read, and "error" says why.
            "bytes": None,
            "verdict": _UNREADABLE_VERDICT,
            "error": src.unreadable.reason,
            "guardActive": False,
            "layers": [],
            "aicomplyVersion": __version__,
            "pack": pack_identity().to_dict(),
            "findings": [],
        }
        if src.unreadable
        else {
            "source": src.label,
            # An input of 0 bytes was not classified: its "verdict" is EMPTY,
            # the word the report prints for it, and its "layers" is [].
            "bytes": src.byte_count,
            "verdict": _EMPTY_VERDICT if src.byte_count == 0 else res.verdict,
            "guardActive": _guard_active(res),
            "layers": list(res.layers),
            "aicomplyVersion": __version__,
            "pack": pack_identity().to_dict(),
            "findings": [_json_finding(src.content, v) for v in res.violations],
        }
        for src, res in zip(sources, results)
    ]
    # ensure_ascii=False prints "•••" as the TS CLI's JSON.stringify does, not
    # as backslash-u escapes, and _Utf8Stdout encodes it as UTF-8, not in the
    # locale's encoding, so both CLIs print the same bytes. UTF-8 has no code for
    # a stray surrogate, so one in a file name is written as its backslash-u
    # escape, as JSON.stringify writes it, and parses to the same name.
    text = _SURROGATE.sub(_escape, json.dumps(payload, indent=2, ensure_ascii=False))
    _Utf8Stdout().write(text + "\n")


# A name made of these characters only reads the same in a shell as it is
# written. An ASCII character is one of those listed: a shell gives a meaning
# to most of the others.
_PLAIN_ASCII = frozenset(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_./+:@%,=-"
)


# Characters outside ASCII that the Unicode tables call a letter, a mark or a
# symbol and that show as blank or as nothing. The first rows are those a
# display leaves out by default (Default_Ignorable_Code_Point) that are not a
# format character or a code point with no character, which their category
# tells already; the last four are the blanks that are none of those.
_UNSEEN_RANGES = (
    (0x034F, 0x034F),  # combining grapheme joiner
    (0x115F, 0x1160),  # Hangul choseong and jungseong fillers
    (0x17B4, 0x17B5),  # Khmer inherent vowels
    (0x180B, 0x180D),  # Mongolian free variation selectors one to three
    (0x180F, 0x180F),  # Mongolian free variation selector four
    (0x3164, 0x3164),  # Hangul filler
    (0xFE00, 0xFE0F),  # variation selectors 1 to 16
    (0xFFA0, 0xFFA0),  # halfwidth Hangul filler
    (0xE0100, 0xE01EF),  # variation selectors 17 to 256
    (0x2800, 0x2800),  # Braille pattern blank
    (0xFFFC, 0xFFFC),  # object replacement character
    (0x16FE4, 0x16FE4),  # Khitan small script filler
    (0x1D159, 0x1D159),  # musical symbol null notehead
)


def _is_unseen(ch: str) -> bool:
    return any(first <= ord(ch) <= last for first, last in _UNSEEN_RANGES)


def _is_seen(ch: str) -> bool:
    """Whether ``ch``, a character outside ASCII, is seen as what it is.

    A letter, a mark, a digit, a punctuation sign or a symbol is, while a space
    or a line separator (Z), which is not seen as what it is, and a control, a
    format character, a private-use one, a surrogate and a code point with no
    character (C) are not. Nor is one of ``_UNSEEN_RANGES``, which the tables
    call a letter, a mark or a symbol and which shows as blank or as nothing.
    The TS CLI's ``SEEN`` holds the same characters.
    """
    return unicodedata.category(ch)[0] not in "ZC" and not _is_unseen(ch)


def _is_plain_name(word: str) -> bool:
    """Whether ``word`` reads the same in a shell as it is written.

    An ASCII character is plain when it is one of ``_PLAIN_ASCII``: a shell
    gives a meaning to most of the others. A character outside ASCII has no
    meaning to a shell, so it is plain when it is seen as what it is. The TS
    CLI's ``PLAIN_NAME`` holds the same names.
    """
    return word != "" and all(
        ch in _PLAIN_ASCII if ch < "\x80" else _is_seen(ch) for ch in word
    )


def _unseen_characters(name: str) -> list[str]:
    """The characters of ``name`` that are shown as they are and not seen as
    what they are, each once and in the order of the name.

    Every other character is a printable ASCII one, one outside ASCII that is
    seen as what it is, or one that ``_terminal_text()`` escapes, such as a line
    break, which is seen as its escape. The TS CLI's ``unseenCharacters()``
    returns the same.
    """
    return [
        ch
        for ch in dict.fromkeys(name)
        if _terminal_text(ch) == ch and not (" " <= ch <= "~" if ch < "\x80" else _is_seen(ch))
    ]


def _is_named_by_a_command(name: str) -> bool:
    """Whether a command can print ``name`` so that it names the same file when
    it is read back.

    ``_files_glob()`` quotes it or has printf write it. A byte that is not valid
    UTF-8 is a surrogate, which has no such form, and one of the
    ``_unseen_characters()`` leaves a reader with a name other than the one
    printed. The TS CLI's ``isNamedByACommand()`` holds the same names.
    """
    return name != "" and not _SURROGATE.search(name) and not _unseen_characters(name)


def _no_command_for(name: str) -> str:
    """Follows ``name each file to scan`` for the directory ``name``: that no
    command is printed because of its ``_unseen_characters()``, by code point,
    as the name shown does not tell them. Empty for a name without one. The TS
    CLI's ``noCommandFor()`` gives the same words.
    """
    unseen = _unseen_characters(name)
    if not unseen:
        return ""
    has = (
        "a character that is not seen as what it is"
        if len(unseen) == 1
        else "characters that are not seen as what they are"
    )
    points = ", ".join(f"U+{ord(ch):04X}" for ch in unseen)
    return f"; no command is printed, as the directory's name has {has}: {points}"


def _scan_example(word: str) -> str | None:
    """The command line that scans ``word``, when it is an input and not a command.

    An input is ``-``, which is stdin, or the name of a file that exists. None
    for any other word, a directory among them, as scan reads none. A name that
    a shell would not read as it is written is shown as <file>.
    """
    if word == "-":
        return "aicomply scan -"
    try:
        if stat.S_ISDIR(os.stat(word).st_mode):
            return None
    except (OSError, ValueError):
        return None
    if not _is_plain_name(word):
        return "aicomply scan <file>"
    # A name that starts with - is an input only after --, as it was given here.
    return f"aicomply scan -- {word}" if word.startswith("-") else f"aicomply scan {word}"


def run(argv: list[str]) -> int:
    """Pure, testable entry point. Returns the exit code; never calls sys.exit."""
    try:
        return _run_inner(argv)
    except _UsageError as err:
        sys.stderr.write(f"aicomply: {err}\n")
        return 2


def _run_inner(argv: list[str]) -> int:
    args = _parse_args(argv)
    command = args.command
    files = args.files or []
    show_help = args.help

    # `aicomply help [command]` is `aicomply [command] --help`, but a command it
    # does not know is an error below, as there is no help for it. An argument
    # after a known command is an error too: help takes one command.
    help_asked = command == "help"
    if help_asked:
        topic = files[0] if files else None
        command = None if topic == "help" else topic
        show_help = command is None or command == "scan"
        if show_help and len(files) > 1:
            raise _UsageError(
                f"unexpected argument '{_terminal_text(files[1])}' after 'help {topic}'."
                " Try 'aicomply --help'."
            )
        files = []
    # Before --help and --version are answered: neither prints for a command
    # line that names a command aicomply does not have.
    if command is not None and command != "scan":
        # An input in the place of the command is `scan` left out, so the line
        # names the command to add; a topic of `help` was not given to be scanned.
        example = None if help_asked else _scan_example(command)
        hint = "" if example is None else f"; the one command is scan, as in '{example}'"
        raise _UsageError(
            f"unknown command '{_terminal_text(command)}'{hint}. Try 'aicomply --help'."
        )
    # Neither reads an input, so one named with them is an error, as an argument
    # after `help scan` is, rather than left out without a word.
    if (show_help or args.version) and files:
        option = "--version" if args.version else "--help"
        raise _UsageError(
            f"unexpected argument '{_terminal_text(files[0])}' with {option}."
            " Try 'aicomply --help'."
        )
    if args.version:
        _Utf8Stdout().write(f"{__version__}\n")
        return 0
    # Scan-scoped help: `aicomply scan --help` documents the scan command and
    # its flags rather than falling through to the generic top-level banner.
    if command == "scan" and show_help:
        _Utf8Stdout().write(SCAN_HELP)
        return 0
    # --json and --quiet ask for the output of a command, so one of them with no
    # command is a usage error: a line on stderr and nothing on stdout, where
    # the help would reach a script as neither JSON nor a verdict.
    if command is None and not show_help and (args.json or args.quiet):
        given = [
            *(["--json"] if args.json else []),
            *(["--quiet"] if args.quiet else []),
        ]
        raise _UsageError(
            f"no command given with {' and '.join(given)}; the one command is scan,"
            f" as in 'aicomply scan {given[0]}'. Try 'aicomply --help'."
        )
    if show_help or command is None:
        _Utf8Stdout().write(HELP)
        return 0 if show_help else 2

    # A file with content on stdin is a usage error before any scan; a pipe or
    # socket gets one stderr line after the report, or after the no-input error
    # when every named file is 0 bytes.
    unread =None if _stdin_requested(files) else _unread_stdin()
    if unread == "content":
        raise _UsageError(
            "stdin is a file with content and is not read because files were named;"
            " add - to scan it too:\n"
            "  aicomply scan - <files>"
        )

    sources = _collect_sources(files, unread == "stream")
    results = [comply(src.content) for src in sources]
    # An input of 0 bytes was not classified, so the inputs that were decide
    # the verdict and the exit code.
    scanned = [res for src, res in zip(sources, results) if src.byte_count > 0]
    unreadable = [src.unreadable for src in sources if src.unreadable]
    overall = _overall_verdict(scanned, len(unreadable))

    if args.json:
        _render_json(sources, results)
    elif args.quiet:
        _Utf8Stdout().write(f"{overall}\n")
    else:
        _render_human(sources, results)

    notes = [_QUIET_WITH_JSON] if args.json and args.quiet else []
    # The report and --json name each input that could not be read; --quiet
    # prints only the verdict, so stderr says which ones and why.
    if args.quiet and not args.json:
        notes.extend(u.message for u in unreadable)
    if unread == "stream":
        notes.append(_STDIN_NOT_READ)
    if notes:
        # A piped stdout is block-buffered; flushing it first keeps the lines
        # after the report where both streams go to one log.
        sys.stdout.flush()
        sys.stderr.write("".join(f"aicomply: {note}\n" for note in notes))

    # 0 only when every input was read and every one that was scanned is
    # CLEAN: 1 when one is flagged, 2 when the scan reached no verdict.
    return 0 if overall == "CLEAN" else 2 if overall == "INCOMPLETE" else 1


def main() -> None:
    """Console-script entry point (configured in pyproject ``project.scripts``)."""
    try:
        code = run(sys.argv[1:])
    except Exception as err:  # noqa: BLE001 - top-level guard, mirror TS bin wrapper
        # The message is the runtime's, and can quote a path.
        sys.stderr.write(f"aicomply: {_terminal_line(str(err))}\n")
        sys.exit(2)
    sys.exit(code)


if __name__ == "__main__":
    main()
