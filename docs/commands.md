# Commands

The CLI has one command, `scan`, which reads files or piped stdin; `npx @opena2a/aicomply scan --help` lists its options. `aicomply help` prints the same as `aicomply --help`, and `aicomply help scan` the same as `aicomply scan --help`. `help` takes at most one command: an unknown command, or an argument after the command, is a usage error (exit `2`). `--help` and `--version` hold to the same: beside an unknown command (`aicomply --help bogus`, `aicomply --version extra`) or an input of `scan` (`aicomply scan --help extra`) they print nothing and the run is a usage error (exit `2`), with a line on stderr that names the argument. `aicomply` with no command and no option prints the help and exits `2`. `--json` or `--quiet` with no command (`aicomply --json`) is a usage error (exit `2`): stdout is empty, and the line on stderr, `aicomply: no command given with --json; the one command is scan, as in 'aicomply scan --json'. Try 'aicomply --help'.`, names the command to add. An input in the place of the command, `-` or the name of a file that exists (`aicomply clean.txt`, `aicomply --json -`), is an unknown command (exit `2`) whose line names the command to add too: `aicomply: unknown command 'clean.txt'; the one command is scan, as in 'aicomply scan clean.txt'. Try 'aicomply --help'.` The example names the file as it was given, with `--` before a name that starts with `-`. A letter, a mark, a digit, a punctuation sign or a symbol outside ASCII is part of such a name (`aicomply é.txt` gives `as in 'aicomply scan é.txt'`); a name with a character that a shell would not read as it is written, such as a space or `&`, or with one outside ASCII that is not seen as what it is, such as a no-break space or a zero-width joiner, is not printed, and the example ends `aicomply scan <file>`. A character that shows as blank or as nothing is not seen as what it is even where the Unicode tables call it a letter, a mark or a symbol: the Hangul filler (U+3164), the Braille blank (U+2800), the combining grapheme joiner (U+034F) and a variation selector, as after the heart of `❤️.txt`, are among them, and a name that holds one is not printed either. The line of any other unknown command, a word that names no file, a directory or the topic of `aicomply help` among them, ends after the word: `aicomply: unknown command 'bogus'. Try 'aicomply --help'.`

## Exit codes

Exit code is `0` when every input is `CLEAN`, `1` when any input is flagged (`VIOLATION`
or `DENY`), and `2` when the scan reached no verdict: on a usage error; on no input
(stdin is a terminal, or every input is 0 bytes, as an empty `git diff` is); on a named
file that cannot be read or decoded, or stdin that is closed or whose read ends with an
error, and none is flagged ([An input that cannot be read](#an-input-that-cannot-be-read));
on a scan that ends on an internal error; and when an input is `INCOMPLETE` (the scan
could not evaluate it in full) and none is flagged. A flagged input decides the exit
even beside an `INCOMPLETE` or unreadable one. A gate passes on `0` only: `2` means the
scan reached no verdict, not that it found nothing.

When every input is 0 bytes, stdout is empty, with `--json` too, and the line on stderr
names each input, a command to run and `--help`. For `aicomply scan < /dev/null` it is
`aicomply: no input: (stdin) delivered 0 bytes. Pass a file with content, as in 'aicomply scan ./file.txt', or pipe content to 'aicomply scan'. Try 'aicomply --help'.`

An input of 0 bytes beside others is not classified and does
not decide the overall verdict or the exit code. The report and `--json` give it the same
verdict, `EMPTY`. The report lists it as
`EMPTY      empty.txt   0 bytes, nothing to classify`, and `--json` as
`"bytes": 0`, `"verdict": "EMPTY"`, `"layers": []`.

`--json` prints an array with one object for each input. Each object, also that of an
input that is empty or could not be read, carries `"aicomplyVersion"`, the version of
the package that ran, and `"pack"`, the pattern pack it loaded, as `"version"` and
`"sha256"` (the SHA-256 of the pack file's bytes). The TypeScript and the Python
package have version numbers of their own, so `"aicomplyVersion"` is the one value
that differs between their outputs for the same input and pack. Each finding of a
pattern match carries `"patternId"`, the id of the pattern in the pack that matched;
the value stays masked.

An `INCOMPLETE` input is not `CLEAN`. The report names the patterns that were not
evaluated on it, and `--json` lists them as `"notEvaluated"` beside
`"verdict": "INCOMPLETE"`.

## An input that cannot be read

A named file that cannot be read does not end the run. The other inputs are scanned
and reported, and the file is listed in its place as `UNREADABLE` with the reason.
This holds for a path that does not exist, for a directory, for a file without read
permission and for a file too large to scan as one input:

```
$ aicomply scan clean.txt /nonexistent.txt card.txt

  CLEAN      clean.txt   no finding in the 9 pattern classes (aicomply --help lists them)

  UNREADABLE /nonexistent.txt   cannot read (check the path)

  VIOLATION  card.txt   1 finding
    SSN          •••                confidence 0.95  layer regex  line 1 col 5
...
Verdict: VIOLATION  ·  1 finding across 2 inputs; 1 input could not be read. Block, redact, or log before this content reaches an LLM.
```

A directory is not scanned, so its reason says what to scan in its place. When it holds
only `.txt` files the reason ends `name the files in it: aicomply scan docs/*.txt`; when
it holds a file of another name or a directory too, `*.txt` would leave that out, so it
ends `name the files in it: aicomply scan docs/*`. `*` matches a directory as well, which
is then listed as `UNREADABLE` with a reason of its own. A shell leaves a name that starts
with a dot out of both. When a file has such a name, as `.env`, the reason says so before
the command: `name the files in it, and each file whose name starts with a dot, which the
command leaves out: aicomply scan docs/*`. A directory with such a name, as `.git`, is not
mentioned. When neither matches a file, as in a directory that is empty, that holds only
directories or names that start with a dot, or that cannot be listed, it ends `name each
file to scan`. So does the reason for a directory whose own name a command could not
print so that it names the directory: a name that is not valid UTF-8, and a name with a
character outside ASCII that is not seen as what it is, such as a no-break space, a
zero-width joiner or the Hangul filler (U+3164). They are the characters that keep a
name out of the example of an unknown command. The name is shown with such a character as
it is, so the reason goes on to name each one by its code point: `name each file to scan;
no command is printed, as the directory's name has a character that is not seen as what it
is: U+3164`. It does so whatever the directory holds, also when it is empty.

The command names the directory in a form a POSIX shell reads back: `'two words'/*` for a
name with a space. A name with a line break, a tab or another control character is written
by `printf`, so the command stays on one line and finds the directory when it is pasted:
for a directory named `nl`, a line break and `x` it is
`aicomply scan "$(printf 'nl\nx/')"*`. `--json` gives the same command in `"error"`. A
name with a space or with a letter outside ASCII is printed, in quotes:
`aicomply scan 'my notes'/*`.

`aicomply scan` reads a pipe that is named to its end, as in
`aicomply scan <(git diff)`, and a pipe that nothing writes to has none. So when the
pattern would match a named pipe or a device beside the files, no command is printed, and
the reason ends `name each file to scan, and leave out each pipe and device in it: reading
one can wait without end`. A pipe or device that the pattern does not match, as `p` in a
directory whose files are all `.txt` files, or `.p` in any, changes nothing.

When it is the directory's own name that keeps a command from being printed, there is no
command to leave a pipe out. So the reason says to leave out each pipe and device when `*`
would match one beside the files, `p` among `.txt` files too, and then why no command is
printed: `name each file to scan, and leave out each pipe and device in it: reading one can
wait without end; no command is printed, as the directory's name has a character that is
not seen as what it is: U+3164`.

stdin whose read ends with an error is listed the same way, as
`UNREADABLE (stdin)   cannot read: the read ended with an error`, whether the error
came before the first byte or after many. Reading a directory is such an error, so
`aicomply scan - clean.txt < dir` lists stdin this way. The bytes received before the
error are not the whole input, so they are not scanned and not counted. With `--quiet`
the line on stderr is `aicomply: cannot read (stdin): the read ended with an error`, and
when stdin was the only input the run ends on a usage error with that line.

stdin that is closed when the CLI starts (`aicomply scan - notes.txt <&-`) is listed as
`UNREADABLE (stdin)   cannot read: it is closed`, and the line on stderr is
`aicomply: cannot read (stdin): it is closed`. It is not an input of 0 bytes: beside a
clean file the verdict is `INCOMPLETE` and the run exits `2`. This holds when stdin is
scanned, that is when `-` is named or no file is; a scan of named files without `-`
does not look at it. stdin from `/dev/null` (`aicomply scan - notes.txt < /dev/null`) is
open and delivers 0 bytes, so it is listed as `EMPTY`. Node.js opens `/dev/null` for
reading and writing in place of a closed stdin, so the Node CLI knows a closed stdin by
that, and reports `/dev/null` that its caller opened for reading and writing as stdin
(`0<>/dev/null` in a shell, `stdin=subprocess.DEVNULL` in Python) as closed too. The
Python CLI lists that one as `EMPTY`.

`--json` gives the file `"verdict": "UNREADABLE"`, `"bytes": null`, `"layers": []`,
`"findings": []` and the reason as `"error"`. `--quiet` prints only the verdict, so
stderr names each file that could not be read and why, as in
`aicomply: cannot read '/nonexistent.txt' (check the path). Try 'aicomply --help'.`

A control character in a file name is shown in escaped form (a line break as `\n`) in
the report and on stderr, and `--json` carries the name exactly.

A file whose name is not valid UTF-8 is scanned as any other. Each byte of the name that is
not valid is shown as `\udc80` to `\udcff`, for the bytes 80 to FF, in the report, on stderr
and in `--json`: a file named with the byte E9 and `.txt` is `\udce9.txt`. Node.js puts
U+FFFD (`�`) in place of such bytes before the Node CLI starts, so it takes the name from
`/proc/self/cmdline`, which Linux has. Where the bytes are lost, as when `npx` starts the
CLI or on a system without that file, no file has the name that is left. The reason then
says so and gives a command that does not need the name:
`cannot read: no file has this name; � can stand for bytes that are not valid UTF-8, which
were lost before aicomply got the name. If the file exists, pipe it: cat <file> | aicomply
scan -`.

A backslash that is in a name is shown twice, `\\`, where one would read as the start of an
escaped form: before `b`, `t`, `n`, `f` or `r`, before `u` and four hex digits, and before
a character that is shown in escaped form. So no two names are shown alike: a file named
with the text `\udce9.txt` is `\\udce9.txt`, and `\udce9.txt` is the file named with the
byte E9; a file named with the text `a\nb` is `a\\nb`, and `a\nb` is the one with a line
break in its name. A backslash before any other text is shown once, as in `C:\Users\me`.
The command printed for a directory holds each backslash of the name once, as a shell
takes it, and `--json` carries the name exactly, in the notation of JSON.

The findings of the inputs that were read decide the exit code: `1` when one is
flagged. When none is, the run exits `2`, as the scan reached no verdict on the file it
could not read; the verdict is `INCOMPLETE`, and the report's verdict line says how many
inputs could not be read. When no input could be scanned, as with a single missing
file, the run ends on a usage error: stderr says why for each input, stdout is empty,
with `--json` too, and the exit code is `2`.

An option name written after `--` (`aicomply scan -- notes.txt -q`) is still a usage
error that ends the run, as the scan would otherwise run without the option.

A file of 2 GiB or more is listed with
`cannot read: it is 2 GiB or larger, and this CLI reads files under 2 GiB`
(on stderr, `cannot read '<file>': ...`).
A smaller file whose text does not decode into one string is listed with
`cannot scan: at <n> bytes it is too large to decode as one input`
(on stderr, `cannot scan '<file>': ...`); on
Node 26.12 that was a file of 629145600 bytes decoded as UTF-8, a UTF-16 file
of 300000000 bytes and a UTF-32 file of 1073741784 bytes of U+1F600 characters.

When stdin is scanned, it is read after the named files, and UTF-8, UTF-16 or
UTF-32 stdin whose text does not decode into one string ends the run on a usage
error, with `cannot scan (stdin): at <n> bytes it is too large to decode as one input`;
on Node 26.12 that was 629145600 bytes decoded as UTF-8
(`head -c 629145600 /dev/zero | aicomply scan`), UTF-16 input of 300000000 bytes
and UTF-32 input of 1073741784 bytes of U+1F600 characters.

A gate over the files of a diff can leave out the deleted ones:
`git diff --cached --name-only --diff-filter=d` lists the staged files without them.

## A binary input

A binary input, such as an image, an archive or a compiled file, is not skipped. Its
bytes are decoded as any input's are (as UTF-8 unless a byte order mark names UTF-16 or
UTF-32, each sequence that does not decode becoming U+FFFD), and the patterns run on
that text. A value written out in it as plain text is found; a value stored compressed
or encoded, as in a zip file or a PDF stream, is not. An input whose text holds a NUL
character is binary, and its line in the report says so:

```
  CLEAN      logo.png   binary, scanned as text; no finding in the 9 pattern classes (aicomply --help lists them)
  VIOLATION  dump.bin   binary, scanned as text; 1 finding
```

The zero bytes of UTF-16 or UTF-32 text read with its byte order mark are part of its
characters, so such an input is not binary. `--json` gives a binary input as any other.

## Output

Each finding is listed with the line and column at which its value starts, as in
`line 1 col 9` for the key in `api_key=<key>`: the value is printed as `•••`, so its place
is what finds it. A label before the value, such as `api_key=`, `DOB:` or `MRN`, is not
part of the value. For a value found by decoding a Base64 or URL-encoded run, the place is
the start of the encoded run. `--json` carries the same two numbers as `"line"` and
`"column"`.

The report lists the findings of an input in the order they appear in it, at most 50
of them. When an input has more, one line after them counts the rest by type, the most
frequent first:

```
    ... 49950 more (SSN 49950); use --json for all
```

`--json` lists every finding. `--quiet` prints only the verdict line. Given with
`--json`, it is not applied: the JSON report is printed, and stderr says
`aicomply: --json takes precedence over --quiet; drop --json to print only the verdict line`.

## stdin when files are named

When files are named and `-` is not among them, stdin is not scanned. If stdin is a
pipe or a socket, a line on stderr after the report says so:
`aicomply: stdin not read because files were named; add - to scan it too`. The CLI
tells a pipe from a terminal or a file without reading it, as a read would wait until
the writer closes the pipe. The Python CLI also checks, without reading a byte, whether
the pipe is already closed with nothing written, and prints no line then:
`true | aicomply scan clean.txt -q` prints none. A pipe whose writer is still open, or
has not yet written or exited when the check runs, gets the line. The Node CLI cannot
make that check, so it prints the line after a pipe that carries no bytes as well. With
stdin from `/dev/null` (`aicomply scan clean.txt < /dev/null`) neither prints it. A file
with content on
stdin is a usage error (exit `2`) whose message names the form that scans it too,
`aicomply scan - <files>`.
