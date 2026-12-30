#!/usr/bin/env node
/**
 * aicomply CLI -- a zero-integration try-path for the dual-layer classifier.
 *
 * The library API (`comply()`) is the production surface. This CLI exists so a
 * developer can evaluate aicomply against real content in one command, before
 * writing any integration code:
 *
 *   npx @opena2a/aicomply scan ./support-ticket.txt
 *   echo "My SSN is 123-45-6789" | aicomply scan
 *   aicomply scan src/*.log --json
 *
 * Exit codes make it usable as a CI gate:
 *   0  CLEAN          - no findings
 *   1  VIOLATION/DENY - findings present
 *   2  usage error, no input, or no verdict (an input that cannot be read or is INCOMPLETE)
 *      no input: stdin is a terminal or every input is 0 bytes
 *
 * Dependency-free by design (no commander / yargs) to honor the org's
 * small-library pattern. argv is parsed by hand.
 */

import { constants as bufferConstants, isUtf8 } from 'buffer';
import { StringDecoder } from 'string_decoder';
import { createReadStream, fstatSync, readdirSync, readFileSync, statSync, writeSync, type Dirent, type Stats } from 'fs';
import { comply } from './index';
import { DEFAULT_NANOMIND_DAEMON_URL } from './classifier/guard-client/nanomind-adapter';
import { PATTERN_NOT_EVALUATED } from './classifier/regex';
import { PATTERN_TYPES, packIdentity } from './classifier/regex/pack';
import { terminalLine, terminalText } from './show-string';
import type { ComplyResult, Violation } from './types';
import { packageVersion } from './version';

/**
 * A recoverable usage error (exit code 2). Thrown rather than calling
 * process.exit() inline so run() stays pure and testable -- only the bin
 * wrapper at the bottom of this file actually exits the process.
 */
class UsageError extends Error {}

interface ParsedArgs {
  command: string | undefined;
  files: string[];
  json: boolean;
  quiet: boolean;
  help: boolean;
  version: boolean;
}

function parseArgs(argv: string[]): ParsedArgs {
  const parsed: ParsedArgs = {
    command: undefined,
    files: [],
    json: false,
    quiet: false,
    help: false,
    version: false,
  };
  // `--` ends the options (POSIX utility syntax guideline 10): each later
  // argument is an operand, so a file whose name starts with - can be named.
  let optionsEnded = false;
  for (const arg of argv) {
    if (optionsEnded || !arg.startsWith('-') || arg === '-') {
      if (parsed.command === undefined) parsed.command = arg;
      else parsed.files.push(arg);
    } else if (arg === '--') optionsEnded = true;
    else if (arg === '--json') parsed.json = true;
    else if (arg === '--quiet' || arg === '-q') parsed.quiet = true;
    else if (arg === '--help' || arg === '-h') parsed.help = true;
    else if (arg === '--version' || arg === '-V') parsed.version = true;
    else {
      // Unknown flag -- surface it rather than silently ignoring.
      throw new UsageError(`unknown option '${terminalText(arg)}'. Try 'aicomply --help'.`);
    }
  }
  return parsed;
}

/**
 * A byte of a name that is not valid UTF-8, as argsAsGiven writes it: U+DC80
 * to U+DCFF for 0x80 to 0xFF, a surrogate that is not half of a pair. Python
 * writes such a byte the same way (surrogateescape), so both CLIs show the
 * name alike.
 */
const ESCAPED_BYTE = /([\udc80-\udcff])/u;

/** The text of `data`, with each byte that is not part of valid UTF-8 as an ESCAPED_BYTE. */
export function decodeName(data: Buffer): string {
  let name = '';
  for (let i = 0; i < data.length; ) {
    const lead = data[i];
    const length = lead < 0x80 ? 1 : lead < 0xe0 ? 2 : lead < 0xf0 ? 3 : 4;
    const character = data.subarray(i, i + length);
    if (isUtf8(character)) {
      name += character.toString('utf8');
      i += length;
    } else {
      name += String.fromCharCode(0xdc00 + lead);
      i += 1;
    }
  }
  return name;
}

/** The path that `name` stands for: its bytes when it holds an ESCAPED_BYTE, else `name` itself. */
export function pathOf(name: string): string | Buffer {
  if (!ESCAPED_BYTE.test(name)) return name;
  return Buffer.concat(
    name
      .split(ESCAPED_BYTE)
      .map((part) => (ESCAPED_BYTE.test(part) ? Buffer.from([part.charCodeAt(0) - 0xdc00]) : Buffer.from(part, 'utf8'))),
  );
}

/**
 * The arguments with the bytes they were given. Node decodes the command line
 * as UTF-8 and puts U+FFFD in place of what is not valid, so a file whose name
 * holds such a byte is not found by the name in process.argv. Linux keeps the
 * bytes in /proc/self/cmdline, each argument ended by a NUL, and `argv` is the
 * last of them. Where there is no such file, or its last arguments are not
 * `argv`, the arguments are returned as they are.
 */
function argsAsGiven(argv: string[]): string[] {
  if (!argv.some((arg) => arg.includes('\ufffd'))) return argv;
  let line: Buffer;
  try {
    line = readFileSync('/proc/self/cmdline');
  } catch {
    return argv;
  }
  const given: Buffer[] = [];
  for (let start = 0, end = line.indexOf(0); end !== -1; start = end + 1, end = line.indexOf(0, start)) {
    given.push(line.subarray(start, end));
  }
  const last = given.slice(-argv.length);
  if (last.length !== argv.length || last.some((arg, i) => arg.toString('utf8') !== argv[i])) return argv;
  return last.map(decodeName);
}

/**
 * The option spellings parseArgs reads. Before `--` each of them is an
 * option, so an input with one of these names was named after `--`.
 */
const OPTION_NAMES = new Set(['--json', '--quiet', '-q', '--help', '-h', '--version', '-V']);

/**
 * The report lists at most this many findings of an input, then one line that
 * counts the rest by type; --json lists every finding.
 */
const MAX_FINDING_LINES = 50;

/** The start of the first line that names the patterns not evaluated on an input. */
const NOT_EVALUATED_LABEL = '    not evaluated: ';

/**
 * The lines that name the patterns not evaluated on an input are at most this
 * many columns wide, unless one id alone is wider: they break only between ids.
 */
const NAMES_LINE_WIDTH = 80;

const HELP = `aicomply -- inline content classifier for AI agent I/O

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
`;

const SCAN_HELP = `aicomply scan -- scan files or piped stdin for sensitive content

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
The report lists the first ${MAX_FINDING_LINES} findings of each input and counts the rest by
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
  --quiet, -q   Print only the verdict line (CLEAN / INCOMPLETE / VIOLATION / DENY);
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
`;

/**
 * What the CLI prints in place of a detected value. The library's redacted
 * `value` still shows the last 2 or 4 characters of a value longer than 8
 * characters, and a finding has no field for the matched value's length
 * (`start`/`end` can span a keyword such as "Passport:"), so no share of the
 * value is printed.
 */
const MASKED_VALUE = '•••';

/**
 * The verdict of an input of 0 bytes, in the report and in --json. No layer
 * runs on such an input, so it gets this word in place of a layer's verdict.
 */
const EMPTY_VERDICT = 'EMPTY';

/**
 * The verdict of a named file that could not be read or decoded, in the
 * report and in --json. It is not scanned, so no layer gives it a verdict.
 */
const UNREADABLE_VERDICT = 'UNREADABLE';

/**
 * The verdicts of an input that was scanned, from the worst: --quiet prints
 * the worst one any input has, and the report gives it as the overall verdict.
 */
const VERDICTS = ['DENY', 'VIOLATION', 'INCOMPLETE', 'CLEAN'] as const;
type InputVerdict = (typeof VERDICTS)[number];

/**
 * The verdict of a scanned input. comply() gives VIOLATION for content on
 * which the regex engine could not run a pattern, with a
 * PATTERN_NOT_EVALUATED finding for each such pattern. When those are the
 * only findings, the input was not evaluated in full and nothing was found
 * in what was: it is INCOMPLETE, no verdict and never CLEAN.
 */
function inputVerdict(res: ComplyResult): InputVerdict {
  if (res.verdict === 'DENY') return 'DENY';
  const notEvaluated = new Set((res.unevaluatedPatterns ?? []).map((id) => `${PATTERN_NOT_EVALUATED}:${id}`));
  if (notEvaluated.size === 0) return res.verdict;
  return res.violations.every((v) => notEvaluated.has(v.type)) ? 'INCOMPLETE' : 'VIOLATION';
}

/** The worst of `verdicts`, the verdicts of the inputs that were scanned. */
function worstVerdict(verdicts: InputVerdict[]): InputVerdict {
  return VERDICTS.find((v) => verdicts.includes(v)) ?? 'CLEAN';
}

/**
 * The verdict of the run, for the verdicts of the inputs that were scanned
 * and the number of inputs that could not be read: the worst of the verdicts,
 * but INCOMPLETE in place of CLEAN when an input could not be read, as the
 * scan reached no verdict on it.
 */
function overallVerdict(verdicts: InputVerdict[], unreadable: number): InputVerdict {
  const worst = worstVerdict(verdicts);
  return worst === 'CLEAN' && unreadable > 0 ? 'INCOMPLETE' : worst;
}

/**
 * The exit code for the verdict of the run: 1 when any input is flagged
 * (VIOLATION or DENY), whatever the others are; otherwise 2 when any is
 * INCOMPLETE or could not be read, as the scan reached no verdict on it;
 * otherwise 0.
 */
function exitCode(overall: InputVerdict): 0 | 1 | 2 {
  return overall === 'CLEAN' ? 0 : overall === 'INCOMPLETE' ? 2 : 1;
}

/**
 * What reading stdin gave: every byte up to the end of the stream, or
 * `failed` when the read ended with an error. The bytes received before an
 * error are not kept: they are not the whole input, so they are not scanned.
 */
type StdinRead = { failed: false; data: Buffer } | { failed: true };

/**
 * The stream that reads descriptor 0. For a kind of descriptor Node has no
 * stream for, `process.stdin` is a placeholder that ends at once without a
 * read, so a directory would pass for an empty input. A directory and a block
 * device are read from the descriptor itself, which gives the error or the
 * bytes the system has for it.
 */
function stdinStream(): NodeJS.ReadableStream {
  let stats: Stats;
  try {
    stats = fstatSync(0);
  } catch {
    return process.stdin;
  }
  return stats.isDirectory() || stats.isBlockDevice()
    ? createReadStream('', { fd: 0, autoClose: false })
    : process.stdin;
}

/**
 * Reads stdin to its end. An error is not the end of the stream: it gives
 * `failed`, whether it came before the first byte or after many. The first
 * of `end` and `error` settles the read; an event that follows it changes
 * nothing.
 */
function readStdin(): Promise<StdinRead> {
  const stdin = stdinStream();
  return new Promise((resolve) => {
    let chunks: Buffer[] = [];
    let settled = false;
    stdin.on('data', (chunk: Buffer) => {
      if (!settled) chunks.push(chunk);
    });
    stdin.on('end', () => {
      if (settled) return;
      settled = true;
      resolve({ failed: false, data: Buffer.concat(chunks) });
    });
    // The listener stays after the read is settled, so a second error is
    // not thrown as an event nothing listens for.
    stdin.on('error', () => {
      if (settled) return;
      settled = true;
      chunks = [];
      resolve({ failed: true });
    });
  });
}

/**
 * Why stdin could not be read, when its read ended with an error. The Python
 * CLI gives the same words.
 */
const STDIN_READ_FAILED = 'the read ended with an error';

/**
 * Why stdin could not be read, when the CLI was started with descriptor 0
 * closed (`aicomply scan - <&-`). The Python CLI gives the same words.
 */
const STDIN_CLOSED = 'it is closed';

/**
 * True when the CLI was started with descriptor 0 closed. Node does not start
 * with a standard descriptor closed: it opens /dev/null there, for reading and
 * writing, and a read of that ends at once with no bytes, as an empty input
 * does. So a closed stdin is known by what Node left in its place: descriptor
 * 0 is the null device and it takes a write. `< /dev/null` is open for
 * reading only and refuses the write, so it stays an input of 0 bytes. A
 * caller that opens /dev/null for reading and writing as stdin itself
 * (`0<>/dev/null`) cannot be told from a closed one, and is reported as one.
 *
 * The write is of 0 bytes, and only to the null device. Where there is no
 * /dev/null (Windows), or a call fails, the answer is false.
 */
function stdinClosed(): boolean {
  try {
    const stdin = fstatSync(0);
    if (!stdin.isCharacterDevice() || stdin.rdev !== statSync('/dev/null').rdev) return false;
    writeSync(0, Buffer.alloc(0));
    return true;
  } catch {
    return false;
  }
}

/** stdin is scanned when no file is named or `-` is among the files. */
function stdinRequested(files: string[]): boolean {
  return files.length === 0 || files.includes('-');
}

const STDIN_NOT_READ = 'stdin not read because files were named; add - to scan it too';

const QUIET_WITH_JSON = '--json takes precedence over --quiet; drop --json to print only the verdict line';

/**
 * What stdin holds when files are named without `-`, so it is not scanned.
 * Decided from fstat alone, never by reading: reading a pipe to its end waits
 * until its writer closes it, so a writer that holds it open and never writes
 * would hold up the scan.
 *
 *   'content'  a regular file with bytes (`aicomply scan a.txt < b.txt`)
 *   'stream'   a pipe or socket: what it carries is known only by reading it
 *   undefined  anything else: a terminal or /dev/null (character devices),
 *              an empty file, or no descriptor 0
 */
function unreadStdin(): 'content' | 'stream' | undefined {
  let stats: Stats;
  try {
    stats = fstatSync(0);
  } catch {
    return undefined;
  }
  if (stats.isFile()) return stats.size > 0 ? 'content' : undefined;
  if (stats.isFIFO() || stats.isSocket()) return 'stream';
  return undefined;
}

interface Source {
  /**
   * The name as it was given: --json prints it so, the report through
   * terminalText(). A byte that is not valid UTF-8 is an ESCAPED_BYTE in it.
   */
  label: string;
  content: string;
  /** How many bytes the input delivered. An input of 0 bytes is not classified. */
  bytes: number;
  /**
   * True when the decoded text holds a NUL character, as a binary file does.
   * Its bytes are still decoded as text and scanned; the report says so on
   * its input line.
   */
  binary?: boolean;
  /**
   * Set for a named file that could not be read or decoded, and for stdin
   * whose read ended with an error; neither is scanned: `reason` is what the
   * report and --json give for it, and `message` the usage error when no
   * input could be scanned. A name in either is escaped already: --json gives
   * `reason` as the report does, and `message` can hold line breaks of its own.
   */
  unreadable?: { reason: string; message: string };
}

/** An input that could not be read or decoded, as a source that is not scanned. */
function unreadableSource(label: string, reason: string, message: string): Source {
  return { label, content: '', bytes: 0, unreadable: { reason, message } };
}

/** When a name with U+FFFD in it is not found, why it can be another than the one given. */
const NAME_CHANGED =
  '\ufffd can stand for bytes that are not valid UTF-8, which were lost before aicomply got the name. If the file exists';

/** The command that scans a file without its name reaching the CLI. */
const PIPE_FILE = 'cat <file> | aicomply scan -';

/**
 * Why a named file could not be read, for the error `err` that reading it
 * threw. Throws a UsageError for an option name written after --.
 */
function unreadableFile(file: string, err: unknown): Source {
  const code = (err as NodeJS.ErrnoException).code;
  const shown = terminalText(file);
  // The path exists, so "check the path" would send the user the wrong way.
  // EISDIR is what reading a directory fails with, ENOENT a missing path;
  // the stat covers a directory whose read fails with another code.
  if (code === 'EISDIR' || isDirectory(file)) {
    // A name that is not valid UTF-8 cannot be printed as it is, and one with
    // a character that is not seen is not read as it is, so a command that
    // holds it would not name the directory.
    const named = isNamedByACommand(file);
    const files = directoryFiles(file);
    // With no command to leave a pipe out, each one that `*` matches is left to
    // the reader to leave out.
    const endless = files !== undefined && files.endless.has(named ? files.pattern : '*');
    if (files === undefined || !named || endless) {
      const why = `${endless ? ENDLESS_LEFT_OUT : ''}${noCommandFor(file)}`;
      return unreadableSource(
        file,
        `a directory, and directories are not scanned; name each file to scan${why}`,
        `'${shown}' is a directory, and directories are not scanned. Name each file to scan${why}.`,
      );
    }
    const glob = filesGlob(file, files.pattern);
    const rest = files.dotFile ? DOT_FILES_LEFT_OUT : '';
    return unreadableSource(
      file,
      `a directory, and directories are not scanned; name the files in it${rest}: aicomply scan ${glob}`,
      `'${shown}' is a directory, and directories are not scanned. Name the files in it${rest}:\n` +
        `  aicomply scan ${glob}`,
    );
  }
  let why: string;
  if (code === 'EACCES' || code === 'EPERM') {
    why = 'permission denied';
  } else if (code === 'ERR_FS_FILE_TOO_LARGE') {
    // On Node 26.12, readFileSync reads a file of 2147483647 bytes and
    // refuses one of 2147483648 (2 GiB) or more.
    why = 'it is 2 GiB or larger, and this CLI reads files under 2 GiB';
  } else if (OPTION_NAMES.has(file)) {
    // The help's example `aicomply scan src/*.txt -q` puts the option after
    // the files, so it gets written after -- as well (`aicomply scan --
    // -notes.txt -q`), where it is an input. That is a usage error, not an
    // input to list as unreadable: the scan would run without the option.
    throw new UsageError(`cannot read '${shown}': after -- every argument is an input; put ${shown} before --`);
  } else if (code === 'ENOENT' && file.includes('\ufffd')) {
    // The name may be right and still not be the one that was given: npx is a
    // Node program and passes U+FFFD on in place of the bytes, and off Linux
    // argsAsGiven has nothing to read them from.
    return unreadableSource(
      file,
      `cannot read: no file has this name; ${NAME_CHANGED}, pipe it: ${PIPE_FILE}`,
      `cannot read '${shown}': no file has this name; ${NAME_CHANGED}, pipe it:\n  ${PIPE_FILE}`,
    );
  } else {
    return unreadableSource(
      file,
      'cannot read (check the path)',
      `cannot read '${shown}' (check the path). Try 'aicomply --help'.`,
    );
  }
  return unreadableSource(file, `cannot read: ${why}`, `cannot read '${shown}': ${why}`);
}

function isDirectory(path: string): boolean {
  try {
    return statSync(pathOf(path)).isDirectory();
  } catch {
    return false;
  }
}

/** What a glob for the files in a directory ends with: the help's `*.txt`, or every name. */
type FilePattern = '*.txt' | '*';

/**
 * Follows `name the files in it` when a file in the directory has a name that
 * starts with a dot: a shell leaves such a name out of both patterns, so the
 * command does not scan the file. The Python CLI gives the same words.
 */
const DOT_FILES_LEFT_OUT = ', and each file whose name starts with a dot, which the command leaves out';

/**
 * Follows `name each file to scan` when the pattern would match a pipe or a
 * device: the command would read it, and a pipe with no writer gives neither a
 * byte nor an end. For a directory whose name keeps a command from being
 * printed, the pattern is `*`. The Python CLI gives the same words.
 */
const ENDLESS_LEFT_OUT = ', and leave out each pipe and device in it: reading one can wait without end';

/**
 * The pattern for the files in `dir`, whether one of them has a name that
 * starts with a dot, which a shell leaves out of the pattern, and the patterns
 * that match a pipe or a device (`endless`), which no command printed here is to
 * read. The pattern is `*.txt`, as in the help's example, when it matches every
 * other file and directory there, and `*` when it would leave one out: a scan of
 * the files it matches would say nothing of the rest. A directory that `*`
 * matches is listed as unreadable. undefined when neither matches a file, as in
 * a directory that is empty or holds only directories or names that start with a
 * dot, and when the directory cannot be listed.
 */
function directoryFiles(
  dir: string,
): { pattern: FilePattern; dotFile: boolean; endless: ReadonlySet<FilePattern> } | undefined {
  let pattern: FilePattern = '*.txt';
  let matched = false;
  let dotFile = false;
  const endless = new Set<FilePattern>();
  try {
    for (const entry of readdirSync(pathOf(dir), { withFileTypes: true })) {
      const path = `${dir}/${entry.name}`;
      const link = entry.isSymbolicLink();
      const file = entry.isFile() || (link && isFile(path));
      if (entry.name.startsWith('.')) {
        dotFile ||= file;
      } else if (file || entry.isDirectory() || (link && isDirectory(path))) {
        matched ||= file;
        if (!entry.name.endsWith('.txt')) pattern = '*';
      } else if (isEndless(entry) || (link && isEndlessPath(path))) {
        endless.add('*');
        if (entry.name.endsWith('.txt')) endless.add('*.txt');
      }
    }
  } catch {
    return undefined;
  }
  return matched ? { pattern, dotFile, endless } : undefined;
}

/** A pipe or a device: reading one can wait for bytes, or give them, without end. */
function isEndless(entry: Stats | Dirent): boolean {
  return entry.isFIFO() || entry.isCharacterDevice() || entry.isBlockDevice();
}

function isEndlessPath(path: string): boolean {
  try {
    return isEndless(statSync(pathOf(path)));
  } catch {
    return false;
  }
}

function isFile(path: string): boolean {
  try {
    return statSync(pathOf(path)).isFile();
  } catch {
    return false;
  }
}

/** The escapes of a printf format that are shorter to read than octal bytes. */
const PRINTF_ESCAPES: Readonly<Record<string, string>> = {
  '%': '%%',
  '\\': '\\\\',
  '\b': '\\b',
  '\t': '\\t',
  '\n': '\\n',
  '\f': '\\f',
  '\r': '\\r',
};

/**
 * The format with which printf writes `text`, to be put in single quotes: each
 * character that terminalText() escapes is an escape of printf, as are the
 * single quote and `!`, which an interactive shell can read as history.
 */
function printfFormat(text: string): string {
  return Array.from(text, (character) => {
    if (!/[%\\'!]/.test(character) && terminalText(character) === character) return character;
    return (
      PRINTF_ESCAPES[character] ??
      Array.from(Buffer.from(character), (byte) => `\\${byte.toString(8).padStart(3, '0')}`).join('')
    );
  }).join('');
}

/**
 * A character outside ASCII that is seen as what it is: a letter, a mark, a
 * digit, a punctuation sign or a symbol. A space or a line separator (Z),
 * which is not seen as what it is, and a control, a format character, a
 * private-use one, a surrogate that is not half of a pair and a code point
 * with no character (C) are not. Nor is a character that the tables call a
 * letter, a mark or a symbol and that shows as blank or as nothing: one a
 * display leaves out by default, such as the Hangul filler (U+3164), the
 * combining grapheme joiner (U+034F) or a variation selector, and the blanks
 * that are none of those, the Braille blank (U+2800), the object replacement
 * character (U+FFFC), the Khitan small script filler (U+16FE4) and the musical
 * null notehead (U+1D159).
 */
const SEEN = '[^\\0-\\x7f\\p{Z}\\p{C}\\p{Default_Ignorable_Code_Point}\\u2800\\ufffc\\u{16fe4}\\u{1d159}]';

/**
 * A name that a command prints as it is: each character of it is a printable
 * ASCII one, which the quotes of filesGlob() keep as it is, or a SEEN one. A
 * character that is not seen leaves a reader with a name other than the one
 * printed.
 */
const PRINTED_AS_IT_IS = new RegExp(`^(?:[\\x20-\\x7e]|${SEEN})+$`, 'u');

/**
 * The characters of `name` that are shown as they are and not seen as what they
 * are, each once and in the order of the name: those that are neither
 * PRINTED_AS_IT_IS nor one that terminalText() escapes, such as a line break,
 * which is seen as its escape.
 */
function unseenCharacters(name: string): string[] {
  return [...new Set(name)].filter(
    (character) => !PRINTED_AS_IT_IS.test(character) && terminalText(character) === character,
  );
}

/**
 * Whether a command can print `name` so that it names the same file when it is
 * read back: filesGlob() quotes it or has printf write it. An ESCAPED_BYTE has
 * no such form, and one of the unseenCharacters() stays in the command as it
 * is, not seen.
 */
function isNamedByACommand(name: string): boolean {
  return !ESCAPED_BYTE.test(name) && unseenCharacters(name).length === 0;
}

/**
 * Follows `name each file to scan` for the directory `name`: that no command is
 * printed because of its unseenCharacters(), by code point, as the name shown
 * does not tell them. Empty for a name without one. The Python CLI's
 * _no_command_for() gives the same words.
 */
function noCommandFor(name: string): string {
  const unseen = unseenCharacters(name);
  if (unseen.length === 0) return '';
  const points = unseen.map((character) => `U+${character.codePointAt(0)!.toString(16).toUpperCase().padStart(4, '0')}`);
  const has = unseen.length === 1 ? 'a character that is not seen as what it is' : 'characters that are not seen as what they are';
  return `; no command is printed, as the directory's name has ${has}: ${points.join(', ')}`;
}

/**
 * The glob `pattern` for the files in `dir`, as in the help's `src/*.txt`,
 * written as one POSIX shell word: trailing slashes dropped, `./` put before a
 * name that starts with -, and the name single-quoted unless it holds only
 * letters, digits and `_@%+=:,./-`. A name with a character that terminalLine()
 * escapes, such as a line break, is written by printf, as in
 * `"$(printf 'a\nb/')"*`: in single quotes the shell would read the escape as a
 * backslash and a letter. The slash is inside, as `$(...)` drops a line break
 * at its end. A name with a backslash and no such character stays in single
 * quotes, each backslash once. terminalLine() leaves the word as it is.
 */
export function filesGlob(dir: string, pattern: FilePattern): string {
  const trimmed = dir.replace(/\/+$/, '');
  if (trimmed === '') return `/${pattern}`;
  const name = trimmed.startsWith('-') ? `./${trimmed}` : trimmed;
  if (terminalLine(name) !== name) return `"$(printf '${printfFormat(name)}/')"${pattern}`;
  const word = /^[A-Za-z0-9_@%+=:,./-]+$/.test(name) ? name : `'${name.replace(/'/g, `'"'"'`)}'`;
  return `${word}/${pattern}`;
}

/**
 * The text of an input. Bytes that start with a UTF-32, UTF-16 or UTF-8 byte
 * order mark are decoded in that encoding, without the mark; other bytes are
 * decoded as UTF-8. A byte sequence the encoding cannot decode becomes U+FFFD
 * and the rest is scanned, as in the Python CLI.
 */
export function decodeInput(data: Buffer): string {
  const [b0, b1, b2, b3] = data;
  // FF FE 00 00 is checked before FF FE: it is the UTF-32LE mark.
  if (data.length >= 4 && b0 === 0xff && b1 === 0xfe && b2 === 0 && b3 === 0) {
    return decodeUtf32(data.subarray(4), true);
  }
  if (data.length >= 4 && b0 === 0 && b1 === 0 && b2 === 0xfe && b3 === 0xff) {
    return decodeUtf32(data.subarray(4), false);
  }
  if (data.length >= 2 && b0 === 0xff && b1 === 0xfe) {
    return new TextDecoder('utf-16le', { ignoreBOM: true }).decode(data.subarray(2));
  }
  if (data.length >= 2 && b0 === 0xfe && b1 === 0xff) {
    // Swapped to little-endian; an odd last byte stays and decodes to U+FFFD.
    const le = Buffer.from(data.subarray(2));
    for (let i = 0; i + 1 < le.length; i += 2) {
      const hi = le[i];
      le[i] = le[i + 1];
      le[i + 1] = hi;
    }
    return new TextDecoder('utf-16le', { ignoreBOM: true }).decode(le);
  }
  // Kept, the UTF-8 mark was column 1 of the first line, so each finding on
  // that line was one column right of where an editor shows it.
  if (data.length >= 3 && b0 === 0xef && b1 === 0xbb && b2 === 0xbf) {
    return decodeUtf8(data.subarray(3));
  }
  return decodeUtf8(data);
}

/** Bytes decoded at a time when one toString call cannot decode them all. */
export const UTF8_CHUNK_BYTES = 2 ** 24;

/**
 * UTF-8 to one string. On Node 22, toString('utf8') throws for a large input
 * whose text fits in one string (629145596 bytes of U+1F600, which is 314572798
 * code units, where Node 26 decodes it), so on a throw the bytes are decoded a
 * chunk at a time, a split sequence carried to the next chunk, and the pieces
 * joined. Text longer than the longest string still throws.
 */
function decodeUtf8(data: Buffer): string {
  try {
    return data.toString('utf8');
  } catch (err) {
    if (data.length <= UTF8_CHUNK_BYTES) throw err;
  }
  const decoder = new StringDecoder('utf8');
  const pieces: string[] = [];
  let length = 0;
  const add = (piece: string): void => {
    length += piece.length;
    if (length > bufferConstants.MAX_STRING_LENGTH) {
      throw new RangeError(`the text is longer than the longest string`);
    }
    pieces.push(piece);
  };
  for (let i = 0; i < data.length; i += UTF8_CHUNK_BYTES) {
    add(decoder.write(data.subarray(i, i + UTF8_CHUNK_BYTES)));
  }
  add(decoder.end());
  return pieces.join('');
}

/**
 * UTF-32 without its mark. A unit above U+10FFFF or in the surrogate range, and
 * 1 to 3 bytes left over at the end, each become one U+FFFD. The length of the
 * text is counted first, and text longer than the longest string throws a
 * RangeError before any of it is decoded.
 */
function decodeUtf32(data: Buffer, littleEndian: boolean): string {
  const end = data.length - (data.length % 4);
  const codePoint = (i: number): number => {
    const cp = littleEndian ? data.readUInt32LE(i) : data.readUInt32BE(i);
    return cp <= 0x10ffff && (cp < 0xd800 || cp > 0xdfff) ? cp : 0xfffd;
  };
  // The length in UTF-16 code units, where a code point above U+FFFF takes two
  // (a surrogate pair), and whether every code point is at most U+00FF. The
  // U+FFFD for bytes left over is one code unit, above U+00FF.
  let length = end < data.length ? 1 : 0;
  let latin1 = end === data.length;
  for (let i = 0; i < end; i += 4) {
    const cp = codePoint(i);
    length += cp > 0xffff ? 2 : 1;
    if (cp > 0xff) latin1 = false;
  }
  if (length > bufferConstants.MAX_STRING_LENGTH) {
    throw new RangeError(`the text is ${length} UTF-16 code units, longer than the longest string`);
  }
  // The text is written into one buffer and read back as one string. On Node
  // 26.12, one string for each code point, joined at the end, ran out of heap
  // on 629145600 bytes of U+1F600 and threw "Invalid array length" on
  // 629145600 bytes of U+0061. Text whose code points are all at most U+00FF
  // is read back as latin1, one byte for each: read back as UTF-16LE, a text
  // of 157286373 such characters, in lines, ran out of memory in the
  // JSON.stringify of the Guard request, where the same text decoded from
  // UTF-8 was scanned.
  let o = 0;
  if (latin1) {
    const out = Buffer.allocUnsafe(length);
    for (let i = 0; i < end; i += 4) out[o++] = codePoint(i);
    return out.toString('latin1');
  }
  const out = Buffer.allocUnsafe(length * 2);
  for (let i = 0; i < end; i += 4) {
    const cp = codePoint(i);
    if (cp > 0xffff) {
      o = out.writeUInt16LE(0xd800 + ((cp - 0x10000) >> 10), o);
      o = out.writeUInt16LE(0xdc00 + ((cp - 0x10000) & 0x3ff), o);
    } else {
      o = out.writeUInt16LE(cp, o);
    }
  }
  if (end < data.length) out.writeUInt16LE(0xfffd, o);
  return out.toString('utf16le');
}

/**
 * decodeInput for an input that `name` names in a message: a quoted file
 * name, or (stdin). A decode that throws is a usage error that gives the
 * input's size in bytes.
 */
function decodeNamed(data: Buffer, name: string): string {
  const content = tryDecode(data);
  if (content === undefined) throw new UsageError(`cannot scan ${name}: ${tooLargeToDecode(data)}`);
  return content;
}

/** decodeInput, or undefined when the decode throws. */
function tryDecode(data: Buffer): string | undefined {
  try {
    return decodeInput(data);
  } catch {
    // Each decoder writes U+FFFD for bytes it cannot decode and goes on, so
    // what fails here is the length. On Node 26.12, toString throws
    // ERR_STRING_TOO_LONG past the longest string, and the UTF-16 TextDecoder
    // throws ERR_ENCODING_INVALID_ENCODED_DATA from 268435456 bytes on.
    // decodeUtf32 throws a RangeError past the longest string.
    return undefined;
  }
}

/**
 * Whether decoded text is binary: it holds a NUL character, which text files
 * do not and nearly every binary format does. The mark of a UTF-16 or UTF-32
 * input is decoded first, so the zero bytes of its text do not count.
 */
export function isBinary(content: string): boolean {
  return content.includes('\u0000');
}

/**
 * The note on the input line of a binary input. Its bytes were decoded as
 * text, each sequence that does not decode as U+FFFD, and the patterns ran on
 * that text, so a value stored in a compressed or encoded form is not seen.
 */
export const BINARY_NOTE = 'binary, scanned as text;';

function tooLargeToDecode(data: Buffer): string {
  return `at ${data.length} bytes it is too large to decode as one input`;
}

/** What to do about inputs of 0 bytes, after the no-input line that names them. */
const NO_INPUT_NEXT =
  "Pass a file with content, as in 'aicomply scan ./file.txt', or pipe content to 'aicomply scan'. " +
  "Try 'aicomply --help'.";

/**
 * Reads each named file, then stdin when it is requested. `pipeUnread` is true
 * when stdin is a pipe or socket that is not read because files were named.
 * A named file that cannot be read or decoded does not end the run: it is
 * kept in its place as an unreadable source, and the other inputs are
 * scanned. The same holds for stdin when its read ends with an error. When
 * no input carries a byte to scan, the run ends on a usage error that says
 * why for each input.
 */
async function collectSources(files: string[], pipeUnread: boolean): Promise<Source[]> {
  const realFiles = files.filter((f) => f !== '-');
  const sources: Source[] = [];

  for (const file of realFiles) {
    let data: Buffer;
    try {
      data = readFileSync(pathOf(file));
    } catch (err) {
      sources.push(unreadableFile(file, err));
      continue;
    }
    const content = tryDecode(data);
    if (content === undefined) {
      const why = tooLargeToDecode(data);
      sources.push(unreadableSource(file, `cannot scan: ${why}`, `cannot scan '${terminalText(file)}': ${why}`));
      continue;
    }
    sources.push({ label: file, content, bytes: data.length, binary: isBinary(content) });
  }

  if (stdinRequested(files) && stdinClosed()) {
    // A closed stdin delivered nothing because there was nothing to read
    // from, which is not an input of 0 bytes: it is listed as unreadable, as
    // stdin whose read fails is, and not as EMPTY.
    sources.push(
      unreadableSource('(stdin)', `cannot read: ${STDIN_CLOSED}`, `cannot read (stdin): ${STDIN_CLOSED}`),
    );
  } else if (stdinRequested(files)) {
    if (process.stdin.isTTY) {
      // No piped input and no files -- guide the user rather than hang.
      throw new UsageError(
        'no input. Pass a file or pipe content:\n' +
          '  aicomply scan ./file.txt\n' +
          '  echo "My SSN is 123-45-6789" | aicomply scan',
      );
    }
    const read = await readStdin();
    if (read.failed) {
      // A stream that broke is not a complete input, so what arrived before
      // the error is not classified and not counted: stdin is listed as
      // unreadable, as a named file that cannot be read is.
      sources.push(
        unreadableSource('(stdin)', `cannot read: ${STDIN_READ_FAILED}`, `cannot read (stdin): ${STDIN_READ_FAILED}`),
      );
    } else {
      const content = decodeNamed(read.data, '(stdin)');
      sources.push({ label: '(stdin)', content, bytes: read.data.length, binary: isBinary(content) });
    }
  }

  // comply() runs no layer on empty content and returns CLEAN, so a run in
  // which no input carried a byte would print a verdict nothing reached. An
  // input that could not be read carries none either. Each such input gets
  // its own line, then the inputs that were read get the no-input line, which
  // says what to pass in their place. Files come first in `sources`, then
  // stdin. A pipe or socket left unread can hold the content meant for the
  // scan, so the line that says stdin was not read follows the error, as it
  // follows a report.
  if (sources.every((s) => s.bytes === 0)) {
    const lines = sources.flatMap((s) => (s.unreadable ? [s.unreadable.message] : []));
    const empty = sources.flatMap((s, i) =>
      s.unreadable
        ? []
        : [i < realFiles.length ? `${terminalText(s.label)} is 0 bytes` : `${s.label} delivered 0 bytes`],
    );
    if (empty.length > 0) lines.push(`no input: ${empty.join(', ')}. ${NO_INPUT_NEXT}`);
    if (pipeUnread) lines.push(STDIN_NOT_READ);
    throw new UsageError(lines.join('\naicomply: '));
  }

  return sources;
}

function guardActive(result: ComplyResult): boolean {
  return result.classifierResults.guard !== undefined;
}

/** The 1-based line and column in the original content of its input where a finding's value starts. */
export interface FindingLocation {
  line: number;
  column: number;
}

interface ContentOffsets {
  content: string;
  newlines: Uint32Array;
  /**
   * Entry `b` is the number of surrogate pairs whose high surrogate is below
   * `b * PAIR_SAMPLE_SPAN`.
   */
  pairSamples: Uint32Array;
}

/**
 * The span, in code units, between two samples of the surrogate-pair count.
 * Locating a finding counts the pairs between the sample below it and its
 * offset, at most this many code units.
 */
const PAIR_SAMPLE_SPAN = 4096;

/**
 * Offsets into a content, in the order they are added, held in a Uint32Array
 * that doubles in length when it is full. On Node 26.12 an array holds at most
 * 134217728 entries (see normalize/text-builder.ts), and a content can hold
 * more newlines than that.
 */
class OffsetList {
  private offsets = new Uint32Array(1024);
  private length = 0;

  add(offset: number): void {
    if (this.length === this.offsets.length) {
      const grown = new Uint32Array(2 * this.length);
      grown.set(this.offsets);
      this.offsets = grown;
    }
    this.offsets[this.length] = offset;
    this.length += 1;
  }

  /** The offsets added, in the order they were added. */
  finish(): Uint32Array {
    return this.offsets.subarray(0, this.length);
  }
}

// The renderers locate every finding of one input in turn, so the newline
// offsets and surrogate-pair samples of the last content are kept instead of
// recounted per finding: a large log can carry thousands of findings.
let offsetCache: ContentOffsets | undefined;

function contentOffsets(content: string): ContentOffsets {
  if (offsetCache === undefined || offsetCache.content !== content) {
    const newlines = new OffsetList();
    for (let i = content.indexOf('\n'); i !== -1; i = content.indexOf('\n', i + 1)) {
      newlines.add(i);
    }
    // A content can hold more surrogate pairs than an array holds entries,
    // so their count is sampled every PAIR_SAMPLE_SPAN code units rather than
    // each pair's index kept.
    const pairSamples = new Uint32Array(Math.floor(content.length / PAIR_SAMPLE_SPAN) + 1);
    let pairs = 0;
    for (let b = 0; b < pairSamples.length; b++) {
      pairSamples[b] = pairs;
      pairs += countPairs(content, b * PAIR_SAMPLE_SPAN, (b + 1) * PAIR_SAMPLE_SPAN);
    }
    offsetCache = { content, newlines: newlines.finish(), pairSamples };
  }
  return offsetCache;
}

/**
 * How many surrogate pairs of `content` have their high surrogate at an index
 * from `start` up to, not including, `end`. A character outside the Basic
 * Multilingual Plane, such as an emoji, is one code point held in two UTF-16
 * code units: a high surrogate followed by a low one. A high surrogate is
 * never a low one, so whether a pair starts at an index depends only on the
 * two code units there.
 */
function countPairs(content: string, start: number, end: number): number {
  const last = Math.min(end, content.length - 1);
  let count = 0;
  for (let i = start; i < last; i++) {
    const unit = content.charCodeAt(i);
    if (unit >= 0xd800 && unit <= 0xdbff) {
      const next = content.charCodeAt(i + 1);
      if (next >= 0xdc00 && next <= 0xdfff) {
        count += 1;
        i += 1;
      }
    }
  }
  return count;
}

/** How many surrogate pairs of `content` have their high surrogate below `limit`. */
function pairsBelow(content: string, pairSamples: Uint32Array, limit: number): number {
  if (limit <= 0) return 0;
  const b = Math.floor(limit / PAIR_SAMPLE_SPAN);
  return pairSamples[b] + countPairs(content, b * PAIR_SAMPLE_SPAN, limit);
}

/** How many of the ascending `offsets` are below `limit`. */
function countBelow(offsets: Uint32Array, limit: number): number {
  let lo = 0;
  let hi = offsets.length;
  while (lo < hi) {
    const mid = (lo + hi) >>> 1;
    if (offsets[mid] < limit) lo = mid + 1;
    else hi = mid;
  }
  return lo;
}

/**
 * Where a position in the original content is: `line` is one plus the number
 * of `\n` before `originalStart`, and `column` is one plus the number of code
 * points between the last of them and `originalStart`, the count the Python
 * CLI prints. Only `\n` ends a line, so a `\r` stays the last character of its
 * line. Returns undefined when there is no position to locate.
 */
export function locate(
  content: string,
  originalStart: number | undefined,
): FindingLocation | undefined {
  if (
    originalStart === undefined ||
    !Number.isInteger(originalStart) ||
    originalStart < 0 ||
    originalStart > content.length
  ) {
    return undefined;
  }
  const { newlines, pairSamples } = contentOffsets(content);
  const before = countBelow(newlines, originalStart);
  const lineStart = before === 0 ? 0 : newlines[before - 1] + 1;
  // originalStart counts UTF-16 code units. A pair is two of them and one
  // code point, so each pair on the line that ends before originalStart takes
  // one off the column. A `\n` is never inside a pair, so no pair spans
  // lineStart.
  const pairs =
    pairsBelow(content, pairSamples, originalStart - 1) - pairsBelow(content, pairSamples, lineStart);
  return { line: before + 1, column: originalStart - lineStart + 1 - pairs };
}

/**
 * Only a pattern match comes from a content view and carries original
 * positions. The location is where the value starts, not the label some
 * patterns read before it: the value is masked, so its place is what a reader
 * has to find it by. For a decoded-base64 / decoded-url match the position is
 * the enclosing encoded token, so that is what the location names.
 */
function locateFinding(content: string, v: Violation): FindingLocation | undefined {
  return v.view === undefined ? undefined : locate(content, v.originalValueStart ?? v.originalStart);
}

interface LocatedFinding {
  v: Violation;
  loc: FindingLocation | undefined;
}

/**
 * The findings of one input in the order they appear in it: by line, then by
 * column. A finding without a location, such as a Guard finding, follows the
 * located ones. Findings at the same place keep the order comply() gave them.
 */
function inInputOrder(content: string, violations: Violation[]): LocatedFinding[] {
  return violations
    .map((v) => ({ v, loc: locateFinding(content, v) }))
    .sort((a, b) => {
      if (a.loc === undefined || b.loc === undefined) {
        return (a.loc === undefined ? 1 : 0) - (b.loc === undefined ? 1 : 0);
      }
      return a.loc.line - b.loc.line || a.loc.column - b.loc.column;
    });
}

/**
 * The line after the first MAX_FINDING_LINES findings of an input: how many
 * `rest` holds and how many of them are of each type, the most frequent type
 * first and, at equal counts, in the order the types first appear in `rest`.
 */
function notListedLine(rest: LocatedFinding[]): string {
  const byType = new Map<string, number>();
  for (const { v } of rest) byType.set(v.type, (byType.get(v.type) ?? 0) + 1);
  // Array.prototype.sort is stable, so equal counts keep the Map's order.
  const counts = [...byType]
    .sort((a, b) => b[1] - a[1])
    .map(([type, n]) => `${type} ${n}`)
    .join(', ');
  return `... ${rest.length} more (${counts}); use --json for all`;
}

/**
 * The findings of a result that the report lists and counts: its violations
 * but the PATTERN_NOT_EVALUATED entries, as the lines under the input's row
 * name those patterns instead.
 */
function reportedFindings(res: ComplyResult): Violation[] {
  return res.violations.filter((v) => !v.type.startsWith(`${PATTERN_NOT_EVALUATED}:`));
}

/**
 * The lines under an input's row that name the patterns the regex engine
 * could not run on it, in the order given, joined by ", ". A line breaks only
 * between ids, before an id that would take it past NAMES_LINE_WIDTH columns,
 * and the next line starts at the column of the first id; every line but the
 * last ends with the comma. Every id is named. None when `ids` is empty.
 */
function notEvaluatedLines(ids: readonly string[]): string[] {
  const indent = ' '.repeat(NOT_EVALUATED_LABEL.length);
  const lines: string[] = [];
  let line = '';
  ids.forEach((id, i) => {
    const name = i === ids.length - 1 ? id : `${id},`;
    if (line === '') {
      line = NOT_EVALUATED_LABEL + name;
    } else if (line.length + 1 + name.length > NAMES_LINE_WIDTH) {
      lines.push(line);
      line = indent + name;
    } else {
      line += ` ${name}`;
    }
  });
  if (line !== '') lines.push(line);
  return lines;
}

export function renderHuman(sources: Source[], results: ComplyResult[]): void {
  const out = process.stdout;
  let anyGuard = false;
  let totalFindings = 0;
  // The verdict of each input that was scanned; an input of 0 bytes has none.
  const verdicts = sources.map((src, i) => (src.bytes === 0 ? undefined : inputVerdict(results[i])));
  const scanned = verdicts.filter((v): v is InputVerdict => v !== undefined);
  const unreadable = sources.filter((s) => s.unreadable).length;
  const worst = overallVerdict(scanned, unreadable);
  // The inputs that were scanned with a pattern the regex engine could not run.
  const notEvaluatedInputs = verdicts.filter(
    (v, i) => v !== undefined && (results[i].unevaluatedPatterns ?? []).length > 0,
  ).length;

  // The findings of each flagged input in input order; an empty, CLEAN or
  // INCOMPLETE input lists none. A pattern that was not evaluated is not a
  // finding: it is named under the input's row, never listed or counted here.
  // Each input lists its first MAX_FINDING_LINES.
  const ordered = sources.map((src, i) =>
    verdicts[i] === 'VIOLATION' || verdicts[i] === 'DENY'
      ? inInputOrder(src.content, reportedFindings(results[i]))
      : [],
  );

  // The type column is as wide as the longest type printed, and at least 12
  // characters: a Guard class such as exfiltration_pattern (20 characters) is
  // longer than any pattern class.
  let typeWidth = 12;
  for (const findings of ordered) {
    for (const { v } of findings.slice(0, MAX_FINDING_LINES)) {
      typeWidth = Math.max(typeWidth, v.type.length);
    }
  }

  out.write('\n');
  for (let i = 0; i < sources.length; i++) {
    const src = sources[i];
    const res = results[i];
    const label = terminalText(src.label);
    if (src.unreadable) {
      // It was not scanned, so it gets no layer's verdict and adds none to the
      // total; the verdict line counts it.
      out.write(`  ${UNREADABLE_VERDICT.padEnd(10)} ${label}   ${terminalLine(src.unreadable.reason)}\n\n`);
      continue;
    }
    if (src.bytes === 0) {
      // No layer ran on it, so it gets no layer's verdict and adds none to the
      // total.
      out.write(`  ${EMPTY_VERDICT.padEnd(10)} ${label}   0 bytes, nothing to classify\n\n`);
      continue;
    }
    if (guardActive(res)) anyGuard = true;
    const verdict = verdicts[i] as InputVerdict;

    // Each verdict is at most 10 characters, the width of the column.
    out.write(`  ${verdict.padEnd(10)} ${label}${src.binary ? `   ${BINARY_NOTE}` : ''}`);
    const gap = src.binary ? ' ' : '   ';
    if (verdict === 'CLEAN') {
      out.write(`${gap}no finding in the ${PATTERN_TYPES.length} pattern classes (aicomply --help lists them)\n\n`);
      continue;
    }
    const findings = ordered[i];
    const unevaluated = res.unevaluatedPatterns ?? [];
    // The patterns that did not run are counted apart and named below the
    // findings; they are not findings.
    const k = unevaluated.length;
    const notRun = `${k} pattern${k === 1 ? '' : 's'} not evaluated`;
    if (verdict === 'INCOMPLETE') {
      out.write(`${gap}${notRun}\n`);
    } else {
      const n = findings.length;
      totalFindings += n;
      out.write(`${gap}${n} finding${n === 1 ? '' : 's'}${k === 0 ? '' : `, ${notRun}`}\n`);
    }
    for (const { v, loc } of findings.slice(0, MAX_FINDING_LINES)) {
      const layer = v.classifier;
      const view = v.view && v.view !== 'normalized' ? `  view ${v.view}` : '';
      const where = loc ? `  line ${loc.line} col ${loc.column}` : '';
      out.write(
        `    ${v.type.padEnd(typeWidth)} ${MASKED_VALUE.padEnd(18)} confidence ${v.confidence.toFixed(2)}  layer ${layer}${view}${where}\n`,
      );
    }
    if (findings.length > MAX_FINDING_LINES) {
      out.write(`    ${notListedLine(findings.slice(MAX_FINDING_LINES))}\n`);
    }
    for (const line of notEvaluatedLines(unevaluated)) out.write(`${line}\n`);
    out.write('\n');
  }

  // Honest disclosure of which layers actually ran -- with a recovery path,
  // never a dead end (UX: empower, never shame).
  if (!anyGuard) {
    out.write(
      `  Semantic Guard layer: inactive (preview; no nanomind-daemon on ${DEFAULT_NANOMIND_DAEMON_URL}).\n` +
        '  It targets prompt-injection / exfiltration the regex layer cannot see, but the\n' +
        '  current model over-flags benign text - preview only, not for production gating.\n' +
        '  Try it: npm i @nanomind/daemon && npx nanomind-daemon start\n\n',
    );
  } else if (results.some(r => r.violations.some(v => v.classifier === 'guard'))) {
    // The same caveat, on the surface where it actually matters. It used to
    // appear ONLY when the Guard was inactive -- so the warning was shown when
    // it was harmless and hidden the moment the Guard started deciding
    // verdicts. A measured ~70% benign false-positive rate reaching a user as
    // an unqualified `confidence 1.00` is the opposite of empowering.
    out.write(
      '  Semantic Guard layer: active (preview). It targets prompt-injection /\n' +
        '  exfiltration the regex layer cannot see, but the current model over-flags\n' +
        '  benign text - treat guard-layer findings as advisory, not production gating.\n' +
        '  Regex-layer findings above are unaffected.\n\n',
    );
  }

  out.write(verdictLine(worst, totalFindings, sources.length - unreadable, notEvaluatedInputs, unreadable));
}

/**
 * The report's last line. `worst` is the verdict of the run, `inputs` the
 * number of inputs that were read, `notEvaluated` the number of them with a
 * pattern the regex engine could not run, and `unreadable` the number of
 * inputs that could not be read; each of the last two is given whenever it
 * is not 0.
 */
export function verdictLine(
  worst: InputVerdict,
  totalFindings: number,
  inputs: number,
  notEvaluated: number,
  unreadable = 0,
): string {
  const m = notEvaluated;
  const u = unreadable;
  const notRead = `${u} input${u === 1 ? '' : 's'} could not be read`;
  if (worst === 'CLEAN') {
    // CLEAN is also the verdict for an input no layer detects, so the line
    // states what was checked and makes no claim about the content.
    return 'Verdict: CLEAN  ·  no findings from the layers that ran.\n';
  }
  if (worst === 'INCOMPLETE') {
    const parts = [
      ...(m === 0 ? [] : [`${m} input${m === 1 ? ' was' : 's were'} not evaluated in full`]),
      ...(u === 0 ? [] : [notRead]),
    ];
    const review =
      m === 0
        ? ''
        : m === 1
          ? ' Review it for the patterns named above, or block it, before it reaches an LLM.'
          : ' Review them for the patterns named above, or block them, before they reach an LLM.';
    const rescan = u === 0 ? '' : ` Scan the ${UNREADABLE_VERDICT} input${u === 1 ? '' : 's'} once ${u === 1 ? 'it' : 'they'} can be read.`;
    return `Verdict: INCOMPLETE  ·  no findings, but ${parts.join(' and ')}.${review}${rescan}\n`;
  }
  const notEvaluatedPart = m === 0 ? '' : `; ${m} input${m === 1 ? '' : 's'} not evaluated in full`;
  const notReadPart = u === 0 ? '' : `; ${notRead}`;
  return (
    `Verdict: ${worst}  ·  ${totalFindings} finding${totalFindings === 1 ? '' : 's'} across ${inputs} input${inputs === 1 ? '' : 's'}${notEvaluatedPart}${notReadPart}. ` +
    'Block, redact, or log before this content reaches an LLM.\n'
  );
}

export function renderJson(sources: Source[], results: ComplyResult[]): void {
  // Every input object names the version of this package and the pattern pack
  // it loaded, by version and by the SHA-256 of the pack file's bytes, so an
  // object kept apart from the others still says what produced it.
  const aicomplyVersion = packageVersion();
  const payload = sources.map((src, i) => src.unreadable ? {
    source: src.label,
    // A named file that could not be read or decoded was not scanned: its
    // `verdict` is UNREADABLE, the word the report prints for it, `bytes` is
    // null as no input was read, and `error` says why.
    bytes: null,
    verdict: UNREADABLE_VERDICT,
    error: src.unreadable.reason,
    guardActive: false,
    layers: [],
    aicomplyVersion,
    pack: packIdentity(),
    findings: [],
  } : ({
    source: src.label,
    // An input of 0 bytes was not classified: its `verdict` is EMPTY, the
    // word the report prints for it, and its `layers` is [].
    bytes: src.bytes,
    verdict: src.bytes === 0 ? EMPTY_VERDICT : inputVerdict(results[i]),
    guardActive: guardActive(results[i]),
    layers: results[i].layers,
    aicomplyVersion,
    pack: packIdentity(),
    // The patterns the regex engine could not run on this input, when any.
    ...(results[i].unevaluatedPatterns !== undefined
      ? { notEvaluated: results[i].unevaluatedPatterns }
      : {}),
    findings: results[i].violations.map((v) => {
      const loc = locateFinding(src.content, v);
      return {
        type: v.type,
        // The pack id of the pattern that matched. Only a pattern match has
        // one; any other finding prints null. It names the pattern and holds
        // no part of the matched value.
        patternId: v.patternId ?? null,
        maskedValue: MASKED_VALUE,
        confidence: v.confidence,
        classifier: v.classifier,
        // Only pattern matches come from a content view. A Guard finding has
        // none, so it prints null rather than claiming the normalized stream.
        view: v.view ?? null,
        // The value is masked, so its place in the input is what a user
        // searches for; null for a finding with no position there.
        line: loc?.line ?? null,
        column: loc?.column ?? null,
      };
    }),
  }));
  process.stdout.write(JSON.stringify(payload, null, 2) + '\n');
}

/**
 * A name made of these characters only reads the same in a shell as it is
 * written. An ASCII character is one of those listed: a shell gives a meaning
 * to most of the others. A character outside ASCII has no meaning to a shell,
 * so it is one of them when it is SEEN.
 */
const PLAIN_NAME = new RegExp(`^(?:[A-Za-z0-9_.\\/+:@%,=-]|${SEEN})+$`, 'u');

/**
 * The command line that scans `word`, when `word` is an input of scan and not
 * a command: `-`, which is stdin, or the name of a file that exists. undefined
 * for any other word, a directory among them, as scan reads none. A name that
 * a shell would not read as it is written is shown as <file>.
 */
function scanExample(word: string): string | undefined {
  if (word === '-') return 'aicomply scan -';
  try {
    if (statSync(pathOf(word)).isDirectory()) return undefined;
  } catch {
    return undefined;
  }
  if (!PLAIN_NAME.test(word)) return 'aicomply scan <file>';
  // A name that starts with - is an input only after --, as it was given here.
  return word.startsWith('-') ? `aicomply scan -- ${word}` : `aicomply scan ${word}`;
}

export async function run(argv: string[]): Promise<number> {
  try {
    return await runInner(argv);
  } catch (err) {
    if (err instanceof UsageError) {
      process.stderr.write(`aicomply: ${err.message}\n`);
      return 2;
    }
    throw err;
  }
}

async function runInner(argv: string[]): Promise<number> {
  const args = parseArgs(argsAsGiven(argv));

  // `aicomply help [command]` is `aicomply [command] --help`, but a command it
  // does not know is an error below, as there is no help for it. An argument
  // after a known command is an error too: help takes one command.
  const helpAsked = args.command === 'help';
  if (helpAsked) {
    const [topic, extra] = args.files;
    args.command = topic === 'help' ? undefined : topic;
    args.help = args.command === undefined || args.command === 'scan';
    if (args.help && extra !== undefined) {
      throw new UsageError(`unexpected argument '${terminalText(extra)}' after 'help ${topic}'. Try 'aicomply --help'.`);
    }
    args.files = [];
  }
  // Before --help and --version are answered: neither prints for a command
  // line that names a command aicomply does not have.
  if (args.command !== undefined && args.command !== 'scan') {
    // An input in the place of the command is `scan` left out, so the line
    // names the command to add; a topic of `help` was not given to be scanned.
    const example = helpAsked ? undefined : scanExample(args.command);
    const hint = example === undefined ? '' : `; the one command is scan, as in '${example}'`;
    throw new UsageError(`unknown command '${terminalText(args.command)}'${hint}. Try 'aicomply --help'.`);
  }
  // Neither reads an input, so one named with them is an error, as an argument
  // after `help scan` is, rather than left out without a word.
  if ((args.help || args.version) && args.files.length > 0) {
    const option = args.version ? '--version' : '--help';
    throw new UsageError(`unexpected argument '${terminalText(args.files[0])}' with ${option}. Try 'aicomply --help'.`);
  }
  if (args.version) {
    process.stdout.write(`${packageVersion()}\n`);
    return 0;
  }
  // Scan-scoped help: `aicomply scan --help` documents the scan command and its
  // flags, rather than falling through to the generic top-level banner.
  if (args.command === 'scan' && args.help) {
    process.stdout.write(SCAN_HELP);
    return 0;
  }
  // --json and --quiet ask for the output of a command, so one of them with no
  // command is a usage error: a line on stderr and nothing on stdout, where
  // the help would reach a script as neither JSON nor a verdict.
  if (args.command === undefined && !args.help && (args.json || args.quiet)) {
    const given = [...(args.json ? ['--json'] : []), ...(args.quiet ? ['--quiet'] : [])];
    throw new UsageError(
      `no command given with ${given.join(' and ')}; the one command is scan, ` +
        `as in 'aicomply scan ${given[0]}'. Try 'aicomply --help'.`,
    );
  }
  if (args.help || args.command === undefined) {
    process.stdout.write(HELP);
    return args.help ? 0 : 2;
  }

  // A file with content on stdin is a usage error before any scan; a pipe or
  // socket gets one stderr line after the report, or after the no-input error
  // when every named file is 0 bytes.
  const unread = stdinRequested(args.files) ? undefined : unreadStdin();
  if (unread === 'content') {
    throw new UsageError(
      'stdin is a file with content and is not read because files were named; add - to scan it too:\n' +
        '  aicomply scan - <files>',
    );
  }

  const sources = await collectSources(args.files, unread === 'stream');
  const results: ComplyResult[] = [];
  for (const src of sources) {
    results.push(await comply({ content: src.content }));
  }
  // An input of 0 bytes was not classified, so the inputs that were decide
  // the verdict and the exit code.
  const verdicts = results.filter((_, i) => sources[i].bytes > 0).map(inputVerdict);
  const unreadable = sources.filter((s) => s.unreadable);
  const overall = overallVerdict(verdicts, unreadable.length);

  if (args.json) renderJson(sources, results);
  else if (args.quiet) process.stdout.write(`${overall}\n`);
  else renderHuman(sources, results);

  const notes = args.json && args.quiet ? [QUIET_WITH_JSON] : [];
  // The report and --json name each input that could not be read; --quiet
  // prints only the verdict, so stderr says which ones and why.
  if (args.quiet && !args.json) {
    for (const s of unreadable) if (s.unreadable) notes.push(s.unreadable.message);
  }
  if (unread === 'stream') notes.push(STDIN_NOT_READ);
  if (notes.length > 0) {
    // Most of a large report can still be queued for a piped stdout. Writing
    // the notes once it is flushed keeps them after the report where both
    // streams go to one pipe.
    await flushed(process.stdout);
    process.stderr.write(notes.map((note) => `aicomply: ${note}\n`).join(''));
  }

  // 0 only when every input was read and every one that was scanned is
  // CLEAN, so a CI gate passes on 0 alone: 1 when one is flagged, 2 when the
  // scan reached no verdict.
  return exitCode(overall);
}

/**
 * Resolves once `stream` has handed everything written to it so far to the
 * operating system. When the stream is a pipe, write() can return while most
 * of the output is still queued. A write's callback runs after every earlier
 * write to the same stream has finished, so an empty write marks the end of
 * the queue. The callback also runs when the write fails, as it does with
 * EPIPE once the reader has closed the pipe (`| head`).
 */
function flushed(stream: NodeJS.WriteStream): Promise<void> {
  return new Promise((resolve) => {
    stream.write('', () => resolve());
  });
}

/**
 * Exits with `code` once stdout and stderr are flushed. process.exit()
 * discards what is still queued: a --json report piped to another command
 * arrived cut off.
 */
function exitWhenFlushed(code: number): void {
  Promise.all([flushed(process.stdout), flushed(process.stderr)]).then(() => process.exit(code));
}

// Only run when invoked as a binary, not when imported by tests.
if (require.main === module) {
  // A write that fails, as one does with EPIPE once the reader has closed the
  // pipe, would be thrown as an unhandled 'error' event. The listeners go on
  // before run(), as run() waits for stdout to be flushed before it writes
  // its stderr notes.
  for (const stream of [process.stdout, process.stderr]) stream.on('error', () => {});
  run(process.argv.slice(2))
    .then((code) => exitWhenFlushed(code))
    .catch((err) => {
      // The message is the runtime's, and can quote a path.
      process.stderr.write(`aicomply: ${terminalLine(err instanceof Error ? err.message : String(err))}\n`);
      exitWhenFlushed(2);
    });
}
