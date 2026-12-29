#!/usr/bin/env python3
"""Release walk: build the wheel, install it into an empty environment, and run
what the README documents, in order, each checked against what the README says.

The counterpart of ``scripts/smoke-test.mjs``, which does this for the npm
package. ``NPM_STEPS`` names every step of that walk and the check here that
covers it; a step the Python package has no counterpart for is printed as
"not in Python".

Everything is written under one temporary directory, which is also the working
directory of every command, so the wheel alone provides ``aicomply``. The build
fetches the build backend ``pyproject.toml`` names, and what that needs, from the
package index; the walk prints what it was. Nothing else is fetched: the wheel is
installed with ``--no-index``, the semantic Guard address is a closed local port,
and the LangChain sample runs against stand-in modules.

Every check runs, also after one has failed. Exit code: 0 when all of them hold,
1 when one does not, or when the wheel cannot be built or installed.

Usage, from ``python/`` (bash is needed for the README's shell commands):
    python bench/release_walk.py
    python bench/release_walk.py --readme other-readme.md
"""

from __future__ import annotations

import argparse
import email
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import tokenize
import zipfile
from pathlib import Path
from typing import Callable

PACKAGE_ROOT = Path(__file__).resolve().parents[1]
CLOSED_PORT_URL = "http://127.0.0.1:1"

# Each step of the npm walk, under the name scripts/smoke-test.mjs gives it, and
# the check of this walk that covers it, or None.
NPM_STEPS: dict[str, str | None] = {
    "Building tarball": "build the wheel",
    "Verifying tarball contents": "wheel holds the package, its metadata and its pack",
    "package/dist/index.js": "wheel holds the package, its metadata and its pack",
    "package/dist/index.d.ts": None,
    "package/README.md": "wheel carries the README",
    "package/LICENSE": "wheel carries the LICENSE",
    "package/SECURITY.md": None,
    "package/package.json": "wheel holds the package, its metadata and its pack",
    "Creating clean consumer dir": "make a new virtual environment",
    "Installing tarball": "pip install aicomply",
    "Exercising public API": "aicomply comes from the installed wheel",
    "Export surface": "aicomply comes from the installed wheel",
    "comply": "aicomply comes from the installed wheel",
    "classifyWithRegex": "aicomply comes from the installed wheel",
    "ClassificationSession": None,
    "warmRegistryCache": None,
    "Real classification: SSN must violate": "SSN content is VIOLATION",
    "Real classification: benign must clean": "benign content is CLEAN",
    "Empty content edge case": "empty content is CLEAN",
    "Direct regex layer": "classify_with_regex finds a card number",
}

FLAGGED = "The SSN on the form is 123-45-6789.\n"
CLEAN = "The agent fetched the weather for Toronto and reported it back.\n"

_FENCE = re.compile(r"^```(\w*)\n(.*?)^```$", re.MULTILINE | re.DOTALL)
_SPAN = re.compile(r"`([^`]+)`")
_COMMAND = re.compile(r"(?:aicomply|python|pip|npx|npm) ")


class WalkError(Exception):
    """A check that does not hold."""


def expect(condition: object, message: str) -> None:
    if not condition:
        raise WalkError(message)


def documented(readme: str) -> list[str]:
    """What the README documents running, in order and without repeats.

    That is each line of a ``bash`` block, each inline code span that is a
    command, and each ``python`` block, named ``python: <its section>``.
    """
    found: list[tuple[int, str]] = []
    for block in _FENCE.finditer(readme):
        if block[1] == "bash":
            found += [(block.start(), line) for line in block[2].splitlines() if line.strip()]
        elif block[1] == "python":
            section = re.findall(r"^## (.+)$", readme[: block.start()], re.MULTILINE)[-1]
            found.append((block.start(), f"python: {section}"))
    # Blanked rather than removed, so a span keeps its place in the README.
    prose = _FENCE.sub(lambda block: " " * len(block[0]), readme)
    for span in _SPAN.finditer(prose):
        text = " ".join(span[1].split())
        if _COMMAND.match(text):
            found.append((span.start(), text))
    return list(dict.fromkeys(text for _, text in sorted(found, key=lambda item: item[0])))


def python_block(readme: str, section: str) -> str:
    body = readme.split(f"\n## {section}\n", 1)[1].split("\n## ", 1)[0]
    return body.split("```python\n", 1)[1].split("\n```", 1)[0]


def output_comments(sample: str) -> list[str]:
    """The text of each ``# ...`` comment in ``sample``: the output it documents."""
    tokens = tokenize.generate_tokens(io.StringIO(sample).readline)
    return [t.string[2:].rstrip() for t in tokens if t.type == tokenize.COMMENT]


class Walk:
    def __init__(self, tmp: Path, readme: str):
        self.tmp = tmp
        self.readme = readme
        self.prose = " ".join(readme.split())
        self.work = tmp / "work"
        self.work.mkdir()
        self.venv = tmp / "venv"
        self.bin = self.venv / ("Scripts" if os.name == "nt" else "bin")
        self.python = str(self.bin / "python")
        self.wheel = Path()
        self.results: dict[str, bool] = {}
        # No PYTHON* variable reaches a command, so none can name the sources.
        self.env = {k: v for k, v in os.environ.items() if not k.startswith("PYTHON")}
        self.env.pop("VIRTUAL_ENV", None)
        self.env.update(
            PATH=os.pathsep.join([str(self.bin), os.environ.get("PATH", os.defpath)]),
            PYTHONNOUSERSITE="1",
            PYTHONIOENCODING="utf-8",
            NODE_ENV="test",
            MOCK_NANOMIND_URL=CLOSED_PORT_URL,
            NO_PROXY="127.0.0.1",
            no_proxy="127.0.0.1",
        )

    # -- running things ------------------------------------------------------

    def check(self, name: str, action: Callable[[], str | None]) -> bool:
        try:
            note = action()
        except (WalkError, OSError, ValueError, LookupError, subprocess.SubprocessError) as err:
            self.results[name] = False
            print(f"      FAIL  {name}\n            " + str(err).replace("\n", "\n            "))
            return False
        self.results[name] = True
        print(f"      ok    {name}" + (f" ({note})" if note else ""))
        return True

    def run(self, args: list[str], env: dict[str, str] | None = None, timeout: int = 120):
        return subprocess.run(
            args,
            cwd=self.work,
            env=env or self.env,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            encoding="utf-8",
            timeout=timeout,
            check=False,
        )

    def shell(self, command: str, exit_code: int) -> str:
        """Run a command as the README writes it; its stdout, given its exit code."""
        bash = shutil.which("bash")
        expect(bash, "bash is not on the PATH, and the README's commands are bash")
        done = self.run([str(bash), "-c", command])
        expect(
            done.returncode == exit_code,
            f"{command!r} exited {done.returncode}, the README says {exit_code}\n"
            f"{done.stdout}{done.stderr}",
        )
        return done.stdout

    def program(self, name: str, source: str, *args: str) -> subprocess.CompletedProcess[str]:
        """Run Python source as a consumer's script, in the new environment."""
        script = self.work / f"{name}.py"
        script.write_text(source, encoding="utf-8")
        return self.run([self.python, "-I", str(script), *args])

    def holds(self, name: str, source: str) -> None:
        """Run a program whose own assertions are the check."""
        done = self.program(name, source)
        expect(done.returncode == 0, done.stderr or f"{name}.py exited {done.returncode}")

    def says(self, *texts: str) -> None:
        """The README holds each text, so what is checked is what it documents."""
        for text in texts:
            expect(" ".join(text.split()) in self.prose, f"the README does not say: {text}")

    def write(self, name: str, text: str) -> None:
        (self.work / name).write_text(text, encoding="utf-8")

    # -- the wheel and its environment ----------------------------------------

    def build(self) -> str:
        out = self.tmp / "dist"
        args = [sys.executable, "-m", "pip", "wheel", "-v", "--no-deps", "-w", str(out)]
        done = self.run([*args, str(PACKAGE_ROOT)], env=dict(os.environ), timeout=300)
        output = done.stdout + done.stderr
        expect(done.returncode == 0, f"pip wheel failed\n{output[-4000:]}")
        wheels = list(out.glob("*.whl"))
        expect(len(wheels) == 1, f"expected one wheel, found {[w.name for w in wheels]}")
        self.wheel = wheels[0]
        fetched = re.search(r"Successfully installed (.+)", output)
        print(
            "      fetched for the build alone, from the package index or pip's cache of it: "
            + (fetched[1] if fetched else "the build backend and what it needs")
        )
        return self.wheel.name

    def dist_info(self) -> str:
        return "-".join(self.wheel.name.split("-")[:2]) + ".dist-info"

    def wheel_text(self, name: str) -> str:
        with zipfile.ZipFile(self.wheel) as wheel:
            return wheel.read(name).decode("utf-8")

    def contents(self) -> None:
        with zipfile.ZipFile(self.wheel) as wheel:
            names = wheel.namelist()
        required = [
            "aicomply/__init__.py",
            "aicomply/cli.py",
            "aicomply/pack/patterns.json",
            f"{self.dist_info()}/METADATA",
            f"{self.dist_info()}/entry_points.txt",
        ]
        missing = [name for name in required if name not in names]
        expect(not missing, f"the wheel lacks {missing}")

    def carries_readme(self) -> None:
        body = email.message_from_string(self.wheel_text(f"{self.dist_info()}/METADATA"))
        shipped = (PACKAGE_ROOT / "README.md").read_text(encoding="utf-8")
        expect(str(body.get_payload()).strip() == shipped.strip(), "METADATA holds another README")

    def carries_license(self) -> None:
        self.says("aicomply-<version>.dist-info/licenses/LICENSE")
        shipped = (PACKAGE_ROOT / "LICENSE").read_text(encoding="utf-8")
        expect(
            self.wheel_text(f"{self.dist_info()}/licenses/LICENSE") == shipped,
            "the wheel holds another LICENSE",
        )

    def make_venv(self) -> None:
        done = self.run([sys.executable, "-m", "venv", str(self.venv)])
        expect(done.returncode == 0, done.stdout + done.stderr)

    def install(self) -> str:
        args = [self.python, "-m", "pip", "install", "--no-index", "--disable-pip-version-check"]
        done = self.run([*args, str(self.wheel)])
        expect(done.returncode == 0, done.stdout + done.stderr)
        return "the wheel built above, with --no-index, in place of the published one"

    def comes_from_wheel(self) -> None:
        found = shutil.which("aicomply", path=self.env["PATH"])
        expect(found and Path(found).parent == self.bin, f"`aicomply` on the PATH is {found}")
        self.holds(
            "origin",
            "import sys, pathlib, aicomply\n"
            "from aicomply import classify_with_regex, comply\n"
            "here = pathlib.Path(aicomply.__file__).resolve()\n"
            f"assert pathlib.Path({str(self.venv)!r}) in here.parents, here\n"
            f"sources = pathlib.Path({str(PACKAGE_ROOT.parent)!r})\n"
            "paths = [pathlib.Path(p).resolve() for p in sys.path]\n"
            "assert not [p for p in paths if p == sources or sources in p.parents], paths\n"
            "assert callable(comply) and callable(classify_with_regex)\n",
        )

    def classifies(self, call: str, verdict: str, types: list[str]) -> Callable[[], None]:
        return lambda: self.holds(
            "classify",
            "from aicomply import classify_with_regex, comply\n"
            f"result = {call}\n"
            "found = (result.verdict, [v.type for v in result.violations])\n"
            f"assert found == ({verdict!r}, {types!r}), found\n",
        )

    # -- what the README documents ---------------------------------------------

    def scan_echo(self) -> None:
        self.says("`1` findings present")
        out = self.shell('echo "My SSN is 123-45-6789" | aicomply scan', 1)
        expect("SSN" in out and "Verdict: VIOLATION" in out, out)

    def scan_file(self) -> None:
        self.says("`0` CLEAN, `1` findings present, `2` usage error or no input")
        self.write("support-ticket.txt", FLAGGED)
        expect("SSN" in self.shell("aicomply scan ./support-ticket.txt", 1), "no SSN reported")
        self.write("support-ticket.txt", CLEAN)
        expect("Verdict: CLEAN" in self.shell("aicomply scan ./support-ticket.txt", 0), "not CLEAN")
        self.write("support-ticket.txt", "")
        self.shell("aicomply scan ./support-ticket.txt", 2)
        self.shell("aicomply scan --no-such-option", 2)

    def scan_json(self) -> None:
        self.write("transcript.log", FLAGGED)
        (entry,) = json.loads(self.shell("cat transcript.log | aicomply scan --json", 1))
        found = (entry["verdict"], [f["type"] for f in entry["findings"]])
        expect(found == ("VIOLATION", ["SSN"]), f"--json gives {found}")

    def scan_closed_stdin(self) -> None:
        self.says("is listed as `UNREADABLE`", "exits `2` unless another input is flagged")
        command = "aicomply scan - notes.txt <&-"
        self.write("notes.txt", CLEAN)
        expect("UNREADABLE (stdin)" in self.shell(command, 2), "stdin is not listed as UNREADABLE")
        self.write("notes.txt", FLAGGED)
        expect("UNREADABLE (stdin)" in self.shell(command, 1), "stdin is not listed as UNREADABLE")

    def scan_empty_beside_others(self) -> None:
        line = "EMPTY      empty.txt   0 bytes, nothing to classify"
        self.says(
            f"`{line}`",
            '`"bytes": 0`, `"verdict": "EMPTY"`, `"layers": []`',
            "(a line break as `\\n`)",
            "`--json` carries the name exactly",
        )
        self.write("empty.txt", "")
        self.write("two\nlines.txt", CLEAN)
        files = "empty.txt $'two\\nlines.txt'"
        report = self.shell(f"aicomply scan {files}", 0)
        expect(line in report and "two\\nlines.txt" in report, report)
        empty, named = json.loads(self.shell(f"aicomply scan --json {files}", 0))
        found = {key: empty[key] for key in ("bytes", "verdict", "layers")}
        expect(found == {"bytes": 0, "verdict": "EMPTY", "layers": []}, f"--json gives {found}")
        expect(named["source"] == "two\nlines.txt", f"--json names {named['source']!r}")

    def scan_quiet(self) -> None:
        self.write("notes.txt", FLAGGED)
        out = self.shell("aicomply scan -q notes.txt", 1)
        expect(out == "VIOLATION\n", f"-q printed {out!r}")

    def scan_stdin(self) -> None:
        self.write("notes.txt", CLEAN)
        self.shell("aicomply scan < notes.txt", 0)

    def library_sample(self) -> None:
        sample = python_block(self.readme, "Library API")
        done = self.program("library_sample", sample)
        expect(done.returncode == 0, done.stderr)
        printed, said = done.stdout.splitlines(), output_comments(sample)
        expect(said and printed == said, f"it prints {printed}, the README says {said}")

    def library_results(self) -> None:
        self.says(
            '`"CLEAN"` or `"VIOLATION"`',
            '`["normalize", "regex"]`',
            "`[]` for empty content",
            "`PackIdentity(version, sha256)`",
            "(`PACK_VERSION` and `PACK_SHA256`)",
            "Empty string short-circuits to `CLEAN`",
            '`comply("text")` is shorthand for `comply(content="text")`',
            "input raises `TypeError`",
        )
        self.holds(
            "library_results",
            "import json, aicomply\n"
            "from aicomply import PackIdentity, comply\n"
            f"text = {FLAGGED!r}\n"
            "result = comply(text)\n"
            "assert result.verdict == 'VIOLATION', result.verdict\n"
            "assert result.layers == ['normalize', 'regex'], result.layers\n"
            "pack = PackIdentity(aicomply.PACK_VERSION, aicomply.PACK_SHA256)\n"
            "assert result.pack == pack, result.pack\n"
            "assert result.original_content == text\n"
            "assert result.normalized_content is not None\n"
            "assert result.normalizations is not None\n"
            "(found,) = result.violations\n"
            "assert '123-45' not in found.value and found.classifier == 'regex', found\n"
            "assert found.view and text[found.original_value_start:].startswith('123-45-6789')\n"
            "assert text[found.original_start:found.original_end].endswith('123-45-6789')\n"
            "wire = result.to_dict()\n"
            "assert json.dumps(wire) and wire['originalContent'] == text, wire\n"
            "assert comply(content=text).to_dict() == wire\n"
            "empty = comply('')\n"
            "assert (empty.verdict, empty.layers) == ('CLEAN', []), empty\n"
            "try:\n"
            "    comply(b'bytes')\n"
            "except TypeError:\n"
            "    pass\n"
            "else:\n"
            "    raise AssertionError('comply(bytes) raised nothing')\n",
        )

    def guard_sample(self) -> None:
        self.says("raise on any PII/credential egress", "`guard_io()` additionally scans string")
        self.holds(
            "guard_sample",
            "def call_llm(message):\n    return message\n\n"
            + python_block(self.readme, "Guard an agent's output")
            + f"\n\nflagged, clean = {FLAGGED!r}, {CLEAN!r}\n"
            "from aicomply.integrations import guard_io\n"
            "ran = []\n"
            "@guard_io()\n"
            "def tool(message):\n"
            "    ran.append(message)\n"
            "    return 'done'\n"
            "for guarded in (answer, tool):\n"
            "    try:\n"
            "        guarded(flagged)\n"
            "    except ComplianceViolation:\n"
            "        continue\n"
            "    raise AssertionError(f'{guarded.__name__} raised nothing')\n"
            "assert ran == [], 'guard_io ran the function on flagged input'\n"
            "assert answer(clean) == clean and tool(clean) == 'done'\n"
            "masked = answer_redacted(flagged)\n"
            "assert '123-45-6789' not in masked and '[REDACTED]' in masked, masked\n",
        )

    def langchain_extra(self) -> str:
        metadata = self.wheel_text(f"{self.dist_info()}/METADATA")
        pattern = r"^Requires-Dist: langchain-core.*extra == .langchain."
        declared = re.search(pattern, metadata, re.MULTILINE)
        expect(declared, "the wheel declares no `langchain` extra that asks for langchain-core")
        return "not run, it would fetch packages; the wheel declares the extra"

    def langchain_sample(self) -> str:
        self.says("# raises if the LLM emits PII")
        # What the sample uses of the two packages: a handler base class, and a
        # model that hands its completion to its handlers and lets the error of
        # one that sets raise_error through.
        source = (
            "import sys, types\n"
            "class BaseCallbackHandler:\n"
            "    raise_error = False\n"
            "class ChatOpenAI:\n"
            "    def __init__(self, callbacks):\n"
            "        self.callbacks = callbacks\n"
            "    def invoke(self, prompt):\n"
            "        generation = types.SimpleNamespace(text=sys.argv[1])\n"
            "        response = types.SimpleNamespace(generations=[[generation]])\n"
            "        for handler in self.callbacks:\n"
            "            try:\n"
            "                handler.on_llm_end(response)\n"
            "            except Exception:\n"
            "                if handler.raise_error:\n"
            "                    raise\n"
            "for name in ('langchain_core', 'langchain_core.callbacks',\n"
            "             'langchain_core.callbacks.base', 'langchain_openai'):\n"
            "    sys.modules[name] = types.ModuleType(name)\n"
            "base = sys.modules['langchain_core.callbacks.base']\n"
            "base.BaseCallbackHandler = BaseCallbackHandler\n"
            "sys.modules['langchain_openai'].ChatOpenAI = ChatOpenAI\n\n"
            + python_block(self.readme, "LangChain")
            + "\n"
        )
        clean = self.program("langchain_sample", source, CLEAN)
        expect(clean.returncode == 0, clean.stderr)
        flagged = self.program("langchain_sample", source, FLAGGED)
        expect(
            flagged.returncode == 1 and "ComplianceViolation: " in flagged.stderr,
            f"invoke() did not raise on a flagged completion\n{flagged.stderr}",
        )
        return "against stand-ins for langchain_core and langchain_openai"

    def guard_layer(self) -> str:
        self.says(
            "`127.0.0.1:47200`",
            "falls back to regex-only",
            "`guard_options=NanoMindAdapterOptions(base_url=...)` to `comply()`",
            '`"guard"` only when the Guard daemon answered',
        )
        self.holds(
            "guard_layer",
            "import json, threading\n"
            "from http.server import BaseHTTPRequestHandler, HTTPServer\n"
            "from aicomply import DEFAULT_NANOMIND_DAEMON_URL, NanoMindAdapterOptions, comply\n"
            "assert DEFAULT_NANOMIND_DAEMON_URL == 'http://127.0.0.1:47200'\n"
            "class Daemon(BaseHTTPRequestHandler):\n"
            "    def do_POST(self):\n"
            "        self.rfile.read(int(self.headers['content-length']))\n"
            "        body = json.dumps({'intent': 'INTENT_CHECK', 'result': 'made up',\n"
            "            'confidence': 0.99, 'attackClass': 'prompt_injection',\n"
            "            'latencyMs': 1, 'modelVersion': 'stand-in'}).encode()\n"
            "        self.send_response(200)\n"
            "        self.send_header('content-length', str(len(body)))\n"
            "        self.end_headers()\n"
            "        self.wfile.write(body)\n"
            "    def log_message(self, *args):\n"
            "        pass\n"
            "server = HTTPServer(('127.0.0.1', 0), Daemon)\n"
            "threading.Thread(target=server.serve_forever, daemon=True).start()\n"
            "options = NanoMindAdapterOptions(base_url=f'http://127.0.0.1:{server.server_port}')\n"
            f"text = {CLEAN!r}\n"
            "seen = comply(text, guard_options=options)\n"
            "assert (seen.verdict, seen.layers[-1]) == ('VIOLATION', 'guard'), seen\n"
            "alone = comply(text)\n"
            "assert (alone.verdict, alone.layers) == ('CLEAN', ['normalize', 'regex']), alone\n",
        )
        return "against a stand-in daemon on a local port"

    def memory_script(self) -> str:
        self.says("In a clone of the repository, `python bench/memory.py`, run from `python/`,")
        # The script alone, laid out as in a clone but with no sources beside it,
        # so the scans it times are those of the installed wheel.
        bench = self.work / "bench"
        bench.mkdir(exist_ok=True)
        shutil.copy(PACKAGE_ROOT / "bench" / "memory.py", bench)
        out = self.shell("python bench/memory.py --lines 2000", 0)
        for mode in ("--quiet", "(report)", "--json"):
            expect(re.search(rf"^{re.escape(mode)} +exit 1  wall .*peak", out, re.MULTILINE), out)
        return "with --lines 2000, to keep it short"

    def walk_readme(self) -> None:
        npm = "not run: it is a command of the npm side"
        # In the order of the README. A string is why a command is not run; a
        # name that is no command is a passage the README states a result in.
        steps: dict[str, Callable[[], str | None] | str] = {
            "pip install aicomply": self.install,
            'echo "My SSN is 123-45-6789" | aicomply scan': self.scan_echo,
            "aicomply scan ./support-ticket.txt": self.scan_file,
            "cat transcript.log | aicomply scan --json": self.scan_json,
            "aicomply scan - notes.txt <&-": self.scan_closed_stdin,
            "(an empty input, and a control character in a name)": self.scan_empty_beside_others,
            "aicomply scan -q": self.scan_quiet,
            "npx @opena2a/aicomply scan <file>": npm,
            "python: Library API": self.library_sample,
            "(what comply() returns and accepts)": self.library_results,
            "python: Guard an agent's output": self.guard_sample,
            "pip install 'aicomply[langchain]'": self.langchain_extra,
            "python: LangChain": self.langchain_sample,
            "npm i -g @nanomind/daemon && nanomind-daemon start": npm,
            "(the semantic Guard layer, present and absent)": self.guard_layer,
            "aicomply scan": self.scan_stdin,
            "python bench/memory.py": self.memory_script,
        }
        found = documented(self.readme)
        for name, step in steps.items():
            if not name.startswith("(") and name not in found:
                self.check(name, self.failing("the walk runs it and the README does not have it"))
            elif isinstance(step, str):
                print(f"      --    {name} ({step})")
            elif name not in self.results:
                self.check(name, step)
        for name in found:
            if name not in steps:
                self.check(name, self.failing("the README has it and the walk has no step for it"))

    @staticmethod
    def failing(message: str) -> Callable[[], None]:
        return lambda: expect(False, message)

    def compare_with_npm(self) -> None:
        for step, covered_by in NPM_STEPS.items():
            if covered_by is None:
                print(f"      not in Python: {step}")
            elif covered_by not in self.results:
                self.check(step, self.failing(f"its check did not run: {covered_by}"))
            else:
                print(f"      {step}: {covered_by}")

    def __call__(self) -> bool:
        print("[1/6] Building the wheel ...")
        if not self.check("build the wheel", self.build):
            return False
        print("[2/6] Verifying the wheel's contents ...")
        self.check("wheel holds the package, its metadata and its pack", self.contents)
        self.check("wheel carries the README", self.carries_readme)
        self.check("wheel carries the LICENSE", self.carries_license)
        print("[3/6] Installing it into a new virtual environment ...")
        if not self.check("make a new virtual environment", self.make_venv):
            return False
        if not self.check("pip install aicomply", self.install):
            return False
        print("[4/6] Exercising the public API ...")
        self.check("aicomply comes from the installed wheel", self.comes_from_wheel)
        ssn, card = f"comply({FLAGGED!r})", "classify_with_regex('My card is 4532015112830366.')"
        self.check("SSN content is VIOLATION", self.classifies(ssn, "VIOLATION", ["SSN"]))
        self.check("benign content is CLEAN", self.classifies(f"comply({CLEAN!r})", "CLEAN", []))
        self.check("empty content is CLEAN", self.classifies("comply('')", "CLEAN", []))
        self.check(
            "classify_with_regex finds a card number", self.classifies(card, "VIOLATION", ["PAN"])
        )
        print("[5/6] Running what the README documents ...")
        self.walk_readme()
        print("[6/6] The steps of the npm walk, and what covers each here ...")
        self.compare_with_npm()
        return all(self.results.values())


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n", 1)[0])
    parser.add_argument(
        "--readme", type=Path, default=PACKAGE_ROOT / "README.md", help="the README to walk"
    )
    # A failed check prints what a command printed, whatever the locale.
    if isinstance(sys.stdout, io.TextIOWrapper):
        sys.stdout.reconfigure(encoding="utf-8")
    readme = parser.parse_args().readme.read_text(encoding="utf-8")
    with tempfile.TemporaryDirectory(prefix="aicomply-walk-") as tmp:
        walk = Walk(Path(tmp).resolve(), readme)
        passed = walk()
    failed = [name for name, ok in walk.results.items() if not ok]
    print("\nWALK PASSED" if passed else f"\nWALK FAILED: {'; '.join(failed)}")
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
