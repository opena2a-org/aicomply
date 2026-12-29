"""The built wheel, installed into an empty environment, does what the README says.

``bench/release_walk.py`` is run twice, side by side: on the README as it is,
where it must pass, and on a copy with wrong statements planted in it, where it
must fail on those and on nothing else. Both runs build the wheel, so they need
the package index for the build backend.
"""

from __future__ import annotations

import importlib.util
import re
import subprocess
import sys
from pathlib import Path

import pytest

_REPO_ROOT = Path(__file__).resolve().parents[2]
WALK = _REPO_ROOT / "python" / "bench" / "release_walk.py"
README = _REPO_ROOT / "python" / "README.md"
NPM_WALK = _REPO_ROOT / "scripts" / "smoke-test.mjs"

# (text of the README, what is planted in its place, the step that must fail)
PLANTS = [
    ("# VIOLATION\n", "# CLEAN\n", "python: Library API"),
    (
        "0 bytes, nothing to classify`",
        "0 bytes, skipped`",
        "(an empty input, and a control character in a name)",
    ),
    (
        "aicomply scan ./support-ticket.txt\n",
        "aicomply scan ./support-ticket.txt\naicomply scan --no-such-option\n",
        "aicomply scan --no-such-option",
    ),
]


def _load_walk():
    spec = importlib.util.spec_from_file_location("release_walk", WALK)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope="module")
def runs(tmp_path_factory) -> dict[str, tuple[int, str]]:
    """Exit code and output of the walk on the README and on the planted copy."""
    planted = README.read_text(encoding="utf-8")
    for text, wrong, _ in PLANTS:
        planted = planted.replace(text, wrong)
    copy = tmp_path_factory.mktemp("planted") / "README.md"
    copy.write_text(planted, encoding="utf-8")
    started = {
        name: subprocess.Popen(
            [sys.executable, str(WALK), "--readme", str(readme)],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            encoding="utf-8",
        )
        for name, readme in (("as it is", README), ("planted", copy))
    }
    outputs = {name: process.communicate()[0] for name, process in started.items()}
    return {name: (started[name].returncode, output) for name, output in outputs.items()}


def test_the_wheel_does_what_the_readme_documents(runs) -> None:
    code, output = runs["as it is"]
    assert code == 0, output
    assert output.endswith("\nWALK PASSED\n"), output


def test_a_wrong_statement_in_the_readme_fails_its_step_and_no_other(runs) -> None:
    readme = README.read_text(encoding="utf-8")
    assert [text for text, _, _ in PLANTS if readme.count(text) != 1] == []
    code, output = runs["planted"]
    assert code == 1, output
    failed = output.rsplit("\nWALK FAILED: ", 1)[1].strip().split("; ")
    assert sorted(failed) == sorted(step for _, _, step in PLANTS), output


def test_the_walk_accounts_for_every_step_of_the_npm_walk(runs) -> None:
    source = NPM_WALK.read_text(encoding="utf-8")
    steps = re.findall(r"console\.log\('\[\d/\d\] (.+?) \.\.\.'\)", source)
    files = re.findall(r"^    '(package/[^']+)',$", source, re.MULTILINE)
    exports = re.search(r"import \{([^}]+)\} from '@opena2a/aicomply'", source)
    checks = re.findall(r"// ─── (.+?) ─+$", source, re.MULTILINE)
    assert steps and files and exports and checks
    names = [name.strip() for name in exports[1].split(",") if name.strip()]

    walk = _load_walk()
    assert sorted(walk.NPM_STEPS) == sorted([*steps, *files, *names, *checks])
    output = runs["as it is"][1]
    for step, covered_by in walk.NPM_STEPS.items():
        line = f"not in Python: {step}" if covered_by is None else f"{step}: {covered_by}"
        assert f"      {line}\n" in output, output


def test_documented_commands_are_read_in_order_from_blocks_and_prose() -> None:
    readme = (
        "# x\n\n## One\n\nRun `aicomply scan\n-q`, not `aicomply.comply`.\n\n"
        "```bash\naicomply scan a.txt\n\npip install x\n```\n\n"
        "## Two\n\n```python\nprint(1)  # 1\n```\n\nThen `npm i y` or `aicomply scan -q`.\n"
    )
    assert _load_walk().documented(readme) == [
        "aicomply scan -q",
        "aicomply scan a.txt",
        "pip install x",
        "python: Two",
        "npm i y",
    ]
