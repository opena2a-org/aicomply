# Contributing

Thanks for helping with aicomply. This repository holds two packages: the TypeScript
library and CLI, `@opena2a/aicomply`, at the root, and its Python port, `aicomply`,
under [`python/`](python/).

## Build and test

The TypeScript package:

```bash
npm install
npm run build   # compile to dist/
npm run lint    # type-check
npm test        # jest
```

The Python package, from a virtual environment at the repository root:

```bash
python3 -m venv .venv
.venv/bin/pip install -e "python[dev]"
cd python
../.venv/bin/ruff check src tests bench
../.venv/bin/mypy src/aicomply --ignore-missing-imports
../.venv/bin/python -m pytest -q
../.venv/bin/python bench/measure.py
```

The tests include `python/bench/release_walk.py`, which builds the wheel, installs it into an empty
environment and runs what `python/README.md` documents, so they need bash, and the package index
for the build backend. A command added to that README needs a step in the walk. To see each step,
run `../.venv/bin/python bench/release_walk.py`.

To re-run the measured accuracy of the TypeScript package, see
[docs/accuracy.md](docs/accuracy.md). Report a vulnerability as
[SECURITY.md](SECURITY.md) describes, not in a public issue or pull request.

## Release notes

The package ships its release notes, one file for each version under
[docs/releases](docs/releases/). A change that gives an input another verdict, a call another
result, or a command another output or exit code, comes with its entry in the notes of the next
version, with the result of the last published version beside the new one. `npm test` fails when the
version in `package.json` has no file there, or when the pattern pack has a `packVersion`, or
`aicomply --help` a usage line, that no release notes name: the notes of a version are written
before its release. It fails as well when a call recorded in the newest notes gives another result
than they give it: the results recorded for a version are not edited to follow the source, the
change is written into the notes of the next version.

## Maintenance horizon

[STATUS.md](STATUS.md) ships in the package and gives the date through which the package is
maintained. `npm test` fails when that date is less than 92 days, one quarter, after the newest day
on which the results of any release notes were run, the day each file gives as `on YYYY-MM-DD`. When
it fails, review the status, move the date in the `Maintenance horizon` line, and add a row to the
table of status changes in the same file that names the new date as `through YYYY-MM-DD`.

## Cryptography inventory

Every place this repository hashes, signs, verifies, encrypts, makes random bytes or opens a
connection is listed in [docs/cryptography-inventory.md](docs/cryptography-inventory.md), and in
CycloneDX form in [`cbom.cdx.json`](cbom.cdx.json). One command writes both; it needs Node.js and
a Python 3.9 or later on PATH:

```bash
node scripts/generate-cbom.mjs
```

`npm test` fails, and names the file and line, when a listed use is added, moved or removed, until the
command is run again. A new version in `package.json` alone needs no run. For a new use, add a record to
[`scripts/crypto-uses.json`](scripts/crypto-uses.json) that says what it protects, for how long, and
how its algorithm would be replaced.

## License of contributions

aicomply is licensed under the Apache License 2.0 (see [LICENSE](LICENSE)), and
contributions are accepted under the same licence. By contributing, you agree that your
contributions are licensed under the Apache License 2.0.

## Sign your work

Every commit of a contribution carries a sign-off line with your name and email:

```
Signed-off-by: Name <email>
```

`git commit -s` adds it for you. By signing off, you certify the
[Developer Certificate of Origin 1.1](https://developercertificate.org), which reads:

```
Developer's Certificate of Origin 1.1

By making a contribution to this project, I certify that:

(a) The contribution was created in whole or in part by me and I
    have the right to submit it under the open source license
    indicated in the file; or

(b) The contribution is based upon previous work that, to the best
    of my knowledge, is covered under an appropriate open source
    license and I have the right under that license to submit that
    work with modifications, whether created in whole or in part
    by me, under the same open source license (unless I am
    permitted to submit under a different license), as indicated
    in the file; or

(c) The contribution was provided directly to me by some other
    person who certified (a), (b) or (c) and I have not modified
    it.

(d) I understand and agree that this project and the contribution
    are public and that a record of the contribution (including all
    personal information I submit with it, including my sign-off) is
    maintained indefinitely and may be redistributed consistent with
    this project or the open source license(s) involved.
```

No contributor licence agreement is asked for; the sign-off is all. The code licence
does not license the names and logos of the project: the Apache License 2.0 grants no
permission to use them (section 6 of [LICENSE](LICENSE)).
