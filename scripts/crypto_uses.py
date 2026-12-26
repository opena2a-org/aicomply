"""The cryptographic uses of a list of Python files, as JSON.

Run by scripts/generate-cbom.mjs, which reads the TypeScript and JavaScript of
this repository itself and hands the Python files to this program:

    echo '{"root": "/path", "files": ["python/src/a.py"]}' | python3 -I crypto_uses.py

Each file is parsed with the `ast` module and never run. A use is a call of a
hashing, signing, key or random function of the standard library, of a function
that opens a connection that can carry TLS, of anything in `ssl`, or of
anything imported from a package whose purpose is cryptography. Names are
followed through `import ... as`, `from ... import`, `__import__`, an assignment
such as `digest = hashlib.sha256`, and an import of such a name from another
file of the list. A function that is named without being called is listed at the
line that names it, so none leaves through a value this program does not follow.
"""

from __future__ import annotations

import ast
import json
import posixpath
import sys

HASHES = {
    "md5": ("MD5", 128),
    "sha1": ("SHA-1", 160),
    "sha224": ("SHA-224", 224),
    "sha256": ("SHA-256", 256),
    "sha384": ("SHA-384", 384),
    "sha512": ("SHA-512", 512),
    "sha3_224": ("SHA3-224", 224),
    "sha3_256": ("SHA3-256", 256),
    "sha3_384": ("SHA3-384", 384),
    "sha3_512": ("SHA3-512", 512),
    "blake2b": ("BLAKE2b", 512),
    "blake2s": ("BLAKE2s", 256),
    "shake_128": ("SHAKE128", None),
    "shake_256": ("SHAKE256", None),
}

HASH = ("hash", "hash", ["digest"])
MAC = ("mac", "mac", ["tag"])
KDF = ("derive key", "kdf", ["keyderive"])
RANDOM = ("random", "drbg", ["generate"])
COMPARE = ("compare", "other", ["other"])
CONNECT = ("transport", "other", ["other"])

SYSTEM_RANDOM = "platform random generator"
PLAIN_RANDOM = "non-cryptographic generator"
RUNTIME_TLS = "TLS chosen by the runtime, only when the address is https"
LIBRARY_TLS = "TLS as the library sets it"
NO_TLS = "none: a connection with no TLS"

# dotted name -> (what it is, algorithm or None when the call states it)
FUNCTIONS = {
    "hashlib.new": (HASH, None),
    "hashlib.file_digest": (HASH, None),
    "hashlib.pbkdf2_hmac": (KDF, None),
    "hashlib.scrypt": (KDF, "scrypt"),
    "hmac.new": (MAC, None),
    "hmac.HMAC": (MAC, None),
    "hmac.digest": (MAC, None),
    "hmac.compare_digest": (COMPARE, "constant-time comparison"),
    "secrets.compare_digest": (COMPARE, "constant-time comparison"),
    "os.urandom": (RANDOM, SYSTEM_RANDOM),
    "os.getrandom": (RANDOM, SYSTEM_RANDOM),
    "random.SystemRandom": (RANDOM, SYSTEM_RANDOM),
    "uuid.uuid1": (RANDOM, "time and host identifier"),
    "uuid.uuid3": (HASH, "MD5"),
    "uuid.uuid4": (RANDOM, SYSTEM_RANDOM),
    "uuid.uuid5": (HASH, "SHA-1"),
    "urllib.request.urlopen": (CONNECT, RUNTIME_TLS),
    "urllib.request.urlretrieve": (CONNECT, RUNTIME_TLS),
    "urllib.request.build_opener": (CONNECT, RUNTIME_TLS),
    "http.client.HTTPSConnection": (CONNECT, "TLS chosen by the runtime"),
    "http.client.HTTPConnection": (CONNECT, NO_TLS),
    "socket.create_connection": (CONNECT, NO_TLS),
}
FUNCTIONS.update({f"hashlib.{name}": (HASH, label) for name, (label, _bits) in HASHES.items()})

# A name in one of these that has no entry above is still a use.
WHOLE_MODULES = {
    "hashlib": (None, None),
    "hmac": (None, None),
    "secrets": (RANDOM, SYSTEM_RANDOM),
    "random": (RANDOM, PLAIN_RANDOM),
    "ssl": (("set transport", "other", ["other"]), "TLS as this call sets it"),
    "requests": (CONNECT, LIBRARY_TLS),
    "httpx": (CONNECT, LIBRARY_TLS),
    "aiohttp": (CONNECT, LIBRARY_TLS),
    "urllib3": (CONNECT, LIBRARY_TLS),
}
CRYPTO_PACKAGES = {
    "argon2", "bcrypt", "blake3", "Crypto", "Cryptodome", "cryptography", "ecdsa", "ed25519", "jose",
    "jwt", "nacl", "oqs", "OpenSSL", "passlib", "pqcrypto", "rsa", "sigstore",
}
NOT_A_USE = {"hashlib.algorithms_available", "hashlib.algorithms_guaranteed"}


def described(dotted: str):
    """(name of the function, what it is, algorithm), or None when it is no use."""
    parts = dotted.split(".")
    for size in range(len(parts), 1, -1):
        name = ".".join(parts[:size])
        if name in NOT_A_USE:
            return None
        if name in FUNCTIONS:
            return (name, *FUNCTIONS[name])
    if len(parts) > 1 and parts[0] in WHOLE_MODULES:
        return (dotted, *WHOLE_MODULES[parts[0]])
    if len(parts) > 1 and parts[0] in CRYPTO_PACKAGES:
        return (dotted, None, None)
    return None


class FileScan:
    def __init__(self, file: str, text: str):
        self.file = file
        self.tree = ast.parse(text, file)
        self.lines = text.split("\n")
        self.names: dict[str, str] = {}
        self.kept: dict[str, str] = {}
        self.renames: set[int] = set()
        self.imports: list[tuple[str, str, str]] = []
        self.constants: dict[str, ast.expr] = {}
        self.parents: dict[int, ast.AST] = {}
        for parent in ast.walk(self.tree):
            for child in ast.iter_child_nodes(parent):
                self.parents[id(child)] = parent
        self.read_imports()

    def read_imports(self) -> None:
        for node in ast.walk(self.tree):
            if isinstance(node, ast.Import):
                for item in node.names:
                    if item.asname:
                        self.names[item.asname] = item.name
                    else:
                        top = item.name.split(".")[0]
                        self.names[top] = top
            elif isinstance(node, ast.ImportFrom):
                module = "." * node.level + (node.module or "")
                for item in node.names:
                    local = item.asname or item.name
                    if item.name == "*":
                        prefix = f"{module}."
                        for name in FUNCTIONS:
                            if name.startswith(prefix):
                                self.names.setdefault(name[len(prefix):], name)
                        continue
                    if node.level == 0:
                        self.names[local] = f"{module}.{item.name}"
                    self.imports.append((local, module, item.name))
        for node in self.tree.body:
            if isinstance(node, ast.Assign) and len(node.targets) == 1:
                target = node.targets[0]
                if isinstance(target, ast.Name):
                    self.constants[target.id] = node.value

    def dotted(self, node: ast.AST) -> str | None:
        if isinstance(node, ast.Name):
            return self.names.get(node.id)
        if isinstance(node, ast.Attribute):
            owner = self.dotted(node.value)
            if owner is not None:
                return f"{owner}.{node.attr}"
            return self.kept.get(node.attr)
        if isinstance(node, ast.Call) and node.args:
            callee, first = node.func, node.args[0]
            loads = (isinstance(callee, ast.Name) and callee.id in ("__import__", "import_module")) or (
                isinstance(callee, ast.Attribute) and callee.attr == "import_module"
            )
            if loads and isinstance(first, ast.Constant) and isinstance(first.value, str):
                # `__import__("a.b")` gives the package `a`; `import_module("a.b")` gives `a.b`.
                whole = not (isinstance(callee, ast.Name) and callee.id == "__import__")
                return first.value if whole else first.value.split(".")[0]
        return None

    def bind_round(self, scans: dict[str, FileScan]) -> bool:
        """Follow names given to a function, here and in the files this one imports from."""
        changed = False
        for local, module, name in self.imports:
            target = scans.get(self.module_file(module, scans) or "")
            given = target.names.get(name) if target else None
            if given and described(given) and self.names.get(local) != given:
                self.names[local] = given
                changed = True
        for node in ast.walk(self.tree):
            if isinstance(node, ast.Assign):
                targets, value = node.targets, node.value
            elif isinstance(node, ast.AnnAssign) and node.value is not None:
                targets, value = [node.target], node.value
            else:
                continue
            given = self.dotted(value)
            if given is None:
                continue
            for target in targets:
                if isinstance(target, ast.Name):
                    table, key = self.names, target.id
                elif isinstance(target, ast.Attribute):
                    table, key = self.kept, target.attr
                else:
                    continue
                self.renames.add(id(value))
                if key not in table:
                    table[key] = given
                    changed = True
        return changed

    def module_file(self, module: str, scans: dict[str, FileScan]) -> str | None:
        level = len(module) - len(module.lstrip("."))
        rest = module.lstrip(".").replace(".", "/")
        if level:
            base = posixpath.dirname(self.file)
            for _ in range(level - 1):
                base = posixpath.dirname(base)
            stems = [posixpath.join(base, rest) if rest else base]
        else:
            stems = [f[: -len(tail)] for f in scans for tail in (f"/{rest}.py", f"/{rest}/__init__.py") if f.endswith(tail)]
            stems = [f"{stem}/{rest}" for stem in stems]
        for stem in stems:
            for candidate in (f"{stem}.py", f"{stem}/__init__.py"):
                if candidate in scans:
                    return candidate
        return None

    def symbol(self, node: ast.AST) -> str:
        names = []
        current = self.parents.get(id(node))
        while current is not None:
            if isinstance(current, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                names.append(current.name)
            current = self.parents.get(id(current))
        if names:
            return ".".join(reversed(names))
        statement = node
        while not isinstance(self.parents.get(id(statement)), ast.Module):
            statement = self.parents[id(statement)]
        if isinstance(statement, ast.Assign) and isinstance(statement.targets[0], ast.Name):
            return statement.targets[0].id
        return "(module)"

    def position(self, node: ast.AST) -> tuple[int, int]:
        """1-based line and column. Before Python 3.12 a node inside an f-string has
        no reliable position of its own, so the string's is given in every version."""
        current, outer = node, node
        while current is not None:
            if isinstance(current, ast.JoinedStr):
                outer = current
            current = self.parents.get(id(current))
        line = self.lines[outer.lineno - 1]
        return outer.lineno, len(line.encode("utf-8")[: outer.col_offset].decode("utf-8", "ignore")) + 1

    def in_annotation(self, node: ast.AST) -> bool:
        child, parent = node, self.parents.get(id(node))
        while parent is not None:
            if getattr(parent, "annotation", None) is child or getattr(parent, "returns", None) is child:
                return True
            child, parent = parent, self.parents.get(id(parent))
        return False

    def value(self, node: ast.AST | None, depth: int = 0):
        """What the code states: a literal, a constant of this file, or the expression."""
        if node is None:
            return None
        if isinstance(node, ast.Constant):
            return node.value
        if isinstance(node, ast.Name) and depth < 4 and node.id in self.constants:
            return self.value(self.constants[node.id], depth + 1)
        given = self.dotted(node)
        if given and given.startswith("hashlib."):
            return given.split(".")[1]
        return f"`{ast.unparse(node)}`"

    def argument(self, call: ast.Call, index: int, name: str):
        for keyword in call.keywords:
            if keyword.arg == name:
                return self.value(keyword.value)
        return self.value(call.args[index]) if len(call.args) > index else None

    def details(self, name: str, algorithm: str | None, call: ast.Call | None):
        """The algorithm and the parameters a call states."""
        parameters: dict[str, object] = {}

        def digest(stated):
            known = HASHES.get(str(stated).lower().replace("-", "_").replace("sha_", "sha"))
            if known is None:
                return str(stated)
            if known[1]:
                parameters["digestBits"] = known[1]
            return known[0]

        short = name.split(".")[-1]
        if name.startswith("hashlib.") and short in HASHES:
            algorithm = digest(short)
        elif call is None:
            pass
        elif name == "hashlib.new":
            algorithm = digest(self.argument(call, 0, "name"))
        elif name == "hashlib.file_digest":
            algorithm = digest(self.argument(call, 1, "digest"))
        elif name in ("hmac.new", "hmac.HMAC"):
            algorithm = f"HMAC-{digest(self.argument(call, 2, 'digestmod'))}"
        elif name == "hmac.digest":
            algorithm = f"HMAC-{digest(self.argument(call, 2, 'digest'))}"
        elif name == "hashlib.pbkdf2_hmac":
            algorithm = f"PBKDF2-HMAC-{digest(self.argument(call, 0, 'hash_name'))}"
            parameters = {"iterations": self.argument(call, 3, "iterations")}
        elif name == "hashlib.scrypt":
            parameters = {k: self.argument(call, 99, k) for k in ("n", "r", "p", "dklen")}
        elif name in ("os.urandom", "secrets.token_bytes", "secrets.token_hex", "secrets.token_urlsafe"):
            parameters = {"bytes": self.argument(call, 0, "nbytes")}
        elif name.startswith("urllib.request.") or name.startswith("http.client."):
            context = self.argument(call, 99, "context")
            parameters = {"protocolAndSuites": "not set in the code" if context is None else context}
        return algorithm, {k: v for k, v in parameters.items() if v is not None}

    def uses(self) -> list[dict]:
        found = []

        def add(node: ast.AST, dotted: str, call: ast.Call | None) -> bool:
            known = described(dotted)
            if known is None:
                return False
            name, kind, algorithm = known
            algorithm, parameters = self.details(name, algorithm, call)
            operation, primitive, functions = kind or ("not classified", "unknown", ["unknown"])
            line, column = self.position(node)
            text = ast.unparse(call.func if call else node)
            found.append(
                {
                    "file": self.file,
                    "line": line,
                    "column": column,
                    "symbol": self.symbol(node),
                    "source": name.split(".")[0] if operation == "not classified" else "Python standard library",
                    "library": ".".join(name.split(".")[:-1]),
                    "api": name,
                    "call": text if call else f"{text} (named, not called here)",
                    "operation": operation,
                    "primitive": primitive,
                    "functions": functions,
                    "algorithm": algorithm or "not classified",
                    "parameters": parameters,
                }
            )
            return True

        def visit(node: ast.AST) -> None:
            if isinstance(node, ast.Call):
                dotted = self.dotted(node.func)
                if dotted is not None and add(node, dotted, node):
                    for argument in [*node.args, *(k.value for k in node.keywords)]:
                        # `hmac.new(key, text, hashlib.sha256)` is one use, not two.
                        named = self.dotted(argument)
                        if named is None or not named.startswith("hashlib."):
                            visit(argument)
                    return
            elif isinstance(node, (ast.Name, ast.Attribute)) and isinstance(node.ctx, ast.Load):
                dotted = self.dotted(node)
                if (
                    dotted is not None
                    and id(node) not in self.renames
                    and not self.in_annotation(node)
                    and add(node, dotted, None)
                ):
                    return
            for child in ast.iter_child_nodes(node):
                visit(child)

        visit(self.tree)
        return found


def main() -> int:
    if sys.version_info < (3, 9):
        sys.stderr.write("Python 3.9 or later is needed.\n")
        return 3
    asked = json.load(sys.stdin)
    scans: dict[str, FileScan] = {}
    for file in asked["files"]:
        with open(posixpath.join(asked["root"], file), encoding="utf-8") as handle:
            scans[file] = FileScan(file, handle.read())
    for _ in range(8):
        if not any([scan.bind_round(scans) for scan in scans.values()]):
            break
    json.dump([use for scan in scans.values() for use in scan.uses()], sys.stdout)
    return 0


if __name__ == "__main__":
    sys.exit(main())
