"""Picks what phone/ and system/ use of Bitwarden's iPhone app, declaration by declaration, and all that these use in turn.

    python3 pick.py <app> <its SDK> <out> <folder of ours>...

Swift asks for no import within a module: word = use. Name that ours declare = theirs. `// app's: a, b` in a class of ours
= these functions of app's class of that name, whose rest feeds screens."""

import re
import shutil
import sys
from pathlib import Path

app, sdk, out, *folders = map(Path, sys.argv[1:])
MODULES = {"Networking": "Networking/Sources/Networking", "BitwardenKit": "BitwardenKit", "BitwardenShared": "BitwardenShared"}
TESTS = re.compile(r"Tests?\.swift$|Tests/|Mock|Fixture|TestHelpers|/Stubs/|PreviewContent")

BEFORE = "public|internal|private|fileprivate|open|final|indirect|nonisolated|static|class|mutating|override|convenience|required"
BEFORE = rf"(?:@\w+(?:\([^)]*\))?\s+|(?:{BEFORE})\s+)*"
TYPE = "struct|enum|class|protocol|typealias|actor"
DECLARATION = re.compile(rf"^{BEFORE}(?:({TYPE}|func|let|var) (\w+)|extension (?:\w+\.)*(\w+)([^{{]*))", re.M)
MEMBER = re.compile(rf"^    {BEFORE}(?:(?:func|var|let|case|typealias) (\w+)|subscript\((\w+)|init\b)", re.M)
IMPORT = re.compile(r"^(?:@\w+ )?import (?:class |struct )?(\w+).*\n", re.M)


def union(sets):
    return set().union(*sets)


def words(text):
    return set(re.findall(r"\w+", text))


def plain(text):
    """Comments and strings blank, but not code in strings."""

    def blank(one):
        return re.sub("[{}]", " ", one[0]) if r"\(" in one[0] else " " * len(one[0])

    return re.sub(r'/\*.*?\*/|//[^\n]*|"(?:\\.|[^"\\\n])*"', blank, text, flags=re.S)


def block(text, code, at):
    """From here to end of its braces."""
    depth = 0
    for brace in re.compile(r"[{}]").finditer(code, at):
        depth += 1 if brace[0] == "{" else -1
        if depth == 0:
            return text[at : brace.end()]


class Part:
    """One declaration of theirs, or one file of ours."""

    def __init__(self, path, module, text, at=0):
        self.path, self.module, self.text, self.at = path, module, text, at
        code = plain(text)
        self.words = words(code)
        # `.member`, `Type(` or `Type.init`, `[label: ` of a subscript
        self.uses = union(map(set, re.findall(r"\.(\w+)|\b([A-Z]\w+\()|\[(\w+): ", re.sub(r"\.init\b", "(", code))))
        self.names, self.protocols, self.adds_to, self.gets = set(), set(), None, set()
        for kind, name, adds_to, gets in DECLARATION.findall(code):
            if adds_to:
                self.adds_to, self.gets = adds_to, words(gets.partition(" where ")[0])
            else:
                self.names.add(name)
                self.protocols |= {name} if kind == "protocol" else set()
        self.members = {name or label or f"{self.adds_to}(" for name, label in MEMBER.findall(code)}


def parts(path, module):
    text = path.read_text()
    code, last = plain(text), 0
    for one in DECLARATION.finditer(code):
        if one.start() >= last:
            line = text[one.start() : code.index("\n", one.start())]
            part = Part(path, module, line if one[1] in ("typealias", "let", "var") else block(text, code, one.start()), one.start())
            last = one.start() + len(part.text)
            # Not a screen, unless it only adds to types of SDK. Needs of iOS no more than system/ has.
            part.usable = set(IMPORT.findall(code)) <= modules and ("/UI/" not in str(path) or part.adds_to in sealed)
            yield part


def our(path):
    def take(line):
        [*_, name] = re.findall(rf"(?:{TYPE}) (\w+)", text[: line.start()])
        function = re.compile(rf"^    {BEFORE}func (?:{line[1].replace(', ', '|')})\(", re.M)
        whole = [(p.text, plain(p.text)) for p in theirs if name in p.names or p.adds_to == name]
        return "\n\n".join(block(text, code, one.start()) for text, code in whole for one in function.finditer(code))

    text = path.read_text()
    return Part(path, path.parent.name, re.sub(r"^    // app's: (.*)$", take, text, flags=re.M))


modules = {path.parent.name for folder in folders for path in folder.rglob("*.swift")} | set(MODULES) | {"Foundation", "BitwardenSdk"}
sealed = union(re.findall(rf"^(?:public|open) (?:indirect )?(?:{TYPE}) (\w+)", path.read_text(), re.M) for path in sdk.glob("*.swift"))
theirs = [part for name, at in MODULES.items() for path in (app / at).rglob("*.swift") if not TESTS.search(str(path)) for part in parts(path, name)]
ours = {our(path) for folder in folders for path in folder.rglob("*.swift")}
mine = union(p.names for p in ours)

where = {}
for p in theirs:
    for name in p.names - mine if p.usable else ():
        where.setdefault(name, set()).add(p)
declared = union(p.names for p in theirs)
screens = declared - set(where) - mine - sealed
# of a type that ours replace, nothing else is taken either
extensions = {p for p in theirs if p.usable and p.adds_to and p.adds_to not in declared & mine and not p.words & screens}

taken, todo = set(), set(ours)
while todo:
    while todo:
        p = todo.pop()
        taken.add(p)
        # type and what its own file adds to it are one
        todo |= union(where.get(name, set()) for name in p.words) | {x for x in extensions if x.path == p.path and x.adds_to in p.names}
        todo -= taken
    here, uses, protocols = union(p.words for p in taken), union(p.uses for p in taken), union(p.protocols for p in taken - ours)
    # app's own types have many members of same name: extension counts only for one that nobody else has
    new = uses - union(p.members for p in taken)
    for x in extensions - taken:
        name = x.adds_to
        # no dot needed for members of same type
        inside = union(p.words for p in taken if p.adds_to == name)
        members = x.members & (inside | (new if name in where and name not in sealed else uses))
        # `[Int]` is Array, unnamed
        if (name in here or name == "Array") and (name in protocols or members or x.gets & here & set(where)):
            todo.add(x)

shutil.rmtree(out, ignore_errors=True)
for path in {p.path for p in taken}:
    here = sorted((p for p in taken if p.path == path), key=lambda p: p.at)
    imports = "" if here[0] in ours else "".join(one[0] for one in IMPORT.finditer(path.read_text()))
    file = out / here[0].module / (path.name if here[0] in ours else str(path).replace("/", "_"))
    file.parent.mkdir(parents=True, exist_ok=True)
    file.write_text("\n\n".join([imports, *(p.text for p in here)]) + "\n")
lines = sum(p.text.count("\n") for p in taken - ours)
print(f"{len(taken - ours)} declarations, {lines} lines")
