"""Picks files of Bitwarden's iPhone app: those that phone/ and system/ use, and all that these use in turn.

    python3 pick.py <app> <its SDK> <out> <folder of ours>...

Swift asks for no import within a module: word = use. Name that ours declare = theirs. Of SDK only declarations are taken,
one by one: behind them is a library for iPhones."""

import re
import shutil
import sys
from pathlib import Path

app, sdk, out, *folders = map(Path, sys.argv[1:])
MODULES = {"Networking": "Networking/Sources/Networking", "BitwardenKit": "BitwardenKit", "BitwardenShared": "BitwardenShared"}
TESTS = re.compile(r"Tests?\.swift$|Tests/|Mock|Fixture|TestHelpers|/Stubs/|PreviewContent")

BEFORE = "public|internal|private|fileprivate|open|final|indirect|nonisolated|static|class|mutating|override|convenience|required"
BEFORE = rf"(?:@\w+(?:\([^)]*\))?\s+|(?:{BEFORE})\s+)*"
TYPE = re.compile(rf"^{BEFORE}(?:struct|enum|class|protocol|typealias|actor) (\w+)", re.M)
MEMBER = re.compile(rf"^    {BEFORE}(?:(?:func|var|let|case|typealias) (\w+)|init\b)", re.M)
EXTENSION = re.compile(rf"^{BEFORE}extension (?:\w+\.)*(\w+)([^{{]*)", re.M)


def union(sets):
    return set().union(*sets)


def words(text):
    return set(re.findall(r"\w+", text))


def plain(text):
    """Without comments and strings."""
    return re.sub(r'/\*.*?\*/|//[^\n]*|"[^"\\\n]*"', "", text, flags=re.S)


def block(text, at):
    """From here to end of its braces."""
    depth = 0
    for brace in re.compile(r"[{}]").finditer(text, at):
        depth += 1 if brace[0] == "{" else -1
        if depth == 0:
            return text[at : brace.end()]


class File:
    def __init__(self, path, module):
        self.path, self.module, self.text = path, module, path.read_text()
        code = plain(self.text)
        self.words = words(code)
        # `.member`, and `Type(` for its init
        self.uses = set(re.findall(r"\.(\w+)", code)) | set(re.findall(r"\b[A-Z]\w+\(", code))
        self.types = set(TYPE.findall(code))
        self.protocols = set(re.findall(r"^(?:public )?protocol (\w+)", code, re.M))
        self.members = set(MEMBER.findall(code))
        self.imports = set(re.findall(r"^(?:@\w+ )?import (?:class |struct )?(\w+)", code, re.M))
        self.extensions = []  # type, members, protocols that it gets
        for one in EXTENSION.finditer(code):
            members = {name or f"{one[1]}(" for name in MEMBER.findall(block(code, one.start()))}
            self.extensions.append((one[1], members, words(one[2].partition(" where ")[0])))


pieces = {}
for path in sdk.glob("*.swift"):
    text = path.read_text()
    for one in re.finditer(r"^public (?:indirect )?(?:struct|enum|protocol|typealias) (\w+).*", text, re.M):
        pieces[one[1]] = one[0] if "typealias" in one[0] else block(text, one.start())

ours = {File(path, path.parent.name) for folder in folders for path in folder.rglob("*.swift")}
mine = union(f.types for f in ours)
modules = {f.module for f in ours} | set(MODULES) | {"Foundation", "BitwardenSdk"}
theirs = {File(path, name) for name, at in MODULES.items() for path in (app / at).rglob("*.swift") if not TESTS.search(str(path))}


def usable(f):
    """Not a screen, unless it only adds to types of SDK. Needs of iOS no more than system/ has."""
    screen = "/UI/" in str(f.path) and (f.types or not all(name in pieces for name, *_ in f.extensions))
    return not screen and f.imports <= modules


where = {}
for f in filter(usable, theirs):
    for name in f.types - mine:
        where.setdefault(name, []).append(f)
nowhere = union(f.types for f in theirs) - set(where) - mine
extending = {f for f in theirs if usable(f) and f.extensions and not f.types & mine and not f.words & nowhere}

taken, todo = set(), set(ours)
while todo:
    while todo:
        f = todo.pop()
        taken.add(f)
        todo |= {g for name in f.words & set(where) for g in where[name]} - taken
    here, uses = union(f.words for f in taken), union(f.uses for f in taken)
    protocols = union(f.protocols for f in taken - ours)
    # app's types have many members of same name: extension counts only for one that nobody else has
    new = uses - union(f.members for f in taken)
    for f in extending - taken:
        for name, members, gets in f.extensions:
            if name in here and (name in protocols or members & (new if name in where else uses) or gets & here & set(where)):
                todo.add(f)

sealed, todo = {}, union(f.words for f in taken) - union(f.types for f in taken)
while todo := (todo & set(pieces)) - set(sealed):
    sealed |= {name: pieces[name] for name in todo}
    todo = union(words(plain(pieces[name])) for name in todo)

shutil.rmtree(out, ignore_errors=True)
for f in taken:
    (out / f.module).mkdir(parents=True, exist_ok=True)
    shutil.copy(f.path, out / f.module / str(f.path).replace("/", "_"))
(out / "BitwardenSdk").mkdir(exist_ok=True)
(out / "BitwardenSdk/pieces.swift").write_text("import Foundation\n\n" + "\n\n".join(sealed[name] for name in sorted(sealed)) + "\n")
lines = sum(f.text.count("\n") for f in taken - ours)
print(f"{len(taken - ours)} files, {lines} lines, {len(sealed)} types of SDK")
