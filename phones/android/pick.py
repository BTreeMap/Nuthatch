"""Picks files of Bitwarden's Android app: those that src/ and system/ use, and all that these use in turn.

    python3 pick.py <app> <out> <classes.jar of its SDK> <folder of ours>...

Name that ours declare = theirs. Interface brings its implementation along, unless that needs part of Android which
system/ lacks: then nothing here implements it, and it is printed."""

import re
import shutil
import sys
import zipfile
from pathlib import Path

app, out, sdk, *folders = map(Path, sys.argv[1:])

WORD = "public|internal|private|data|sealed|abstract|open|enum|annotation|value|inline|suspend|operator|infix|const|class|interface|object|typealias|val|var|fun"
DECLARED = re.compile(rf"^(?:@\S+\s+)*(?:(?:{WORD})\s+)+(?:<[^>]*>+\s+)?(?:[\w.<>?*, ]+\.)?(\w+)", re.M)
LIBRARY = re.compile(r"(java|javax|kotlin|kotlinx(?!\.parcelize)|okhttp3|okio|retrofit2|dagger|com\.sun|androidx\.(room3|sqlite|annotation))\.")
BUILT = "com.x8bit.bitwarden.BuildConfig"
SDK = {name.rpartition("/")[0].replace("/", ".") for name in zipfile.ZipFile(sdk).namelist()}

text = {p: p.read_text() for folder in folders for p in folder.rglob("*.kt")}
ours = set(text)
for module in app.glob("*/src/main/kotlin"):
    if module.parts[-4] != "authenticator":  # another app
        text |= {p: p.read_text() for p in module.rglob("*.kt")}
package = {p: re.search(r"^package ([\w.]+)", t, re.M)[1] for p, t in text.items()}
where = {}
for p, t in text.items():
    for name in DECLARED.findall(t):
        others = where.setdefault((package[p], name), [])
        if p in ours or not ours & set(others):
            others.append(p)


def uses(p):
    """Files, and names that nobody has."""
    files, nobody = set(), []
    for name in re.findall(r"^import ([\w.]+)", text[p], re.M):
        words = name.split(".")
        for n in range(len(words) - 1, 0, -1):
            if found := where.get((".".join(words[:n]), words[n])):
                files.update(found)
                break
        else:
            if name.rpartition(".")[0] not in SDK and name != BUILT and not LIBRARY.match(name):
                nobody.append(name)
    code = re.sub(r"/\*.*?\*/|//.*", "", text[p], flags=re.S)
    for word in set(re.findall(r"\w+", code)):  # same package = no import
        files.update(where.get((package[p], word), []))
    return files, nobody


def closed(start, known=frozenset()):
    seen, todo, lacks = set(), list(start), {}
    while todo:
        p = todo.pop()
        if p not in seen and p not in known:
            seen.add(p)
            files, nobody = uses(p)
            todo += files
            if nobody:
                lacks[p] = nobody
    return seen, lacks


taken, lacks = closed(ours)
if lacks:
    sys.exit("\n".join(f"{p}: system/ lacks {', '.join(names)}" for p, names in lacks.items()))
makers = {name: p for (_, name), files in where.items() if name.endswith("Impl") for p in files}
made, seen = {}, set()
while todo := taken - ours - seen:
    for p in sorted(todo):
        seen.add(p)
        for face in re.findall(r"^(?:internal )?interface (\w+)", text[p], re.M):
            if maker := makers.get(face + "Impl"):
                more, lacks = closed([maker], taken)
                if lacks:
                    print(f"nothing implements {face}: {sorted({n for names in lacks.values() for n in names})[0]}")
                else:
                    taken |= more
                    made[f"{package[p]}.{face}"] = f"{package[maker]}.{face}Impl"

shutil.rmtree(out, ignore_errors=True)
for p in taken - ours:
    copy = out / p.relative_to(app)
    copy.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy(p, copy)
# as app's own build makes them
strings = dict.fromkeys(re.findall(r'<string name="(\w+)"', (app / "ui/src/main/res/values/strings.xml").read_text()))
(out / "R.kt").write_text(
    "package com.bitwarden.ui\n\nobject R {\n    object string {\n"
    + "".join(f"        const val {name} = {n}\n" for n, name in enumerate(strings))
    + "    }\n    object drawable\n    object plurals\n}\n"
)
version = re.search(r'appVersionName = "(.+)"', (app / "gradle/libs.versions.toml").read_text())[1]
(out / "BuildConfig.kt").write_text(f"""package com.x8bit.bitwarden

object BuildConfig {{
    const val VERSION_NAME = "{version}"
    const val BUILD_TYPE = "release"
    const val FLAVOR = "standard"
    const val DEBUG = false
}}
""")
(out / "made.kt").write_text(
    "package phone\n\nval made: Map<Class<*>, Class<*>> = mapOf(\n"
    + "".join(f"    {face}::class.java to {maker}::class.java,\n" for face, maker in sorted(made.items()))
    + ")\n"
)
print(f"{len(taken - ours)} files, {sum(text[p].count(chr(10)) for p in taken - ours)} lines")
