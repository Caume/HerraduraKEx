#!/usr/bin/env python3
"""TODO #472: hold the source tree to one naming scheme and one layout.

Before #472 the tree grew one language at a time: the suites were
`Herradura cryptographic suite.{c,go,py}` (spaces every Python consumer had to work
around), the CLIs `HerraduraCli/herradura.py`, `herradura_cli`, `herradura_cli_go` and
`herradurakex.HerraduraCli`, and build outputs landed next to their sources, so
.gitignore listed binaries one by one.  The layout this checks:

    src/<lang>/   one directory per language target: c go python java arm i386 arduino
    tests/        suite (the harnesses), cli, fuzz, kat (the KAT consumers)
    scripts/      the build and run scripts
    bin/          every build output, and nothing else (gitignored except two launchers)

Static rules, over `git ls-files` and the build scripts:

  (a) no tracked path has a space in it, and the repo root holds only the
      directories and files listed below: a new top-level source directory, or a
      retired one coming back (HerraduraCli/, CliTest/, demos/ ...), fails;
  (b) src/ holds exactly the seven language directories, and each holds only its
      language's files (a .py under src/c/ is in the wrong place);
  (c) every named entry point exists under its one name: the suite, the CLI and the
      test harness of each language, and the two bin/ launchers;
  (d) bin/ tracks exactly those two launchers;
  (e) every `-o` / `-d` output a build script names resolves under bin/ (or a
      scratch directory under /tmp), after expanding the script's own variables and
      a function's parameters through its call sites.

`--after-build` adds the run-time half, for CI to call once a job has built:

  (f) the build left no untracked file outside bin/: .gitignore ignores /bin/* and
      a handful of caches only, so anything a build writes elsewhere shows up here.

CONTROLS, run first and each required to fire: the real tree is accepted; a path
with a space, a retired top-level directory, a Python file under src/c/, a missing
CLI source, a third tracked file under bin/, a build script whose CLI output
points back into src/, the same through a function parameter, and an untracked
binary in src/c/ are each refused.
"""

import os
import re
import shlex
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

ROOT_DIRS = {".claude", ".github", "KAT", "Mcp", "SecurityProofsCode", "benchmarks", "bin",
             "bindings", "docs", "scripts", "spec", "src", "tests", "tools"}
ROOT_FILES = {".dockerignore", ".gitignore", "Dockerfile", "LICENSE", "LICENSE.gpl",
              "LICENSE.mit", "llms.txt", "pyproject.toml"}          # plus any *.md
DOCS = {"README.md", "CLAUDE.md"}
LANG_FILES = {
    "c": (".c", ".h"),
    "go": (".go", "go.mod", "go.sum"),
    "python": (".py",),
    "java": (".java",),
    "arm": (".s",),
    "i386": (".asm",),
    "arduino": (".ino", ".h", "library.properties"),
}
# Go's fuzz corpus is data the toolchain writes under the package it fuzzes.
LANG_DATA = {"go": ("src/go/herradura/testdata/",)}
ENTRY_POINTS = [
    "src/c/herradura_suite.c", "src/c/herradura_cli.c", "src/c/herradura.h",
    "src/go/herradura_suite.go", "src/go/cli/herradura_cli.go", "src/go/go.mod",
    "src/python/herradura_suite.py", "src/python/herradura_cli.py",
    "src/java/herradurakex/HerraduraCli.java", "src/arm/core.s", "src/i386/core.asm",
    "src/arduino/libraries/Herradura32/src/Herradura32.h",
    "tests/suite/herradura_tests.c", "tests/suite/herradura_tests.go",
    "tests/suite/herradura_tests.py", "tests/suite/herradura_tests.s",
    "tests/suite/herradura_tests.asm", "tests/suite/herradura_tests.ino",
    "bin/herradura_py", "bin/herradura_java",
]
LAUNCHERS = {"bin/herradura_py", "bin/herradura_java"}
BUILD_SCRIPTS = ["scripts/build_c.sh", "scripts/build_c_sanitize.sh", "scripts/build_go.sh",
                 "scripts/build_java.sh", "scripts/build_arm.sh", "scripts/build_asm_i386.sh",
                 "scripts/build_arduino.sh", "bindings/ffi/build.sh"]


def git(*args):
    return subprocess.run(["git", *args], cwd=ROOT, capture_output=True, text=True,
                          check=True).stdout


def model():
    files = [f for f in git("ls-files", "-z").split("\0") if f]
    scripts = {}
    for s in BUILD_SCRIPTS:
        p = os.path.join(ROOT, s)
        scripts[s] = open(p, encoding="utf-8").read() if os.path.exists(p) else None
    return {"files": files, "scripts": scripts}


def check_tree(m):
    errs = []
    files = m["files"]
    have = set(files)
    for f in files:
        if " " in f:
            errs.append(f"(a) {f!r}: a tracked path with a space in it")
        top, _, rest = f.partition("/")
        if rest:
            if top not in ROOT_DIRS:
                errs.append(f"(a) {f}: top-level directory {top}/ is not part of the layout")
        elif top not in ROOT_FILES and not top.endswith(".md"):
            errs.append(f"(a) {f}: a file in the repo root that is not a document or "
                        f"project file (sources go under src/<lang>/, scripts under scripts/)")
        if f.startswith("src/"):
            parts = f.split("/")
            if len(parts) == 2:
                if parts[1] not in DOCS:
                    errs.append(f"(b) {f}: src/ holds only the language directories")
                continue
            lang, name = parts[1], parts[-1]
            if lang not in LANG_FILES:
                errs.append(f"(b) {f}: src/{lang}/ is not a language directory "
                            f"({', '.join(sorted(LANG_FILES))})")
            elif not (name in DOCS or name.endswith(LANG_FILES[lang]) or name in LANG_FILES[lang]
                      or f.startswith(LANG_DATA.get(lang, ("\0",)))
                      or f.startswith("src/python/herradurakex/")):
                errs.append(f"(b) {f}: not a {lang} file, so not in src/{lang}/")
        if f.startswith("bin/") and f not in LAUNCHERS:
            errs.append(f"(d) {f}: bin/ is build output; only the two launchers are tracked")
    for e in ENTRY_POINTS:
        if e not in have:
            errs.append(f"(c) {e} is missing: each entry point has one name and one place")
    return errs


ASSIGN = re.compile(r'^\s*(?:local\s+)?([A-Za-z_]\w*)=("[^"]*"|\'[^\']*\'|\S*)', re.M)


def expand(expr, env, depth=0):
    if depth > 10:
        return expr
    out = re.sub(r"\$\{([A-Za-z_]\w*)\}|\$([A-Za-z_]\w*)",
                 lambda m: env.get(m.group(1) or m.group(2), m.group(0)), expr)
    return out if out == expr else expand(out, env, depth + 1)


def outputs(text):
    """Every (expanded) `-o`/`-d` target in a build script, with its line."""
    env = {}
    for name, val in ASSIGN.findall(text):
        if val[:1] in "\"'":
            val = val[1:-1]
        env.setdefault(name, val)
    # Function parameters: `local X="$2"` takes the second argument of each call.
    funcs = {}
    for fm in re.finditer(r"^(\w+)\(\)\s*\{(.*?)^\}", text, re.M | re.S):
        params = dict(re.findall(r'local\s+(\w+)="\$(\d)"', fm.group(2)))
        funcs[fm.group(1)] = (params, fm.group(2))
    res = []
    for lineno, line in enumerate(text.splitlines(), 1):
        if line.lstrip().startswith("#"):
            continue
        for m in re.finditer(r'(?:^|\s)-(?:o|d)\s+("[^"]*"|\S+)', line):
            res.append((lineno, m.group(1).strip("\"'"), None))
    for fname, (params, body) in funcs.items():
        for cm in re.finditer(r"^\s*" + fname + r"\s+(.*)$", text, re.M):
            try:
                args = shlex.split(cm.group(1), comments=True)
            except ValueError:
                continue
            local = dict(env)
            for var, idx in params.items():
                if int(idx) <= len(args):
                    local[var] = args[int(idx) - 1]
            for m in re.finditer(r'(?:^|\s)-(?:o|d)\s+("[^"]*"|\S+)', body):
                res.append((0, m.group(1).strip("\"'"), local))
    return [(n, expand(o, e if e is not None else env)) for n, o, e in res]


def check_scripts(m):
    errs = []
    for s, text in m["scripts"].items():
        if text is None:
            errs.append(f"(e) {s} is missing")
            continue
        outs = outputs(text)
        if not outs:
            errs.append(f"(e) {s}: no -o/-d output found -- the checker is stale, not the script")
        for n, o in outs:
            if "$" in o and not re.match(r"^\$\{?(TMP|BUILD_DIR)\b", o):
                # An output still naming an unexpanded variable is a per-file loop
                # variable; its directory part must still be fixed.
                head = o.split("$", 1)[0]
                if head and not (re.sub(r"^(\.\./)+", "", head).startswith("bin/")
                                 or head.startswith("/tmp/")):
                    errs.append(f"(e) {s}:{n}: output {o!r} is not under bin/")
                continue
            norm = re.sub(r"^(\.\./)+", "", o)
            if not (norm.startswith("bin/") or norm == "bin" or o.startswith("/tmp/")
                    or o.startswith("/dev/null") or re.match(r"^\$\{?(TMP|BUILD_DIR)\b", o)):
                errs.append(f"(e) {s}:{n}: output {o!r} is not under bin/ (TODO #472)")
    return errs


def check_after_build():
    errs = []
    for f in git("ls-files", "--others", "--exclude-standard", "-z").split("\0"):
        if f:
            errs.append(f"(f) {f}: an untracked file outside bin/ -- a build wrote it, or "
                        f"it needs adding to git")
    return errs


def controls(real):
    def alt(files=None, scripts=None):
        return {"files": files if files is not None else list(real["files"]),
                "scripts": scripts if scripts is not None else dict(real["scripts"])}

    def script(name, old, new):
        d = dict(real["scripts"])
        assert d[name] and old in d[name], (name, old)
        d[name] = d[name].replace(old, new, 1)
        return d

    cases = [
        ("a path with a space", "(a)", alt(files=real["files"] + ["src/c/Herradura suite.c"])),
        ("a retired top-level directory", "(a)", alt(files=real["files"] + ["HerraduraCli/x.c"])),
        ("a Python file under src/c/", "(b)", alt(files=real["files"] + ["src/c/codec.py"])),
        ("a missing CLI source", "(c)",
         alt(files=[f for f in real["files"] if f != "src/python/herradura_cli.py"])),
        ("a third tracked file under bin/", "(d)", alt(files=real["files"] + ["bin/herradura_c"])),
        ("a CLI output pointing back into src/", "(e)",
         alt(scripts=script("scripts/build_c.sh", 'CLI_BIN="bin/herradura_c"', 'CLI_BIN="src/c/herradura_c"'))),
        ("an output reached through a function parameter", "(e)",
         alt(scripts=script("scripts/build_arduino.sh", 'build_ino "${TESTS_INO}" "${TESTS_ELF}"',
                            'build_ino "${TESTS_INO}" "tests/suite/herradura_tests_avr.elf"'))),
    ]
    bad = []
    for what, tag, m in cases:
        errs = check_tree(m) + check_scripts(m)
        if not any(e.startswith(tag) for e in errs):
            bad.append(f"control did not fire: {what} (expected a {tag} failure)")
    return bad


def control_after_build():
    """(f) must see an untracked binary dropped beside the C sources."""
    probe = os.path.join(ROOT, "src", "c", "check_layout_probe_c")
    try:
        open(probe, "w").close()
        fired = any("check_layout_probe_c" in e for e in check_after_build())
    finally:
        os.remove(probe)
    return [] if fired else ["control did not fire: an untracked binary in src/c/ (expected (f))"]


def main():
    after = "--after-build" in sys.argv[1:]
    real = model()
    errs = check_tree(real) + check_scripts(real)
    bad = controls(real)
    if after:
        bad += control_after_build()
        errs += check_after_build()
    for e in bad + errs:
        print("FAIL: " + e)
    if bad or errs:
        print(f"*** FAILED: {len(errs)} layout problem(s), {len(bad)} control(s) ***")
        return 1
    n_out = sum(len(outputs(t)) for t in real["scripts"].values() if t)
    print(f"OK: {len(real['files'])} tracked files in the layout, {len(ENTRY_POINTS)} entry "
          f"points present, {n_out} build outputs in {len(BUILD_SCRIPTS)} scripts all under bin/"
          + ("; the build left nothing untracked outside bin/" if after else "")
          + f"; {7 + after} controls fired")
    return 0


if __name__ == "__main__":
    sys.exit(main())
