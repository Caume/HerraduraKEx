#!/usr/bin/env python3
"""TODO #473: the pip package vendors every module the Python CLI loads.

`pip install herradurakex` ships the CLI through src/python/herradurakex/_vendor/,
which holds SYMLINKS to the CLI's modules and the suite in src/python/ (setuptools
copies their contents into the wheel).  TODO #467 added herradura_shell.py, which the
CLI (then HerraduraCli/herradura.py, now src/python/herradura_cli.py) imports inside two functions, and no symlink was
added: the installed CLI died with
ModuleNotFoundError on every secret prompt, on `shell` and on a bare launch, while
every test of the checkout passed.  So:

  (a) the vendored set equals the set of src/python/ modules reachable from
      herradura_cli.py through its imports -- including imports INSIDE a function, which
      is where the missed one was -- so a new module cannot be forgotten, and a
      stale symlink to a removed module fails too;
  (b) each vendored entry is a symlink that resolves to src/python/<same name>
      (a copy would drift; a link to the wrong file would load the wrong code);
  (c) the suite the CLI loads (primitives.py's sibling `herradura_suite.py`)
      is vendored beside it and resolves to the repo's suite;
  (d) every vendored file matches a pyproject.toml package-data glob, or the wheel
      leaves it out even though the symlink exists.

CONTROLS, run first and each required to fire: the real tree is accepted; copies
with herradura_shell.py's link removed (the TODO #473 tree), with a stale extra
link, with a new module imported inside a function but not vendored, with a link
pointing at the wrong file, with the suite link missing, and with a package-data
glob that no longer covers the vendored files, are each refused.

KNOWN LIMIT.  Imports are found by a line scanner (`import X` / `from X import`,
at any indent), so a module loaded by importlib under a computed name is not seen;
the CLI loads only the suite that way, which (c) covers.  The end-to-end proof is
tools/test_python_package.sh, which builds and installs the real wheel.
"""

import fnmatch
import os
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CLI_DIR = "src/python"
VENDOR = "src/python/herradurakex/_vendor"
SUITE = "herradura_suite"   # the module primitives.py loads by path, not by import
IMPORT = re.compile(r"^\s*(?:import\s+([A-Za-z_]\w*)|from\s+([A-Za-z_]\w*)\s+import\b)", re.M)
GLOBS = re.compile(r"^\s*herradurakex\s*=\s*\[([^\]]*)\]", re.M)


def model(root):
    """The facts the check reads, as plain data, so the controls can alter a copy."""
    cli = {p.stem: p.read_text(encoding="utf-8") for p in sorted((root / CLI_DIR).glob("*.py"))
           if p.stem != SUITE}
    vend = {}
    vdir = root / VENDOR
    for p in sorted(vdir.iterdir()) if vdir.is_dir() else []:
        if p.suffix == ".py" and p.stem != SUITE:
            vend[p.stem] = (p.is_symlink(), os.path.realpath(p) if p.exists() else None)
    suite = root / VENDOR / (SUITE + ".py")
    pyproj = (root / "pyproject.toml").read_text(encoding="utf-8")
    m = GLOBS.search(pyproj.split("[tool.setuptools.package-data]", 1)[-1])
    globs = re.findall(r'"([^"]+)"', m.group(1)) if m else []
    return {
        "cli": cli,
        "vendored": vend,
        "suite": (suite.is_symlink(), os.path.realpath(suite) if suite.exists() else None),
        "globs": globs,
        "root": str(root),
    }


def glob_match(path, pattern):
    """setuptools' package-data rule: `*` never crosses a `/` (fnmatch's does)."""
    a, b = path.split("/"), pattern.split("/")
    return len(a) == len(b) and all(fnmatch.fnmatchcase(x, y) for x, y in zip(a, b))


def reachable(cli):
    """src/python/ modules reachable from herradura_cli.py, at any indent."""
    seen, todo = set(), ["herradura_cli"]
    while todo:
        name = todo.pop()
        if name in seen or name not in cli:
            continue
        seen.add(name)
        for a, b in IMPORT.findall(cli[name]):
            todo.append(a or b)
    return seen


def check(m):
    errors = []
    root = m["root"]
    need = reachable(m["cli"])
    have = set(m["vendored"])
    for name in sorted(need - have):
        errors.append(f"(a) {CLI_DIR}/{name}.py is imported by the CLI but not vendored: "
                      f"add the symlink {VENDOR}/{name}.py -> ../../{name}.py")
    for name in sorted(have - need):
        errors.append(f"(a) {VENDOR}/{name}.py is vendored but the CLI never "
                      f"imports it (stale link?)")
    for name in sorted(have & need):
        link, target = m["vendored"][name]
        want = os.path.realpath(os.path.join(root, CLI_DIR, name + ".py"))
        if not link:
            errors.append(f"(b) {VENDOR}/{name}.py is a copy, not a symlink")
        elif target != want:
            errors.append(f"(b) {VENDOR}/{name}.py resolves to {target}, not {want}")
    link, target = m["suite"]
    want = os.path.realpath(os.path.join(root, CLI_DIR, SUITE + ".py"))
    if not link or target != want:
        errors.append(f"(c) {VENDOR}/{SUITE}.py must be a symlink to the repo's suite")
    files = [f"_vendor/{n}.py" for n in sorted(have)] + [f"_vendor/{SUITE}.py"]
    for f in files:
        if not any(glob_match(f, g) for g in m["globs"]):
            errors.append(f"(d) no pyproject.toml package-data glob covers {f}: the wheel "
                          f"would leave it out")
    return errors


def controls(real):
    def alt(**kw):
        c = {k: (dict(v) if isinstance(v, dict) else v) for k, v in real.items()}
        for k, f in kw.items():
            c[k] = f(c[k])
        return c

    def without(name):
        return lambda d: {k: v for k, v in d.items() if k != name}

    cases = [
        ("the TODO #473 tree (herradura_shell.py not vendored)", "(a)",
         alt(vendored=without("herradura_shell"))),
        ("a stale extra link", "(a)",
         alt(vendored=lambda d: {**d, "gone_module": (True, "/nowhere/gone_module.py")})),
        ("a module imported inside a function but not vendored", "(a)",
         alt(cli=lambda d: {**d, "newmod": "x = 1\n",
                            "herradura_cli": d["herradura_cli"] + "\ndef f():\n    import newmod\n"})),
        ("a link to the wrong file", "(b)",
         alt(vendored=lambda d: {**d, "codec": (True, d["primitives"][1])})),
        ("no suite link", "(c)", alt(suite=lambda s: (False, None))),
        ("a package-data glob that misses the vendored files", "(d)",
         alt(globs=lambda g: [x.replace("_vendor/", "_vendor/sub/") for x in g])),
    ]
    bad = []
    for what, tag, m in cases:
        errs = check(m)
        if not any(e.startswith(tag) for e in errs):
            bad.append(f"control did not fire: {what} (expected a {tag} failure)")
    if glob_match("_vendor/sub/x.py", "_vendor/*.py"):
        bad.append("control: a `*` in a package-data glob must not match across a `/`")
    if "herradura_shell" not in reachable(real["cli"]):
        bad.append("control: herradura_shell is imported only inside functions, and the "
                   "scanner must still see it")
    return bad


def main():
    real = model(ROOT)
    if not real["vendored"] or "herradura_cli" not in real["cli"]:
        print("FAIL: found no vendored CLI modules or no src/python/herradura_cli.py -- "
              "the checker is stale, not the package")
        return 1
    errors = check(real)
    bad = controls(real)
    for e in bad:
        print("FAIL: " + e)
    for e in errors:
        print("FAIL: " + e)
    if errors or bad:
        print(f"*** FAILED: {len(errors)} package problem(s), {len(bad)} control(s) ***")
        return 1
    print(f"OK: {len(real['vendored'])} vendored CLI modules = the {len(reachable(real['cli']))} "
          f"herradura_cli.py reaches, each a symlink to its source, plus the suite; all covered "
          f"by package-data; 8 controls fired")
    return 0


if __name__ == "__main__":
    sys.exit(main())
