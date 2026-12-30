#!/usr/bin/env python3
"""TODO #491: no shell script pipes into `grep -q`.

`grep -q` exits at its first match.  If the command on the left is still
writing, it gets SIGPIPE, and under `set -o pipefail` the pipeline reports
failure although the text matched: `echo "$out" | grep -q OK` on two lines of
output failed about 0.4% of the time.  An acceptance check then fails for no
reason, and a check written `! ... | grep -q` PASSES when it should fail.

Write one of these instead; none has a pipe whose writer can be killed:

    grep -q OK <<<"$out"                          captured output
    grep -q OK < <(cmd)                           cmd's exit status not needed
    _po=$(cmd) && grep -q OK <<<"$_po"            cmd must also exit 0

(`grep OK >/dev/null` is no fix: GNU grep exits early there too.)

Every tracked *.sh and workflow is scanned, with or without `pipefail`, since a
sourced library runs under its caller's options.  Comment lines are skipped, and
a pipe at the end of a line is followed to the next.  The controls run first.
KNOWN LIMIT: a line scanner, so a grep reached through a variable or function
is not seen, nor are other early exits (`head`, `grep -m1`).
"""

import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

HIT = re.compile(r"(?<!\|)\|(?!\|)&?\s*(?:\\\n\s*)?(?:command\s+)?[ef]?grep\b"
                 r"(?:\s+-\S+)*?\s+(?:-[a-zA-Z]*q|--quiet\b|--silent\b)")


def hits(text):
    """Line numbers of each pipe into grep -q, comment lines blanked."""
    code = "\n".join("" if l.lstrip().startswith("#") else l for l in text.split("\n"))
    return [code.count("\n", 0, m.start()) + 1 for m in HIT.finditer(code)]


BAD = ['echo "$o" | grep -q OK', "cmd | grep -qF -- x", "cmd | grep -E -q x", "cmd | egrep -iq x",
       "cmd |& grep -q x", "cmd |\n  grep -q x", "cmd \\\n  | grep -q x", "cmd | \\\n  grep -q x",
       "! cmd | grep --quiet x", "a || b | grep -q x"]
GOOD = ['grep -q OK <<<"$o"', "grep -q OK < <(cmd)", "[ -e f ] || grep -q x f", "cmd | grep -c x",
        "# cmd | grep -q x", "cmd | grep x | sort -q"]


def main():
    bad = [f"control not caught: {c!r}" for c in BAD if len(hits(c)) != 1]
    bad += [f"control wrongly caught: {c!r}" for c in GOOD if hits(c)]
    names = subprocess.run(["git", "ls-files", "-z", "*.sh", ".github/*.yml", ".github/*.yaml"],
                           cwd=ROOT, check=True, capture_output=True, text=True).stdout.split("\0")
    files = [ROOT / n for n in names if n and (ROOT / n).is_file()]
    if not files:
        bad.append("no script found to scan")
    for p in files:
        for n in hits(p.read_text(encoding="utf-8", errors="replace")):
            bad.append(f"{p.relative_to(ROOT)}:{n}: pipes into `grep -q` (use <<< or < <(...))")
    for b in bad:
        print("FAIL:", b)
    if bad:
        print(f"*** FAILED: {len(bad)} problem(s) (TODO #491) ***")
        return 1
    print(f"*** OK: no pipe into grep -q in {len(files)} scripts and workflows ***")
    return 0


if __name__ == "__main__":
    sys.exit(main())
