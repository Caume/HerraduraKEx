#!/usr/bin/env python3
"""TODO #353: every CI step that installs packages must carry a time bound.

The push run for v12.0.2 (run 41250281934, attempt 1) lost native-go and
native-interop to the runner: both hung in "Install dependencies" right after
`apt-get update` fetched noble-security's InRelease, printed nothing more, and
sat until GitHub's default 360-minute job limit cancelled them.  No build or
test step ran, and a rerun passed.  A step that waits on a package mirror is the
one step whose duration the repo does not control, so it is the one that gets a
bound: `timeout-minutes: 20` on each.  Over 512 successful install steps in the
40 runs before this check the median was 12 s, the 99th percentile 97 s and the
slowest 821 s (the same mirror incident, recovering); 20 minutes sits above that.

The check, over .github/workflows/ci.yml and codeql.yml:

  (a) every step whose `run:` calls apt-get / apt / npm / pip to install or
      update has a step-level `timeout-minutes`, of at most MAX_MINUTES -- a
      bound of 300 would be a bound in name only;
  (b) every line in the file that calls an installer lies inside a step the
      scanner parsed, so a layout the scanner misreads fails loudly rather than
      passing by finding nothing (the vacuous pass #291 warns of).

CONTROLS, run first and each required to fire: the real files are accepted; a
copy with one bound removed, a copy with one bound raised to 360, and a copy
with a new unbounded apt step are each refused; a copy with an installer line
the scanner cannot place in a step is refused.

TODO #476: a bound alone still lets one stalled connection spend all 20 minutes.
PR #447's fuzz job hung mid-download of golang-1.26-go and failed at the limit
with no code run; the same job passed in 4m57s in the other run.  So the check
also requires every installer call to RETRY and to drop a stalled connection:

  (c) every `apt-get update` / `apt-get install` passes `$APT_RETRY`, and the
      workflow's top-level `env:` defines APT_RETRY with Acquire::Retries,
      Acquire::http::Timeout and Acquire::https::Timeout, each in
      [1, MAX_RETRY_VALUE] -- so one definition serves every job;
  (d) every `pip install` passes --retries and --timeout, and every
      `npm install` / `npm ci` passes --fetch-retries and --fetch-timeout.

Its controls: an apt call without $APT_RETRY, an APT_RETRY lacking Retries,
a pip install without --retries, and an npm install without --fetch-timeout
are each refused.

TODO #492: a mirror that is slow but never silent trips no timeout.  On
2026-12-29 one at 80-100 kB/s cost three jobs their 20 minutes.  So:

  (e) a job on the hosted Ubuntu runner installs through the local action
      .github/actions/apt-install (cache, mirror fallback, JDK from the image),
      which counts as an installer call for (a) and (b); a direct `apt-get` is
      accepted only in a step with `if: matrix.os == 'debian'`, a container
      that has no checkout yet and so no local action;
  (f) no such step names a JDK or JRE package (about 150 MB the image has);
  (g) the action runs tools/ci_apt_install.sh, whose one `apt-get` call passes
      $APT_RETRY under `timeout`, and a workflow using the action defines
      APT_RETRY.  Whether the fallback WORKS is tests/build/test_ci_apt.sh.

Its controls: a direct apt-get on the hosted runner, a JDK package handed to the
action, an action step without a bound, and an installer script without
`timeout` or without $APT_RETRY are each refused.

KNOWN LIMIT.  It sees installer commands in `run:` text and the local action
only.  An install inside another script a step calls, or inside the Dockerfile
that `docker build` runs, is not seen; the docker job's image build is bounded
by the job, not here.  No
third-party dependencies: the workflows are read with a narrow line scanner
rather than PyYAML, which is not in this repo's dependency set.
"""

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
WORKFLOWS = [ROOT / ".github/workflows/ci.yml", ROOT / ".github/workflows/codeql.yml"]
MAX_MINUTES = 30
MAX_RETRY_VALUE = 120          # a retry count / a timeout in seconds, both bounded

APT_CALL = re.compile(r"\bapt-get\s+((?:\S+\s+)*?)(?:update|install)\b")
APT_OPTS = ("Acquire::Retries", "Acquire::http::Timeout", "Acquire::https::Timeout")
PIP_CALL = re.compile(r"\bpip3?\s+install\b|-m\s+pip\s+install\b")
NPM_CALL = re.compile(r"\bnpm\s+(?:install|ci)\b")

INSTALL = re.compile(r"\bapt-get\s+(?:(?:-\S+|\$\{?APT_RETRY\}?)\s+)*(?:update|install)\b|\bapt\s+install\b|"
                     r"\bnpm\s+(?:install|ci)\b|\bpip3?\s+install\b|-m\s+pip\s+install\b")
ACTION = "./.github/actions/apt-install"
ACTION_FILE = ROOT / ".github/actions/apt-install/action.yml"
SCRIPT = ROOT / "tools/ci_apt_install.sh"
USES_ACTION = re.compile(r"\buses:\s*" + re.escape(ACTION) + r"\s*$")
JDK_PKG = re.compile(r"(?<![\w-])(?:default-(?:jdk|jre)|openjdk-\d+)[\w-]*")
CONTAINER_IF = "if: matrix.os == 'debian'"
TIMEOUT = re.compile(r"^timeout-minutes:\s*(\d+)\s*$")


def _installs(code):
    return bool(INSTALL.search(code) or USES_ACTION.search(code))


def _indent(line):
    return len(line) - len(line.lstrip(" "))


def _code(line):
    """The line without a YAML comment (a '#' at the start or after a space)."""
    s = line.strip()
    return "" if s.startswith("#") else re.split(r"\s#", s, maxsplit=1)[0]


def steps(text):
    """[(first line no., name, [(line no., text)])] for each step of every job."""
    lines = text.split("\n")
    out, i = [], 0
    while i < len(lines):
        if not re.match(r"^\s+steps:\s*$", lines[i]):
            i += 1
            continue
        j = i + 1
        while j < len(lines) and not _code(lines[j]):
            j += 1
        if j >= len(lines) or not lines[j].lstrip().startswith("- "):
            i = j
            continue
        ind = _indent(lines[j])
        while j < len(lines):
            line = lines[j]
            if _code(line) and _indent(line) < ind:
                break                                   # the steps list ended
            if _code(line) and _indent(line) == ind and line.lstrip().startswith("- "):
                start, body = j + 1, [(j + 1, line)]
                j += 1
                while j < len(lines) and not (_code(lines[j]) and _indent(lines[j]) <= ind):
                    body.append((j + 1, lines[j]))
                    j += 1
                name = next((re.sub(r"^-?\s*name:\s*", "", l.strip()) for _, l in body
                             if re.match(r"^-?\s*name:", l.strip())), "(unnamed)")
                out.append((start, name, body, ind + 2))
                continue
            j += 1
        i = j
    return out


def check(path, text):
    errs, placed = [], set()
    for start, name, body, key_ind in steps(text):
        inst = [n for n, l in body if _installs(_code(l))]
        placed.update(inst)
        if not inst:
            continue
        bound = [int(m.group(1)) for _, l in body if _indent(l) == key_ind
                 for m in [TIMEOUT.match(l.strip())] if m]
        if not bound:
            errs.append("%s:%d: step '%s' installs packages (line %d) with no "
                        "timeout-minutes" % (path.name, start, name, inst[0]))
        elif bound[0] > MAX_MINUTES:
            errs.append("%s:%d: step '%s' has timeout-minutes: %d, over %d"
                        % (path.name, start, name, bound[0], MAX_MINUTES))
    for n, l in enumerate(text.split("\n"), 1):
        if _installs(_code(l)) and n not in placed:
            errs.append("%s:%d: an installer call outside any step the scanner parsed"
                        % (path.name, n))
    n_inst = sum(1 for _, _, body, _ in steps(text)
                 if any(_installs(_code(l)) for _, l in body))
    return errs, n_inst


def apt_retry_env(text):
    """The top-level env's APT_RETRY value, or None."""
    m = re.search(r"(?ms)^env:\s*\n((?:[ ]+.*\n|\s*\n)*)", text)
    if not m:
        return None
    v = re.search(r"(?m)^[ ]+APT_RETRY:\s*(.+?)\s*$", m.group(1))
    return v.group(1).strip("'\"") if v else None


def check_retries(path, text):
    """(c) and (d): every installer call retries and times out a stalled
    connection."""
    errs = []
    env = apt_retry_env(text)
    uses_apt = any(APT_CALL.search(_code(l)) or USES_ACTION.search(_code(l))
                   for l in text.split("\n"))
    for n, l in enumerate(text.split("\n"), 1):
        c = _code(l)
        for m in APT_CALL.finditer(c):
            if "$APT_RETRY" not in m.group(1).split() and "${APT_RETRY}" not in m.group(1):
                errs.append("%s:%d: apt-get call without $APT_RETRY (TODO #476)"
                            % (path.name, n))
        if PIP_CALL.search(c):
            for flag in ("--retries", "--timeout"):
                if not re.search(r"(?<!\S)%s[ =](\d+)\b" % flag, c):
                    errs.append("%s:%d: pip install without %s N (TODO #476)"
                                % (path.name, n, flag))
        if NPM_CALL.search(c):
            for flag in ("--fetch-retries", "--fetch-timeout"):
                if not re.search(r"(?<!\S)%s[ =](\d+)\b" % flag, c):
                    errs.append("%s:%d: npm install without %s N (TODO #476)"
                                % (path.name, n, flag))
    if uses_apt:
        if env is None:
            errs.append("%s: no top-level env APT_RETRY for its apt-get calls (TODO #476)"
                        % path.name)
        else:
            for opt in APT_OPTS:
                m = re.search(r"-o\s+%s=(\d+)\b" % re.escape(opt), env)
                if not m:
                    errs.append("%s: APT_RETRY does not set %s (TODO #476)" % (path.name, opt))
                elif not 1 <= int(m.group(1)) <= MAX_RETRY_VALUE:
                    errs.append("%s: APT_RETRY's %s=%s is outside [1, %d]"
                                % (path.name, opt, m.group(1), MAX_RETRY_VALUE))
    return errs


def check_sources(path, text):
    """(e) and (f): hosted-runner installs go through the action, without a JDK."""
    errs = []
    for start, name, body, _ in steps(text):
        code = [(n, _code(l)) for n, l in body]
        if any(USES_ACTION.search(c) for _, c in code):
            for n, c in code:
                m = JDK_PKG.search(c)
                if m:
                    errs.append("%s:%d: step '%s' installs %s; pass `jdk:` to use the "
                                "runner image's (TODO #492)" % (path.name, n, name, m.group(0)))
        elif not any(c == CONTAINER_IF for _, c in code):
            errs += ["%s:%d: step '%s' calls apt-get directly; use %s (TODO #492)"
                     % (path.name, n, name, ACTION) for n, c in code if APT_CALL.search(c)]
    return errs


def check_script(action, script):
    """(g): the action runs the script, and its apt-get call is bounded and retried."""
    errs = []
    if not re.search(r"\bbash tools/ci_apt_install\.sh download\b", action):
        errs.append("%s does not run %s" % (ACTION_FILE.name, SCRIPT.name))
    code = [(n, _code(l)) for n, l in enumerate(script.split("\n"), 1)]
    calls = [(n, c) for n, c in code if re.search(r"(?<!\S)apt-get\s", c)]
    if len(calls) != 1:
        errs.append("%s: %d apt-get calls, expected the one in aptget()"
                    % (SCRIPT.name, len(calls)))
    for n, c in calls:
        if not re.search(r"\btimeout\s.*\bapt-get \$APT_RETRY\b", c):
            errs.append("%s:%d: apt-get without `timeout` and $APT_RETRY"
                        % (SCRIPT.name, n))
    if "drop_first_mirror" not in [c for _, c in code]:
        errs.append("%s never drops a slow mirror" % SCRIPT.name)
    return errs


def controls(ci_text, action, script):
    """Each mutation must be refused; returns the names of the ones that were not."""
    ci = WORKFLOWS[0]
    # A real step key, not the header comment that quotes it.
    m = re.search(r"(?m)^ +timeout-minutes: (\d+)$", ci_text)
    first, line_start, line_end = m.start(1), m.start(), m.end() + 1
    new_step = ("      - name: Control step\n        run: |\n"
                "          sudo apt-get install -y gcc\n\n")
    anchor = ci_text.index("      - name: Install")
    stray = ci_text.replace("\njobs:\n", "\n# x\nenv_note: apt-get install gcc\njobs:\n", 1)
    cases = [
        ("one bound removed", ci_text[:line_start] + ci_text[line_end:]),
        ("one bound raised to 360", ci_text[:first] + "360" + ci_text[m.end(1):]),
        ("a new unbounded apt step", ci_text[:anchor] + new_step + ci_text[anchor:]),
        ("an installer line outside every step", stray),
    ]
    pip_line = re.search(r"(?m)^.*-m pip install.*$", ci_text).group(0)
    npm_line = re.search(r"(?m)^.*npm install.*$", ci_text).group(0)
    retry_cases = [
        ("an apt-get call without $APT_RETRY",
         ci_text.replace("apt-get $APT_RETRY update", "apt-get update", 1)),
        ("an APT_RETRY lacking Acquire::Retries",
         re.sub(r"-o Acquire::Retries=\d+ ?", "", ci_text, count=1)),
        ("a pip install without --retries",
         ci_text.replace(pip_line, re.sub(r"--retries \d+ ?", "", pip_line), 1)),
        ("an npm install without --fetch-timeout",
         ci_text.replace(npm_line, re.sub(r"--fetch-timeout \d+ ?", "", npm_line), 1)),
    ]
    use = "        uses: %s\n" % ACTION
    m = re.search(r"(?m)^        timeout-minutes: \d+\n(?=%s)" % re.escape(use), ci_text)
    cases.append(("an apt-install step with no bound",
                  ci_text[:m.start()] + ci_text[m.end():]))
    call = next(l for l in script.split("\n") if re.search(r"\bapt-get \$APT_RETRY", l))
    source_cases = [
        ("a direct apt-get on the hosted runner", check_sources(
            ci, ci_text[:anchor] + new_step.replace("apt-get", "apt-get $APT_RETRY")
            + ci_text[anchor:])),
        ("a JDK package handed to the action", check_sources(
            ci, ci_text.replace("packages: gcc", "packages: default-jdk-headless gcc", 1))),
        ("an installer script without `timeout`", check_script(
            action, script.replace(call, re.sub(r"timeout .*?(?=apt-get)", "", call)))),
        ("an installer script without $APT_RETRY", check_script(
            action, script.replace(call, call.replace("$APT_RETRY ", "")))),
    ]
    missed = []
    for what, errs in source_cases:             # the real files are held clean by main
        print("  [%s] control: %s is refused" % ("PASS" if errs else "FAIL", what))
        if not errs:
            missed.append(what)
    for what, text in retry_cases:
        # A mutation that changed nothing would be refused only because the
        # base is, which proves nothing: it counts as a control that missed.
        fired = text != ci_text and bool(check_retries(ci, text))
        print("  [%s] control: %s is refused" % ("PASS" if fired else "FAIL", what))
        if not fired:
            missed.append(what)
    for what, text in cases:
        errs, _ = check(ci, text)
        print("  [%s] control: %s is refused" % ("PASS" if errs else "FAIL", what))
        if not errs:
            missed.append(what)
    return missed, len(cases) + len(retry_cases) + len(source_cases)


def main():
    texts = {p: p.read_text(encoding="utf-8") for p in WORKFLOWS}
    errs, total = [], 0
    for p, t in texts.items():
        e, n = check(p, t)
        r = check_retries(p, t)
        d = check_sources(p, t)
        print("  %s: %d install step(s), %d unbounded or over %d min, %d call(s) "
              "without retries, %d direct or with a JDK"
              % (p.name, n, len(e), MAX_MINUTES, len(r), len(d)))
        errs += e + r + d
        total += n
    action, script = (f.read_text(encoding="utf-8") if f.is_file() else ""
                      for f in (ACTION_FILE, SCRIPT))
    errs += check_script(action, script)
    print("  [%s] accept-control: the workflows as committed"
          % ("PASS" if not errs else "FAIL"))
    missed, n_controls = controls(texts[WORKFLOWS[0]], action, script)
    for e in errs:
        print("FAIL: " + e)
    if total == 0:
        errs.append("no install step found at all")
        print("FAIL: no install step found at all -- the scanner is reading nothing")
    if errs or missed:
        print("*** FAILED: CI install steps are not all time-bounded and retried "
              "(TODO #353, #476, #492) ***")
        return 1
    print("*** OK: %d install step(s), each bounded at <= %d min and retried; "
          "%d controls fired ***"
          % (total, MAX_MINUTES, n_controls))
    return 0


if __name__ == "__main__":
    sys.exit(main())
