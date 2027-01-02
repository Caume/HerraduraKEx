#!/usr/bin/env python3
"""Cross-document consistency audit (TODO #265).

WHY THIS EXISTS.  Three mechanical cross-checks already live in this repo, and
each covers one narrow slice:

  * `spec/check_security_md.py`      — spec/ status enum  vs. SECURITY.md prose
  * `spec/check_language_parity.py`  — test/primitive sets vs. C/Go/Python/Java
  * `SecurityProofsCode/check_part_index.py` — the eight-part index, everywhere

None of them looks at the *narrative* documents.  `README.md`,
`docs/INTRODUCTION.md` and `CHANGELOG.md` describe the same protocols, the same
parameters and the same maturity verdicts as `spec/herradura-protocol-spec.json`
and `herradura.h` do — in prose, written by hand, at four different times — and
nothing has ever compared them.  TODO #265 was filed on that gap; the five
defects listed at the bottom of this docstring are what the first run found.

WHAT IT CHECKS.

  A. VERSIONS.  README's title line, `CHANGELOG.md`'s newest entry and
     `pyproject.toml` all name the same release; CHANGELOG's version list is
     strictly descending with no duplicates; every MAJOR bump has a
     `MIGRATING.md` section, as CLAUDE.md's version policy requires.

  B. PARAMETERS.  Numeric constants are read out of `herradura.h` (with their
     arithmetic evaluated, so `KEYBITS / 2` becomes 128) and compared against
     both `spec/`'s `parameters` block and a curated table of the places the
     prose repeats them.

  B''. CURRENCY CLAIMS IN `SecurityProofsCode/` (TODO #286).  The ~80 analysis
     scripts restate the same parameters, in prose and in live constants, and
     were outside every checker.  A blanket census over them would be almost
     all exemptions -- retired parameters are several scripts' SUBJECT -- so
     this checks the narrow falsifiable class instead: a phrase asserting
     CURRENCY ("current", "deployed", "ships") that also names a protocol
     FAMILY, next to a number, which must then equal the header constant.
     Naming the family is what makes it work: the first cut resolved bare
     letters globally and fired 35 times, 33 of them on correct sentences,
     because `n = 256` is KEYBITS in a dozen scripts and `r = 64` is a round
     count in two more.  A retrospective sentence ("#218 measured r = 523") is
     history and is not this check's business.

  C. PROTOCOL COVERAGE.  Every protocol in `spec/` is accounted for in the two
     intro-level documents, and every protocol-shaped name those documents use
     resolves to something that still exists.

  D. CLAIMS.  A curated table of prose assertions that must hold, and of
     superseded assertions that must NOT come back.

  E. COVERAGE COUNTS.  spec/COVERAGE_COUNTS.md against the tools that print
     each number (TODO #287).

  F. CLI-SURFACE CLAIMS (TODO #338).  Present-tense docs, llms.txt included,
     against spec/'s cli_support: an implementation COUNT ("all three CLIs")
     must equal the number of CLIs spec/ knows, an "<tag> ... X-only" claim
     must agree with that tag's cli_support, and every cli_subcommands entry
     must appear in llms.txt.  Historical files are out of scope.

  G. STALE "OPEN" CLAIMS (TODO #441).  A sentence that ties a TODO number to
     "stays open" / "remains open" / "is open" / "Still open (TODO #N)" is
     true when written and goes false, silently, the day #N closes.  Every
     such claim in a Markdown file whose #N lives in TODO_DONE.md fails,
     unless its paragraph carries "Superseded" naming that #N.  CHANGELOG.md
     and TODO*.md are history and are not read.

  H. PROOF-PART RANGES (TODO #489).  "`SecurityProofs-1.md` through `-N.md`",
     in any spelling, must end at the last part SecurityProofs.md indexes.
     Three documents still said -7 when there were ten.  A range without the
     ".md" ("SecurityProofs-1 through -3 in full") names a reading selection
     and is not read.  Two controls, a stale and a current range, run first.

THE CURATED TABLES ARE THE POINT, AND THEY ARE SELF-INVALIDATING.  Prose cannot
be derived from a spec file, so B, C and D each rest on a hand-written table --
the same bargain `check_security_md.py` struck, for the same reason.  What keeps
one honest is that it fails when either side moves: check C fails when spec/
gains or loses a protocol that DOC_COVERAGE does not mention, and every regex in
checks B, B'' and D must match at least once, so a doc edit that removes the
sentence an entry was anchored to is a failure ("anchor lost"), not a silent
pass.  A
curated table nothing validates is the thing TODO #238 was filed about.

WHAT THE FIRST RUN FOUND (all six fixed in v5.8.6, and each is now pinned by an
entry below, so a regression fails this script):

  1. README.md §HPKS-Stern-F called `rounds = 32` the "production default".  It
     is the DEMO default; herradura.h emits a `#pragma message` warning below
     `SDF_PRODUCTION_ROUNDS = 219`, and README's own caveats section, 280 lines
     further down, correctly called the same 32 "a low-soundness demonstration
     configuration".  The file contradicted itself.
  2. docs/INTRODUCTION.md put Stern's per-round soundness error at `(1/3)^32`.
     It is `(2/3)` per round -- as the same document says 40 lines later -- and
     the stated `10^{-15}` matched neither.  Under `(1/3)^R`, 128-bit soundness
     would need 81 rounds rather than the 219 the whole suite is built around.
  3. docs/INTRODUCTION.md said HPKE-Stern-F ships with "no decoder implemented"
     and that production "would need a QC-MDPC or similar decoder".  The BGF
     QC-MDPC decoder has shipped since v1.9.x as `--algo hpke-stern-kem`.
  4. pyproject.toml still declared `version = "2.1.3"` at suite v5.8.5 -- 3
     major versions stale, and the number `pip` reports.
  5. README.md's caveats section said tests [4] and [18] are "FAIL-by-design"
     and "Don't treat either as a build gate".  TODO #233 (v3.0.8) fixed both
     tests and made any `[FAIL]` fail the build, with no allow-list.  The README
     was telling readers to ignore a blocking CI gate.
  6. Found by check B rather than by reading: spec/ reported
     `parameters.stern_f.rounds_demo` as the STRING
     `"32             /* ZKP rounds (demo; prod >= 219);"`.  generate_spec.py's
     comment stripper is single-line, and SDF_ROUNDS's comment runs to four, so
     the comment text leaked into the value.  Fixed in generate_spec.py; this
     script keeps it fixed, because check B compares that field to an int.

Usage:
    python3 spec/check_docs_consistency.py     # exit 1 on any inconsistency
"""
import json
import os
import re
import sys

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _p(*parts):
    return os.path.join(REPO, *parts)


SPEC_PATH = _p("spec", "herradura-protocol-spec.json")
HEADER = _p("src", "c", "herradura.h")
README = _p("README.md")
INTRO = _p("docs", "INTRODUCTION.md")
JAVA_README = _p("src", "java", "README.md")
CHANGELOG = _p("CHANGELOG.md")
# Check D reaches SECURITY.md too since TODO #297: that file carries prose
# claims ABOUT PROTOCOL PROPERTIES, and one of them ("only the former
# survives at shipped parameters", of ring anonymity) was false in two of
# the four ports for the life of those ports.  check_security_md.py
# compares STATUSES, not sentences, so nothing read that claim before.
SECURITY = _p("SECURITY.md")
MIGRATING = _p("MIGRATING.md")
PYPROJECT = _p("pyproject.toml")
PKG_INIT = _p("src/python/herradurakex/__init__.py")

FAILURES = []


def fail(check, msg):
    FAILURES.append((check, msg))


def read(path):
    with open(path, encoding="utf-8") as fh:
        return fh.read()


# ── herradura.h constants ──────────────────────────────────────────────────
#
# The header is the authority for every protocol parameter the prose quotes.
# Values are #defines over other #defines ("(KEYBITS / 2)"), so they are
# resolved transitively and then evaluated -- integer arithmetic only, and only
# over names already resolved, so nothing here can execute header text.

_DEFINE_RE = re.compile(r"^#define\s+([A-Z][A-Z0-9_]*)\s+(\S.*?)\s*(?:/\*|//|$)", re.M)
_SAFE_EXPR = re.compile(r"^[0-9A-Z_+\-*/() ]+$")


def header_constants():
    """Every #define in herradura.h whose value evaluates to an integer."""
    raw = {}
    for name, value in _DEFINE_RE.findall(read(HEADER)):
        raw.setdefault(name, value.strip())

    resolved = {}
    for _ in range(8):                      # fixpoint; the nesting is 2 deep
        progress = False
        for name, value in raw.items():
            if name in resolved or not _SAFE_EXPR.match(value):
                continue
            expr = value
            for other in sorted(resolved, key=len, reverse=True):
                expr = re.sub(r"\b%s\b" % other, str(resolved[other]), expr)
            if re.search(r"[A-Z_]", expr):
                continue                    # still names an unresolved macro
            try:
                resolved[name] = int(eval(expr, {"__builtins__": {}}, {}))
                progress = True
            except (SyntaxError, ValueError, ZeroDivisionError, TypeError):
                pass
        if not progress:
            break
    return resolved


# ══ A. Versions ════════════════════════════════════════════════════════════

_VER = r"(\d+)\.(\d+)\.(\d+)"

# A5's banner forms: "Herradura KEx vX.Y.Z", "Herradura Cryptographic Suite
# vX.Y.Z", "... CLI vX.Y.Z", "... codec (vX.Y.Z)".  Prose citing a release
# ("since v6.7.0", "TODO #281, v6.7.0") does not match.
_BANNER_VER_RE = re.compile(
    r"(?:Herradura KEx|Cryptographic Suite|Suite CLI|codec) \(?v" + _VER)


def _VERSIONED_SOURCES():
    import glob
    pats = ["src/c/*.c", "src/c/*.h", "src/go/*.go", "src/go/herradura/*.go",
            "src/go/cli/*.go", "src/python/*.py", "tests/suite/herradura_tests.*",
            "src/java/herradurakex/*.java"]
    out = []
    for pat in pats:
        for f in sorted(glob.glob(os.path.join(REPO, pat))):
            if os.path.isfile(f) and not f.endswith((".o", ".elf", ".hex")) \
                    and os.access(f, os.R_OK):
                try:
                    read(f)
                except UnicodeDecodeError:
                    continue          # a compiled binary beside its source
                out.append(f)
    return out


def check_versions():
    changelog = read(CHANGELOG)
    versions = re.findall(r"^## \[%s\]" % _VER, changelog, re.M)
    if not versions:
        fail("A", "CHANGELOG.md: no '## [X.Y.Z]' entries found -- format changed?")
        return
    tuples = [tuple(int(x) for x in v) for v in versions]
    latest = tuples[0]
    latest_s = "%d.%d.%d" % latest

    # A1: strictly descending, no duplicates.
    for older, newer in zip(tuples[1:], tuples):
        if newer <= older:
            fail("A", "CHANGELOG.md: entry %d.%d.%d does not precede %d.%d.%d "
                      "(entries must be strictly descending, no duplicates)"
                      % (newer + older))

    # A2: README title line.
    m = re.search(r"^# Herradura Cryptographic Suite \(v%s\)" % _VER, read(README), re.M)
    if not m:
        fail("A", "README.md: title line does not match "
                  "'# Herradura Cryptographic Suite (vX.Y.Z)'")
    elif ".".join(m.groups()) != latest_s:
        fail("A", "README.md title says v%s; newest CHANGELOG.md entry is %s"
                  % (".".join(m.groups()), latest_s))

    # A3: pyproject.toml -- the version `pip` reports.
    m = re.search(r'^version\s*=\s*"%s"' % _VER, read(PYPROJECT), re.M)
    if not m:
        fail("A", "pyproject.toml: no 'version = \"X.Y.Z\"' line found")
    elif ".".join(m.groups()) != latest_s:
        fail("A", "pyproject.toml declares %s; newest CHANGELOG.md entry is %s "
                  "(this is the version `pip install` reports)"
                  % (".".join(m.groups()), latest_s))

    # A3b: herradurakex.__version__ -- what `import herradurakex` reports.  It
    # said 2.1.3 from the package's first release (TODO #191) until TODO #473,
    # because A3 read pyproject.toml alone.
    m = re.search(r'^__version__\s*=\s*"%s"' % _VER, read(PKG_INIT), re.M)
    if not m:
        fail("A", "src/python/herradurakex/__init__.py: no '__version__ = \"X.Y.Z\"' line found")
    elif ".".join(m.groups()) != latest_s:
        fail("A", "src/python/herradurakex/__init__.py declares __version__ %s; newest CHANGELOG.md "
                  "entry is %s" % (".".join(m.groups()), latest_s))

    # A5: no shipped program prints a version but the current one (TODO #363).
    # The CLI --help banners said v1.9.44 / v1.9.79 at 14.0.4, and the suite and
    # harness banners v1.8.0 .. v1.9.35: hand-kept numbers nothing compared.
    # They were dropped; this keeps a stale one from coming back, and lets a
    # current one in.
    for path in _VERSIONED_SOURCES():
        for lineno, line in enumerate(read(path).splitlines(), 1):
            for m in _BANNER_VER_RE.finditer(line):
                v = ".".join(m.groups())
                if v != latest_s:
                    fail("A", "%s:%d names v%s; the release is %s (TODO #363: "
                              "drop the number or keep it current)"
                              % (os.path.relpath(path, REPO), lineno, v, latest_s))

    # A4: CLAUDE.md's policy -- every MAJOR bump gets a MIGRATING.md entry.
    migrating = read(MIGRATING)
    for major, minor, patch in tuples:
        if (minor, patch) != (0, 0) or major < 2:
            continue                        # policy applies from 2.0.0 onward
        tag = "%d.0.0" % major
        if tag not in migrating:
            fail("A", "CHANGELOG.md has a MAJOR release %s but MIGRATING.md "
                      "never mentions it (CLAUDE.md requires a MIGRATING.md "
                      "entry alongside every MAJOR bump)" % tag)


# ══ B. Parameters ══════════════════════════════════════════════════════════
#
# Each entry: (constant name, document, regex with ONE capture group holding the
# number as the prose writes it, why the sentence exists).  Both directions are
# enforced: a regex that matches nothing is an "anchor lost" failure, and every
# captured value must equal the header constant.

DOC_PARAMS = [
    ("KEYBITS", README,
     r"Parameters \(C/Go/Python\): \$N = n = (\d+)\$",
     "Stern-F code length N, README's protocol list"),
    ("SDF_T", README,
     r"Parameters \(C/Go/Python\): \$N = n = \d+\$, \$t = (\d+)\$",
     "Stern-F error weight t, README's protocol list"),
    ("SDF_ROUNDS", README,
     r"rounds \$= (\d+)\$ \(demo default",
     "Stern-F round count, README's protocol list"),
    ("SDF_PRODUCTION_ROUNDS", README,
     r"defaults to (\d+), which reaches 128-bit",
     "Stern-F production round count, README caveats"),
    ("SDF_PRODUCTION_ROUNDS", INTRO,
     r"reaching 128-bit soundness takes (\d+) rounds",
     "Stern-F production round count, INTRODUCTION Stern section"),
    ("SDF_ROUNDS", INTRO,
     r"After (\d+) rounds \(the suite library's demo default\)",
     "Stern-F round count, INTRODUCTION soundness paragraph"),
    ("RNL_N", README,
     r"ring dimension \$n=(\d+)\$ since v2\.7\.19",
     "HKEX-RNL ring dimension, README's protocol list"),
    ("RNL_N", INTRO,
     r"\*\*Parameters:\*\* n=(\d+) \(polynomial degree\)",
     "HKEX-RNL ring dimension, INTRODUCTION"),
    ("RNL_Q", INTRO,
     r"\(polynomial degree\), q=(\d+) \(modulus\)",
     "HKEX-RNL modulus q, INTRODUCTION"),
    ("RNL_P", INTRO,
     r"q=\d+ \(modulus\), p=(\d+) \(rounding modulus\)",
     "HKEX-RNL rounding modulus p, INTRODUCTION"),
    # HPKE-RNL-KEM (TODO #455): its own rounding modulus, on HKEX-RNL's ring.
    ("RNL_KEM_P", README,
     r"rounding to p = (\d+) instead of 4096",
     "HPKE-RNL-KEM rounding modulus p, README's protocol list"),
    ("RNL_KEM_P", INTRO,
     r"can round to p = (\d+) instead of 4096",
     "HPKE-RNL-KEM rounding modulus p, INTRODUCTION 9.5"),
    ("RNL_N", INTRO,
     r"the same n = (\d+), q = \d+ and \{-1, 0, 1\} secrets",
     "HPKE-RNL-KEM ring dimension, INTRODUCTION 9.5"),
    ("RNL_Q", INTRO,
     r"the same n = \d+, q = (\d+) and \{-1, 0, 1\} secrets",
     "HPKE-RNL-KEM modulus q, INTRODUCTION 9.5"),
    ("V1_MODE_STEPS", INTRO,
     r"iterated (\d+) steps \(= 3n/4",
     "HFSCX-256 compression step count, INTRODUCTION (3n/4 since v10.0.0, TODO #347)"),
    # QC-MDPC (TODO #285).  These three rows are why this table now has a
    # census below: TODO #276 moved r/d/t off the toy set and all four prose
    # copies below kept quoting the retired numbers for two releases, because
    # DOC_PARAMS named no QC-MDPC constant and a constant no row names is
    # invisible here.  Anchored on the parameter list itself, so a future move
    # fails on the VALUE rather than on the anchor.
    ("QCMDPC_R", README,
     r"BIKE-128's parameters \(r = (\d+), d = \d+, t = \d+\)",
     "QC-MDPC block size r, README caveats"),
    ("QCMDPC_D", README,
     r"BIKE-128's parameters \(r = \d+, d = (\d+), t = \d+\)",
     "QC-MDPC row weight d, README caveats"),
    ("QCMDPC_T", README,
     r"BIKE-128's parameters \(r = \d+, d = \d+, t = (\d+)\)",
     "QC-MDPC error weight t, README caveats"),
    ("QCMDPC_R", INTRO,
     r"BIKE-128's parameters \(r = (\d+), d = \d+, t = \d+\)",
     "QC-MDPC block size r, INTRODUCTION Stern section"),
    ("QCMDPC_D", INTRO,
     r"BIKE-128's parameters \(r = \d+, d = (\d+), t = \d+\)",
     "QC-MDPC row weight d, INTRODUCTION Stern section"),
    ("QCMDPC_T", INTRO,
     r"BIKE-128's parameters \(r = \d+, d = \d+, t = (\d+)\)",
     "QC-MDPC error weight t, INTRODUCTION Stern section"),
    # src/java/README.md is not one of the two front doors, but it quotes
    # the same three constants for the Java port and drifted with the others.
    ("QCMDPC_R", JAVA_README,
     r"BIKE-128 parameters r=(\d+)/d=\d+/t=\d+",
     "QC-MDPC block size r, Java port README"),
    ("QCMDPC_D", JAVA_README,
     r"BIKE-128 parameters r=\d+/d=(\d+)/t=\d+",
     "QC-MDPC row weight d, Java port README"),
    ("QCMDPC_T", JAVA_README,
     r"BIKE-128 parameters r=\d+/d=\d+/t=(\d+)",
     "QC-MDPC error weight t, Java port README"),
    # Three live quotes the census below exposed as uncovered (TODO #285).
    ("SDF_T", README,
     r"default parameters \(N = n =\s+\d+, t = (\d+),",
     "Stern-F error weight t, README caveats"),
    ("KEYBITS", README,
     r"does not fix the N = (\d+) SD-hardness shortfall",
     "Stern-F code length N, README caveats"),
    # The Stern-F caveat bullet, rewritten by TODO #440.
    ("KEYBITS", README,
     r"N = (\d+) is worth about 2\^24 by BJMM",
     "Stern-F code length N, README caveats (#440)"),
    ("STERN_LONG_N", README,
     r"N = (\d+) \(t = 144\) ships in all four CLIs",
     "Stern-F long-form N, README caveats (#440)"),
    ("WOTS_W", JAVA_README,
     r"at the shipped w=(\d+)/L=\d+ parameters",
     "WOTS+ Winternitz parameter w, Java port README"),
]


# ── B'. The census over the same three documents (TODO #285) ───────────────
#
# DOC_PARAMS above is exhaustive in ONE direction only: every regex must match,
# so deleting the sentence an entry anchors to fails as "anchor lost".  Nothing
# enforced the other direction, and that is the hole TODO #276 fell through --
# it moved QCMDPC_R/D/T, four prose copies kept quoting the retired numbers for
# two releases, and this script passed throughout because a header constant no
# DOC_PARAMS row NAMES is invisible to it.
#
# So: scan the prose for parameter assignments, and require each one to be
# either captured by a DOC_PARAMS entry on that document or named by an
# exemption with a stated reason.  An exemption that matches nothing is itself
# a failure, so a sentence cannot leave its excuse behind for the next thing
# that lands in the same place.
#
# SCOPE, deliberately: single-letter parameter names only, and NOT bare `n`.
# `n` is the suite's universal bit-width symbol -- it appears in `i = n/4`,
# `r = 3n/4` and every algebraic sentence in INTRODUCTION -- so censusing it
# would produce a table that is mostly noise, and the two places it names a
# deployed width (RNL_N, KEYBITS) already carry DOC_PARAMS rows.  A trailing
# letter also disqualifies a match, so `r = 3n/4` is not an assignment.
_CENSUS_RE = re.compile(r"(?<![A-Za-z0-9_$\\])([rdtNqpwL])\s*=\s*(\d[\d,]*)(?![\d,]*[A-Za-z])")

# (document, regex, reason).  Each must match at least once.
DOC_PARAM_EXEMPT = [
    (README,
     r"replacing a toy set \(r = 523, d = 15, t = 18\)",
     "HISTORICAL -- the retired QC-MDPC set, named as what #276 replaced.  "
     "Deliberately not a DOC_PARAMS row: these numbers must NOT track the "
     "header, and if the header ever returned to them the sentence would be "
     "wrong in a way no value check can see"),
    (JAVA_README,
     r"replaced a toy r=523/d=15/t=18 set",
     "HISTORICAL -- the same retired set, Java port README"),
    (README,
     r"\(t = 144\) ships in all four CLIs",
     "DERIVED -- the long form's error weight is t = N/16 of STERN_LONG_N, "
     "computed in code; herradura.h has no constant for it to track.  The "
     "N beside it is a DOC_PARAMS row (#440)"),
]


# ── B''.  The currency check over SecurityProofsCode/ (TODO #286) ─────────
#
# DOC_PARAMS and its census cover the three NARRATIVE documents.  About 80 more
# files in SecurityProofsCode/ restate the same parameters -- in prose AND in
# live constants -- and sit outside every checker.  TODO #286 found four defects
# there at head, two of them security figures rather than documentation: a
# script printing that BIKE-128 is worth 2^136 and that "a desktop reaches it"
# in one breath, and another whose candidate table certified a REJECTED ring
# dimension as ">=128 classical+quantum" from an anchor TODO #216 retracted.
#
# WHY THIS IS NOT THE SAME CENSUS.  These scripts legitimately discuss retired
# parameters -- for several of them that is the subject -- so scanning for
# parameter assignments would be almost all exemptions, the trap that kept bare
# `n` out of B'.  What is falsifiable is narrower: a phrase asserting CURRENCY
# next to a number.  "the deployed r = 523" is checkable and wrong; "the retired
# r = 523" is checkable and right; "#218 measured r = 523" is history and is
# none of this check's business.  So the pattern below requires a currency WORD
# ("current", "currently", "deployed", "the suite's", "ships", "shipped") within
# a short window of a parameter assignment, and then holds the number to the
# header.
#
# Both directions, as everywhere else here: a currency claim whose number does
# not match the header fails, and a CURRENCY_EXEMPT entry matching nothing fails
# too, so a corrected sentence forces its own exemption out.

_CURRENCY_WORDS = r"(?:currently|current|deployed|deploys|the suite's|ships|shipped)"

# THE LETTER ALONE IS NOT ENOUGH, and the first cut of this check learned it the
# hard way: it mapped bare letters to constants globally and fired 35 times, of
# which 33 were correct sentences.  In this layer the letters are overloaded --
# `n = 256` is KEYBITS, the FSCX block width, in a dozen scripts and is right;
# `r = 64` is a ROUND COUNT in two more; `p` is a rounding modulus in one file
# and a polynomial in another.  A letter does not identify the protocol, so the
# window must also name the FAMILY, and the letter is resolved inside that
# family.  That is what the two real defects both did -- "the current HKEX-RNL
# parameters (n=256, ...)" and "the deployed QC-MDPC set (r = 523, ...)" -- and
# what none of the 33 false positives did.
_FAMILIES = {
    'QC-MDPC': {'r': 'QCMDPC_R', 'd': 'QCMDPC_D', 't': 'QCMDPC_T'},
    'HKEX-RNL': {'n': 'RNL_N', 'q': 'RNL_Q', 'p': 'RNL_P'},
}

# THE FAMILY MAY COME FROM THE FILE, NOT THE SENTENCE (TODO #288).  Requiring a
# family token in the window is what took this check from 35 findings (33 of
# them on correct sentences) to one, and it is still the right requirement --
# but it bought a false negative in the files most likely to carry the defect.
# qcmdpc_bgf_variants.py titled a section "Paired DFR at the deployed
# parameters (r = 523, d = 15, t = 18)" over code measuring BIKE-128, and this
# check did not see it, because a file entirely about QC-MDPC never says
# "QC-MDPC" in a sentence -- it has no reason to.
#
# So a file whose NAME establishes a family gets that family as a default, and
# its currency claims are checked without needing the token inline.  The name
# is the evidence on purpose: a docstring can drift, and a filename that says
# `qcmdpc_` is a commitment the rest of the file is organised around.
_FAMILY_BY_FILENAME = [
    ('qcmdpc', 'QC-MDPC'),
    ('hkex_rnl', 'HKEX-RNL'),
    ('rnl_parameter', 'HKEX-RNL'),
]


def _default_family(filename):
    low = filename.lower()
    for token, fam in _FAMILY_BY_FILENAME:
        if token in low:
            return fam
    return None


# family token, then a currency word, then an assignment -- in either order for
# the first two, since "the deployed QC-MDPC set" and "QC-MDPC, as currently
# deployed," both occur.  The window is deliberately short: a currency claim and
# the number it claims sit in one clause.
_CURRENCY_PATTERNS = [
    re.compile(r"(%s)[^\n]{0,40}?%s[^\n]{0,40}?(?<![A-Za-z0-9_])([rdtnqp])\s*=\s*"
               r"(\d[\d,]*)(?![\d,]*[A-Za-z])" % (fam, _CURRENCY_WORDS), re.I)
    for fam in _FAMILIES
] + [
    re.compile(r"%s[^\n]{0,40}?(%s)[^\n]{0,40}?(?<![A-Za-z0-9_])([rdtnqp])\s*=\s*"
               r"(\d[\d,]*)(?![\d,]*[A-Za-z])" % (_CURRENCY_WORDS, fam), re.I)
    for fam in _FAMILIES
]

# The same claim with no family token, for files that carry a default family.
# Only applied when _default_family() names one, so it cannot fire on the
# general corpus that produced the 33 false positives.
#
# TWO ORDERINGS, and the second is TODO #291's addition.  Every pattern above
# reads the currency word BEFORE the assignment, and three real defects wrote
# it after -- "N = 256  # deployed ring degree",
# "§3 Empirical failure rate (n=256, ...) — deployed parameters" -- so they were
# invisible to a check that was otherwise pointed straight at them (both files
# carry an hkex_rnl filename default).  The reverse ordering costs three
# exemptions, all of them correct sentences where the currency word modifies a
# LATER number than the one matched, and each says which.
_CURRENCY_RE_NOFAM = re.compile(
    r"%s[^\n]{0,40}?(?<![A-Za-z0-9_])([rdtnqp])\s*=\s*(\d[\d,]*)"
    r"(?![\d,]*[A-Za-z])" % _CURRENCY_WORDS, re.I)

_CURRENCY_RE_NOFAM_REV = re.compile(
    r"(?<![A-Za-z0-9_])([rdtnqp])\s*=\s*(\d[\d,]*)(?![\d,]*[A-Za-z])"
    r"[^\n]{0,40}?%s" % _CURRENCY_WORDS, re.I)


# (path relative to SecurityProofsCode, regex, reason).  Each must match.
CURRENCY_EXEMPT = [
    ('qcmdpc_parameter_selection.py',
     r"the then-deployed QC-MDPC set \(r = 523, d = 15, t = 18\)",
     "HISTORICAL -- names the set TODO #276 replaced, and marks it with "
     "'then-'.  The whole script is a before/after argument; see its RETIRED "
     "constant"),
    # The four below are what the filename-default widening of TODO #288 turned
    # up, and every one is a CORRECT sentence.  That is the cost of the
    # widening and it is worth paying at this size -- four entries with crisp
    # reasons, against the class that let qcmdpc_bgf_variants.py title a
    # section "the deployed parameters (r = 523, d = 15, t = 18)" over code
    # measuring BIKE-128.  If this list starts growing without each entry
    # having a reason this specific, the widening is the thing to revisit.
    ('qcmdpc_dfr_weak_keys.py',
     r"the deployed rule fails 150 times out of 150 at d = 15",
     "CORRECT AS WRITTEN -- 'deployed' modifies the RULE (BIKE L1, which is "
     "deployed) and 'd = 15' is the retired width it fails at.  The sentence "
     "is precisely about the deployed rule meeting the retired parameters"),
    ('hkex_rnl_lattice_2026.py',
     r"the parameters then\s*\n?deployed: the n=256 number was cited",
     "HISTORICAL -- 'then deployed', past tense, describing the state TODO "
     "#216 changed.  TODO #286 rewrote this paragraph into the past tense for "
     "exactly this reason"),
    ('hkex_rnl_failure_rate.py',
     r'f"n=\{RNL_DEPLOYED_N\}, p=2048 \(more noise\)"',
     "NOT A CLAIM -- p=2048 is a hypothetical noise variant, labelled as one.  "
     "The currency word is the VARIABLE NAME RNL_DEPLOYED_N sitting adjacent "
     "in an f-string; the rendered label reads 'n=1024, p=2048 (more noise)' "
     "and carries no currency word at all"),
    ('hkex_rnl_failure_rate.py',
     r'f"n=\{RNL_DEPLOYED_N\}, p=8192 \(less noise\)"',
     "NOT A CLAIM -- the same f-string adjacency, for the low-noise variant"),
    # The three below are what TODO #291's REVERSE ordering turned up (the
    # currency word after the number rather than before it).  That widening
    # also turned up three genuine defects -- a "deployed ring degree" literal
    # of 256 in hkex_rnl_sparse_hybrid_2026.py and two "deployed" labels on
    # hkex_rnl_failure_rate.py's retired-width section -- so the ratio is three
    # for three, and these are the correct sentences it cost.
    ('hkex_rnl_failure_rate.py',
     r'it called n=256 "current" four minor versions after TODO #223',
     "HISTORICAL -- the comment DESCRIBES the defect TODO #286 fixed, in the "
     "past tense, immediately above the code that now reads RNLN from the "
     "suite instead"),
    ('hkex_rnl_failure_rate.py',
     r"§3 — Empirical failure rate at the retired n=256 \(the deployed ring is §7\)",
     "CORRECT AS WRITTEN -- the sentence says the width is RETIRED and points "
     "at §7 for the deployed one.  The currency word belongs to '§7', not to "
     "the 256.  This heading is itself TODO #291's fix for the version that "
     "did call n=256 deployed"),
    ('qcmdpc_dfr_weak_keys.py',
     r"just under r = 9900, 80% of the deployed \{R_DEP\}",
     "CORRECT AS WRITTEN -- 'the deployed' modifies R_DEP, the constant printed "
     "immediately after it; 9900 is the reachable waterfall §3 measures at 80% "
     "of it"),
    ('hkex_rnl_lattice_2026.py',
     r"n=768 clears both at the deployed p=4096 with nothing else changed",
     "CORRECT AS WRITTEN -- 'deployed' modifies p=4096 (RNL_P, deployed), the "
     "number AFTER it; n=768 is the candidate being discussed and TODO #223 "
     "rejected it on a ring-structure ground"),
]


# ── E.  tool-emitted coverage counts (TODO #287) ──────────────────────────
#
# The checkers print numbers about their own coverage ("202 entries, four cells
# each", "85 rows").  Those numbers used to be quoted by hand in CLAUDE.md, where
# two were stale when TODO #287 ran.  They now live in one table,
# spec/COVERAGE_COUNTS.md, so CLAUDE.md can stay a short working guide.
#
# Held to the TOOL, not re-counted here: each entry names a command and a regex
# over that command's output, and the document row is found by its label.  If
# the tool's wording changes, the entry fails as "cannot read" rather than
# passing vacuously; a row with no entry, or an entry with no row, also fails.

COUNTS_MD = _p("spec", "COVERAGE_COUNTS.md")
_COUNT_ROW_RE = re.compile(r"^\|\s*([^|]+?)\s*\|\s*([\d.]+(?:e-\d+)?)\s*\|", re.M)

# (label, argv, regex over tool output, why)
DOC_COUNTS = [
    ("suite-internal primitive manifest",
     ["python3", _p("spec", "check_language_parity.py")],
     r"(\d+) suite-internal primitive",
     "check_language_parity.py's manifest size"),
    ("PARAMETERS table",
     ["python3", _p("spec", "check_language_parity.py")],
     r"parity — (\d+) rows over",
     "the TODO #278 parameter-value table's size"),
    # TODO #289. The runner DISCOVERS its set, so this number moves whenever a
    # script gains or loses a findings gate -- which is exactly the kind of
    # number a hand count in CLAUDE.md gets wrong quietly. --list does not run
    # anything, so this stays cheap.
    ("findings-gating analysis scripts",
     ["python3", _p("SecurityProofsCode", "run_findings_gates.py"), "--list"],
     r"findings gates: (\d+) discovered",
     "run_findings_gates.py's discovered set"),
    # TODO #300.  The census classifies every gating script that draws FRESH
    # entropy, and that population moves whenever a script starts or stops
    # sampling -- another number a hand count gets wrong quietly.  Same --list
    # invocation, so it costs nothing extra.
    ("fresh-sampling findings gates",
     ["python3", _p("SecurityProofsCode", "run_findings_gates.py"), "--list"],
     r"fresh-sampling gates: (\d+) of \d+ classified",
     "the TODO #300 sampling census"),
    # TODO #304.  The job's nominal false-failure rate is the number #289's
    # whole premise rests on, it is printed by the runner, and CLAUDE.md quoted
    # it by hand -- so nothing compared them, which is the same reporting gap
    # one layer up from the one #304 closes inside the census.  It moves
    # whenever any gate's rate is derived or re-derived.
    ("nominal job false-failure rate",
     ["python3", _p("SecurityProofsCode", "run_findings_gates.py"), "--list"],
     r"false-failure rate of the whole job: ([\d.]+e-\d+) per run",
     "run_findings_gates.py's flake budget"),
    # TODO #319.  The numbered tests' own flake budget, which #316 published and
    # CLAUDE.md quoted by hand -- the same gap #304 closed one layer up for the
    # findings gates, and it matters more now that the number is DERIVED from
    # constants read out of the harnesses: it moves whenever any of them moves,
    # which is the whole point of the axis, so a hand-copied figure would go
    # stale on exactly the change the check exists to catch.
    ("numbered-test flake budget",
     ["python3", _p("spec", "check_language_parity.py")],
     r"Summed false-failure rate ([\d.]+e-\d+) per run",
     "check_language_parity.py's sampled-test budget"),
    # And how many of those rates are evaluated rather than asserted, which is
    # the number that says whether the axis is doing anything.  A rate reverted
    # to a literal already fails the table's own cross-invalidation; this holds
    # the DOCUMENT to the same count, so the prose cannot overstate the reach.
    ("rates evaluated from source",
     ["python3", _p("spec", "check_language_parity.py")],
     r"which (\d+) are EVALUATED FROM SOURCE",
     "check_language_parity.py's derived-rate table"),
    # TODO #320.  And how many of those DERIVED rates are held to a measured
    # mechanism, which is the number that says whether the formulas were ever
    # checked against the code rather than only against their inputs.  #304's
    # precedent is the reason it is a row at all: a category that contributes
    # nothing to an advertised number is where the erosion happens, and a hand
    # count in CLAUDE.md is the same gap one layer out.
    ("rate mechanisms measured",
     ["python3", _p("spec", "check_language_parity.py")],
     r"with (\d+) of those held to a MEASURED mechanism",
     "check_language_parity.py's _RATE_MECHANISMS"),
    # TODO #321.  And how many of the rows with NO formula carry measured
    # evidence, which is the number that says whether the ARGUED half was ever
    # checked against the code at all.  It is a row for #304's reason twice over:
    # `exact` is the only verdict contributing nothing to the advertised budget,
    # so a row quietly reverting from a measured margin to a prose argument moves
    # nothing anyone reads -- unless it moves this.
    ("argued rows with measured evidence",
     ["python3", _p("spec", "check_language_parity.py")],
     r"(\d+) argued rows carry measured evidence",
     "check_language_parity.py's _ARGUED_MEASUREMENTS"),
    # TODO #322.  The count of cells whose rejection now states a basis is the
    # size of the category the DERIVED DEFAULT was carrying, so a cell dropping
    # out of the screen -- or a basis quietly deleted -- moves nothing anyone
    # reads unless it moves this.
    ("rejection cells with a stated basis",
     ["python3", _p("spec", "check_language_parity.py")],
     r"(\d+) uncurated sampled cell\(s\) assert that something must be REFUSED",
     "check_language_parity.py's _REJECTION_BASES"),
    # TODO #323.  The number of GATED harnesses the ninth axis reads.  It sat
    # at four for seven items with nothing saying so, which is the whole defect
    # -- so the count is held to the tool rather than to a sentence, and
    # dropping a harness from the corpus now moves a number spec/COVERAGE_COUNTS.md is
    # checked against.
    ("gated harnesses the sampled-test axis reads",
     ["python3", _p("spec", "check_language_parity.py")],
     r"this axis reads (\d+) more gated harness\(es\)",
     "check_language_parity.py's _REDUCED_HARNESSES"),
    # TODO #303.  The replay tables' sizes are the count of what the four ports
    # are actually held against each other on, and CLAUDE.md wrote both out by
    # hand -- "four samplers", "five whole OPERATIONS" -- so adding a row left
    # the file understating its own coverage, which is exactly what #287 found
    # twice.  Both move whenever a row is added, and the checker prints both.
    ("pinned leaf samplers",
     ["python3", _p("spec", "check_language_parity.py")],
     r"(\d+) sampler\(s\) pinned against a fixed stream",
     "check_language_parity.py's sampler-replay table"),
    ("pinned whole operations",
     ["python3", _p("spec", "check_language_parity.py")],
     r"and (\d+) whole operation\(s\)",
     "check_language_parity.py's operation-replay table"),
    # TODO #305.  The one of the three counts that erodes in the DANGEROUS
    # direction: `owed` is work the coverage census refused to let a prose
    # reason absorb, so a number that quietly grows -- or quietly shrinks
    # because a row was retitled `unpinned` -- is the failure this status was
    # invented to prevent.  Held to the tool, on #287's rule.
    ("replay pins still owed",
     ["python3", _p("spec", "check_language_parity.py")],
     r"and (\d+) still OWED a pin",
     "check_language_parity.py's REPLAY_COVERAGE table"),
    # TODO #306.  The number that measures the corpus, not the coverage: how
    # many raw-entropy draws sit in the four CLIs, on the far side of the
    # boundary the randomness census used to stop at.  Held to the tool for
    # check E's own reason -- the item's own filed figure was 52 and the
    # widened patterns make it 59, which is exactly the drift a hand-copied
    # count does not survive.
    ("CLI raw-entropy sites",
     ["python3", _p("spec", "check_language_parity.py")],
     r"raw-entropy site\(s\) in the four CLIs, (\d+) in\s+all",
     "check_language_parity.py's CLI_DRAW_COVERAGE table"),
]


def check_doc_counts():
    import subprocess
    if not os.path.exists(COUNTS_MD):
        fail("E", "spec/COVERAGE_COUNTS.md is missing")
        return
    rows = {m.group(1): m.group(2) for m in _COUNT_ROW_RE.finditer(read(COUNTS_MD))}
    rows.pop("count", None)
    labels = {entry[0] for entry in DOC_COUNTS}
    for orphan in sorted(set(rows) - labels):
        fail("E", "spec/COVERAGE_COUNTS.md has a row '%s' that no DOC_COUNTS "
                  "entry checks -- add the entry or delete the row." % orphan)
    cache = {}
    for label, argv, out_re, why in DOC_COUNTS:
        key = tuple(argv)
        if key not in cache:
            try:
                cache[key] = subprocess.run(argv, capture_output=True, text=True,
                                            timeout=300).stdout
            except Exception as exc:
                fail("E", "could not run %s (%s)" % (" ".join(argv), exc))
                cache[key] = ""
        got = re.search(out_re, cache[key])
        if not got:
            fail("E", "CANNOT READ the count for %s -- /%s/ does not match the "
                      "output of %s any more.  The tool's wording changed; "
                      "re-point this entry rather than deleting it, or the "
                      "published count goes unchecked again."
                      % (label, out_re, os.path.basename(argv[-1])))
            continue
        if label not in rows:
            fail("E", "ROW MISSING -- spec/COVERAGE_COUNTS.md has no '%s' row (%s)."
                      % (label, why))
            continue
        # float() rather than int(): TODO #304 added a RATE to this table.
        if float(rows[label]) != float(got.group(1)):
            fail("E", "spec/COVERAGE_COUNTS.md says %s for the %s where %s "
                      "reports %s (%s)."
                      % (rows[label], label, os.path.basename(argv[-1]),
                         got.group(1), why))
    print("  E: %d tool-emitted number(s) in spec/COVERAGE_COUNTS.md checked "
          "against the tool" % len(DOC_COUNTS))


def check_currency_claims(consts):
    root = _p("SecurityProofsCode")
    if not os.path.isdir(root):
        fail("B''", "SecurityProofsCode/ not found")
        return

    exempt_spans = {}
    for rel, pattern, reason in CURRENCY_EXEMPT:
        path = os.path.join(root, rel)
        if not os.path.exists(path):
            fail("B''", "EXEMPTION NAMES A MISSING FILE -- SecurityProofsCode/%s "
                        "(%s)" % (rel, reason.split(".")[0]))
            continue
        spans = [m.span() for m in re.finditer(pattern, read(path))]
        if not spans:
            fail("B''", "EXEMPTION MATCHES NOTHING -- SecurityProofsCode/%s: "
                        "/%s/ (%s).  Delete the entry, or re-point it."
                        % (rel, pattern, reason.split(".")[0]))
        exempt_spans.setdefault(rel, []).extend(spans)

    checked = 0
    for name in sorted(os.listdir(root)):
        if not name.endswith(".py"):
            continue
        text = read(os.path.join(root, name))
        covered = exempt_spans.get(name, [])

        # A file whose name establishes a family has its currency claims read
        # without an inline family token (TODO #288).
        fam_default = _default_family(name)
        if fam_default is not None:
            for m in list(_CURRENCY_RE_NOFAM.finditer(text)) + \
                     list(_CURRENCY_RE_NOFAM_REV.finditer(text)):
                if any(lo <= m.start() and m.end() <= hi for lo, hi in covered):
                    continue
                const = _FAMILIES[fam_default].get(m.group(1).lower())
                checked += 1
                if const is None or const not in consts:
                    continue
                if int(m.group(2).rstrip(",")) != consts[const]:
                    line = text[:m.start()].count("\n") + 1
                    fail("B''", "STALE CURRENCY CLAIM -- SecurityProofsCode/%s:%d "
                                "says %r where herradura.h %s = %d.  The family "
                                "(%s) comes from the FILENAME, so the sentence "
                                "does not have to name it.  Either it means a "
                                "RETIRED value -- say so and add a "
                                "CURRENCY_EXEMPT entry -- or it is out of date."
                                % (name, line,
                                   m.group(0).replace("\n", " ")[:70],
                                   const, consts[const], fam_default))

        for pat in _CURRENCY_PATTERNS:
            for m in pat.finditer(text):
                if any(lo <= m.start() and m.end() <= hi for lo, hi in covered):
                    continue
                groups = [g for g in m.groups() if g is not None]
                fam = next((g for g in groups if g.upper() in _FAMILIES), None)
                if fam is None:
                    continue
                letter, value = m.group(len(m.groups()) - 1), m.group(len(m.groups()))
                const = _FAMILIES[fam.upper()].get(letter.lower())
                checked += 1
                if const is None or const not in consts:
                    continue
                if int(value.rstrip(",")) != consts[const]:
                    line = text[:m.start()].count("\n") + 1
                    fail("B''", "STALE CURRENCY CLAIM -- SecurityProofsCode/%s:%d "
                                "says %r where herradura.h %s = %d.  Either the "
                                "sentence means a RETIRED value -- say so in the "
                                "sentence and add a CURRENCY_EXEMPT entry -- or "
                                "it is out of date."
                                % (name, line,
                                   m.group(0).replace("\n", " ")[:70],
                                   const, consts[const]))
    print("  B'': %d currency claim(s) naming a protocol family, checked "
          "against herradura.h" % checked)


def check_param_census():
    doc_patterns = {}
    for name, doc, pattern, _why in DOC_PARAMS:
        doc_patterns.setdefault(doc, []).append(pattern)

    exempt_spans = {}
    for doc, pattern, reason in DOC_PARAM_EXEMPT:
        rel = os.path.relpath(doc, REPO)
        spans = [m.span() for m in re.finditer(pattern, read(doc))]
        if not spans:
            fail("B", "EXEMPTION MATCHES NOTHING -- %s: /%s/ (%s).  Delete the "
                      "entry, or re-point it at the sentence that replaced it."
                      % (rel, pattern, reason.split(".")[0]))
        exempt_spans.setdefault(doc, []).extend(spans)

    for doc in (README, INTRO, JAVA_README):
        rel = os.path.relpath(doc, REPO)
        text = read(doc)
        covered = list(exempt_spans.get(doc, []))
        for pattern in doc_patterns.get(doc, []):
            covered += [m.span() for m in re.finditer(pattern, text)]
        for m in _CENSUS_RE.finditer(text):
            if any(lo <= m.start() and m.end() <= hi for lo, hi in covered):
                continue
            line = text[:m.start()].count("\n") + 1
            fail("B", "UNCENSUSED PARAMETER -- %s:%d quotes %r and no DOC_PARAMS "
                      "entry captures it.  Add a row naming the herradura.h "
                      "constant it repeats, or a DOC_PARAM_EXEMPT entry saying "
                      "why the number is not a deployed parameter."
                      % (rel, line, m.group(0)))

# spec/'s `parameters` block quotes the same header constants.  Key path into
# the JSON -> header constant.
SPEC_PARAMS = [
    (("classical", "keybits"), "KEYBITS"),
    (("stern_f", "n_rows"), "SDF_N_ROWS"),
    (("stern_f", "t"), "SDF_T"),
    (("stern_f", "rounds_demo"), "SDF_ROUNDS"),
    (("stern_f", "rounds_production"), "SDF_PRODUCTION_ROUNDS"),
    (("stern_f", "syndrome_bytes"), "SDF_SYNBYTES"),
    (("hkex_rnl", "n"), "RNL_N"),
]


def check_parameters(consts):
    for path, name in SPEC_PARAMS:
        if name not in consts:
            fail("B", "herradura.h: constant %s not found (spec/ quotes it as %s)"
                      % (name, ".".join(path)))
            continue
        node = json.load(open(SPEC_PATH, encoding="utf-8"))["parameters"]
        for key in path:
            if not isinstance(node, dict) or key not in node:
                fail("B", "spec/: parameters.%s missing" % ".".join(path))
                node = None
                break
            node = node[key]
        if node is None:
            continue
        if node != consts[name]:
            fail("B", "spec/ parameters.%s = %r but herradura.h %s = %d"
                      % (".".join(path), node, name, consts[name]))

    for name, doc, pattern, why in DOC_PARAMS:
        rel = os.path.relpath(doc, REPO)
        if name not in consts:
            fail("B", "herradura.h: constant %s not found (%s quotes it: %s)"
                      % (name, rel, why))
            continue
        found = re.findall(pattern, read(doc))
        if not found:
            fail("B", "ANCHOR LOST -- %s: nothing matches /%s/ any more (%s). "
                      "Re-point this entry at the sentence that replaced it, or "
                      "drop it if the claim is gone." % (rel, pattern, why))
            continue
        for value in found:
            if int(value) != consts[name]:
                fail("B", "%s says %s where herradura.h %s = %d (%s)"
                          % (rel, value, name, consts[name], why))


# ══ C. Protocol coverage ═══════════════════════════════════════════════════
#
# id -> (token that must appear in README or None, token that must appear in
# INTRODUCTION or None, reason).  `None` on a side is a deliberate statement
# that the protocol is below intro-level: README and INTRODUCTION are the two
# front doors, and cataloguing all 35 protocols in either would defeat them.
# SPEC.md, SECURITY.md and docs/TUTORIAL.md are the complete listings, and they
# are covered by check_security_md.py and generate_spec.py --check.

DOC_COVERAGE = {
    # The classical quartet and the NL/PQC quartet: both front doors list these.
    "hkex-gf":          ("HKEX-GF", "HKEX-GF"),
    "hske":             ("HSKE", "HSKE"),
    "hske-otp":         ("hske-otp", "hske-otp"),
    "hpks":             ("HPKS", "HPKS"),
    "hpke":             ("HPKE", "HPKE"),
    "hske-nla1":        ("HSKE-NL-A1", "HSKE-NL-A1"),
    "hske-nla2":        ("HSKE-NL-A2", "HSKE-NL-A2"),
    "hkex-rnl":         ("HKEX-RNL", "HKEX-RNL"),
    "hpks-nl":          ("HPKS-NL", "HPKS-NL"),
    "hpke-nl":          ("HPKE-NL", "HPKE-NL"),
    # Code-based PQC: both front doors list these too.
    "hpks-stern":       ("HPKS-Stern-F", "HPKS-Stern-F"),
    "hpke-stern":       ("HPKE-Stern-F", "HPKE-Stern-F"),
    "hpke-stern-kem":   ("hpke-stern-kem", "hpke-stern-kem"),
    "hpke-rnl-kem":     ("hpke-rnl-kem", "hpke-rnl-kem"),
    # The hash: named in both, as the construction under the signatures.
    "hfscx-256":        ("HFSCX-256", "HFSCX-256"),
    # Below intro level.  Each is a variant or a building block reached through
    # SPEC.md / TUTORIAL.md rather than the front doors.
    "hfscx-256-ds":     (None, None),   # domain-separated sibling of hfscx-256
    "hske-duplex":      (None, None),   # AEAD mode over the hash
    "hske-duplex3":     (None, None),   # its NL-FSCX v3 variant
    "hske-nla3":        (None, None),   # v3 variant of hske-nla2
    "hpke-nl3":         (None, None),   # v3 variant of hpke-nl
    "fpe":              (None, None),   # format-preserving helper, no protocol role
    "fpe-v3":           (None, None),
    "twk":              (None, None),   # tweakable wide-block helper
    "twk-v3":           (None, None),
    "hdrbg":            (None, None),   # DRBG utility subcommand
    "oprf":             (None, None),   # building block under apake
    "apake":            (None, None),   # built on oprf; demo-only, SECURITY.md row
    "hcred":            (None, "HCRED"),        # ZKP credentials; INTRODUCTION §ZKP
    "nl-zkboo":         (None, "ZKBoo"),        # ditto
    "nl-zkbpp":         (None, None),           # ZKB++ refinement of nl-zkboo
    "rnl-sigma":        (None, None),           # Sigma-protocol over HKEX-RNL
    "hpks-zkp-nl":      (None, None),           # ZKP-backed signature variant
    "hpks-ring":        (None, None),           # ring-signature variant of hpks-stern
    "hpks-t":           (None, None),           # threshold variant
    "hpks-wots":        (None, None),           # hash-based, stateful
    "hpks-xmss":        (None, None),           # hash-based, stateful
    "hybrid-rnl-stern": (None, None),           # hkex-rnl + hpke-stern-kem
}

# Protocol-shaped names the front doors may use that are not live spec ids.
HISTORICAL_NAMES = {
    "HKEX-RNL-128":  "withdrawn n=512 parameter set; never a shipped --algo tag",
    "HFSCX-256-DM":  "pre-2.0.0 name of the hash; see MIGRATING.md §2",
    "HKEX-CY":       "rejected FSCX-CY construction (SecurityProofsCode/hkex_cy_test.py)",
}

# Internal construction names: real, shipped, and deliberately not spec/ protocols,
# because they carry no --algo tag of their own.  Both of these are reached through
# a protocol that IS filed -- the .hkx file format and `enc --aead`, both under
# hske-nla1 -- so filing them again would double-count the same CLI surface.
CONSTRUCTION_NAMES = {
    "HFSCX-256-MAC":   "keyed-IV mode of the hash (SecurityProofs-6.md §11.9)",
    "HSKE-NL-A1-CTR":  "the .hkx streaming file format's construction; --algo hske-nla1",
    "HSKE-NL-AEAD":    "the `enc --aead` construction; --algo hske-nla1",
}

_PROTO_TOKEN = re.compile(r"\b(?:HKEX|HSKE|HPKS|HPKE|HFSCX)(?:-[A-Za-z0-9]+)+\b")


def check_protocol_coverage(spec):
    ids = {p["id"] for p in spec["protocols"]}

    missing = ids - set(DOC_COVERAGE)
    for pid in sorted(missing):
        fail("C", "spec/ has protocol %r with no DOC_COVERAGE entry. Add one: "
                  "either the token README/INTRODUCTION must use for it, or "
                  "(None, None) with a reason it is below intro level." % pid)
    for pid in sorted(set(DOC_COVERAGE) - ids):
        fail("C", "DOC_COVERAGE names %r, which no longer exists in spec/. "
                  "Remove the entry, or the protocol came back under a new id." % pid)

    texts = {README: read(README), INTRO: read(INTRO)}
    for pid in sorted(ids & set(DOC_COVERAGE)):
        for doc, token in zip((README, INTRO), DOC_COVERAGE[pid]):
            if token is None:
                continue
            if token not in texts[doc]:
                fail("C", "%s does not mention %r for protocol %r, but "
                          "DOC_COVERAGE says it must."
                          % (os.path.relpath(doc, REPO), token, pid))

    # Reverse direction: no front door may describe something that is gone.
    live = {t for pair in DOC_COVERAGE.values() for t in pair if t}
    live |= {p["name"].split(" (")[0] for p in spec["protocols"]}
    for doc, text in texts.items():
        for token in sorted(set(_PROTO_TOKEN.findall(text))):
            if token in live or token in HISTORICAL_NAMES:
                continue
            if token in CONSTRUCTION_NAMES:
                continue
            # A strict prefix of a live name is a family or section reference --
            # "HSKE-NL", "§HPKS-Stern" -- not a protocol claim.  A protocol that
            # really was removed is a prefix of nothing, so this stays sharp.
            if any(n.startswith(token + "-") for n in live):
                continue
            fail("C", "%s names %r, which is neither a live spec/ protocol nor "
                      "a known historical name. Either it was removed and the "
                      "prose is stale, or add it to HISTORICAL_NAMES with the "
                      "reason." % (os.path.relpath(doc, REPO), token))


# ══ D. Claims ══════════════════════════════════════════════════════════════
#
# REQUIRED: a corrected statement that must stay present, so the fix cannot be
# reverted silently.  FORBIDDEN: a superseded statement that must not come back.
# Both are keyed on TODO #265's findings and on the items that invalidated them.

REQUIRED_CLAIMS = [
    (README, r"N = 2304 \(t = 144\) ships in all four CLIs",
     "#440: README must say the 128-bit Stern-F set (N = 2304, --level 128) "
     "ships, as SECURITY.md and SPEC.md section 11.1 do"),
    (README, r"rounds \$= 32\$ \(demo default; production needs 206",
     "#265/1: README must not call the demo round count a production default; "
     "herradura.h warns below SDF_PRODUCTION_ROUNDS = 206 (219 before TODO #500)"),
    (INTRO, r"\(2/3\)\^32",
     "#265/2: Stern's per-round soundness error is 2/3, not 1/3"),
    (INTRO, r"`--algo hpke-stern-kem`",
     "#265/3: INTRODUCTION must record that the BGF QC-MDPC decoder ships"),
    (README, r"every `\[FAIL\]` fails the build",
     "#265/5: TODO #233 (v3.0.8) made any [FAIL] blocking, with no allow-list"),
    (SECURITY, r"a constant dummy commitment in C and Go \(TODO #297, v7\.0\.15\)",
     "#297: HPKS-Ring's record must keep the correction -- C and Go hashed a "
     "CONSTANT dummy commitment for a simulated b = 0 round, which identified "
     "the signer from the public signature (the OR-composition TODO #415 "
     "replaced; SECURITY.md's row keeps its history)"),
    (SECURITY, r"leaked decode success vs\. failure until TODO #448",
     "#330/#448: SECURITY.md's C row must keep naming the QC-MDPC BGF decoder, "
     "the one audited target with a MEASURED channel. It appeared in no dudect "
     "case until v9.6.0, in a section whose opening sentence is that the "
     "posture is stated per target so it is not inferred from silence. #448 "
     "closed the channel in C, so the row records that it leaked and when it "
     "stopped, rather than dropping the decoder"),
]

FORBIDDEN_CLAIMS = [
    (SECURITY, r"leaks decode success vs\. failure",
     "#448: the C decoder and decapsulation no longer separate success from "
     "failure in time (dudect Batch 10, three axes clean); present tense is stale"),
    (README, r"17,000\+|unimplemented configuration",
     "#440: 128-bit Stern-F needs N >= 2240, not 17,000+ (that was BIKE-128's "
     "length; TODO #382), and N = 2304 ships as --level 128"),
    (README, r"production default",
     "#265/1: 32 Fiat-Shamir rounds is the DEMO default (SDF_ROUNDS); "
     "production is SDF_PRODUCTION_ROUNDS = 219"),
    (INTRO, r"\(1/3\)\^",
     "#265/2: Stern catches a cheating prover with probability 2/3 per round, "
     "so the forgery bound is (2/3)^R -- as this file says itself, 40 lines on"),
    (INTRO, r"no decoder implemented",
     "#265/3: the BGF QC-MDPC decoder has shipped since v1.9.x as "
     "`--algo hpke-stern-kem`"),
    (README, r"Two security tests are FAIL-by-design",
     "#265/5: TODO #233 (v3.0.8) fixed tests [4] and [18] and made any [FAIL] "
     "fail the build. There is no allow-list; nothing is expected to fail."),
    (README, r"[Dd]on't treat either as a build gate",
     "#265/5: [FAIL] IS a build gate since v3.0.8 (TODO #233)"),
    (SECURITY, r"only the former survives at shipped parameters \|",
     "#297: that sentence, ending the row, is the UNCORRECTED claim. Ring "
     "anonymity did not survive in C or Go until v7.0.15, and the row must "
     "say so rather than asserting the property flatly"),
    (SECURITY, r"\*\*Audited\.\*\* Two real leaks found and fixed",
     "#330/#448: that is the UNQUALIFIED C row. qcmdpc_bgf_decode leaked decode "
     "success vs. failure (the GJS reaction signal against the private key) "
     "until #448 closed it in C, and that is a dudect BOUND, not a proof -- so "
     "the row names the target and its history rather than reading as a flat pass"),
    (SECURITY, r"[Tt]wo documented limits on even the C result",
     "#330: there are THREE now; the decoder channel is the first and the "
     "heading must not revert to counting only the stern_gen_perm residual "
     "and the cache/power exclusion"),
]


def check_claims():
    for doc, pattern, why in REQUIRED_CLAIMS:
        if not re.search(pattern, read(doc)):
            fail("D", "ANCHOR LOST -- %s no longer matches /%s/. %s"
                      % (os.path.relpath(doc, REPO), pattern, why))
    for doc, pattern, why in FORBIDDEN_CLAIMS:
        m = re.search(pattern, read(doc))
        if m:
            rel = os.path.relpath(doc, REPO)
            line = read(doc)[:m.start()].count("\n") + 1
            fail("D", "%s:%d resurrects a superseded claim (%r). %s"
                      % (rel, line, m.group(0), why))


# ── F.  CLI-surface claims in present-tense docs (TODO #338) ───────────────
#
# Java's CLI reached all --algo tags at TODO #261, and llms.txt, README.md and
# docs/TUTORIAL.md went on saying "three CLIs" and calling hpks-xmss
# "Python-only" for dozens of releases, because no check read llms.txt and none
# compared an implementation COUNT with spec/.  The authority is
# spec/herradura-protocol-spec.json; the documents are the ones written in the
# present tense.  CHANGELOG.md, MIGRATING.md and TODO*.md are history, where a
# past "three" is correct, and are deliberately not read.

LLMS = _p("llms.txt")
SURFACE_DOCS = [README, LLMS, INTRO, _p("docs", "TUTORIAL.md"), _p("SPEC.md"),
                SECURITY, SPEC_PATH]
_NUMWORDS = {"two": 2, "three": 3, "four": 4, "five": 5}
_COUNT_RE = re.compile(
    r"\b(two|three|four|five)\s+(?:parallel\s+|CLI\s+|language\s+)?"
    r"(CLIs|CLI implementations|implementations)\b", re.I)
_LANGS = {"python": "python", "c": "c", "go": "go", "java": "java"}
_ONLY_RE = re.compile(r"\b(Python|C|Go|Java)-only\b")
_TAG_RE = re.compile(r"(?<![\w-])([a-z][a-z0-9]*(?:-[a-z0-9]+)+)(?![\w-])")

# (document basename, regex over the line, reason) for a count or an "-only"
# claim that is correct as written.  Self-invalidating: an entry matching no
# line fails, so a fixed or deleted sentence forces its exemption out.
SURFACE_EXEMPT = []


def _cli_support(spec):
    out = {}
    for proto in spec.get("protocols", []):
        cs = proto.get("cli_support")
        if not isinstance(cs, dict):
            continue
        binding = proto.get("cli_binding") or {}
        for tag in (proto.get("id"), binding.get("algo_tag")):
            if tag:
                out[tag] = cs
    return out


def check_cli_surface_claims(spec):
    support = _cli_support(spec)
    n_clis = len(next(iter(support.values()))) if support else 0
    if n_clis == 0:
        fail("F", "could not read any cli_support from spec/ -- the check "
                  "would pass vacuously")
        return
    used = [False] * len(SURFACE_EXEMPT)

    def exempt(base, line):
        for i, (doc, rx, _why) in enumerate(SURFACE_EXEMPT):
            if doc == base and re.search(rx, line):
                used[i] = True
                return True
        return False

    claims = 0
    for path in SURFACE_DOCS:
        if not os.path.exists(path):
            fail("F", "%s is missing" % os.path.relpath(path, REPO))
            continue
        base = os.path.relpath(path, REPO)
        for lineno, line in enumerate(read(path).splitlines(), 1):
            for m in _COUNT_RE.finditer(line):
                claims += 1
                if _NUMWORDS[m.group(1).lower()] != n_clis and not exempt(base, line):
                    fail("F", "%s:%d says %r, but spec/ knows %d CLIs."
                              % (base, lineno, m.group(0), n_clis))
            for m in _ONLY_RE.finditer(line):
                lang = _LANGS[m.group(1).lower()]
                # The claim belongs to the nearest tag BEFORE the marker
                # ("hpks-xmss (Python-only)", "hpks-xmss is Python-only"), not to
                # every tag on the line -- llms.txt lists fifteen on one line.
                before = [t for t in _TAG_RE.findall(line[max(0, m.start() - 60):m.start()])
                          if t in support]
                for tag in before[-1:]:
                    cs = support[tag]
                    claims += 1
                    others = [k for k, v in cs.items() if v and k != lang]
                    if others and not exempt(base, line):
                        fail("F", "%s:%d calls %s %s-only, but spec/'s "
                                  "cli_support has it in %s too."
                                  % (base, lineno, tag, m.group(1),
                                     ", ".join(sorted(others))))
    for i, (doc, rx, why) in enumerate(SURFACE_EXEMPT):
        if not used[i]:
            fail("F", "stale exemption: %s /%s/ matches nothing (%s)"
                      % (doc, rx, why))

    llms = read(LLMS)
    subs = spec.get("cli_subcommands", {})
    names = list(subs) if isinstance(subs, dict) else [x.get("name") for x in subs]
    if not names:
        fail("F", "spec/ lists no cli_subcommands -- the llms.txt coverage "
                  "check would pass vacuously")
    for name in names:
        if not re.search(r"(?<![\w-])" + re.escape(name) + r"(?![\w-])", llms):
            fail("F", "llms.txt never mentions the %r subcommand" % name)
    synopses = check_llms_synopses(spec, llms)
    print("  F: %d CLI-surface claim(s) in %d present-tense docs, %d "
          "subcommands in llms.txt, %d synopsis line(s)"
          % (claims, len(SURFACE_DOCS), len(names), synopses))


def check_llms_synopses(spec, llms):
    """F2 (TODO #363): llms.txt's CLI synopses against spec/.

    Its `kex --algo {hkex-gf,hkex-rnl}` omitted hybrid-rnl-stern for releases
    after all four CLIs shipped it, and `pake-register --username U` showed as
    required a flag C and Go do not have.  For each synopsis (a line naming a
    subcommand, or an `a/b` pair, plus its continuation lines):
      * every flag shown exists in spec/'s cli_flag_matrix for it (for a pair,
        in either one);
      * a flag shown outside [ ] is in every CLI implementing it;
      * a literal `--algo {x,y,...}` list equals the spec's algo set.
    A synopsis may omit flags; it may not invent or mis-mark one.  Returns the
    number of synopses read; zero fails, since the check would be vacuous."""
    subs = spec.get("cli_subcommands", {})
    fm = spec.get("cli_flag_matrix", {})
    lines = llms.split("\n")
    try:
        start = next(i for i, l in enumerate(lines) if l.startswith("## The CLIs"))
        end = next(i for i in range(start + 1, len(lines)) if lines[i].startswith("## "))
    except StopIteration:
        fail("F", "llms.txt: no '## The CLIs' section -- synopsis check is vacuous")
        return 0
    count = 0
    for i in range(start, end):
        m = re.match(r"^  ([a-z][\w-]*(?:/[a-z][\w-]*)*)(\s|$)", lines[i])
        if not m or not all(n in subs for n in m.group(1).split("/")):
            continue
        names = m.group(1).split("/")
        text, j = lines[i], i + 1
        while text.count("{") > text.count("}") and j < end:
            text += " " + lines[j].strip(); j += 1
        while j < end and re.match(r"^\s{5,}\[?--", lines[j]):
            text += " " + lines[j].strip(); j += 1
        count += 1
        body = text.strip()[len(m.group(1)):]
        impl = set().union(*(subs[n].get("implementations", []) for n in names))
        depth, toks = 0, []
        for t in re.finditer(r"\[|\]|--[a-z][\w-]*", body):
            g = t.group(0)
            if g == "[":
                depth += 1
            elif g == "]":
                depth -= 1
            else:
                toks.append((g, depth > 0, t.end()))
        for flag, optional, pos in toks:
            have = set()
            known = False
            for n in names:
                if flag in fm.get(n, {}):
                    known = True
                    have |= {c for c, v in fm[n][flag].items() if v}
            where = "llms.txt:%d (%s)" % (i + 1, m.group(1))
            if not known:
                fail("F", "%s shows %s, which spec/'s cli_flag_matrix does not "
                          "list for it" % (where, flag))
                continue
            if not optional and have != impl:
                fail("F", "%s shows %s as required, but only %s have it -- "
                          "bracket it and say which" % (where, flag, ", ".join(sorted(have))))
            lst = re.match(r"\s+\{([^}]*)\}", body[pos:])
            if flag == "--algo" and lst and len(names) == 1 and subs[names[0]].get("algos"):
                shown = {x.strip() for x in lst.group(1).split(",")}
                if any(re.search(r"[\s+]", x) for x in shown):
                    continue              # prose ("sign algos + hpks-t"), not a list
                want = set(subs[names[0]]["algos"])
                if shown != want:
                    fail("F", "%s lists --algo %s; spec/ has %s (missing %s, extra %s)"
                              % (where, sorted(shown), sorted(want),
                                 sorted(want - shown) or "none", sorted(shown - want) or "none"))
    if count == 0:
        fail("F", "llms.txt: no CLI synopsis lines found -- check is vacuous")
    check_help_key_notes(spec)
    return count


def check_help_key_notes(spec):
    """F3 (TODO #363): a hand-written --help note "<algo>: key = <x> private key"
    must name a key type spec/'s key_label_acceptance accepts for
    `sign --algo <algo> --key`.  The C note said rnl-sigma took an hpks-zkp-nl
    key; every CLI takes hkex-rnl and refuses the other."""
    acc = {(r["subcommand"], r["algo"], r["flag"]): set(r["accepts"])
           for r in spec.get("key_label_acceptance", [])}
    if not acc:
        fail("F", "spec/ has no key_label_acceptance -- help-note check is vacuous")
        return
    rx = re.compile(r"\b([a-z][\w-]*):\s+key = ([a-z][\w-]*) private key")
    seen = 0
    for rel in ("src/c/herradura_cli.c", "src/go/cli/herradura_cli.go",
                "src/python/herradura_cli.py", "src/java/herradurakex/HerraduraCli.java"):
        for lineno, line in enumerate(read(os.path.join(REPO, rel)).splitlines(), 1):
            for m in rx.finditer(line):
                algo, key = m.groups()
                ok = acc.get(("sign", algo, "--key"))
                if ok is None:
                    continue
                seen += 1
                if key not in ok:
                    fail("F", "%s:%d: help says %s signs with a %s key; spec/ accepts %s"
                              % (rel, lineno, algo, key, ", ".join(sorted(ok))))
    if seen == 0:
        fail("F", "no '<algo>: key = <x> private key' help notes found -- "
                  "the C --help format changed, so F3 is vacuous")


# ══ main ═══════════════════════════════════════════════════════════════════

# ── G.  Stale "open" claims (TODO #441) ───────────────────────────────────
#
# "TODO #159 stays open for those two" sat in SecurityProofs-7.md for hundreds
# of releases after #159 closed, and "Still open (TODO #343)" three times in
# SecurityProofs-10.md after #343 closed.  The sentence is right on the day it
# is written; what makes it wrong is a later edit to a DIFFERENT file, which
# no reviewer of that edit is looking at.  The narrow, falsifiable shape is a
# number bound directly to an "open" verb; a looser one (any #N in a sentence
# that says "open") fired on 17 passages here, most of them correct history.
# History stays: the fix is a "Superseded" note in the same paragraph naming
# #N and what closed it, which this check accepts.

_OPEN_CLAIM_RES = [
    re.compile(r"#(\d+)(?:'s\s+item\s+\(\d+\))?\s+(?:stays|remains|is\s+still|is)"
               r"\s+open\b", re.I),
    re.compile(r"\b(?:still|stays|remains)\s+open\s*\((?:TODO\s+)?#(\d+)\)", re.I),
    re.compile(r"TODO\s+#(\d+),[^.]{0,120}?\bstays\s+open\b", re.I),
]
_HISTORY_MD = {"CHANGELOG.md", "TODO.md", "TODO_DONE.md"}


def _todo_numbers(path):
    return {int(n) for n in re.findall(r"(?m)^### #?(\d+)", read(path))}


def _markdown_docs():
    out = []
    for root, dirs, files in os.walk(REPO):
        dirs[:] = [d for d in dirs if not d.startswith(".") and d != "node_modules"]
        for f in files:
            if f.endswith(".md") and not (root == REPO and f in _HISTORY_MD):
                out.append(os.path.join(root, f))
    return sorted(out)


def check_stale_open_claims():
    closed = _todo_numbers(_p("TODO_DONE.md")) - _todo_numbers(_p("TODO.md"))
    seen = set()
    for path in _markdown_docs():
        text = read(path)
        for rx in _OPEN_CLAIM_RES:
            for m in rx.finditer(text):
                n = int(m.group(1))
                if n not in closed:
                    continue
                a = text.rfind("\n\n", 0, m.start()) + 1
                b = text.find("\n\n", m.end())
                para = text[a:len(text) if b < 0 else b]
                if re.search(r"Superseded\b[^\n]*?#%d\b" % n, para):
                    continue
                rel = os.path.relpath(path, REPO)
                line = text[:m.start()].count("\n") + 1
                if (rel, line, n) in seen:
                    continue
                seen.add((rel, line, n))
                fail("G", "%s:%d calls #%d open (%r), but #%d is in TODO_DONE.md; "
                          "add a 'Superseded' note naming #%d to the paragraph"
                          % (rel, line, n, " ".join(m.group(0).split()), n, n))


# "SecurityProofs-1.md" <through | to | dash | ellipsis> "[SecurityProofs]-N.md",
# allowing for backticks, link brackets and targets, and a line break.
_PART_RANGE_RE = re.compile(
    r"SecurityProofs-1\.md[`\]]*(?:\([^)\s]*\))?\s*(?:through|to|…|\.\.\.?|–|—|-)\s*"
    r"[`\[]*(?:SecurityProofs)?-(\d+)\.md")


def _stale_part_ranges(text, last):
    """(line, N) of each part range in *text* that does not end at *last*."""
    return [(text[:m.start()].count("\n") + 1, int(m.group(1)))
            for m in _PART_RANGE_RE.finditer(text) if int(m.group(1)) != last]


def check_part_ranges():
    parts = [int(n) for n in re.findall(r"(?m)^- \*\*Part (\d+) ", read(_p("SecurityProofs.md")))]
    if not parts:
        fail("H", "SecurityProofs.md: no '- **Part N' index line found")
        return
    last = max(parts)
    for form in ("`SecurityProofs-1.md` through `-%d.md`", "SecurityProofs-1.md … -%d.md",
                 "[SecurityProofs-1.md](../SecurityProofs-1.md) through\n"
                 "[SecurityProofs-%d.md](../SecurityProofs-%d.md)"):
        k = form.count("%d")
        if (not _stale_part_ranges(form % ((last - 1,) * k), last)
                or _stale_part_ranges(form % ((last,) * k), last)):
            fail("H", "control: the range check misjudges the form %r" % form)
    found = 0
    for path in _markdown_docs() + [LLMS]:
        text = read(path)
        found += len(_PART_RANGE_RE.findall(text))
        for line, n in _stale_part_ranges(text, last):
            fail("H", "%s:%d ends the proof-part range at -%d.md; SecurityProofs.md "
                      "indexes %d parts" % (os.path.relpath(path, REPO), line, n, last))
    if not found:
        fail("H", "no document names a SecurityProofs-1.md range; the pattern lost its subject")


def main():
    spec = json.load(open(SPEC_PATH, encoding="utf-8"))
    consts = header_constants()

    print("Cross-document consistency audit (TODO #265)")
    print("  authorities: herradura.h, spec/herradura-protocol-spec.json")
    print("  documents:   README.md, docs/INTRODUCTION.md, docs/TUTORIAL.md, "
          "llms.txt, SPEC.md, SECURITY.md, CHANGELOG.md, MIGRATING.md, "
          "pyproject.toml")
    print("  read %d integer constants from herradura.h" % len(consts))

    check_versions()
    check_parameters(consts)
    check_param_census()
    check_currency_claims(consts)
    check_doc_counts()
    check_protocol_coverage(spec)
    check_claims()
    check_cli_surface_claims(spec)
    check_stale_open_claims()
    check_part_ranges()

    labels = {
        "A": "versions (README / CHANGELOG / pyproject / MIGRATING / program banners)",
        "B": "parameters (herradura.h vs. spec/ vs. prose)",
        "B''": "currency claims in SecurityProofsCode/ vs. herradura.h",
        "C": "protocol coverage (spec/ vs. README / INTRODUCTION)",
        "D": "claims (corrected statements kept, superseded ones gone)",
        "E": "spec/COVERAGE_COUNTS.md vs. the tools that emit the counts",
        "F": "CLI-surface claims in present-tense docs vs. spec/ cli_support; "
             "llms.txt synopses vs. spec/ flag matrix",
        "G": "stale 'open' claims about TODOs that have closed",
        "H": "SecurityProofs-1.md ... -N.md ranges vs. the part index",
    }
    for key in ("A", "B", "B''", "C", "D", "E", "F", "G", "H"):
        hits = [m for k, m in FAILURES if k == key]
        print("\n%s. %s" % (key, labels[key]))
        if not hits:
            print("   OK")
        for msg in hits:
            print("   FAIL: %s" % msg)

    if FAILURES:
        print("\n*** FAILED: %d inconsistency(ies) ***" % len(FAILURES))
        return 1
    print("\n*** OK: documents agree with each other and with the sources ***")
    return 0


if __name__ == "__main__":
    sys.exit(main())
