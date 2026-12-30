# SecurityProofsCode — optional dependencies

Moved from the root CLAUDE.md (loads when working under SecurityProofsCode/).

The shipped primitives and CLIs have **none**, in any language, and that is a property
worth preserving — `./scripts/build_c.sh`, `./scripts/build_go.sh` and every CLI entry point
run against a bare toolchain.  Four optional packages exist, all analysis- or
tooling-only, plus one source checkout (BIKE's reference decoder, last row).  Most
consumers degrade to a printed NOTE rather than failing; `z3-solver`, `highspy` and the
BIKE checkout are the documented exceptions, for the reasons in their rows (TODO #290,
TODO #257's sixth pass, TODO #449).

| package | used by | absent ⇒ | install |
|---|---|---|---|
| `jsonschema` | `spec/generate_spec.py` schema validation | NOTE, but CI passes `--require-schema` so a skipped validation cannot pass | `pip install jsonschema` |
| `z3-solver` | `SecurityProofsCode/nl_fscx_exact_trail_search.py` (TODO #214), `fscx_periodicity_z3.py`, `hpks_schnorr_z3.py`, `zkp_nl_key_recovery.py` (TODO #493) | **the gate FAILS** — those last three are z3 from top to bottom, so there is no section left to skip and a printed NOTE plus exit 0 would report a finding as reproducing that was never checked.  All four print the install line and exit non-zero; CI's `analysis-findings` job installs the package for exactly this reason (TODO #290) | `pip install z3-solver` |
| `pulp` (CBC) | `SecurityProofsCode/nl_fscx_v2_bounds.py` §(d) MILP bounds (TODO #247) | section skipped | `sudo apt-get install -y python3-pulp`, or a venv: `python3 -m venv ~/.venvs/herradura-milp && ~/.venvs/herradura-milp/bin/pip install pulp` |
| `highspy` | the same §(d) model under a stronger backend (TODO #252 §11.35.6); and `SecurityProofsCode/local_potential_certificate.py` / `local_certificate_n256.py` / `live_region_certificate.py` (TODO #257, sixth, seventh and ninth passes), where every bound is an LP optimum; and `SecurityProofsCode/v2_lin_cert.py` (TODO #433), whose §4 re-solves one pinned key's LP and whose `--regenerate` builds every table | in `nl_fscx_v2_bounds.py`, CBC is used instead and reaches one round fewer; in `local_potential_certificate.py`, `local_certificate_n256.py` and `live_region_certificate.py` **the gate FAILS**, on z3's reasoning -- the solver is the whole gate, so there is nothing left to skip.  In `v2_lin_cert.py` only §4 is skipped, with a NOTE and reported n/a: its verdicts read the pinned `v2_lin_cert.json` and run the C DP, so they survive (TODO #435); `--regenerate` cannot run without it.  CI's `analysis-findings` job installs it beside z3-solver | `pip install highspy` (pulls in numpy).  **Where the system Python refuses pip** (Debian/Ubuntu mark it externally managed, PEP 668), use a venv: `python3 -m venv ~/.venvs/herradura-milp && ~/.venvs/herradura-milp/bin/pip install highspy numpy pulp`, then run the gate with `~/.venvs/herradura-milp/bin/python SecurityProofsCode/<gate>.py` (PuLP in that venv finds it as the `HiGHS` solver).  **Version:** CI installs the latest (1.16.1 as of TODO #478); 1.15.1 is the oldest known to pass every gate.  apt's `python3-highspy` 1.12.0 aborts inside HiGHS (`HighsPostsolveStack.cpp:650`) in `local_certificate_n256.py` and `local_potential_certificate.py`: that is the old solver, not a finding, so rerun with a newer one before reading it as a failure.  Those gates and `live_region_certificate.py` print the version they ran with (TODO #478) |
| BIKE reference decoder (awslabs/bike-kem, a source checkout, not a package) | `SecurityProofsCode/qcmdpc_bike_differential.py` (TODO #449), which builds BIKE's portable `decode()` beside the shipped decoder and compares e' bit for bit, failures included | **the gate FAILS** -- the reference is its subject.  It must be the pinned commit: the gate hashes the 25 files it builds against `PINNED_DIGEST`, so a different checkout also fails.  CI's `analysis-findings` shards fetch it | `git clone https://github.com/awslabs/bike-kem ~/.cache/herradura/bike-kem && git -C ~/.cache/herradura/bike-kem checkout f150a1c50105dabcb8be2ce9dca26c37937a5c13`; elsewhere, set `HKX_BIKE_KEM_DIR` |

Never add one to a shipped primitive.  If an analysis script needs a solver, it imports it
inside a `try`/`except ImportError` and prints what to install — and then decides its exit
status by what is left: non-zero if the solver WAS the gate, zero with a NOTE if the gate
survives without it.
