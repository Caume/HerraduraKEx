# HerraduraKEx — Open TODO Items

> **Completed, deprecated, and acknowledged items have moved to [`TODO_DONE.md`](TODO_DONE.md) (TODO #154).** This file holds only entries with `Status: **OPEN**`. Item numbers are global and preserved across both files — when an item here is completed, move its whole entry to the end of `TODO_DONE.md` and update its Status line, per CLAUDE.md's TODO policy.

---

## Open items

New items go here with `Status: **OPEN**`; see CLAUDE.md.

### #492: CI's package installs still time out when the mirror is slow, not stalled

**Problem.** TODO #476 made apt drop a connection that delivers nothing for 60 s.  A mirror
that keeps sending, only slowly, never trips that timeout, so the step still runs into its
20-minute bound (TODO #353).  On 2026-12-29 this failed three jobs in two pushes, none of
which had run any project code, and each passed in a rerun or in the commit's other run:

| Job (id) | To download | Where it stopped |
|---|---|---|
| Makefile + configure + install, ubuntu (162743203405) | 249 MB | `openjdk-25-jdk-headless` |
| Windows cross-build (162743204529) | 570 MB | `libwine` (206 MB) |
| Width matrix, shard 1/3 (162735698349) | 208 MB | `openjdk-25-jdk-headless` |

The logs show no `Err:` or `Ign:` line and no retry.  `openjdk-25-jre-headless` (59.3 MB)
took about 10 minutes in the first job and 12 in the third, i.e. 80–100 kB/s, from
`azure.archive.ubuntu.com`.  At that rate no retry count helps: the three installs need
less to download, or another source.  The JDK is about 150 MB of each.

**Fix.**  In this order; stop when the large downloads are gone:
1. **Do not download what the runner already has.**  Check which JDK and Go the hosted
   Ubuntu image ships.  If one is usable, the jobs that install `default-jdk-headless`
   (six install steps on the hosted runner) use it.  The version changes from Ubuntu's
   25, so state the one chosen and run the whole Java matrix on it.  Go was left on apt in
   #476 because its patch release would not match; that reason still holds unless the
   versions are shown to agree.
2. **Cache what is left** (wine and mingw-w64 above all): `actions/cache` over the
   downloaded `.deb` files, keyed on the runner image and the package list.  #476 put this
   out of scope "unless retries alone do not stop the reruns"; they have not.  It is a new
   remote `uses:`, so pin it to a 40-hex SHA (`tools/check_action_pinning.py`).  A cache
   miss must still install normally, and apt must still verify the packages it installs
   from the cache.
3. **Fall back on a slow mirror:** bound the download itself (`apt-get install
   --download-only` under `timeout`, a few minutes) and, if it expires, retry against
   `archive.ubuntu.com`.  apt keeps partial files, so a retry resumes.

Raising the 20-minute bound is not a fix: at 80 kB/s the Windows job needs about 2 hours.

**Not in scope:** the macOS job that got no hosted runner twice the same day; that is
GitHub's capacity, and nothing in the workflow controls it.

**Tests:** extend `tools/check_ci_install_bounds.py` to hold whichever form is chosen, and
show the new rule FIRES on today's `ci.yml` first.  Show the fallback works by pointing apt
at a deliberately slow or dead mirror, not by waiting for a bad day.  Record the MB each
job downloads before and after.  `tools/check_fast.sh --skip-kat`, and the PR's own CI
passes in both runs with a cold and a warm cache.

**Version:** PATCH; CI configuration and one checker only.

Status: **OPEN**
