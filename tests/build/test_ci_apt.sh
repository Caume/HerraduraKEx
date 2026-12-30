#!/usr/bin/env bash
# tests/build/test_ci_apt.sh — CI's package installer against a slow, a dead and
# a good mirror (TODO #492).
#
# Runs tools/ci_apt_install.sh's resolve and download, without root, with real
# apt against a two-package repository served on 127.0.0.1:
#   control  a good first mirror is used and never dropped
#   slow     a first mirror that keeps sending, too slowly to finish: apt's own
#            timeout does not fire, the limit does, and the second one delivers
#   dead     a first mirror that refuses connections
#   cache    a file with the right hash is kept and not downloaded again; one
#            with the right SIZE and wrong content is replaced; an unlisted one
#            is removed
#   key      the cache key changes when a package's content does
# Each case works in a directory of its own.  Needs apt, dpkg-deb,
# dpkg-scanpackages and python3; exits 2 without them.
set -uo pipefail
cd "$(dirname "$0")/../.." || exit 2
for t in apt-get dpkg-deb dpkg-scanpackages python3 timeout; do
  command -v "$t" >/dev/null || { echo "n/a: no $t; nothing was tested"; exit 2; }
done

T=$(mktemp -d) || exit 2
SRV=
trap '[ -n "$SRV" ] && kill "$SRV" 2>/dev/null; rm -rf "${T:?}"' EXIT
pass=0 fail=0
ok() { # ok DESCRIPTION COMMAND...
  local what=$1
  shift
  if "$@"; then echo "  [PASS] $what"; pass=$((pass + 1))
  else echo "  [FAIL] $what"; fail=$((fail + 1)); fi
}
not() { ! "$@"; }
has() { grep -q -- "$1" "$2"; }

arch=$(dpkg --print-architecture)
mkdir "$T/repo"
mkpkg() { # mkpkg NAME SEED: 300 kB that does not compress
  local d=$T/pkg-$1-$2
  mkdir -p "$d/DEBIAN"
  python3 -c "import random,sys; random.seed(sys.argv[1]); sys.stdout.buffer.write(random.randbytes(300000))" \
    "$2" > "$d/data"
  printf 'Package: %s\nVersion: 1\nArchitecture: %s\nMaintainer: test\nDescription: test\n' \
    "$1" "$arch" > "$d/DEBIAN/control"
  dpkg-deb -Znone --root-owner-group -b "$d" "$T/repo/$1_1_$arch.deb" >/dev/null
}
index() { (cd "$T/repo" && dpkg-scanpackages -m . 2>/dev/null > Packages); }
mkpkg hkx-one a && mkpkg hkx-two b && index

# One server process, two ports: /repo at full speed, and the same with .deb
# files at 10 kB/s in small pieces (30 s each).  Each logs the paths it served.
cat > "$T/srv.py" <<'PY'
import http.server, os, socket, sys, threading, time
root = sys.argv[1]
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        p = os.path.join(root, "repo", os.path.basename(self.path))
        with open(os.path.join(root, self.server.tag + ".log"), "a") as f:
            f.write(self.path + "\n")
        if not os.path.isfile(p):
            self.send_error(404)
            return
        with open(p, "rb") as f:
            d = f.read()
        self.send_response(200)
        self.send_header("Content-Length", str(len(d)))
        self.end_headers()
        try:
            if self.server.tag == "slow" and p.endswith(".deb"):
                for i in range(0, len(d), 2000):
                    self.wfile.write(d[i:i + 2000])
                    self.wfile.flush()
                    time.sleep(0.2)
            else:
                self.wfile.write(d)
        except OSError:
            pass                                    # the client gave up
    def log_message(self, *a):
        pass
ports = []
for tag in ("fast", "slow"):
    s = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
    s.tag, s.daemon_threads = tag, True
    ports.append(str(s.server_port))
    threading.Thread(target=s.serve_forever, daemon=True).start()
dead = socket.socket()
dead.bind(("127.0.0.1", 0))                         # bound, never listening
ports.append(str(dead.getsockname()[1]))
with open(os.path.join(root, "ports.tmp"), "w") as f:
    f.write(" ".join(ports) + "\n")
os.rename(os.path.join(root, "ports.tmp"), os.path.join(root, "ports"))
time.sleep(600)
PY
python3 "$T/srv.py" "$T" & SRV=$!
for _ in $(seq 1 100); do [ -f "$T/ports" ] && break; sleep 0.1; done
[ -f "$T/ports" ] || { echo "FAIL: the local mirrors did not start"; exit 1; }
read -r FAST SLOW DEAD < "$T/ports"

export HKX_APT_SUDO= HKX_APT_DOWNLOAD_LIMIT=6 HKX_APT_UPDATE_LIMIT=20
export APT_RETRY='-o Acquire::Retries=1 -o Acquire::http::Timeout=5 -o Acquire::https::Timeout=5'

mirrors() { # mirrors PORT...: in priority order, as the runner image lists them
  local n=1 p
  : > "$C/mirrors"
  for p in "$@"; do
    printf 'http://127.0.0.1:%s/\tpriority:%s\n' "$p" "$n" >> "$C/mirrors"
    n=$((n + 1))
  done
}
fresh() { # fresh NAME: a private apt (sources, lists, dpkg state) in $C
  C=$T/case-$1
  mkdir -p "$C"/etc/{apt.conf.d,preferences.d,sources.list.d,trusted.gpg.d} "$C/state/lists/partial" "$C/cache"
  : > "$C/status"
  echo "deb [trusted=yes arch=$arch] mirror+file:$C/mirrors ./" > "$C/etc/sources.list"
  cat > "$C/apt.conf" <<CONF
Dir::Etc "$C/etc";
Dir::State "$C/state";
Dir::State::status "$C/status";
Dir::Cache "$C/cache";
APT::Sandbox::User "$(id -un)";
APT::Architecture "$arch";
APT::Architectures { "$arch"; };
Acquire::http::Proxy "DIRECT";
Acquire::Languages "none";
CONF
  export APT_CONFIG=$C/apt.conf HKX_APT_CACHE=$C/debs HKX_APT_MIRRORS=$C/mirrors
  : > "$T/fast.log"; : > "$T/slow.log"
}
run() { # run MODE: output in $C/out, exit status in rc
  : > "$C/gh"
  GITHUB_OUTPUT=$C/gh bash tools/ci_apt_install.sh "$1" hkx-one hkx-two > "$C/out" 2>&1
  rc=$?
}
both_good() {
  local p
  for p in one two; do cmp -s "$C/debs/hkx-${p}_1_$arch.deb" "$T/repo/hkx-${p}_1_$arch.deb" || return 1; done
}

echo "control: a good first mirror"
fresh control; mirrors "$FAST" "$SLOW"
run resolve; ok "resolve succeeds" test "$rc" = 0
ok "two files to download" has '^count=2$' "$C/gh"
ok "listed with SHA-256 hashes" test "$(grep -cE ' SHA256:[0-9a-f]{64}$' "$C/debs/files.txt")" = 2
key1=$(grep '^key=' "$C/gh")
run download; ok "download succeeds" test "$rc" = 0
ok "both packages arrived intact" both_good
ok "no mirror was dropped" not has 'mirror, dropped' "$C/out"
ok "the second mirror was not asked for a package" not has 'hkx-' "$T/slow.log"

echo "cache: kept, corrupted and unlisted files"
printf 'XYZ' | dd of="$C/debs/hkx-one_1_$arch.deb" bs=1 seek=150000 conv=notrunc 2>/dev/null
ok "control: the corrupted file differs" not both_good
cp "$T/repo/hkx-two_1_$arch.deb" "$C/debs/stale_1_$arch.deb"
: > "$T/fast.log"
run download; ok "download succeeds" test "$rc" = 0
ok "the corrupted file, its size unchanged, was replaced" both_good
ok "it was downloaded again" has 'hkx-one' "$T/fast.log"
ok "the good file was not" not has 'hkx-two' "$T/fast.log"
ok "the unlisted file is gone" not test -e "$C/debs/stale_1_$arch.deb"

echo "slow: a first mirror that sends 10 kB/s"
fresh slow; mirrors "$SLOW" "$FAST"
run resolve; ok "resolve succeeds" test "$rc" = 0
s=$SECONDS; run download; took=$((SECONDS - s))
ok "download succeeds" test "$rc" = 0
ok "both packages arrived intact" both_good
ok "the slow mirror was tried first" has 'hkx-' "$T/slow.log"
ok "it was dropped" has "mirror, dropped: http://127.0.0.1:$SLOW/" "$C/out"
ok "the limit ended it (took $took s; limit 6 s, 30 s or more at its rate)" test "$took" -ge 5 -a "$took" -lt 25

echo "dead: a first mirror that refuses connections"
fresh dead; mirrors "$DEAD" "$FAST"
run resolve; ok "resolve succeeds" test "$rc" = 0
ok "resolve dropped it" has "mirror, dropped: http://127.0.0.1:$DEAD/" "$C/out"
mirrors "$DEAD" "$FAST"
run download; ok "download succeeds" test "$rc" = 0
ok "both packages arrived intact" both_good

echo "no good mirror: the failure is reported"
fresh none; mirrors "$FAST"; run resolve; mirrors "$DEAD"
run download; ok "download fails" not test "$rc" = 0

echo "key: follows the package's content"
fresh same; mirrors "$FAST"; run resolve
ok "same content, same key" test "$(grep '^key=' "$C/gh")" = "$key1"
mkpkg hkx-one c && index
fresh new; mirrors "$FAST"; run resolve
ok "new content, new key" not test "$(grep '^key=' "$C/gh")" = "$key1"
ok "the restore prefix is unchanged" test "$(grep '^prefix=' "$C/gh")" = "prefix=$(sed 's/^key=\(apt-[0-9a-f]*-\).*/\1/' <<<"$key1")"

echo
if [ "$fail" = 0 ]; then echo "*** OK: $pass passed ***"; exit 0; fi
echo "*** FAILED: $fail of $((pass + fail)) ***"
exit 1
