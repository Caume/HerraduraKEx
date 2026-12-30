#!/usr/bin/env bash
# tools/ci_apt_install.sh — CI's apt installs, cached and with a mirror fallback
# (TODO #492).  Called by .github/actions/apt-install; not for use by hand.
#
#   resolve PKG...   apt-get update, then list the files apt would download and
#                    write count, key and prefix (the cache key) to GITHUB_OUTPUT
#   download PKG...  drop cached files that are not in that list or do not match
#                    apt's hash, then download the rest: at most
#                    HKX_APT_DOWNLOAD_LIMIT seconds from the configured mirrors,
#                    then once more without the first one
#   install PKG...   install from those files
#
# apt itself accepts a file already in its archive directory by SIZE alone, so
# `download` compares hashes before apt sees a cached file.
#
# APT_RETRY comes from the workflow's env (TODO #476).  tests/build/test_ci_apt.sh
# runs resolve and download against local mirrors, one of them slow, with
# HKX_APT_SUDO= (no root) and the paths below pointed at a scratch directory.
set -euo pipefail

: "${APT_RETRY:?the workflow env must set APT_RETRY (TODO #476)}"
SUDO=${HKX_APT_SUDO-sudo}
DIR=${HKX_APT_CACHE:-${HOME:?}/.cache/hkx-apt}
MIRRORS=${HKX_APT_MIRRORS:-/etc/apt/apt-mirrors.txt}
UPDATE_LIMIT=${HKX_APT_UPDATE_LIMIT:-120}
DOWNLOAD_LIMIT=${HKX_APT_DOWNLOAD_LIMIT:-300}
LIST=$DIR/files.txt

mode=${1:-}
[ $# -ge 2 ] || { echo "usage: $0 resolve|download|install PKG..." >&2; exit 2; }
shift

# aptget LIMIT ARG...: one bounded apt-get call; LIMIT 0 leaves it to the step's
# timeout-minutes.
aptget() {
  local limit=$1
  shift
  $SUDO timeout -k 10 "$limit" apt-get $APT_RETRY -o "Dir::Cache::archives=$DIR/" "$@"
}

# Remove the first mirror from the list.  The package lists stay valid, because
# the sources name the mirror list, not a mirror.
drop_first_mirror() {
  if [ -f "$MIRRORS" ] && [ "$(grep -c . "$MIRRORS")" -gt 1 ]; then
    echo "::warning::slow or failing mirror, dropped: $(head -n 1 "$MIRRORS")"
    $SUDO sed -i 1d "$MIRRORS"
  else
    echo "::warning::slow or failing mirror, and no other in $MIRRORS; trying it again"
  fi
}

mkdir -p "$DIR/partial"
case "$mode" in
  resolve)
    # Error-Mode=any: by default `update` exits 0 with a mirror's files missing.
    # Only for the first try; the second keeps apt's default, so an unrelated
    # repository on the image being down does not fail the job.
    if ! aptget "$UPDATE_LIMIT" -o APT::Update::Error-Mode=any update; then
      drop_first_mirror
      aptget 0 update
    fi
    rm -f "${DIR:?}"/*.deb
    # Lines are: 'URI' file size HASH:hex.  Without ForceHash the hash is MD5.
    uris=$(aptget 0 -o Acquire::ForceHash=SHA256 --print-uris -qq install -y --no-install-recommends "$@")
    { grep "^'" <<<"$uris" || true; } | cut -d' ' -f2- | sort > "$LIST"
    prefix=apt-$(printf '%s\n' "$@" | sort | sha256sum | cut -c1-16)-
    {
      echo "count=$(wc -l < "$LIST")"
      echo "prefix=$prefix"
      echo "key=$prefix$(sha256sum < "$LIST" | cut -c1-32)"
    } | tee -a "${GITHUB_OUTPUT:-/dev/null}"
    ;;
  download)
    [ -f "$LIST" ] || { echo "$0: run resolve first" >&2; exit 2; }
    total=0 cached=0
    declare -A keep=()
    while read -r file size hash; do
      total=$((total + size))
      [ -f "$DIR/$file" ] || continue
      case "$hash" in
        SHA256:*) got=$(sha256sum < "$DIR/$file") ;;
        *) got= ;;                      # nothing to hold it to
      esac
      if [ -n "$got" ] && [ "${got%% *}" = "${hash#*:}" ]; then
        keep[$file]=1
        cached=$((cached + size))
      else
        echo "::warning::cached $file does not match apt's hash; downloading it"
      fi
    done < "$LIST"
    for f in "$DIR"/*.deb; do
      [ -e "$f" ] || continue
      [ -n "${keep[${f##*/}]:-}" ] || rm -f "${f:?}"
    done
    echo "apt: $(wc -l < "$LIST") file(s), $((total / 1000000)) MB, of which $((cached / 1000000)) MB cached"
    get=(install -y --no-install-recommends --download-only "$@")
    if ! aptget "$DOWNLOAD_LIMIT" "${get[@]}"; then
      drop_first_mirror
      aptget 0 "${get[@]}"
    fi
    ;;
  install)
    aptget 0 install -y --no-install-recommends "$@"
    ;;
  *)
    echo "$0: unknown mode '$mode'" >&2
    exit 2
    ;;
esac
