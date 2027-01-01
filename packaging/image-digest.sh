#!/usr/bin/env bash
# Prints the digest of an image's top-level manifest -- the image index, for
# the multi-platform overlay images -- as sha256:<hex>.
#
#   packaging/image-digest.sh <registry>/<name>:<tag>
#       As the registry serves it. Exits 3, printing nothing, only if the
#       registry says the tag isn't there. Any other failure (an outage, a
#       rate limit, a login that didn't take) exits 1: it leaves the
#       question open, and is never read as "absent", so a released tag is
#       never pushed over because a lookup failed.
#
#   packaging/image-digest.sh oci-archive:<file>
#       Of the one manifest the archive's index.json names (what
#       `docker buildx build --output type=oci` writes): the digest
#       `skopeo copy --all --preserve-digests` will push it under.
#
# Uses skopeo, which reads its own login or docker's.
set -euo pipefail

[[ $# -eq 1 ]] || { echo "usage: $0 <registry/name:tag> | oci-archive:<file>" >&2; exit 2; }

case "$1" in
oci-archive:*)
    tar -xOf "${1#oci-archive:}" index.json | python3 -I -c '
import json, re, sys
manifests = json.load(sys.stdin).get("manifests", [])
if len(manifests) != 1 or not re.fullmatch(r"sha256:[0-9a-f]{64}", manifests[0].get("digest", "")):
    sys.exit("the archive must name exactly one manifest, by its sha256 digest")
print(manifests[0]["digest"])'
    ;;
*)
    raw=$(mktemp) err=$(mktemp)
    trap 'rm -f "$raw" "$err"' EXIT
    # --raw: the bytes the registry serves, so their SHA-256 is the digest.
    # To a file, not through $(...), which would strip trailing newlines.
    if skopeo inspect --raw --retry-times 3 "docker://$1" >"$raw" 2>"$err"; then
        echo "sha256:$(sha256sum <"$raw" | cut -d' ' -f1)"
        exit 0
    fi
    if grep -qiE 'manifest unknown|name unknown|not found' "$err"; then
        exit 3
    fi
    echo "could not tell whether $1 exists:" >&2
    cat "$err" >&2
    exit 1
    ;;
esac
