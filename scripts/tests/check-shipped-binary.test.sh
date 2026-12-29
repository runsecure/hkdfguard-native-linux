#!/usr/bin/env bash
# Tests packaging/check-shipped-binary.sh on small shared objects, each missing one thing a shipped
# library must have. Needs bash and a C compiler.
set -euo pipefail

check="$(cd "$(dirname "$0")/../.." && pwd)/packaging/check-shipped-binary.sh"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

library() { # name, note owner, note type, version (none: no note), link arguments...
  local folder="$work/$1" owner="$2" type="$3" version="$4"; shift 4
  mkdir "$folder"
  {
    echo 'int hkdfguard_probe(void) { return 0; }'
    if [[ -n "$version" ]]; then
      cat <<C
__attribute__((used, aligned(4), section(".note.hkdfguard")))
static const struct { unsigned name_size, version_size, type; char name[12]; char version[(${#version} + 3) / 4 * 4]; } note =
  { 10, ${#version}, $type, "$owner", "$version" };
C
    fi
  } > "$folder/library.c"
  "${CC:-cc}" -shared -fPIC -nostdlib "$@" -o "$folder/libhkdfguard.so.1" "$folder/library.c"
  file="$folder/libhkdfguard.so.1"
}
accepts() { # name, text the output must contain
  local out
  out="$("$check" "$file" 2>&1)" || { echo "FAIL $1: $out"; exit 1; }
  [[ "$out" == *"$2"* ]] || { echo "FAIL $1: unexpected output: $out"; exit 1; }
  echo "ok $1"
}
refuses() { # name, text the error must contain
  local out
  if out="$("$check" "$file" 2>&1)"; then echo "FAIL $1: it was accepted"; exit 1; fi
  [[ "$out" == *"$2"* ]] || { echo "FAIL $1: unexpected error: $out"; exit 1; }
  echo "ok $1"
}

library good HKDFGuard 1 0.9.5 -Wl,-z,nodelete
accepts "a library with its note, linked nodelete" "says it is version 0.9.5"
library prerelease HKDFGuard 1 1.0.0-rc.1 -Wl,-z,nodelete
accepts "a pre-release version" "says it is version 1.0.0-rc.1"
library unnoted "" 0 "" -Wl,-z,nodelete
refuses "a library without the note" "has no HKDFGuard version note"
library unversioned HKDFGuard 1 abc -Wl,-z,nodelete
refuses "a note that holds no version" "found 'abc'"
library otherowner HKDFGuarD 1 0.9.5 -Wl,-z,nodelete
refuses "another owner's note" "has no HKDFGuard version note"
library othertype HKDFGuard 2 0.9.5 -Wl,-z,nodelete
refuses "another type of note" "has no HKDFGuard version note"
library deletable HKDFGuard 1 0.9.5
refuses "a library dlclose could unmap" "not linked with -z nodelete"
library testbuild HKDFGuard 1 0.9.5 -Wl,-z,nodelete
printf 'hkdfguard_test_paths' >> "$file"
refuses "a test build" "was built with --cfg hkdfguard_test_paths"

echo "All check-shipped-binary tests passed."
