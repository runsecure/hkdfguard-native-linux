#!/usr/bin/env bash
# Refuses a library or CLI built with `--cfg hkdfguard_test_paths`, and a
# shared library (libhkdfguard.so*) not linked with `-z nodelete`.
#
# That build reads its policy from HKDFGUARD_POLICY_FILE and trusts
# configuration the calling user owns: test harnesses only (see build.rs,
# which refuses it in the release profile). build.rs judges the build it is
# asked for; this judges the file about to ship, whatever profile, flags or
# cache produced it. A test build carries the cfg's name in its own startup
# warning (src/policy.rs); no other build contains the string.
#
# Run on everything that leaves the build: docker/entrypoint-build.sh (the
# standalone binaries), packaging/smoke-test.sh (the installed packages,
# which the overlay images are made from) and packaging/release-assets.sh.
#
# Usage: packaging/check-shipped-binary.sh <file>...
set -euo pipefail

#
# The shared library must carry DF_1_NODELETE (build.rs; spec
# docs/specs/aead-sessions-v1.md §5.10): once a process encrypts or
# decrypts, the library's own threads run its code, so `dlclose` must
# never unmap it. Read with od(1) alone, since this also runs in the
# smoke test's clean base images, which have no binutils: the ELF's
# PT_DYNAMIC segment is scanned for DT_FLAGS_1.

[[ $# -ge 1 ]] || { echo "usage: $0 <file>..." >&2; exit 2; }
marker=hkdfguard_test_paths

# The unsigned little-endian integer of `size` (2 or 8) bytes at `offset`.
le() { od -An -v -t "u$3" -j "$2" -N "$3" "$1" | tr -d ' \n'; }

# Whether the ELF64 little-endian shared object `file` has DF_1_NODELETE.
has_nodelete() {
    local file=$1 phoff phentsize phnum i ph off size tag val
    # \x7fELF, ELFCLASS64 (2), ELFDATA2LSB (1): amd64 and arm64 alike.
    [[ $(od -An -v -t x1 -N 6 "$file" | tr -d ' \n') == 7f454c460201 ]] || {
        echo "error: $file is not a 64-bit little-endian ELF file" >&2
        return 1
    }
    phoff=$(le "$file" 32 8) phentsize=$(le "$file" 54 2) phnum=$(le "$file" 56 2)
    for ((i = 0; i < phnum; i++)); do
        ph=$((phoff + i * phentsize))
        [[ $(od -An -v -t u4 -j "$ph" -N 4 "$file" | tr -d ' \n') == 2 ]] || continue # PT_DYNAMIC
        off=$(le "$file" $((ph + 8)) 8) size=$(le "$file" $((ph + 32)) 8)
        # Each entry: d_tag, d_val, 8 bytes each. DT_FLAGS_1 = 0x6ffffffb;
        # DF_1_NODELETE = 0x8.
        while read -r tag val; do
            if ((tag == 0x6ffffffb)); then
                (((val & 0x8) != 0)) && return 0
                return 1
            fi
        done < <(od -An -v -t u8 -w16 -j "$off" -N "$size" "$file")
        return 1
    done
    return 1
}

for file in "$@"; do
    [[ -f "$file" ]] || { echo "error: $file: no such file" >&2; exit 1; }
    # -a: a binary is searched as text. -F: the marker is not a pattern.
    if grep -a -q -F "$marker" "$file"; then
        echo "error: $file was built with --cfg $marker: a test build, which honors HKDFGUARD_POLICY_FILE." >&2
        echo "       It must never ship. Rebuild without that cfg in RUSTFLAGS." >&2
        exit 1
    fi
    echo "ok: $file is not a test build"
    case $(basename "$file") in
    libhkdfguard.so*)
        if ! has_nodelete "$file"; then
            echo "error: $file is not linked with -z nodelete (no DF_1_NODELETE): dlclose could unmap it while" >&2
            echo "       its session threads still run. build.rs adds the flag; check the link arguments." >&2
            exit 1
        fi
        echo "ok: $file is linked with -z nodelete"
        ;;
    esac
done
