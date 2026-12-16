#!/usr/bin/env python3
"""Cuts the NIST ACVP ML-KEM and ML-DSA vector files down to what
docs/specs/dek-delivery-v1.md §12.1 asks for: ML-KEM-1024 and ML-DSA-87
only, and for ML-DSA the pure (not pre-hashed) cases -- the external
interface with its context strings, and the external-mu cases, since an
envelope may be signed from mu (spec §4.3).

Nothing is computed here: every value is copied from NIST's file, under
NIST's own field names. Fields no test reads are dropped to keep the tree
small (the private key from verification cases, the public key from
signing cases, and so on).

Usage, from the repository root (REV is a commit of usnistgov/ACVP-Server):

    python3 tests/data/acvp/filter.py REV

It downloads gen-val/json-files/<name>/internalProjection.json at REV for
each file below and rewrites tests/data/acvp/*.json and SOURCE.txt.
"""
import json
import pathlib
import sys
import urllib.request

REPO = "usnistgov/ACVP-Server"
HERE = pathlib.Path(__file__).resolve().parent

# name -> (group filter, fields kept per test)
FILES = {
    "ML-KEM-keyGen-FIPS203": (
        lambda g: g["parameterSet"] == "ML-KEM-1024",
        ["tcId", "d", "z", "ek", "dk"],
    ),
    "ML-KEM-encapDecap-FIPS203": (
        lambda g: g["parameterSet"] == "ML-KEM-1024",
        # encapsulation: ek, m -> c, k. decapsulation: dk, c -> k (implicit
        # rejection included). The two key checks: ek or dk -> testPassed.
        {
            "encapsulation": ["tcId", "ek", "m", "c", "k"],
            "decapsulation": ["tcId", "testPassed", "reason", "dk", "c", "k"],
            "decapsulationKeyCheck": ["tcId", "testPassed", "reason", "dk"],
            "encapsulationKeyCheck": ["tcId", "testPassed", "reason", "ek"],
        },
    ),
    "ML-DSA-keyGen-FIPS204": (
        lambda g: g["parameterSet"] == "ML-DSA-87",
        ["tcId", "seed", "pk", "sk"],
    ),
    "ML-DSA-sigGen-FIPS204": (
        lambda g: g["parameterSet"] == "ML-DSA-87"
        and ((g["signatureInterface"] == "external" and g["preHash"] == "pure") or g["externalMu"]),
        ["tcId", "sk", "message", "context", "mu", "rnd", "signature"],
    ),
    "ML-DSA-sigVer-FIPS204": (
        lambda g: g["parameterSet"] == "ML-DSA-87"
        and ((g["signatureInterface"] == "external" and g["preHash"] == "pure") or g["externalMu"]),
        ["tcId", "testPassed", "reason", "pk", "message", "context", "mu", "signature"],
    ),
}


def main():
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    rev = sys.argv[1]
    for name, (wanted, fields) in FILES.items():
        url = f"https://raw.githubusercontent.com/{REPO}/{rev}/gen-val/json-files/{name}/internalProjection.json"
        with urllib.request.urlopen(url) as response:
            doc = json.load(response)
        groups = []
        for group in doc["testGroups"]:
            if not wanted(group):
                continue
            keep = fields[group["function"]] if isinstance(fields, dict) else fields
            out = {k: v for k, v in group.items() if k != "tests"}
            out["tests"] = [{k: t[k] for k in keep if k in t} for t in group["tests"]]
            groups.append(out)
        if not groups:
            sys.exit(f"{name}: no test group matched")
        cut = {
            "source": url,
            "algorithm": doc["algorithm"],
            "mode": doc["mode"],
            "revision": doc["revision"],
            "testGroups": groups,
        }
        with open(HERE / f"{name}.json", "w") as f:
            # One test per line: a diff of a re-run shows which cases changed.
            f.write('{\n')
            for k in ("source", "algorithm", "mode", "revision"):
                f.write(f' {json.dumps(k)}: {json.dumps(cut[k])},\n')
            f.write(' "testGroups": [\n')
            for gi, group in enumerate(groups):
                head = {k: v for k, v in group.items() if k != "tests"}
                f.write("  " + json.dumps(head)[:-1] + ', "tests": [\n')
                for ti, test in enumerate(group["tests"]):
                    f.write("   " + json.dumps(test) + (",\n" if ti + 1 < len(group["tests"]) else "\n"))
                f.write("  ]}" + (",\n" if gi + 1 < len(groups) else "\n"))
            f.write(" ]\n}\n")
        print(f"{name}: {len(groups)} groups, {sum(len(g['tests']) for g in groups)} tests")
    (HERE / "SOURCE.txt").write_text(
        "NIST ACVP known-answer vectors for ML-KEM-1024 (FIPS 203) and ML-DSA-87 (FIPS 204).\n"
        "\n"
        f"Source:   https://github.com/{REPO}, gen-val/json-files/<name>/internalProjection.json\n"
        f"Revision: {rev}\n"
        "\n"
        "Cut down by filter.py in this directory, which copies values and computes none;\n"
        "see its header for what is kept. To refresh: python3 tests/data/acvp/filter.py <revision>\n"
        "\n"
        "Run by the `delivery::acvp` unit tests (docs/specs/dek-delivery-v1.md §12.1) against the\n"
        "exact ml-kem and ml-dsa versions Cargo.toml pins: a crate bump that changes any output\n"
        "fails the build.\n"
    )


if __name__ == "__main__":
    main()
