#!/usr/bin/env python3
"""What .github/workflows/release.yml checks and records around a release.

Standard library only; run it with `python3 -I`.

  digest <dir>
      Prints the SHA-256 digest of a directory's files: of one line
      "<sha256>  <path>" per regular file, sorted by path. A job computes it
      before uploading an artifact and passes it on as a job output; every
      job that downloads the artifact checks it, so no other job in the run
      can replace the artifact under the same name.

  check-digest <dir> <expected> <what>
      Fails unless <dir>'s digest is <expected>.

  artifact-ids <packages-json> <binaries-json> [<prefix>]
      Prints, comma-separated, the ids of the build workflow's artifacts
      (those whose names start with <prefix>, if given; several prefixes
      may be given, comma-separated), from its
      `packages` and `binaries` outputs. Fails unless there is one for every
      target the release needs.

  check-downloads <dir> <packages-json> <binaries-json> [<prefix>]
      Fails unless <dir> holds exactly those artifacts, one directory each,
      each with the digest its build job reported.

  write <assets-dir>
      Writes <assets-dir>/release-manifest.json: the version, repository,
      commit and run, and the SHA-256 of every release asset. Fails unless
      the directory holds exactly the assets a release must have.

  check <assets-dir> [--allow <name>]...
      Fails unless the manifest is well formed, is for this version,
      repository, commit and run, and names exactly the assets present with
      the SHA-256 each has; and SHA256SUMS agrees. Any other file fails it,
      except those named with --allow.

  record <assets-dir>
      Writes <assets-dir>/release-record.json from what the jobs reported:
      the tag object, the release branch, the approvals and what happened to
      each overlay image. Fails, rather than record success, if any image
      was not reported as published.

write, check and record read VERSION, COMMIT, REPOSITORY and RUN_ID from
the environment; record also reads TAG_OBJECT, BRANCH, IMAGES (the publish
job's JSON) and APPROVALS (the run's approvals, as the REST API returns
them; may be empty).

The targets come from packaging/build-packages.sh (DISTROS, ARCHES), which
the build workflow's matrix follows.
"""

import hashlib
import json
import os
import re
import sys
from pathlib import Path

MANIFEST = "release-manifest.json"
RECORD = "release-record.json"
SHA256SUMS = "SHA256SUMS"
IMAGES = ("hkdfguard-overlay", "hkdfguard-overlay-dev")
PUBLISHED = ("pushed", "already-published-identical")
VERSION_RE = re.compile(r"^[0-9]+\.[0-9]+\.[0-9]+$")
HEX64 = re.compile(r"^[0-9a-f]{64}$")
SHA40 = re.compile(r"^[0-9a-f]{40}$")
ROOT = Path(__file__).resolve().parent.parent


class Refused(Exception):
    pass


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def targets():
    """(distros, arches) from build-packages.sh's defaults."""
    text = (ROOT / "packaging" / "build-packages.sh").read_text(encoding="utf-8")
    found = {}
    for var in ("DISTROS", "ARCHES"):
        m = re.search(r'^%s=\$\{%s:-"([^"]+)"\}$' % (var, var), text, re.M)
        if not m:
            raise Refused("packaging/build-packages.sh has no default %s" % var)
        found[var] = m.group(1).split()
    return found["DISTROS"], found["ARCHES"]


def build_artifact_names():
    distros, arches = targets()
    return [f"packages-{d}-{a}" for d in distros for a in arches] + [f"binaries-{a}" for a in arches]


def asset_names(version):
    distros, arches = targets()
    names = [f"hkdfguard-{version}-{d}-{a}.tar.gz" for d in distros for a in arches]
    for a in arches:
        names += [f"hkdfguard-{version}-linux-{a}.tar.gz", f"hkdfguard-pipeline-{version}-linux-{a}.tar.gz"]
    return sorted(names + [SHA256SUMS])


def tree_files(root):
    root = Path(root)
    if not root.is_dir():
        raise Refused(f"{root} is not a directory")
    files = []
    for dirpath, dirnames, filenames in os.walk(root):
        for name in dirnames + filenames:
            path = Path(dirpath) / name
            if path.is_symlink():
                raise Refused(f"{path} is a symbolic link")
        for name in filenames:
            path = Path(dirpath) / name
            if not path.is_file():
                raise Refused(f"{path} is not a regular file")
            files.append(path.relative_to(root).as_posix())
    if not files:
        raise Refused(f"{root} holds no files")
    return sorted(files)


def digest(root):
    lines = "".join(f"{sha256_file(Path(root) / rel)}  {rel}\n" for rel in tree_files(root))
    return hashlib.sha256(lines.encode("utf-8")).hexdigest()


def check_digest(root, expected, what):
    if not HEX64.match(expected or ""):
        raise Refused(f"no valid digest was passed on for {what}")
    actual = digest(root)
    if actual != expected:
        raise Refused(f"{what} has digest {actual}, not the {expected} the job that uploaded it reported")
    print(f"{what}: digest {actual} as reported")


def build_artifacts(packages_json, binaries_json, prefix=""):
    """{name: (id, digest)} for every artifact the release needs."""
    outputs = {}
    for text in (packages_json, binaries_json):
        try:
            value = json.loads(text)
        except ValueError as e:
            raise Refused(f"the build workflow's outputs are not JSON: {e}")
        if not isinstance(value, dict):
            raise Refused("the build workflow's outputs are not a JSON object")
        outputs.update(value)
    prefixes = tuple(prefix.split(","))
    found = {}
    for name in build_artifact_names():
        if not name.startswith(prefixes):
            continue
        # Output names can't hold '.', so ubuntu24.04 is passed on as ubuntu24_04.
        value = outputs.get(name.replace(".", "_"), "")
        m = re.match(r"^([0-9]+) ([0-9a-f]{64})$", value)
        if not m:
            raise Refused(f"the build workflow reported no artifact id and digest for {name} (got '{value}')")
        found[name] = (m.group(1), m.group(2))
    if not found:
        raise Refused(f"no artifact the release needs starts with '{prefix}'")
    return found


def check_downloads(root, artifacts):
    present = sorted(p.name for p in Path(root).iterdir())
    if present != sorted(artifacts):
        raise Refused(f"{root} holds {present}, not exactly {sorted(artifacts)}")
    for name, (_, expected) in sorted(artifacts.items()):
        check_digest(Path(root) / name, expected, name)


def env(name, pattern=None):
    value = os.environ.get(name, "")
    if not value or (pattern and not re.match(pattern, value)):
        raise Refused(f"{name} is not set to a valid value (got '{value}')")
    return value


def release_env():
    return {
        "version": env("VERSION", VERSION_RE.pattern),
        "commit": env("COMMIT", SHA40.pattern),
        "repository": env("REPOSITORY", r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$"),
        "run": env("RUN_ID", r"^[0-9]+$"),
    }


def write_json(path, value):
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        json.dump(value, f, indent=2)
        f.write("\n")


def check_sha256sums(assets, expected_names):
    tarballs = sorted(n for n in expected_names if n != SHA256SUMS)
    listed = {}
    for line in (Path(assets) / SHA256SUMS).read_text(encoding="utf-8").splitlines():
        m = re.match(r"^([0-9a-f]{64})  (\S+)$", line)
        if not m or m.group(2) in listed:
            raise Refused(f"{SHA256SUMS} has a malformed or repeated line: '{line}'")
        listed[m.group(2)] = m.group(1)
    if sorted(listed) != tarballs:
        raise Refused(f"{SHA256SUMS} lists {sorted(listed)}, not exactly the release's tarballs")
    for name, sha in listed.items():
        if sha256_file(Path(assets) / name) != sha:
            raise Refused(f"{name} doesn't match its line in {SHA256SUMS}")


def write_manifest(assets):
    e = release_env()
    expected = asset_names(e["version"])
    present = sorted(p.name for p in Path(assets).iterdir())
    if present != expected:
        missing = sorted(set(expected) - set(present))
        extra = sorted(set(present) - set(expected))
        raise Refused(f"the release assets are not the expected set: missing {missing}, unexpected {extra}")
    tree_files(assets)  # regular files only
    check_sha256sums(assets, expected)
    manifest = {
        "schema_version": 1,
        "version": "v" + e["version"],
        "source": {"repository": e["repository"], "commit": e["commit"], "branch": "main"},
        "build_run": e["run"],
        "artifacts": [{"name": n, "sha256": sha256_file(Path(assets) / n)} for n in expected],
    }
    write_json(Path(assets) / MANIFEST, manifest)
    print(f"{MANIFEST} names {len(expected)} assets of v{e['version']} at {e['commit']}")


def check_manifest(assets, allow=()):
    e = release_env()
    path = Path(assets) / MANIFEST
    if not path.is_file():
        raise Refused(f"there is no {MANIFEST}")
    try:
        manifest = json.loads(path.read_text(encoding="utf-8"))
    except ValueError as err:
        raise Refused(f"{MANIFEST} is not valid JSON: {err}")
    if not isinstance(manifest, dict) or not isinstance(manifest.get("source"), dict):
        raise Refused(f"{MANIFEST} is not a release manifest")
    source = manifest["source"]
    fields = {
        "schema_version": (manifest.get("schema_version"), 1),
        "version": (manifest.get("version"), "v" + e["version"]),
        "source.repository": (source.get("repository"), e["repository"]),
        "source.commit": (source.get("commit"), e["commit"]),
        "source.branch": (source.get("branch"), "main"),
        "build_run": (manifest.get("build_run"), e["run"]),
    }
    for field, (actual, wanted) in fields.items():
        if actual != wanted or type(actual) is not type(wanted):
            raise Refused(f"{MANIFEST}'s {field} is {actual!r}, not {wanted!r}")
    expected = asset_names(e["version"])
    artifacts = manifest.get("artifacts")
    if not isinstance(artifacts, list):
        raise Refused(f"{MANIFEST} has no artifacts list")
    listed = {}
    for artifact in artifacts:
        if not isinstance(artifact, dict) or set(artifact) != {"name", "sha256"}:
            raise Refused(f"{MANIFEST} has a malformed artifact entry: {artifact!r}")
        name, sha = artifact["name"], artifact["sha256"]
        if name not in expected:
            raise Refused(f"{MANIFEST} names '{name}', which isn't one of this release's assets")
        if name in listed:
            raise Refused(f"{MANIFEST} names {name} twice")
        if not isinstance(sha, str) or not HEX64.match(sha):
            raise Refused(f"{MANIFEST} has no valid SHA-256 for {name}")
        listed[name] = sha
    present = sorted(p.name for p in Path(assets).iterdir())
    for name in expected:
        if name not in listed:
            raise Refused(f"{MANIFEST} doesn't name {name}")
        if name not in present:
            raise Refused(f"{name} is missing")
        actual = sha256_file(Path(assets) / name)
        if actual != listed[name]:
            raise Refused(f"{name} has SHA-256 {actual}, but {MANIFEST} names {listed[name]}")
    check_sha256sums(assets, expected)
    extra = sorted(set(present) - set(expected) - {MANIFEST} - set(allow))
    if extra:
        raise Refused(f"unexpected files beside the release assets: {', '.join(extra)}")
    tree_files(assets)
    print(f"{MANIFEST} matches all {len(expected)} assets of v{e['version']}")


def write_record(assets):
    e = release_env()
    tag_object = env("TAG_OBJECT", SHA40.pattern)
    branch = env("BRANCH")
    if branch != "release/" + e["version"]:
        raise Refused(f"BRANCH is '{branch}', not release/{e['version']}")
    try:
        images = json.loads(env("IMAGES"))
    except ValueError as err:
        raise Refused(f"IMAGES is not JSON: {err}")
    published = {}
    for image in IMAGES:
        entry = images.get(image) if isinstance(images, dict) else None
        if not isinstance(entry, dict):
            raise Refused(f"the publish job reported nothing for {image}")
        if entry.get("result") not in PUBLISHED:
            raise Refused(f"the publish job didn't report {image} as published (it reported {entry.get('result')!r})")
        if not re.match(r"^sha256:[0-9a-f]{64}$", str(entry.get("digest", ""))):
            raise Refused(f"the publish job reported no digest for {image}")
        published[image] = {"reference": entry.get("reference"), "digest": entry["digest"], "result": entry["result"]}
    approvals = []
    text = os.environ.get("APPROVALS", "").strip()
    if text:
        try:
            raw = json.loads(text)
        except ValueError as err:
            raise Refused(f"APPROVALS is not JSON: {err}")
        for approval in raw if isinstance(raw, list) else []:
            approvals.append({
                "environments": [env_.get("name") for env_ in approval.get("environments", [])],
                "user": (approval.get("user") or {}).get("login"),
                "state": approval.get("state"),
                "comment": approval.get("comment") or "",
            })
    manifest = Path(assets) / MANIFEST
    if not manifest.is_file():
        raise Refused(f"there is no {MANIFEST} to record")
    record = {
        "schema_version": 1,
        "release_version": "v" + e["version"],
        "repository": e["repository"],
        "source_commit": e["commit"],
        "release_run": e["run"],
        "tag": "v" + e["version"],
        "tag_object": tag_object,
        # release-tag.sh fails unless the tag verifies; the publish job
        # reports a tag object only once it has.
        "tag_signature_verified": True,
        "release_branch": branch,
        "manifest_sha256": sha256_file(manifest),
        "approvals": approvals,
        "publishing": {"ghcr": published},
    }
    write_json(Path(assets) / RECORD, record)
    print(f"{RECORD} written")


def main(argv):
    if not argv:
        print(__doc__, file=sys.stderr)
        return 2
    cmd, args = argv[0], argv[1:]
    if cmd == "digest" and len(args) == 1:
        print(digest(args[0]))
    elif cmd == "check-digest" and len(args) == 3:
        check_digest(*args)
    elif cmd == "artifact-ids" and len(args) in (2, 3):
        print(",".join(i for i, _ in build_artifacts(*args).values()))
    elif cmd == "check-downloads" and len(args) in (3, 4):
        check_downloads(args[0], build_artifacts(*args[1:]))
    elif cmd == "write" and len(args) == 1:
        write_manifest(args[0])
    elif cmd == "check" and len(args) >= 1:
        allow, rest = [], args[1:]
        while rest:
            if rest[0] != "--allow" or len(rest) < 2:
                print(__doc__, file=sys.stderr)
                return 2
            allow.append(rest[1])
            rest = rest[2:]
        check_manifest(args[0], allow)
    elif cmd == "record" and len(args) == 1:
        write_record(args[0])
    else:
        print(__doc__, file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1:]))
    except Refused as e:
        print(f"::error::{e}", file=sys.stderr)
        sys.exit(1)
