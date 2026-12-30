#!/usr/bin/env python3
"""Tests packaging/release_manifest.py by running it, as release.yml does.

Run: python3 -I scripts/tests/test_release_manifest.py
"""

import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
SCRIPT = ROOT / "packaging" / "release_manifest.py"
VERSION = "1.2.3"
COMMIT = "a" * 40
ENV = {"VERSION": VERSION, "COMMIT": COMMIT, "REPOSITORY": "o/r", "RUN_ID": "42"}


def targets():
    text = (ROOT / "packaging" / "build-packages.sh").read_text(encoding="utf-8")
    distros = re.search(r'^DISTROS=\$\{DISTROS:-"([^"]+)"\}$', text, re.M).group(1).split()
    arches = re.search(r'^ARCHES=\$\{ARCHES:-"([^"]+)"\}$', text, re.M).group(1).split()
    return distros, arches


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


class ReleaseManifestTests(unittest.TestCase):
    def setUp(self):
        self.work = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.work)

    def run_script(self, *args, env=None, ok=True, error=None):
        full_env = dict(os.environ, **ENV)
        full_env.update(env or {})
        result = subprocess.run([sys.executable, "-I", str(SCRIPT), *map(str, args)],
                                capture_output=True, text=True, env=full_env)
        if ok:
            self.assertEqual(result.returncode, 0, result.stderr)
        else:
            self.assertNotEqual(result.returncode, 0, "it succeeded: " + result.stdout)
            if error:
                self.assertIn(error, result.stderr)
        return result.stdout.strip()

    def assets(self):
        out = self.work / "assets"
        out.mkdir()
        distros, arches = targets()
        names = [f"hkdfguard-{VERSION}-{d}-{a}.tar.gz" for d in distros for a in arches]
        for a in arches:
            names += [f"hkdfguard-{VERSION}-linux-{a}.tar.gz", f"hkdfguard-pipeline-{VERSION}-linux-{a}.tar.gz"]
        for n in names:
            (out / n).write_bytes(n.encode() * 3)
        (out / "SHA256SUMS").write_text("".join(f"{sha(out / n)}  {n}\n" for n in sorted(names)))
        return out

    def manifest(self, out):
        self.run_script("write", out)
        return json.loads((out / "release-manifest.json").read_text())

    def edit_manifest(self, out, change):
        path = out / "release-manifest.json"
        value = json.loads(path.read_text())
        change(value)
        path.write_text(json.dumps(value))

    # -- digest -----------------------------------------------------------

    def test_digest_covers_names_and_contents(self):
        d = self.work / "d"
        (d / "sub").mkdir(parents=True)
        (d / "a").write_text("one")
        (d / "sub" / "b").write_text("two")
        first = self.run_script("digest", d)
        self.assertRegex(first, r"^[0-9a-f]{64}$")
        self.run_script("check-digest", d, first, "d")
        (d / "sub" / "b").write_text("tw0")
        self.run_script("check-digest", d, first, "d", ok=False, error="not the")
        (d / "sub" / "b").write_text("two")
        (d / "sub" / "b").rename(d / "sub" / "c")
        self.run_script("check-digest", d, first, "d", ok=False, error="not the")
        (d / "sub" / "c").rename(d / "sub" / "b")
        (d / "extra").write_text("")
        self.run_script("check-digest", d, first, "d", ok=False, error="not the")

    def test_digest_refuses_a_missing_expected_value(self):
        d = self.work / "d"
        d.mkdir()
        (d / "a").write_text("x")
        self.run_script("check-digest", d, "", "d", ok=False, error="no valid digest")

    def test_digest_refuses_an_empty_directory(self):
        (self.work / "empty").mkdir()
        self.run_script("digest", self.work / "empty", ok=False, error="holds no files")

    @unittest.skipIf(os.name == "nt", "symbolic links need privileges on Windows")
    def test_digest_refuses_a_symbolic_link(self):
        d = self.work / "d"
        d.mkdir()
        (d / "a").write_text("x")
        (d / "link").symlink_to("a")
        self.run_script("digest", d, ok=False, error="symbolic link")

    # -- build artifacts --------------------------------------------------

    def build_outputs(self, root=None):
        distros, arches = targets()
        packages, binaries = {}, {}
        n = 100
        for d in distros:
            for a in arches:
                name = f"packages-{d}-{a}"
                digest = "0" * 64
                if root:
                    (root / name).mkdir(parents=True)
                    (root / name / "pkg.deb").write_text(name)
                    digest = self.run_script("digest", root / name)
                packages[name.replace(".", "_")] = f"{n} {digest}"
                n += 1
        for a in arches:
            name = f"binaries-{a}"
            digest = "0" * 64
            if root:
                (root / name).mkdir(parents=True)
                (root / name / "hkdfguard").write_text(name)
                digest = self.run_script("digest", root / name)
            binaries[name] = f"{n} {digest}"
            n += 1
        return packages, binaries

    def test_artifact_ids_lists_every_target(self):
        packages, binaries = self.build_outputs()
        ids = self.run_script("artifact-ids", json.dumps(packages), json.dumps(binaries)).split(",")
        distros, arches = targets()
        self.assertEqual(len(ids), len(distros) * len(arches) + len(arches))

    def test_artifact_ids_with_a_prefix(self):
        packages, binaries = self.build_outputs()
        ids = self.run_script("artifact-ids", json.dumps(packages), json.dumps(binaries), "packages-ubuntu24.04-")
        self.assertEqual(len(ids.split(",")), len(targets()[1]))

    def test_artifact_ids_with_several_prefixes(self):
        packages, binaries = self.build_outputs()
        ids = self.run_script("artifact-ids", json.dumps(packages), json.dumps(binaries),
                              "packages-el10-,packages-sles16-,binaries-")
        self.assertEqual(len(ids.split(",")), 3 * len(targets()[1]))

    def test_artifact_ids_refuses_a_missing_target(self):
        packages, binaries = self.build_outputs()
        del packages["packages-ubuntu24_04-arm64"]
        self.run_script("artifact-ids", json.dumps(packages), json.dumps(binaries),
                        ok=False, error="packages-ubuntu24.04-arm64")

    def test_artifact_ids_refuses_a_malformed_value(self):
        packages, binaries = self.build_outputs()
        binaries["binaries-amd64"] = "12,13 " + "0" * 64
        self.run_script("artifact-ids", json.dumps(packages), json.dumps(binaries), ok=False, error="binaries-amd64")
        self.run_script("artifact-ids", "not json", json.dumps(binaries), ok=False, error="not JSON")

    def test_check_downloads(self):
        root = self.work / "dl"
        packages, binaries = self.build_outputs(root)
        p, b = json.dumps(packages), json.dumps(binaries)
        self.run_script("check-downloads", root, p, b)
        (root / "binaries-arm64" / "hkdfguard").write_text("replaced")
        self.run_script("check-downloads", root, p, b, ok=False, error="binaries-arm64 has digest")

    def test_check_downloads_refuses_an_extra_artifact(self):
        root = self.work / "dl"
        packages, binaries = self.build_outputs(root)
        (root / "binaries-riscv64").mkdir()
        self.run_script("check-downloads", root, json.dumps(packages), json.dumps(binaries),
                        ok=False, error="not exactly")

    # -- manifest ---------------------------------------------------------

    def test_write_then_check(self):
        out = self.assets()
        manifest = self.manifest(out)
        self.assertEqual(manifest["version"], "v1.2.3")
        self.assertEqual(manifest["source"], {"repository": "o/r", "commit": COMMIT, "branch": "main"})
        self.assertEqual(manifest["build_run"], "42")
        self.assertEqual(len(manifest["artifacts"]), len(list(out.iterdir())) - 1)
        self.run_script("check", out)

    def test_write_refuses_a_missing_asset(self):
        out = self.assets()
        next(out.glob("hkdfguard-pipeline-*")).unlink()
        self.run_script("write", out, ok=False, error="missing ['hkdfguard-pipeline")

    def test_write_refuses_an_extra_asset(self):
        out = self.assets()
        (out / "notes.txt").write_text("")
        self.run_script("write", out, ok=False, error="unexpected ['notes.txt']")

    def test_write_refuses_a_wrong_sha256sums(self):
        out = self.assets()
        next(out.glob("*-linux-amd64.tar.gz")).write_text("changed")
        self.run_script("write", out, ok=False, error="doesn't match its line")

    def test_write_refuses_a_bad_environment(self):
        out = self.assets()
        self.run_script("write", out, env={"VERSION": "1.2.3-rc.1"}, ok=False, error="VERSION")
        self.run_script("write", out, env={"COMMIT": "main"}, ok=False, error="COMMIT")

    def test_check_refuses_a_modified_asset(self):
        out = self.assets()
        self.manifest(out)
        victim = next(out.glob("*-el10-amd64.tar.gz"))
        victim.write_bytes(b"modified")
        self.run_script("check", out, ok=False, error=f"{victim.name} has SHA-256")

    def test_check_refuses_a_modified_asset_and_manifest_without_sha256sums(self):
        out = self.assets()
        self.manifest(out)
        victim = next(out.glob("*-el10-amd64.tar.gz"))
        victim.write_bytes(b"modified")
        self.edit_manifest(out, lambda m: [a.update(sha256=sha(victim)) for a in m["artifacts"] if a["name"] == victim.name])
        self.run_script("check", out, ok=False, error="doesn't match its line in SHA256SUMS")

    def test_check_refuses_a_missing_asset(self):
        out = self.assets()
        self.manifest(out)
        next(out.glob("*-sles16-arm64.tar.gz")).unlink()
        self.run_script("check", out, ok=False, error="is missing")

    def test_check_refuses_an_extra_file_unless_allowed(self):
        out = self.assets()
        self.manifest(out)
        (out / "release-record.json").write_text("{}")
        self.run_script("check", out, ok=False, error="unexpected files")
        self.run_script("check", out, "--allow", "release-record.json")

    def test_check_refuses_another_version_commit_repository_or_run(self):
        out = self.assets()
        self.manifest(out)
        self.run_script("check", out, env={"COMMIT": "b" * 40}, ok=False, error="source.commit")
        self.run_script("check", out, env={"REPOSITORY": "o/other"}, ok=False, error="source.repository")
        self.run_script("check", out, env={"RUN_ID": "43"}, ok=False, error="build_run")

    def test_check_refuses_malformed_manifests(self):
        out = self.assets()
        self.manifest(out)
        good = (out / "release-manifest.json").read_text()
        cases = [
            (lambda m: m.update(schema_version="1"), "schema_version"),
            (lambda m: m["source"].update(branch="develop"), "source.branch"),
            (lambda m: m["artifacts"].pop(), "doesn't name"),
            (lambda m: m["artifacts"].append(dict(m["artifacts"][0])), "twice"),
            (lambda m: m["artifacts"].append({"name": "evil.tar.gz", "sha256": "0" * 64}), "isn't one of"),
            (lambda m: m["artifacts"][0].update(sha256="ABC"), "no valid SHA-256"),
            (lambda m: m["artifacts"][0].update(extra=1), "malformed artifact"),
            (lambda m: m.update(artifacts={}), "no artifacts list"),
        ]
        for change, error in cases:
            with self.subTest(error=error):
                (out / "release-manifest.json").write_text(good)
                self.edit_manifest(out, change)
                self.run_script("check", out, ok=False, error=error)
        (out / "release-manifest.json").write_text("{not json")
        self.run_script("check", out, ok=False, error="not valid JSON")
        (out / "release-manifest.json").unlink()
        self.run_script("check", out, ok=False, error="no release-manifest.json")

    # -- record -----------------------------------------------------------

    def record_env(self, **overrides):
        images = {
            "hkdfguard-overlay": {"reference": "ghcr.io/o/hkdfguard-overlay:1.2.3", "digest": "sha256:" + "1" * 64, "result": "pushed"},
            "hkdfguard-overlay-dev": {"reference": "ghcr.io/o/hkdfguard-overlay-dev:1.2.3", "digest": "sha256:" + "2" * 64,
                                      "result": "already-published-identical"},
        }
        approvals = [{"environments": [{"name": "release"}], "user": {"login": "maintainer"}, "state": "approved", "comment": ""}]
        env = {"TAG_OBJECT": "c" * 40, "BRANCH": "release/1.2.3", "IMAGES": json.dumps(images), "APPROVALS": json.dumps(approvals)}
        env.update(overrides)
        return env

    def test_record(self):
        out = self.assets()
        self.manifest(out)
        self.run_script("record", out, env=self.record_env())
        record = json.loads((out / "release-record.json").read_text())
        self.assertEqual(record["tag_object"], "c" * 40)
        self.assertEqual(record["manifest_sha256"], sha(out / "release-manifest.json"))
        self.assertEqual(record["approvals"][0]["user"], "maintainer")
        self.assertEqual(record["publishing"]["ghcr"]["hkdfguard-overlay"]["result"], "pushed")
        self.run_script("check", out, "--allow", "release-record.json")

    def test_record_refuses_an_unpublished_image(self):
        out = self.assets()
        self.manifest(out)
        images = json.loads(self.record_env()["IMAGES"])
        images["hkdfguard-overlay-dev"]["result"] = "failed"
        self.run_script("record", out, env=self.record_env(IMAGES=json.dumps(images)), ok=False, error="didn't report")
        del images["hkdfguard-overlay-dev"]
        self.run_script("record", out, env=self.record_env(IMAGES=json.dumps(images)), ok=False, error="reported nothing")

    def test_record_refuses_a_missing_tag_or_wrong_branch(self):
        out = self.assets()
        self.manifest(out)
        self.run_script("record", out, env=self.record_env(TAG_OBJECT=""), ok=False, error="TAG_OBJECT")
        self.run_script("record", out, env=self.record_env(BRANCH="release/9.9.9"), ok=False, error="BRANCH")


if __name__ == "__main__":
    unittest.main(verbosity=2)
