#!/usr/bin/env bash
# Tests scripts/release-tag.sh against a local bare repository. A stand-in gitsign signs with a
# fixed marker and "verifies" by looking for it, and checks the identity it is asked for; the real
# one needs a workflow run's identity. Needs only bash and git.
set -euo pipefail

script="$(cd "$(dirname "$0")/.." && pwd)/release-tag.sh"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
export HOME="$work" GIT_CONFIG_NOSYSTEM=1
git config --global user.name Test
git config --global user.email test@example.invalid
git config --global init.defaultBranch main
git config --global advice.detachedHead false

mkdir "$work/bin"
cat > "$work/bin/gitsign" <<'FAKE'
#!/usr/bin/env bash
if [[ "$1" == verify-tag ]]; then
  [[ "$*" == *"--certificate-identity https://github.com/o/r/.github/workflows/release.yml@refs/heads/main"* ]] || exit 1
  [[ "$*" == *"--certificate-oidc-issuer https://token.actions.githubusercontent.com"* ]] || exit 1
  [[ "$*" == *"--certificate-github-workflow-sha $(git rev-parse "$2^{commit}")"* ]] || exit 1
  git cat-file tag "$2" | grep -q '^release-workflow$'
  exit
fi
cat >/dev/null
printf '\n[GNUPG:] SIG_CREATED D\n' >&2
printf -- '-----BEGIN SIGNED MESSAGE-----\n%s\n-----END SIGNED MESSAGE-----\n' "${FAKE_SIGNER:-release-workflow}"
FAKE
chmod +x "$work/bin/gitsign"
export PATH="$work/bin:$PATH" REPOSITORY=o/r VERSION=1.2.3
unset TOKEN GITHUB_OUTPUT REMOTE

count=0
setup() {
  count=$((count + 1))
  remote="$work/$count.git"; repo="$work/$count"
  git init --quiet --bare "$remote"
  git init --quiet "$repo"; cd "$repo"
  git remote add origin "$remote"
  git commit --quiet --allow-empty -m one; first="$(git rev-parse HEAD)"
  git commit --quiet --allow-empty -m two; COMMIT="$(git rev-parse HEAD)"; export COMMIT
  git push --quiet origin main
}
fresh() { git clone --quiet "$remote" "$repo-again"; cd "$repo-again"; }
at() { git -C "$remote" rev-parse --quiet --verify "$1^{commit}" || echo none; }
expect() { [[ "$2" == "$3" ]] || { echo "FAIL $1: got '$2', expected '$3'"; exit 1; }; }
refuses() { # name, text the error must contain
  local out
  if out="$("$script" 2>&1)"; then echo "FAIL $1: it succeeded"; exit 1; fi
  [[ "$out" == *"$2"* ]] || { echo "FAIL $1: unexpected error: $out"; exit 1; }
  echo "ok $1"
}

setup
export GITHUB_OUTPUT="$work/out"; "$script" >/dev/null 2>&1; unset GITHUB_OUTPUT
expect "tag" "$(at refs/tags/v1.2.3)" "$COMMIT"
expect "branch" "$(at refs/heads/release/1.2.3)" "$COMMIT"
expect "outputs" "$(cat "$work/out")" "tag_object=$(git -C "$remote" rev-parse refs/tags/v1.2.3)
branch=release/1.2.3"
echo "ok creates the tag and the branch on the commit"

before="$(git -C "$remote" for-each-ref)"; fresh; "$script" >/dev/null 2>&1
expect "re-run" "$(git -C "$remote" for-each-ref)" "$before"
echo "ok a re-run changes nothing"

git checkout --quiet release/1.2.3; git commit --quiet --allow-empty -m fix; git push --quiet origin release/1.2.3
moved="$(git rev-parse HEAD)"; "$script" >/dev/null 2>&1
expect "advanced branch" "$(at refs/heads/release/1.2.3)" "$moved"
echo "ok a re-run keeps a release branch that has moved on"

git push --quiet origin :release/1.2.3; "$script" >/dev/null 2>&1
expect "restored branch" "$(at refs/heads/release/1.2.3)" "$COMMIT"
echo "ok a re-run creates a missing branch"

setup; git push --quiet origin "$first:refs/heads/release/1.2.3"
refuses "a release branch without the commit" "does not contain"
expect "no tag pushed" "$(at refs/tags/v1.2.3)" none

setup
printf '#!/bin/sh\ncase "$1" in refs/tags/*) exit 1;; esac\n' > "$remote/hooks/update"; chmod +x "$remote/hooks/update"
refuses "a tag the server rejects" "rejected"
expect "no branch without its tag" "$(at refs/heads/release/1.2.3)" none

setup; git tag v1.2.3; git push --quiet origin v1.2.3
refuses "a lightweight tag" "not an annotated"
setup; git tag -a -m x v1.2.3; git push --quiet origin v1.2.3; fresh
refuses "an unsigned tag" "not signed by"
setup; FAKE_SIGNER=someone-else refuses "another signer" "not signed by"
expect "nothing pushed" "$(at refs/tags/v1.2.3)$(at refs/heads/release/1.2.3)" nonenone
setup; git -c gpg.format=x509 -c gpg.x509.program=gitsign tag -s -m x v1.2.3 "$first"; git push --quiet origin v1.2.3; fresh
refuses "a tag on another commit" "does not point at"
setup; git -c gpg.format=x509 -c gpg.x509.program=gitsign tag -s -m x v1.0.0
git push --quiet origin refs/tags/v1.0.0:refs/tags/v1.2.3; fresh
refuses "another version's signed tag" "the tag object for 'v1.0.0'"
for bad in "1.2" "v1.2.3" "1.2.3-rc.1" "1.2.3;id" "../1.2.3" $'1.2.3\nx'; do VERSION="$bad" refuses "version ${bad//$'\n'/ }" "not a release version"; done
COMMIT=main refuses "a branch name as the commit" "not a full commit SHA"
echo "All release-tag tests passed."
