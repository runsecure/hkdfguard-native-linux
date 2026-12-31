#!/usr/bin/env bash
# Creates the signed tag v<version> and the branch release/<version>, both on the commit being
# released, and pushes them together: `git push --atomic` creates both or neither. Run by
# release.yml's publish job, after its approval and before any overlay image goes to ghcr.io.
# (Ported from hkdfguard-dotnet's scripts/release-tag.sh; keep the two in step.)
#
# The tag is signed with gitsign: Sigstore issues a certificate, valid for minutes, to this
# workflow run's own GitHub identity, so no signing key is stored. Before the push, and again on a
# re-run that finds the tag already there, the tag must be an annotated tag naming itself, point at
# this commit, and be signed by this repository's release.yml running from main at this commit.
#
# A re-run changes nothing that is already right: a tag that passes those checks is kept, and so is
# a release branch that contains the commit, whatever has been added to it since. Nothing is ever
# moved, forced or deleted.
#
# Environment:
#   VERSION     the version, without the v: MAJOR.MINOR.PATCH only, since debian/changelog
#               and the RPM spec have no place for a semver pre-release suffix
#   COMMIT      the full SHA of the commit being released
#   REPOSITORY  owner/name
#   TOKEN       a token that may create v* tags (the release app's); optional, for the tests
#   REMOTE      the remote to push to (default: origin)
# Writes tag_object and branch to GITHUB_OUTPUT, if set.
set -euo pipefail

fail() { echo "::error::$*" >&2; exit 1; }

VERSION="${VERSION:?}"; COMMIT="${COMMIT:?}"; REPOSITORY="${REPOSITORY:?}"
REMOTE="${REMOTE:-origin}"
[[ "$VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || fail "'$VERSION' is not a release version."
[[ "$COMMIT" =~ ^[0-9a-f]{40}$ ]] || fail "'$COMMIT' is not a full commit SHA."
tag="v$VERSION"
branch="release/$VERSION"

# Through the environment, not the command line, where any process could read it.
if [[ -n "${TOKEN:-}" ]]; then
  export GIT_CONFIG_COUNT=1
  export GIT_CONFIG_KEY_0="http.https://github.com/.extraheader"
  GIT_CONFIG_VALUE_0="AUTHORIZATION: basic $(printf 'x-access-token:%s' "$TOKEN" | base64 | tr -d '\n')"
  export GIT_CONFIG_VALUE_0
fi

check_tag() {
  [[ "$(git cat-file -t "refs/tags/$tag")" == tag ]] || fail "$tag is not an annotated, signed tag."
  local named
  named="$(git cat-file tag "refs/tags/$tag" | sed -n '/^$/q; s/^tag //p')"
  [[ "$named" == "$tag" ]] || fail "$tag points at the tag object for '$named', not for $tag."
  [[ "$(git rev-parse --verify "refs/tags/$tag^{commit}")" == "$COMMIT" ]] \
    || fail "$tag does not point at the commit being released ($COMMIT)."
  gitsign verify-tag "$tag" \
    --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
    --certificate-identity "https://github.com/$REPOSITORY/.github/workflows/release.yml@refs/heads/main" \
    --certificate-github-workflow-sha "$COMMIT" \
    || fail "$tag is not signed by this repository's release workflow, run from main at $COMMIT."
}

remote_refs="$(git ls-remote "$REMOTE" "refs/tags/$tag" "refs/heads/$branch")"
has_ref() { grep -q "	$1\$" <<<"$remote_refs"; }

push=()
if has_ref "refs/tags/$tag"; then
  git fetch --quiet --force "$REMOTE" "refs/tags/$tag:refs/tags/$tag"
  check_tag
  echo "$tag is already there, signed and on $COMMIT: kept."
else
  if git rev-parse --quiet --verify "refs/tags/$tag" >/dev/null; then fail "$tag exists here but not on $REMOTE."; fi
  git -c gpg.format=x509 -c gpg.x509.program=gitsign tag -s -m "HKDFGuard $VERSION" "$tag" "$COMMIT"
  check_tag
  push+=("refs/tags/$tag:refs/tags/$tag")
fi

if has_ref "refs/heads/$branch"; then
  git fetch --quiet "$REMOTE" "refs/heads/$branch"
  git merge-base --is-ancestor "$COMMIT" FETCH_HEAD \
    || fail "$branch already exists and does not contain $COMMIT. Rename or delete it, then re-run this job."
  echo "$branch is already there and contains $COMMIT: kept."
else
  push+=("$COMMIT:refs/heads/$branch")
fi

if (( ${#push[@]} > 0 )); then
  git push --atomic "$REMOTE" "${push[@]}"
fi

echo "$tag and $branch are on $COMMIT's history."
if [[ -n "${GITHUB_OUTPUT:-}" ]]; then
  { echo "tag_object=$(git rev-parse "refs/tags/$tag")"; echo "branch=$branch"; } >> "$GITHUB_OUTPUT"
fi
