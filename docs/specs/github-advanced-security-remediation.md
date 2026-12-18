# Specification: GitHub Advanced Security findings remediation

**Status:** Draft for local implementation and verification  
**Inventory date:** 2026-12-18  
**Baseline:** `develop` at `30ccf33bca86ca83a69615281f529b49f2451fe7`; alert state is GitHub's repository-wide view at the inventory date, not a guarantee about future scans.

This specification is separate from `security-review-2026-12-remediation.md` in PR #71, which covers a different security review. It does not authorize dismissing an alert or changing code merely to silence a query.

## 1. Inventory and limits

The accessible CodeQL code-scanning inventory has one open alert:

| Alert | Severity | Location at latest reported instance | Finding |
|---|---|---|---|
| [#39](https://github.com/runsecure/hkdfguard-native-linux/security/code-scanning/39) | High (`error`) | `.github/workflows/fuzz.yml:104-111`, `main` commit `b5bdf47df47aec4cd8e4a53c3bb8c485527b2695` | `actions/cache-poisoning/direct-cache`: caching files from untrusted checkout in a default-branch context, on scheduled and manually dispatched runs |

Alert #73, the same query at an earlier location, is marked fixed; do not assume that fixes #39. The remaining accessible historical alerts were dismissed, mostly for test data, false positives, or a documented won't-fix decision. They are not open remediation work. Before reopening or changing any of them, inspect its individual location, dismissal reason and comments, and establish a current exposure. Inventory and state can change: refresh them before implementation and record newly opened alerts separately.

**Access limitation:** the session could not read Dependabot or secret-scanning alerts (HTTP 403). Their absence from this document does not mean they are clear. A maintainer with access must inventory both, plus any other GitHub security products enabled for the repository, and add separate entries containing the alert link, affected revision, impact, fix and test plan. Never copy secret values into the spec, logs, tests or a PR.

The local working base is `develop`, consistent with PR #71. GitHub reports #39 against `main`. Scheduled Actions use the default branch's workflow file; a fix on `develop` alone neither changes scheduled production runs nor necessarily closes the alert on `main`.

## 2. Alert #39: isolate fuzzing from privileged cache writes

### Current behavior and threat

The scheduled workflow checks out `develop`; manual dispatch accepts an arbitrary `ref`. Both execute code and build scripts from that checkout in the context of the workflow run. `.github/workflows/fuzz.yml` restores and saves `fuzz/corpus/${{ matrix.target }}` using `actions/cache` and also caches the `cargo-fuzz` binary. `fuzz/campaign.sh` adds generated inputs to the corpus before the cache action's post-job save. Corpus content therefore depends on the checked-out code and its execution.

An attacker able to influence the checked-out revision or code executing in that context may be able to write or manipulate cache contents subsequently consumed in another run. Cache entries are immutable by key, but restore prefixes, eviction, and access to the cache service still matter. Treat scheduled `develop` as trusted only if its write and merge controls actually establish that trust; a string named `trusted` does not establish it.

PR [#73](https://github.com/runsecure/hkdfguard-native-linux/pull/73) proposes separate key prefixes for schedule and manual dispatch. **Do not assume it is sufficient**: code running with access to the same cache scope/service can attempt to write a different prefix directly, and the scheduled checkout itself may be untrusted. Evaluate its actual isolation against the requirements below before adopting it. A green CodeQL result alone is not evidence that the threat is resolved.

### Required security properties

1. Arbitrary manual refs and any other code not proven trusted MUST NOT be able to populate or overwrite cache entries later consumed by trusted or privileged workflows, including through direct cache-service access, cache eviction, action post-job saves, shared restore prefixes, or the `cargo-fuzz` cache. Merely changing cache keys or adding `persist-credentials: false` is not a security boundary.
2. Define the trust boundary for scheduled `develop` explicitly, including who can push/merge and whether build scripts and dependencies are included. If those controls cannot be established, treat that checkout as untrusted. Do not equate the scheduled event with trusted code.
3. Ensure untrusted code cannot access credentials or write permissions beyond what fuzzing needs, including `security-events: write` and the Actions runtime/cache service. Separate execution and SARIF upload into jobs or workflows with distinct permissions and data boundaries if needed; never run untrusted code in a privileged uploader. Validate any data passed between them as untrusted, and preserve the existing confidentiality of findings. Artifact upload alone must not publish sensitive reproducers in a public repository.
4. Review every cache write and restore reachable by the fuzz job, not just the corpus step. If safe cache-write isolation cannot be demonstrated, do not persist or restore the corpus or executables in a shared privileged cache; use seeds and a fresh `cargo-fuzz` install, or another demonstrably isolated storage design. Removing an `actions/cache` step alone does not prove that untrusted code lacks direct cache API access.
5. Keep scheduled and manually initiated fuzzing, target coverage, failure behavior, and private code-scanning finding reporting unless a maintainer approves a documented change. Any loss of corpus persistence or arbitrary-ref support is an explicit behavioral tradeoff, not a silent regression. Update `fuzz/README.md` and the workflow comments to match the chosen design.
6. Use pinned action revisions, least-privilege permissions, and no committed credentials. Do not add a blanket query suppression or dismiss the alert as a substitute for remediation.

**Design decision before implementation:** choose and document a mechanism that enforces property 1 at the GitHub scope/credential boundary, not just by convention. If the platform cannot provide that boundary for a default-branch-triggered job running arbitrary code, move untrusted execution to an appropriately isolated context or remove arbitrary-ref execution from that privileged context, and get maintainer approval for any resulting UX change. Document how the trusted report uploader handles untrusted results without exposing finding details.

### Local reproduction and verification

Use a disposable local clone and synthetic data; never run attacker-controlled payloads on a shared machine or target the real repository's caches. Local checks can exercise workflow logic but cannot prove GitHub token scope or service enforcement.

1. Record the original workflow triggers, checkout ref, permissions, cache keys, restore prefixes, post-job save behavior, target matrix and SARIF upload conditions. Construct an isolated test with a synthetic corpus marker and a fake cache-service client or runner seam. Demonstrate that current cache writes can carry checkout-influenced corpus contents; if the full cache-service attack cannot be reproduced locally, record it as unverified rather than claiming exploitation.
2. Add focused regression tests for the chosen policy: a scheduled run and a manual dispatch of a non-default ref cannot restore from or save to each other's trusted scope; an attempted direct cache write under a trusted key is denied by the enforced boundary. Include the `cargo-fuzz` cache, prefix fallback, cache misses/hits, and unsuccessful fuzz runs/post steps. A test that only compares generated key strings is insufficient. Verify failure of the original design and success of the replacement; where GitHub enforcement cannot be simulated, mark the check pending the isolated-hosted verification below.
3. Test the normal path with a short local campaign using the documented prerequisites in `fuzz/README.md`:

   ```sh
   mkdir -p "$HOME/.cache/hkdfguard-fuzz"
   chmod 0700 "$HOME/.cache/hkdfguard-fuzz"
   export HKDFGUARD_FUZZ_DIR="$HOME/.cache/hkdfguard-fuzz"
   export HKDFGUARD_FUZZ_TOOLCHAIN=nightly-2026-11-20
   fuzz/campaign.sh unwrap_dek 10
   ```

   Run in a disposable checkout: `campaign.sh` clears that target's previous `fuzz/artifacts/unwrap_dek` and `fuzz/campaign-unwrap_dek.sarif`. Check that it builds, runs seeds/corpus as intended, and reports a result. Exercise a synthetic failure separately and verify that public logs, summaries and artifacts do not contain the reproducer; verify SARIF generation/upload logic without sending sensitive data. Use the existing `fuzz/replay-seeds.sh unwrap_dek` where available.
4. Run `actionlint .github/workflows/fuzz.yml` if `actionlint` is installed, plus any focused workflow tests added by the change. Check YAML, expressions, job permissions and action pins. Record unavailable tools rather than reporting them as passed. For a workflow-only change, the repository's full container test matrix is not a substitute for the boundary tests.
5. In a disposable private GitHub repository with equivalent settings, test scheduled-equivalent and dispatched runs with synthetic markers. Verify actual cache API write denial across the trust boundary, including attempts to target a known trusted key and use restore prefixes; exercise clean and failing campaigns and confirm report confidentiality. Record exact event, ref, token permissions, scope, result and relevant run links. If a scheduled event cannot be reproduced equivalently, leave that case pending rather than inferring success from a dispatch.
6. After review and merge through `develop` to `main`, confirm the default-branch workflow has the intended content and allow a fresh CodeQL scan to update [#39](https://github.com/runsecure/hkdfguard-native-linux/security/code-scanning/39). Record the resulting analysis/ref and actual alert state. If still open, investigate the instance; do not close or dismiss it merely because tests pass.

### Acceptance criteria

- The selected design and its trust assumptions are documented and approved; cache/service access is actually bounded, including direct writes and eviction, not only separated by key names.
- The focused local tests and isolated GitHub checks above pass, or any unavailable check is explicitly recorded as pending with an owner; no unverified check is described as passed.
- Fuzzing and confidential reporting retain the approved behavior; updated documentation describes any loss of corpus reuse or manual-ref functionality.
- A fresh scan of the default branch and the alert's actual state are recorded after the fix reaches `main`.

## 3. Additional alert intake

For each newly accessible or subsequently opened finding, add a separate entry with alert URL and state, source/commit, affected code, severity, trust boundary, independently verified reproduction, proposed change, regression tests, local commands and hosted-only checks. Avoid duplicating work already performed under PR #71; reassess closed or dismissed findings only when evidence warrants it. For secret scanning, describe the exposure without storing the secret and follow the repository's incident and rotation procedures.
