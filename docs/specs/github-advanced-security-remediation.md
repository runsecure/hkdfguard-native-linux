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

### Evaluation of PR #73 (2026-12-18)

PR #73 is necessary hygiene, but it is not sufficient on its own:

- **The `cargo-fuzz` cache is still shared.** Its key `cargo-fuzz-<version>-<os>-<arch>` is the same for scheduled and dispatched runs. Untrusted code from a dispatch could replace `~/.cargo/bin/cargo-fuzz` before the post-job save, or write that key straight to the cache service. Every later night would then run the planted binary, in a job that holds `security-events: write`.
- **The corpus prefixes are only a naming convention.** A dispatch with an arbitrary `ref` input ran from `main`, so its entries landed in `main`'s cache scope. Code in that job holds the runtime cache token, so it can write `fuzz-corpus-trusted-<target>-<n>` directly, and nights restore that prefix.

### Design decision (approved by the maintainer, 2026-12-18)

The boundary is the per-branch cache scope that GitHub enforces. Only reviewed code may run in `main`'s scope.

- **The `ref` input to `workflow_dispatch` is removed.** A manual run checks out `github.sha`: the commit of the branch it was started on, run with that branch's copy of the workflow. All of its cache writes, through the action or directly to the service, belong to that branch's scope. Other branches cannot restore that scope, and `main` cannot either.
- **Scheduled runs belong to `main` and check out `develop`.** The maintainer confirmed that `develop` is protected and changes only through reviewed pull requests, as `main` does. Build scripts and dependencies are pinned in the reviewed `Cargo.lock`. `cargo-fuzz` is installed `--locked` at a pinned version.
  - So everything that can write `main`'s scope is reviewed code: nights, and manual runs started on `main`.
  - If `develop`'s protection is ever relaxed, this assumption fails, and nights must check out `main` instead.
- **PR #73's split of the corpus key stays.** It keeps a short manual run on `main` from becoming a night's starting point. It is housekeeping, not the boundary.
- **Eviction.** A feature branch's entries count against the repository's cache quota and can evict `main`'s entries. That causes a cache miss, after which the night starts from the seeds and reinstalls `cargo-fuzz`. It cannot cause a poisoned restore.
- **Privileges.** No dispatch can run code that its starter could not already run by editing that branch's workflow. Dispatching needs write access, and the run uses that branch's own workflow file. So the job keeps `security-events: write`, and no separate uploader job is added. How findings are reported is unchanged.
- **Behavior changes (approved).**
  - Arbitrary-ref fuzzing from `main` is gone. To fuzz a branch, dispatch on that branch.
  - Corpus growth from a feature-branch dispatch is not kept for later nights.
  - `fuzz/README.md` and the workflow comments describe the new design.

### Verification status (2026-12-18)

| Check | Status |
|---|---|
| Workflow parses as YAML (PyYAML, on the host) | Passed. `workflow_dispatch` inputs are `[seconds]`; checkout ref is `github.event_name == 'schedule' && 'develop' \|\| github.sha`. |
| No reference to `inputs.ref` remains | Passed (grep). |
| `actionlint` | Passed: actionlint 1.7.12, built from source with `go install`, reports nothing for any workflow in `.github/workflows`. It ran without its shellcheck integration, because shellcheck is not installed, so the `run:` scripts were not linted. `yamllint` is not installed. |
| Local boundary tests (step 2) | **Pending.** The boundary is GitHub's per-branch cache scope. It cannot be simulated locally, and a local test would only compare key strings, which section 2 rules out. |
| Short local campaign (step 3) | **Not run.** This change touches only the workflow and docs. |
| Repository test fleet, for the branch carrying this change (2026-12-18) | Passed, but it is not evidence for the boundary: clippy, the native default, test-paths and real-TPM suites, `docker/run-tests.sh`, all 12 distributions and amd64 package builds with smoke tests, and the overlay consumer test. |
| Isolated hosted verification (step 5) | **Pending (owner: maintainer).** In a disposable repository: a dispatch on a feature branch attempts a direct cache write under `cargo-fuzz-*` and `fuzz-corpus-trusted-*`. Expect `main`-scoped restores not to see it. Also check that a later run on `main` restores only `main`'s entries. |
| Fresh CodeQL scan of `main`; state of alert #39 (step 6) | **Pending** until the change reaches `main`. |

### Acceptance criteria

- The selected design and its trust assumptions are documented and approved; cache/service access is actually bounded, including direct writes and eviction, not only separated by key names.
- The focused local tests and isolated GitHub checks above pass, or any unavailable check is explicitly recorded as pending with an owner; no unverified check is described as passed.
- Fuzzing and confidential reporting retain the approved behavior; updated documentation describes any loss of corpus reuse or manual-ref functionality.
- A fresh scan of the default branch and the alert's actual state are recorded after the fix reaches `main`.

## 3. Additional alert intake

For each newly accessible or subsequently opened finding, add a separate entry with alert URL and state, source/commit, affected code, severity, trust boundary, independently verified reproduction, proposed change, regression tests, local commands and hosted-only checks. Avoid duplicating work already performed under PR #71; reassess closed or dismissed findings only when evidence warrants it. For secret scanning, describe the exposure without storing the secret and follow the repository's incident and rotation procedures.
