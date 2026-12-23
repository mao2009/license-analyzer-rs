# CI trust boundary and owner-managed controls

This document records what is actually configured, what the workflow enforces, and what
only the Owner can establish. It was checked against the live repository with read-only
GitHub API calls.

## Current GitHub settings (observed)

| Control | State |
| --- | --- |
| Branch protection on `main` | **Not configured** (API returns 404 "Branch not protected") |
| Repository rulesets | **None** (`rulesets` returns `[]`) |
| Required status checks | **None** |
| CODEOWNERS | Present in `.github/CODEOWNERS`, but only enforced when a branch protection/ruleset requires code-owner review |
| Repository variable for bootstrap | Owner-managed; must be `LICENSE_ANALYZER_BOOTSTRAP_APPROVED_HEAD` (full HEAD SHA) |
| Old boolean bootstrap variable | Not accepted; if present and `true`, the workflow fails |

None of these settings were changed by this round. The absence of protection is not
reported as protection.

## Trust boundary of the contract-change job

The goal is: a candidate branch must not be able to make a weakened contract look
acceptable.

1. The job checks out the **candidate PR head** (not the synthetic merge commit) and
   fetches the base commit. `GITHUB_SHA` is not used as the candidate HEAD; `git rev-parse HEAD` is.
2. The base commit is validated before anything else. A missing base, an unresolvable
   base, or a contract that existed in base history but was deleted at the base is a
   failure, not a bootstrap.
3. If the base contains a trusted analyzer, it is built **inside the base worktree**
   (`cd "$RUNNER_TEMP/trusted"`), so candidate `.cargo/config.toml` or
   `rust-toolchain.toml` is not on Cargo's/rustup's discovery path. The trusted binary
   runs against the candidate tree **before any candidate-built binary runs**.
4. Candidate functional checks run last. They cannot change the already-completed
   trusted step result; `$GITHUB_ENV` writes after that step have no retroactive effect.
5. The job has `permissions: contents: read` and does not use `pull_request_target`.
6. If no trusted analyzer exists at the base, the only path is a one-time bootstrap
   approval bound to the **full candidate HEAD SHA**. The candidate-built analyzer is
   then used explicitly and labeled as non-trusted. The old boolean approval is rejected.

## What the workflow cannot enforce

- **Workflow changes by the candidate PR.** A pull request can edit
  `.github/workflows/ci.yml`. GitHub runs the workflow from the PR head for
  `pull_request` events. Only Owner review, CODEOWNERS plus a protected branch/ruleset,
  or a separate trusted workflow outside this repository can prevent that. The
  repository currently has no branch protection or ruleset.
- **Approver identity.** The tool verifies role and binding in the approval evidence;
  it does not authenticate the person. That requires GitHub review state, a separate
  approval account, and protected branches.
- **Repository variable changes.** The Agent has owner-level `gh` credentials on this
  host but is forbidden to change repository variables, branch protection, rulesets or
  required checks without explicit Owner approval. It did not change them.
- **HEAD changes after approval.** The approval is bound to a full HEAD SHA and a policy
  digest. A new commit invalidates it. GitHub must also dismiss stale approvals and
  require re-approval; that is a branch protection setting.
- **Required checks and Owner approval are independent.** A green check does not
  substitute for Owner approval, and approval does not make a failing check pass.
- **macOS runner availability.** If macOS is queued or cancelled, the result is
  `BLOCKED_EXTERNAL_CI`, not a pass.

## Owner actions recommended

1. Create a ruleset or branch protection for `main` requiring:
   - pull request before merge,
   - at least one Owner approval from a separate account,
   - CODEOWNERS review for `.github/`, contract and provenance files,
   - required checks: rustfmt, clippy, Linux/Windows/macOS tests, MSRV, release build,
     license audit, package, vulnerability audit, and contract change (after bootstrap),
   - dismissal of stale approvals on new commits,
   - no force push and no direct push.
2. Set `LICENSE_ANALYZER_BOOTSTRAP_APPROVED_HEAD` to the **full HEAD SHA** of the first
   contract commit, only after reviewing that HEAD.
3. After the first integration, **delete** that repository variable.
4. Do not set the old boolean variable.

## Bootstrap approval procedure

1. Owner reviews the PR at an exact commit.
2. Owner sets `LICENSE_ANALYZER_BOOTSTRAP_APPROVED_HEAD` to the full 40/64 hex HEAD.
3. CI re-runs. Any new commit changes HEAD and invalidates the approval.
4. After merge, delete the variable.
