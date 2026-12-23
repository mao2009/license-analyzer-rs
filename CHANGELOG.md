# Changelog

All notable changes to this project are documented here.
Format follows Keep a Changelog; versions use Semantic Versioning.

## [0.1.0] - unreleased

### Added

- Five-crate Rust workspace: `license-core`, `license-contract`,
  `license-analyzer`, `license-cli`, `license-mcp`.
- SPDX expression parsing (AND/OR/WITH/LicenseRef/legacy Cargo slash notation) using
  the `spdx` license list.
- License file, Cargo declaration and source SPDX header detection with confidence
  levels, custom-term heuristics and declaration/text contradiction checks.
- Cargo dependency analysis via read-only `cargo metadata --locked --offline`:
  normal/dev/build kinds, optional and target-specific declarations, git/path sources,
  workspace members, duplicate crate names, packages without licenses, lockfile
  consistency.
- Conditional compatibility matrix for 14 licenses and 6 use modes with obligations
  and explicit legal-review conditions.
- Provenance ledger (TOML) validation, origin allow-list and coverage checks.
- Token-based similarity: exact, partial, rename-tolerant, comment-insensitive,
  cross-language identifier erasure, literal/table fingerprint, deterministic regions.
- Contract model with strict validation, policy digest excluding approvals, trusted
  base comparison and HEAD-bound owner approvals that reject automated approvers.
- CLI with human/JSON output, stable diagnostic ids, documented exit codes, offline
  and CI-friendly operation.
- Read-only MCP stdio server with 10 tools, path confinement and no write tools.
- JSON schemas for reports and contracts, schema validation tests, golden detection
  tests, CLI/MCP end-to-end tests, adversarial tests.
- Documentation: quick start, CLI, MCP, contract, diagnostics, provenance, threat
  model, architecture, supported licenses, limitations.

### Round 20: fingerprint identity and canonical encoding (R19D-CR01/CR03/CR04)

- Diagnostic fingerprints use encoding version 2: a domain-separated,
  length-prefixed, platform-independent encoding. Separator characters, NUL,
  newlines, empty strings, Unicode and array boundaries cannot be confused.
  `analysis.fingerprint_version` records the version; the legacy
  separator-based value is kept only for compatibility investigation.
- Diagnostics now expose a logical `identity` (rule, file/subject, detected
  value) separately from the content `fingerprint`. Line moves keep the
  identity and change the fingerprint, so an approval is never carried over.
  Evidence and references are treated as unordered sets; ordered prose is not.
- The report schema requires `identity`, `fingerprint` and
  `analysis.fingerprint_version`. `SCHEMA_VERSION` stays "1": the project is
  unreleased, the fields are additive to deserialization, and consumers pin
  the exact tool build; the decision is recorded in docs/cli.md.

### Corrected in the fourth review round (LA17-01..LA17-02, issue #4)

- Build provenance is no longer stale: `build.rs` declares the git HEAD, index,
  packed refs and branch file as rebuild inputs, so a rebuild after a commit or
  checkout embeds the new commit without `cargo clean`. Git information is used
  only when the enclosing repository is this project; a distributed source tree
  or a copy vendored into another repository reports `unknown`.
  `scripts/verify-build-provenance.sh` reproduces the scenarios (symbolic and
  detached HEAD, packed refs, linked worktree, dirty/untracked, no git, foreign
  repository, consecutive builds).
- License carriers are text documents: programs such as `license-analyze.sh`
  are not carriers, while structured license documents (`LICENSE.json`,
  `NOTICE.yaml`, SPDX JSON) are parsed for license identifiers instead of being
  reported as unknown text. An explicit manifest `license-file` is honored even
  when the file name is unconventional.
- `load_ledger` keeps error classes distinct: a missing ledger is `NotFound`, a
  traversal is `Escape`, an unreadable file keeps `PermissionDenied`/`Io` instead
  of being reported as a path escape.
- Every report now carries `analysis` (analysis kind, repository, source HEAD
  and prefix, configuration digest, tool build, deterministic session digest)
  and every diagnostic carries a stable content `fingerprint` for baselines and
  approval invalidation.

### Corrected in the third review round (R2-01..R2-06)

- Bootstrap approval is bound to the full candidate HEAD SHA; the old boolean
  variable is rejected, and base-contract deletion is not a bootstrap.
- Exceptions suppress only the policy verdict for matching terms. Compatibility,
  obligations, WITH state, LicenseRef review and provenance still run; exceptions
  can be bound to a HEAD.
- Low-confidence license candidates no longer satisfy Cargo declarations or count
  as identified license text.
- SPDX OR selection is regression-tested for nested AND combinations and duplicate
  licenses; no false-PASS counterexample was reproduced.
- Conditional-license exit code behavior is documented and tested.
- CI trust-boundary settings and owner-managed GitHub controls are documented.

### Corrected in the second review round (R-01..R-07)

- Approval authenticity: candidate-declared approvals are untrusted; external
  evidence is required, bound to full HEAD/repository/digest, and wildcard approvals
  cannot clear CRITICAL changes.
- CI runs trusted-base verification before any candidate-built binary.
- `check-contract-change` without `--base` is a configuration error.
- Compatibility findings are no longer dropped for `PROVENANCE_UNKNOWN` /
  `CONDITIONALLY_COMPATIBLE`; LGPL distribution modes and public-domain references
  are corrected.
- Corrupt provenance ledgers are analysis failures even when provenance is optional.
- Claimed `--head` that disagrees with the checkout is rejected.
- LIC080 is documented again; CLI JSON `details` is part of the schema; package-audit
  has tests and matches crate-relative paths correctly.

### Corrected in the v0.1.0 review round

- Structural SPDX expression evaluation: one postfix evaluator selects the OR
  branch used by both policy and compatibility; obligations come only from the
  selected branch. Mixed/parenthesized expressions are regression-tested.
- Version-specific compatibility rules (GPL-2.0 vs GPL-3.0, GPL vs AGPL, LGPL
  versions, LGPL static/dynamic, MPL secondary licenses, GPL-2.0 vs Apache-2.0)
  with stable rule ids and official reference URLs.
- `WITH` exceptions on a selected branch are explicitly `unevaluated_exception`,
  never a confirmed determination.
- Trusted approval evidence is separate from candidate-declared approvals. Evidence
  must come from outside the worktree and is bound to full HEAD, repository, and
  policy digest; wildcard approvals are flagged. MCP accepts no approval evidence.
- CI separates candidate functional checks from trusted-base contract checking and
  requires explicit owner bootstrap approval when no trusted analyzer exists.
- `package-audit` command using real `cargo package --list`; internal path
  dependencies are versioned; LICENSE is shipped by every crate.
- MSRV raised to 1.95 (required by the SPDX license-list dependency).
- Official SPDX corpus check: 14/14 supported license texts detected; cross-match
  bound and variant-marker downgrades documented.

### Hardened after independent review

- Unreadable subtrees and source files now produce `LIC001` merge blockers instead of
  silently narrowing the analyzed scope; oversized files are reported as explicit
  scope limits.
- Adding a severity override is treated as contract weakening and requires approval.
- Conditional obligations are surfaced for OR expressions whose satisfying branch is
  conditional.
- Approvals are bound to the origin repository URL and the candidate HEAD prefix rule
  is strict.
- Exception path globs are matched relative to the analysis root.
- Provenance path probes go through `SafeRoot`.
- `scan` on an empty project reports `LIC070`.
- Removed never-emitted diagnostic ids from the catalog.

### Known limitations

- SARIF and baseline files are not implemented.
- Distribution audit inspects `cargo package --list` contents but does not build every crate (internal crates are unpublished) and does not inspect binary internals.
- Cross-language similarity is token-based, not semantic.
- GitHub CI workflows are provided but were not executed in this environment.
- Dogfooding beyond this repository was not verified in this environment.
