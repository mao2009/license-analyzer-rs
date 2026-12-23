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
- Distribution audit does not inspect `cargo package` contents or binary internals.
- Cross-language similarity is token-based, not semantic.
- GitHub CI workflows are provided but were not executed in this environment.
- Dogfooding beyond this repository was not verified in this environment.
