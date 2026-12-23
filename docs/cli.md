# CLI reference

Binary: `license-analyzer` (package `license-cli`).

```text
license-analyzer [GLOBAL OPTIONS] <COMMAND>
```

## Global options

| Option | Default | Meaning |
| --- | --- | --- |
| `--path <DIR>` | `.` | Analysis root. All other paths resolve relative to it. |
| `--contract <PATH>` | `license.contract.toml` | Contract path relative to the root. Absolute paths and `..` are rejected. |
| `--provenance <PATH>` | `provenance.toml` | Provenance ledger path relative to the root. |
| `--base <REF>` | none | Trusted base git ref for contract change detection. |
| `--head <SHA>` | git HEAD | Candidate HEAD used to bind approvals. If it disagrees with the actual checkout HEAD, it is rejected (`LIC063`) and the actual HEAD is used. |
| `--format human\|json` | `human` | Output format. |
| `--strict` | off | Treat incomplete analysis as exit code 2. |
| `--all-features` | off | Resolve all Cargo features. |
| `--allow-network` | off | Allow cargo metadata to access the network. Offline by default. |
| `--bootstrap-approved-head <SHA>` | none | Full HEAD SHA approved by the owner for the one-time initial bootstrap. Only valid when the base has no contract. |
| `--use-mode <MODE>` | `static-link` | Assumed dependency use: `static-link`, `dynamic-link`, `separate-process`, `source-reuse`, `binary-distribution`, `source-distribution`. |
| `--max-file-bytes <N>` | 8 MiB | Maximum text file size analyzed. |
| `--approval-evidence <FILE>` | none | Trusted approval evidence JSON, supplied from outside the candidate worktree. Candidate-declared approvals are never trusted. |

## Commands

### `init [--force]`

Writes a minimal contract and an empty provenance ledger. Refuses to overwrite
without `--force`. Checks all targets before writing: no partial initialization.

### `scan`

Walks the analysis scope and reports license carriers (LICENSE/COPYING/NOTICE/
UNLICENSE/COPYRIGHT), Cargo license declarations, SPDX headers, custom terms,
declaration/text mismatches and binary assets. Does not need a contract; uses
built-in scope defaults when none is present.

### `check`

Full analysis: `scan`, `dependencies` (if enabled), policy evaluation,
compatibility assessment, provenance validation and coverage, optional similarity,
and optional contract change detection when `--base` is given.

### `dependencies`

Runs `cargo metadata --locked --offline` (read-only) and reports the resolved graph:
normal/dev/build kinds, optional and target-specific declarations, git/path sources,
workspace members, duplicate crate names, packages without a license, and lockfile
consistency. A failed resolution is `ANALYSIS_INCOMPLETE`, never an empty graph.

### `provenance`

Validates the ledger (structure, duplicate ids, missing origins, invalid SPDX,
verification state, approvals) and checks origin allow-lists and file coverage.

### `compare [--reference <DIR>] [--cross-language]`

Token-based similarity between project source files and a reference tree.
A CLI reference may be outside the project root (explicit operator input).
`--cross-language` erases identifiers and uses shorter token windows.

### `package-audit`

Runs `cargo package --list` for every workspace crate and reports: license/NOTICE
inclusion, distributed files that are excluded from analysis, binary assets, publish
order, and internal path dependencies without a version. Name availability is not
checked offline.

### `validate-contract`

Loads and validates the contract only. Invalid contracts produce exit code 2.

### `check-contract-change`

Compares the contract at `--base` with the working-tree contract. Requires `--base`.
Every weakening must be covered by an owner approval bound to the candidate HEAD and
policy digest.

### `report`

Runs `check` and emits the full report.

### `explain <ID>`

Prints the documented meaning of a stable diagnostic id. Unknown ids exit 2.

### `mcp`

Runs the read-only MCP server over stdio. Nothing else is written to stdout.

## Output guarantees

- With `--format json`, stdout contains exactly one JSON document (for analysis
  commands: the common report plus an optional command-specific `details` object;
  for `init`: a small status object). The common report fields are validated
  against `schemas/report.schema.json`; `details` is an optional additive property.
- `details` carries the dependency graph, similarity report, provenance ledger or
  package audit for the matching command.
- Logs, warnings and failures go to stderr.
- Diagnostics have stable ids (`LIC###`) documented in [diagnostics.md](diagnostics.md).
- Reports include `analysis_scope` (included, excluded with reasons, skipped,
  unsupported), `analysis` (command kind, repository, source HEAD and prefix,
  configuration digest, tool build and a deterministic session digest) and
  `evidence` (HEAD, worktree state, contract digest, input digest, tool versions,
  execution failures). Every diagnostic carries a logical `identity` and a
  content `fingerprint` (`sha256:...`, encoding version 2: length-prefixed,
  domain-separated, platform independent); a baseline or approval bound to the
  fingerprint is invalidated when the finding changes. `analysis.fingerprint_version`
  records the encoding version.
- `license-analyzer --version` prints the version together with the git commit,
  dirty flag and build profile embedded at build time. A source tree without its
  own git repository reports `unknown` rather than borrowing an enclosing
  repository's HEAD. The dirty flag is sampled at build time; tracked and
  untracked worktree changes are regression-tested, but a stale value cannot
  be excluded in every case, so a consumer that needs certainty should pin the
  binary SHA-256.

## Exit codes

| Code | Meaning |
| --- | --- |
| 0 | No blocking findings (critical/major or `MERGE_BLOCKER`). |
| 1 | At least one blocking finding. |
| 2 | Configuration/input error (`LIC000`, `LIC060`), `status = FAILED`, or `--strict` with incomplete analysis. A dependency-resolution failure (`LIC020`) is exit 1 unless `--strict`. |

A run that analyzed nothing, or whose dependency resolution failed, is never exit 0
in strict mode, and its report status is `ANALYSIS_INCOMPLETE`.

## Schema and fingerprint versions

- The report `schema_version` stays `"1"`. The round-20 additions
  (`analysis.fingerprint_version`, diagnostic `identity`, required
  `fingerprint`) are additive for deserialization and the project is
  unreleased. The consumer (the RePlay3DO license gate) pins the exact tool
  commit and binary SHA-256, so an old report can never be mistaken for a new
  one. A future incompatible change bumps the version.
- `analysis.fingerprint_version` is `2`: domain-separated, length-prefixed,
  platform-independent encoding of the finding identity and content.
  Fingerprint version 1 (separator based) is kept only as
  `Diagnostic::legacy_fingerprint_v1` for compatibility investigation.
- Migration policy: a baseline or approval record written for another schema
  or fingerprint version is migration *input* only. Its approvals are never
  carried over automatically; an Owner must approve the new record
  explicitly.
- Unknown fields in a contract or provenance document are rejected
  (`deny_unknown_fields`). Unknown enum values in a report are a format error
  for the gate, never a non-blocking finding.
