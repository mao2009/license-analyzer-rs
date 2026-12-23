# Architecture

## Crates

```text
crates/
  license-core/      models, SPDX, detection, Cargo deps, compatibility,
                     provenance, similarity, diagnostics, safe paths
  license-contract/  contract model, validation, digest, weakening diff
  license-analyzer/  orchestration: scan/check/compare/provenance/contract change
  license-cli/       clap CLI (binary: license-analyzer)
  license-mcp/       read-only MCP stdio server
```

Dependency direction is one-way:

```text
license-core <- license-contract <- license-analyzer <- license-cli
                                              ^          |
                                              +-- license-mcp
```

`license-core` has no knowledge of the contract or the CLI. `license-mcp` and
`license-cli` share `license-analyzer`; there is no second judgment engine.

## Data flow

```text
CLI/MCP arguments
  -> SafeRoot (canonical root, traversal checks)
  -> Contract load + validation (fail-closed)
  -> scan_project       (license files, Cargo declarations, SPDX headers)
  -> analyze_dependencies (cargo metadata --locked --offline, lockfile check)
  -> policy + compatibility assessment
  -> provenance validation and coverage
  -> optional similarity comparison
  -> optional trusted-base contract diff + approval binding
  -> coverage checks
  -> Report { status, analysis_scope, evidence, summary, diagnostics }
```

## Determinism

- Directory walks are sorted by file name.
- Dependency packages and edges are sorted by identity.
- Similarity comparisons are sorted by containment/similarity/path.
- No timestamps or random values are written into reports.
- `BTreeMap`/`BTreeSet` are used for maps that reach output.

## Evidence

Every report records what it was run against: git HEAD (or explicit `--head`),
worktree dirty state, contract digest, input digest (analyzed bytes), compared ref,
tool versions, execution failures, and the approval binding when one is used.
This makes stale evidence detectable instead of silently reusable.

## Safety primitives

- `SafeRoot` rejects absolute paths, `..` and symlinks resolving outside the root.
- Walks never follow symlinks and record every skip.
- File reads have byte limits; invalid UTF-8 and binary content are flagged.
- External commands are executed without a shell.
- MCP exposes no write tool.

## Why not more crates or a plugin system

v0.1.0 uses five crates with concrete responsibilities. There is no generic plugin
framework, custom DSL or trait hierarchy: license detection, dependency analysis,
compatibility, provenance and similarity are concrete modules. External tools are
used where a standard exists (`cargo metadata`, the SPDX license list, `git`), and
their absence or failure is reported.
