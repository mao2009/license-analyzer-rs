# license-analyzer-rs

Deterministic license, dependency, provenance and contract analysis for Rust projects.
Built for humans and AI agents, with **Contract as SSOT**, **evidence-based verification**
and **fail-closed** behavior.

> This tool performs technical license analysis. It is **not legal advice** and does not
> replace a lawyer. License compatibility is reported as conditional technical obligations,
> never as a final legal conclusion.

## Status (v0.1.0)

Status labels used below:

- **Implemented and tested**: code exists and automated tests exercise the behavior.
- **Implemented, partially verified**: code exists, but the verification scope is limited.
- **Not supported**: explicitly out of scope for v0.1.0.
- **Not verified in this environment**: CI or dogfooding that was not executed here.

| Area | Status |
| --- | --- |
| SPDX expression parsing (`AND`, `OR`, `WITH`, `LicenseRef`, legacy Cargo `A/B`) | Implemented and tested |
| License file, Cargo declaration and source header detection | Implemented and tested |
| License text identification (14 common license families) | Implemented, partially verified (heuristic signatures, fixtures only) |
| Custom / modified license term detection | Implemented, partially verified (phrase heuristics) |
| Cargo dependency graph (normal/dev/build, optional, target, git/path, duplicates, lockfile) | Implemented and tested |
| Conditional compatibility matrix (14 licenses, 6 use modes) | Implemented and tested |
| Provenance ledger validation and coverage | Implemented and tested |
| Token-based code similarity (exact, partial, rename-tolerant, cross-language erase, literal fingerprint) | Implemented, partially verified (synthetic fixtures) |
| Contract validation, policy digest, trusted-base weakening detection, external HEAD-bound approvals | Implemented and tested (candidate-declared approvals never clear a blocker) |
| CLI (human + JSON, stable diagnostic IDs, exit codes) | Implemented and tested |
| MCP server (stdio, read-only, 10 tools) | Implemented and tested end-to-end |
| Distribution audit | Implemented, partially verified: `package-audit` reads real `cargo package --list` output, checks license/NOTICE inclusion, excluded-but-shipped files, binary assets, publish order and internal dependency versions |
| SARIF output | Not supported in v0.1.0 |
| Baseline files | Not supported in v0.1.0 (contract diff + approvals are used instead) |
| Binary/ROM reverse engineering | Not supported |
| Cross-language semantic similarity engine | Not supported (token comparison + external adapters only) |
| CI on GitHub (Linux/Windows/macOS, MSRV 1.95) | Partially verified: see [PR #2](https://github.com/mao2009/license-analyzer-rs/pull/2) for live status. Contract-change requires owner bootstrap approval; macOS was still queued at the last check. Not claimed fully green. |
| Dogfooding on other Analyzer projects / BIOS projects | Read-only scan/dependency runs on 5 projects; full policy checks not verified (see [docs/dogfooding.md](docs/dogfooding.md)) |

## Design principles

- Rust first, Linux first, AI first, MCP first; the CLI works standalone.
- Deterministic analysis, offline by default.
- LLM is not a dependency of the analysis engine.
- Contract is the single source of truth.
- Evidence before claims: HEAD, worktree state, contract digest, input digest, tool versions.
- Fail-closed: unreadable, unsupported, unresolved or empty analysis is never a pass.
- Unknown license text is unknown, not MIT.
- Similarity is triage, not proof of copying or of independence.
- AI-generated code is not evidence of an independent implementation.
- An AI cannot approve its own contract weakening.

## Quick start

Requires Rust 1.95 or newer.

```sh
cargo build --workspace
cargo run -p license-cli -- --path . init
# review license.contract.toml
cargo run -p license-cli -- --path . check
cargo run -p license-cli -- --path . check --format json
```

Exit codes: `0` no blocking findings, `1` blocking findings, `2` configuration/input
error (contract invalid, traversal rejected) or `--strict` with incomplete analysis.

## CLI

```text
license-analyzer init
license-analyzer scan
license-analyzer check
license-analyzer explain LIC030
license-analyzer dependencies
license-analyzer provenance
license-analyzer compare --reference <dir>
license-analyzer validate-contract
license-analyzer check-contract-change --base origin/main
license-analyzer report
license-analyzer package-audit
license-analyzer mcp
```

Global options: `--path`, `--contract`, `--provenance`, `--base`, `--head`,
`--format human|json`, `--strict`, `--all-features`, `--allow-network`,
`--bootstrap-approved-head`, `--use-mode`, `--max-file-bytes`, `--approval-evidence`.

Trusted approvals must come from outside the candidate worktree; approvals written inside
the candidate contract are reported as unverified and never clear a blocker.

JSON is written to stdout only; logs and failures go to stderr. See
[docs/cli.md](docs/cli.md).

## Contract

`license.contract.toml` declares the target license, allowed/denied/conditional
licenses, scope with reasons, exceptions with owner approvals, provenance requirements,
coverage requirements and analysis settings.

A candidate contract is compared against a **trusted base** (a git ref). Moving a license
from denied to allowed, expanding exclusions, deleting provenance requirements, lowering
severity or adding exceptions requires an approval bound to the repository, candidate HEAD,
policy digest, subject, approver and role. The policy digest excludes the `approvals` array
so that an approval can reference the digest it approves.

See [docs/contract.md](docs/contract.md).

## MCP

The MCP server shares the same engine as the CLI and is **read-only**:

`scan_licenses`, `analyze_dependencies`, `check_policy`, `explain_finding`,
`get_provenance`, `compare_sources`, `validate_contract`, `get_analysis_scope`,
`get_evidence`, `generate_report`.

No tool can edit the contract, approve an exception, change a license or overwrite the
provenance ledger. Paths are resolved under one trusted root; traversal and symlink
escapes are rejected. See [docs/mcp.md](docs/mcp.md).

## Documentation

- [Quick start](docs/quickstart.md)
- [CLI reference](docs/cli.md)
- [MCP setup](docs/mcp.md)
- [Contract specification](docs/contract.md)
- [Diagnostic reference](docs/diagnostics.md)
- [Provenance specification](docs/provenance.md)
- [Threat model](docs/threat-model.md)
- [Architecture](docs/architecture.md)
- [Supported licenses](docs/supported-licenses.md)
- [Limitations](docs/limitations.md)
- [Dogfooding results](docs/dogfooding.md)
- [CI trust boundary](docs/ci-trust-boundary.md)
- [Issue #1 mapping](docs/issue-1-mapping.md)
- [Distribution and release preparation](docs/package-release.md)
- [Security policy](SECURITY.md)
- [Contributing](CONTRIBUTING.md)
- [Changelog](CHANGELOG.md)
- Japanese overview: [README.ja.md](README.ja.md)

## Development

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo build --release
```

The workspace has five crates: `license-core`, `license-contract`, `license-analyzer`,
`license-cli` and `license-mcp`.

## License

MIT. See [LICENSE](LICENSE).
