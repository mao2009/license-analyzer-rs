# Quick start

## Requirements

- Rust 1.95 or newer (MSRV).
- Linux is the primary platform; Windows and macOS are supported by the code and CI
  configuration but were not verified in this environment.
- `git` is optional. Without a git repository HEAD-bound approvals cannot be verified.
- `cargo` is needed for dependency analysis. Analysis runs offline by default.

## 1. Build

```sh
cargo build --workspace
```

## 2. Initialize

```sh
cargo run -p license-cli -- --path /path/to/project init
```

This writes:

- `license.contract.toml` - the policy (target license, allowed/denied/conditional
  licenses, scope, coverage).
- `provenance.toml` - an empty provenance ledger.

Existing files are never overwritten without `--force`.

## 3. Review the contract

At minimum set:

- `project_license` - the license the project intends to distribute under.
- `policy.allowed` / `policy.denied` / `policy.conditional`.
- `scope.exclude` - every exclusion **must** have a reason.
- `coverage` - what must have been analyzed before a run counts as complete.

## 4. Scan and check

```sh
# Detect license files, declarations and SPDX headers.
cargo run -p license-cli -- --path /path/to/project scan

# Full check: scan + dependencies + policy + provenance + coverage.
cargo run -p license-cli -- --path /path/to/project check

# Machine readable (stdout is pure JSON).
cargo run -p license-cli -- --path /path/to/project check --format json

# Compare the contract against a trusted base ref.
cargo run -p license-cli -- --path /path/to/project --base origin/main check
```

Exit codes: `0` no blocking findings, `1` blocking findings, `2` configuration/input
error or `--strict` with incomplete analysis.

## 5. Explain a finding

```sh
cargo run -p license-cli -- explain LIC030
```

## 6. MCP

```sh
cargo run -p license-cli -- --path /path/to/project mcp
```

Configure your MCP client to spawn this process and exchange newline-delimited
JSON-RPC over stdio. See [mcp.md](mcp.md).

## 7. Try the fixtures

The repository contains read-only fixtures:

```sh
cargo run -p license-cli -- --path fixtures/project --contract strict.toml check
cargo run -p license-cli -- --path fixtures/project --contract permissive.toml check
```

The first reports a denied GPL dependency. The second allows GPL in the contract but
still reports a technical compatibility conflict: policy permission is not
compatibility.
