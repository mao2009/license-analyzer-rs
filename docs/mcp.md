# MCP setup

The MCP server is implemented in `license-mcp` and shares the CLI analysis engine.
It is **read-only**: it cannot edit the contract, approve an exception, change a
license, or overwrite the provenance ledger.

## Transport

stdio, newline-delimited JSON-RPC 2.0.

Start it with:

```sh
license-analyzer --path /path/to/project --contract license.contract.toml mcp
```

`--path` is the trusted root. Every tool path is resolved relative to it with
traversal and symlink-escape checks.

## Client configuration

Example (adjust the command/path for your client):

```json
{
  "mcpServers": {
    "license-analyzer": {
      "command": "/path/to/license-analyzer",
      "args": ["--path", "/path/to/project", "mcp"]
    }
  }
}
```

Protocol version: `2024-11-05`. Methods: `initialize`, `tools/list`, `tools/call`,
`ping`. Unknown methods return JSON-RPC error `-32601`; malformed JSON returns
`-32700`.

## Tools

| Tool | Purpose | Key arguments |
| --- | --- | --- |
| `scan_licenses` | License files, declarations, headers | `path`, `contract` |
| `analyze_dependencies` | Cargo dependency graph | `path`, `contract`, `all_features` |
| `check_policy` | Full contract check. No approval evidence can be supplied: contract approvals are unverified in MCP. | `path`, `contract`, `base`, `head`, `provenance` |
| `explain_finding` | Documented meaning of a diagnostic id | `id` |
| `get_provenance` | Ledger validation and coverage | `path`, `provenance` |
| `compare_sources` | Similarity against an in-root reference | `path`, `reference`, `cross_language` |
| `validate_contract` | Contract validation | `path`, `contract` |
| `get_analysis_scope` | Included/excluded/skipped/unsupported | `path`, `contract` |
| `get_evidence` | HEAD, digests, tool versions | `path`, `contract`, `base`, `head` |
| `generate_report` | Full check report | `path`, `contract`, `base`, `head` |

All tools return MCP content blocks whose text is a JSON document. A tool-level
failure (bad path, unknown tool, invalid argument) sets `isError: true`; policy
findings are normal results with diagnostics.

## Security properties

- No shell execution. Read-only commands only: `cargo metadata`, `cargo --version`, `git rev-parse HEAD`, `git status --porcelain`, `git remote get-url origin`, and `git show` for the trusted base. `cargo package` is not reachable from MCP.
- Offline by default (`cargo metadata --offline --locked`).
- Paths are restricted to the trusted root; absolute paths and `..` are rejected.
- Symlinks resolving outside the root are rejected.
- `reference` for `compare_sources` must be inside the root.
- `base` must be a valid git ref and `head` a hex SHA.
- No tool writes to the filesystem.

See [threat-model.md](threat-model.md) for what this does and does not guarantee.
