# Distribution audit and release preparation

## Package contents

`license-analyzer package-audit` runs the real Cargo packaging rules
(`cargo package --list` per workspace crate) rather than reimplementing them. It checks:

- every crate ships a LICENSE/COPYING file,
- NOTICE is shipped when the contract requires it,
- distributed files are not excluded from the analyzed scope,
- binary assets are listed for provenance review,
- internal path dependencies carry a version,
- a deterministic publish order exists (no dependency cycle).

Current result for this repository: `READY_FOR_REVIEW`, 0 diagnostics, order:

1. `license-core`
2. `license-contract`
3. `license-analyzer`
4. `license-mcp`
5. `license-cli`

Each crate carries its own LICENSE copy so Cargo includes it without a
`license-file`/`license` manifest conflict warning.

## Crate names

Checked against the crates.io API on the session date: `license-core`,
`license-contract`, `license-analyzer`, `license-mcp` and `license-cli` all
returned "does not exist" (available). Re-check before publishing; names can be
taken at any time. The tool does not check this offline.

## Package verification

- `license-core` (leaf crate, no internal dependencies):
  `cargo package -p license-core --allow-dirty --offline` →
  packaged 17 files and the verification build succeeded.
- Other crates: `cargo package` fails with "no matching package named
  `license-core` found" because the internal dependency is not published yet.
  This is expected and **not** treated as a successful build verification.
  `cargo package --list` still verifies their file contents.
- `--no-verify` success is never reported as build verification.

After `license-core` is published (owner decision), the next crate can be verified,
and so on in the order above.

## Not done in this round

Publishing to crates.io, tags, GitHub Releases and merging are explicitly not
approved in this round. `cargo publish --dry-run` for dependent crates is blocked by
unpublished internal crates.
