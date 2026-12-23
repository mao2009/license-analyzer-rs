# Contributing

## Before you start

- Open or reference an issue for non-trivial changes.
- Do not push directly to `main`. Work on a branch/worktree and open a PR.
- Do not merge without owner approval. If HEAD changes after approval, re-approval is
  required.

## Development

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo build --release
```

MSRV is 1.95 (edition 2021), forced by the SPDX license-list dependency.

## Contract changes

`license.contract.toml` is owner-managed. If you change it:

1. Explain why in the PR.
2. If the change weakens the contract (see `docs/contract.md`), it needs an owner
   approval bound to the candidate HEAD and policy digest. An AI cannot approve it.
3. Run `license-analyzer --path . --base origin/main check-contract-change`.

## Adding a diagnostic

1. Add it to `DIAGNOSTIC_CATALOG` in `crates/license-analyzer/src/check.rs`.
2. Document it in `docs/diagnostics.md`.
3. Emit it with a stable id, severity, disposition, location, detected value,
   rationale and unverified items.
4. Do not reuse an existing id for a different meaning.

## Tests

- Add a focused test for every behavior change.
- Prefer reproducible fixtures over counts. The `fixtures/` tree is read-only input.
- Adversarial cases (empty input, invalid UTF-8, traversal, symlinks, malformed
  TOML/JSON, empty lockfile, weakened contract, approval mismatch) are valued over
  raw test count.

## Honesty requirements

- Do not claim a feature is verified when CI or dogfooding was not run.
- Do not mark unimplemented features as implemented in README or docs.
- Do not mix verification results for different commits.
- Do not relax release gates or clear a BLOCKED state without evidence.

## License

Contributions are accepted under the MIT license.
