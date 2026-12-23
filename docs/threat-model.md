# Threat model

## Assets

- Correctness of the license audit (no false pass, no hidden scope).
- Integrity of the contract and its approvals.
- Integrity of the provenance ledger.
- Confidentiality of analyzed source and of the machine running the tool.
- Reproducibility of evidence (HEAD, digests, tool versions).

## Adversaries

1. **A careless or over-optimizing AI agent** that wants a green result: moves a denied
   license to allowed, deletes a path from scope, expands an exclusion, rewrites a
   declaration, deletes ledger entries, marks unknown provenance as `own`, lowers a
   severity, reuses old evidence, or swallows an external tool failure.
2. **A malicious dependency or input**: path traversal, symlinks escaping the root,
   huge files, invalid UTF-8, malformed TOML/JSON, license text with misleading phrases.
3. **A compromised or mistaken human**: an approval for a different HEAD, a stale
   approval, an exception without conditions, a self-approval.
4. **The environment**: missing cargo/git, offline registry, unreadable files.

## Trust boundaries

- The **contract at the trusted base ref** is trusted; the candidate contract is not.
- The **owner approval** is trusted only when bound to repository, HEAD, policy digest,
  subject, approver and role. An AI agent is not a trusted approver.
- The **analysis root** is trusted for path resolution; all user-supplied paths are
  resolved under it and checked for traversal/symlink escape.
- **External tools** (`cargo`, `git`) are trusted to execute but their failures are
  never trusted as success: failures become diagnostics and incomplete status.
- The **provenance ledger** is not trusted: entries are validated claims, not facts.
- **Similarity output** is not trusted as a verdict: it is triage.

## Mitigations implemented

- Fail-closed parsing: unknown contract fields, unknown schema versions, invalid globs
  and invalid SPDX are errors.
- Policy digest excludes approvals so an approval cannot approve itself.
- HEAD-bound approvals; approvals for another HEAD or digest are rejected.
- Automated approver names are rejected; role must be `owner` or `legal`.
- Contract weakening is computed against the trusted base, never against the candidate
  alone.
- Scope exclusions require a reason and are recorded in every report.
- Unreadable/skipped/unsupported files are recorded; empty analysis is a critical
  diagnostic.
- Dependency resolution failure is `ANALYSIS_INCOMPLETE`, not an empty graph.
- Lockfile emptiness/missing entries are diagnostics.
- `cargo metadata` runs with `--locked --offline` by default (no lockfile rewrite, no
  network).
- MCP is read-only, has no shell tool, and restricts paths to the trusted root.
- Similarity and provenance limitations are stated in every relevant report.

## What this does not guarantee

- A local tool cannot prevent a privileged AI or human from editing files directly.
  Branch protection, required checks, CODEOWNERS and separate approval accounts are
  external controls.
- The contract can be weakened legitimately by the owner. The tool records and binds
  that decision, it does not overrule it.
- License text classification is heuristic. It can miss or misidentify unusual texts.
- Compatibility assessment is technical, not legal.
- Binary assets are not reverse engineered; embedded licenses inside binaries are not
  recovered.
- `cargo package` contents and actual published artifacts are not fully audited in
  v0.1.0.
- Denial of service via extremely large inputs is bounded by size/file limits, but not
  proven impossible.

## GitHub integration (documented, not enforced locally)

Recommended external controls:

- Branch protection on `main` with required status checks and linear history.
- CODEOWNERS for `license.contract.toml`, `provenance.toml` and `.github/`.
- A separate owner GitHub account for approvals; approvals from the implementing
  account do not count.
- Required workflows: `cargo test`, `cargo clippy -D warnings`, `license-analyzer check`,
  `license-analyzer check-contract-change --base origin/main`.
- Restrict secrets and workflow edits to owners.
- Re-approval when HEAD changes after approval (the tool enforces HEAD binding, GitHub
  enforces the merge gate).

These are deployment controls outside this repository and are not verified by the tool. See [ci-trust-boundary.md](ci-trust-boundary.md) for the observed settings and the bootstrap procedure.
