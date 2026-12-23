# Dogfooding results

Read-only runs of `license-analyzer` on this machine. No analyzed repository was
modified. Dates are local session dates; SHAs identify the exact trees.

## Targets

| Project | Ref | Command | Result |
| --- | --- | --- | --- |
| license-analyzer-rs (this repo) | working tree | `check` | `COMPLETE`, 0 merge blockers, exit 0. 21 diagnostics: legacy Cargo slash notation (INFO), duplicate crate names (INFO), SPDX `WITH` exceptions not analyzed (INFO), unverified provenance entries (MEDIUM), collected distribution obligations (MEDIUM). |
| ui-ux-analyzer-rs | `31768b3` | `dependencies`, `scan` | Dependencies `COMPLETE`: 36 packages, 9 direct, 5 workspace members, 0 without license. Scan `COMPLETE`: only header-coverage INFO. |
| architecture-analyzer-rs (lane-67 worktree) | `5331251` | `dependencies`, `scan` | Dependencies `COMPLETE`: 165 packages, 12 direct, 3 workspace members, 0 without license, 6 duplicate crate names. Scan `COMPLETE`: 347 files, only header-coverage INFO. |
| BiosDevKit | `b9fa8e6` | `scan` | `COMPLETE`: 20 files, only header-coverage INFO. |
| oss-pce-cd-bios | `2617ee04` | `scan` | `COMPLETE` with findings: 862 files, 1 merge blocker. A custom `COMMERCIAL_USE` candidate ("noncommercial") in `tests/integration/patches/LICENSE`, an additional-condition candidate, 15 binary/ROM assets needing provenance review, and 27 oversized ROM files skipped by the explicit size limit. This is exactly the kind of case the tool is meant to surface; the custom-term finding is a heuristic candidate, not a legal conclusion. |
| RePlay3DO (bullhead worktree) | `1fbc8b9` | `scan` | `COMPLETE`: 63 files, header-coverage INFO and missing root license declaration (MINOR). The sparse `main` worktree was also tried and correctly produced `ANALYSIS_INCOMPLETE` with zero files rather than a pass. |

## Observations

- Dependency analysis over real Rust workspaces resolved 36, 165 and 78 packages
  without network access (`--locked --offline`).
- All resolved dependencies had license metadata; no dependency-resolution failures
  occurred on these trees.
- The C/asm BIOS tree exposed binary assets and a restrictive-looking custom term.
  Both were reported with explicit uncertainty.
- Every source tree produced the informational "no SPDX header" diagnostic. This is
  expected for existing projects and is not treated as failure.
- False-positive fixes made after dogfooding: `LICENSE-NOTES.md` and
  `docs/license-audit.md` were initially mistaken for license carriers; the
  carrier-name rule was tightened. Root Cargo license checks are now skipped for
  projects with no Cargo manifest.

## Not verified

- Full `check` (policy + provenance) on other projects: they have no
  `license.contract.toml`, and creating files in them would violate the read-only
  boundary. Only contract-free commands (`scan`, `dependencies`) were run.
- Similarity analysis against a real external codebase: only synthetic C-to-Rust
  fixtures were verified.
- Windows/macOS execution.
