# Limitations

This file states what the tool cannot do. Nothing here is a hidden assumption.

## Legal

- This is not legal advice. Compatibility results are technical assessments with
  conditions; they do not determine liability, fair use, or enforceability.
- The tool does not determine whether copyright infringement occurred.
- Custom terms are detected by phrase heuristics. Their meaning is not understood.
- `WITH` exceptions are parsed but not legally evaluated.

## License detection

- Text identification uses normalized signatures for 14 common licenses. Less common
  licenses, translations, OCR'd text and heavily reformatted texts are reported as
  unknown (which is not a pass). Against the official SPDX corpus, 97 of 747
  non-supported texts still collide with a supported id at medium+ confidence; the
  result is a candidate, not a determination.
- Only the header window of source files is scanned for SPDX headers; a license header
  buried deep in a file is missed.
- A LICENSE file may contain multiple texts; they are reported as separate evidence,
  not as an SPDX expression.
- Copyright lines are extracted as text only; ownership is not verified.
- `LicenseRef` texts are not resolved against external SPDX documents.

## Dependencies

- MSRV is 1.95 because the SPDX license-list dependency requires it; the older Analyzer
  series uses a lower MSRV, so toolchains are not interchangeable.
- v0.1.0 officially supports Rust/Cargo only. Other ecosystems are recorded as
  unsupported.
- Resolution is delegated to `cargo metadata`; feature and target variation is
  recorded for the selected feature set. Optional and target-specific declarations
  are listed, but the graph is only resolved for the chosen features.
- Dev/build dependencies are classified, but whether they are distributed depends on
  packaging; the tool records assumptions instead of knowing.
- `Cargo.lock` consistency is checked by name+version. It does not prove the lockfile
  was reviewed or that the registry contents match upstream.
- Registry checksums and `cargo vendor` contents are not verified.
- Non-Cargo binaries and prebuilt objects are not reverse engineered.

## Provenance

- The ledger is a set of claims. Entries are validated for structure and consistency,
  not truth.
- Coverage checks path matching; they do not verify that the recorded origin produced
  the code.
- AI-generated code cannot be traced to its training sources by this tool.

## Similarity

- Token-based comparison only. It does not understand semantics.
- Low similarity does not prove independent implementation; high similarity does not
  prove copying.
- Cross-language comparison uses identifier erasure and short token windows, which
  produces a weak signal. It is a triage aid, not a semantic engine.
- Only text files in the configured scope are compared, up to 2000 files per tree and
  2,000,000 tokens per file by default.
- Binary assets are not compared.

## Distribution audit

- `cargo package --list` contents are inspected by `package-audit`, but packages
  are not built or executed for every crate in v0.1.0 (only the leaf crate can be
  verified before the internal crates are published). `--no-verify` success is never
  treated as build verification.
- License text embedded in binaries, ROMs or fonts is not recovered.
- Generated files are not distinguished from hand-written files beyond file type.

## Evidence and approvals

- The "AI cannot approve" rule is a name heuristic plus a required owner/legal role;
  it is not authentication. Identity and role are only as trustworthy as the external
  evidence source. An owner allowlist or GitHub-backed identity is future work.
- Evidence is bound to HEAD and digests, but the tool cannot prove that a human
  approval came from the claimed person. Trusted approval evidence must be produced
  outside the candidate worktree by a trusted workflow; the tool validates its binding,
  not the identity provider. That requires GitHub branch protection and a separate
  approval account.
- Local execution cannot prevent a privileged agent from editing files or the
  contract directly. The contract diff catches weakening relative to a trusted base
  only when that base is supplied.
- Without a git repository, HEAD-bound approvals cannot be verified.

## Environment

- GitHub CI workflows are provided but were not executed in this environment.
- Dogfooding on other Analyzer projects and BIOS repositories was not verified here;
  self-analysis was.
