# Build provenance

`scripts/build-provenance.py` produces and verifies a JSON manifest for a
`license-analyzer` binary. It exists so a consumer (for example the RePlay3DO
license gate) can accept only an artifact whose source, toolchain and build
command are recorded, instead of trusting a version string.

## Usage

```sh
# Formal build: requires a clean worktree and an origin remote.
scripts/build-provenance.py build --profile release --offline

# Verify the manifest against the current checkout and artifact.
scripts/build-provenance.py verify target/provenance/build-manifest.json

# Verify an artifact that was copied elsewhere.
scripts/build-provenance.py verify MANIFEST --binary /path/to/license-analyzer
```

The manifest is written to `target/provenance/build-manifest.json` by default
(`--out` overrides it). It is build output and is not committed.

## What is recorded

- repository URL and the git commit and tree object ids;
- HEAD and dirty state before and after the build (they must be unchanged);
- `source.input_digest`: every tracked file, length-prefixed by path and
  content, in sorted order;
- `source.cargo_lock_digest`;
- `rustc -vV` (including the host triple and LLVM version) and `cargo -V`;
- target triple, profile, feature selection, offline flag and the exact
  command line;
- artifact path, size, SHA-256 and the embedded `--version` build stamp.

`verify` recomputes all of the above at the current checkout and rejects a
manifest when the repository, commit, worktree state, source content,
`Cargo.lock`, toolchain, target triple, artifact hash or build stamp differ.
A manifest for another commit is therefore rejected, not reinterpreted.

## Digest coverage and limits

Included: tracked source content, `Cargo.lock`, git commit/tree ids, the Rust
toolchain identity, the build command and the produced artifact.

Not included: untracked/ignored files (a formal build requires a clean tree),
environment variables other than `CARGO_TARGET_DIR`, the linker, system
libraries, target-directory contents, network state and wall-clock time.

Dependencies, build scripts and generated code are covered indirectly: Cargo
resolves them from the recorded `Cargo.lock`, and their source is not part of
this repository's tracked digest. External inputs that are not in the manifest
mean this is **not** a claim of bit-reproducible builds
(`coverage.reproducible_build_claim` is `false`).
