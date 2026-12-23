//! Record the build provenance that is cheap to reproduce.
//!
//! The commit and dirty flag are read at build time; no timestamp is
//! embedded, so two builds of the same tree stay byte-identical apart from
//! the path-dependent parts the toolchain already adds.
//!
//! Correctness rules:
//! - Git information is used only when the repository that contains this file
//!   is *this* project. A copy of the crate inside another repository (or a
//!   vendored/distributed source tree) reports `unknown` instead of borrowing
//!   the enclosing repository's HEAD.
//! - Every input that can change HEAD or the index is declared with
//!   `rerun-if-changed`, so a rebuild after a commit/checkout updates the
//!   embedded commit without `cargo clean`.
//! - The dirty flag is a snapshot taken when the build script runs.
//!   `scripts/verify-build-provenance.sh` covers tracked and untracked
//!   worktree changes, but a stale value cannot be excluded in every case;
//!   consumers that need certainty pin the binary SHA-256 (see the RePlay3DO
//!   license gate).

use std::path::{Path, PathBuf};
use std::process::Command;

fn git(dir: &Path, args: &[&str]) -> Option<String> {
    let out = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(args)
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    Some(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

fn absolute(dir: &Path, value: &str) -> PathBuf {
    let path = PathBuf::from(value);
    if path.is_absolute() {
        path
    } else {
        dir.join(path)
    }
}

fn same_path(a: &Path, b: &Path) -> bool {
    match (a.canonicalize(), b.canonicalize()) {
        (Ok(a), Ok(b)) => a == b,
        _ => false,
    }
}

/// Declare every git file whose change can change the embedded provenance.
fn record_git_dependencies(dir: &Path) {
    let Some(git_dir) = git(dir, &["rev-parse", "--git-dir"]) else {
        return;
    };
    let git_dir = absolute(dir, &git_dir);
    let common_dir = git(dir, &["rev-parse", "--git-common-dir"])
        .map(|p| absolute(dir, &p))
        .unwrap_or_else(|| git_dir.clone());
    for path in [
        // Detached HEAD and symbolic HEAD.
        git_dir.join("HEAD"),
        // Staged content and conflicts.
        git_dir.join("index"),
        // Every commit/checkout/reset appends here.
        git_dir.join("logs").join("HEAD"),
        // Refs may be packed instead of loose.
        common_dir.join("packed-refs"),
    ] {
        println!("cargo:rerun-if-changed={}", path.display());
    }
    // The branch file itself (worktrees keep HEAD in git_dir, refs in common).
    if let Some(reference) = git(dir, &["symbolic-ref", "-q", "HEAD"]) {
        for base in [&git_dir, &common_dir] {
            println!("cargo:rerun-if-changed={}", base.join(&reference).display());
        }
    }
}

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    let manifest_dir = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap_or_default());
    // This crate lives at <repository root>/crates/license-core.
    let expected_root = manifest_dir.parent().and_then(|p| p.parent());

    let (commit, dirty) = match expected_root {
        Some(expected_root)
            if git(&manifest_dir, &["rev-parse", "--show-toplevel"])
                .map(|toplevel| same_path(Path::new(&toplevel), expected_root))
                .unwrap_or(false) =>
        {
            record_git_dependencies(&manifest_dir);
            let commit =
                git(&manifest_dir, &["rev-parse", "HEAD"]).unwrap_or_else(|| "unknown".to_string());
            let dirty = git(
                &manifest_dir,
                &["status", "--porcelain", "--untracked-files=normal"],
            )
            .map(|status| (!status.is_empty()).to_string())
            .unwrap_or_else(|| "unknown".to_string());
            (commit, dirty)
        }
        // No git, or a different repository: never borrow its identity.
        _ => ("unknown".to_string(), "unknown".to_string()),
    };

    println!("cargo:rustc-env=LICENSE_ANALYZER_GIT_COMMIT={commit}");
    println!("cargo:rustc-env=LICENSE_ANALYZER_GIT_DIRTY={dirty}");
    println!(
        "cargo:rustc-env=LICENSE_ANALYZER_BUILD_PROFILE={}",
        std::env::var("PROFILE").unwrap_or_else(|_| "unknown".into())
    );
}
