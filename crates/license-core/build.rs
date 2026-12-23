//! Record the build provenance that is cheap to reproduce.
//!
//! The commit and dirty flag are read at build time; no timestamp is
//! embedded, so two builds of the same tree stay byte-identical apart from
//! the path-dependent parts the toolchain already adds.

use std::process::Command;

fn git(args: &[&str]) -> Option<String> {
    let out = Command::new("git").args(args).output().ok()?;
    if !out.status.success() {
        return None;
    }
    Some(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

fn main() {
    let commit = git(&["rev-parse", "HEAD"]).unwrap_or_else(|| "unknown".to_string());
    let dirty = match git(&["status", "--porcelain"]) {
        Some(s) => (!s.is_empty()).to_string(),
        None => "unknown".to_string(),
    };
    println!("cargo:rustc-env=LICENSE_ANALYZER_GIT_COMMIT={commit}");
    println!("cargo:rustc-env=LICENSE_ANALYZER_GIT_DIRTY={dirty}");
    println!(
        "cargo:rustc-env=LICENSE_ANALYZER_BUILD_PROFILE={}",
        std::env::var("PROFILE").unwrap_or_else(|_| "unknown".into())
    );
    println!("cargo:rerun-if-changed=build.rs");
}
