//! Distribution audit and publish preparation.
//!
//! This uses Cargo itself (`cargo package --list`) instead of reimplementing
//! packaging rules. It compares the actual distribution file list with the
//! analyzed scope and the contract, and reports what is missing or unverified.

use cargo_metadata::MetadataCommand;
use license_contract::Contract;
use license_core::diagnostic::{Diagnostic, Disposition, Severity};
use license_core::fsutil::SafeRoot;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::process::Command;

#[derive(Debug, Clone)]
pub struct PackageAuditOptions {
    pub offline: bool,
    pub allow_dirty: bool,
}

impl Default for PackageAuditOptions {
    fn default() -> Self {
        Self {
            offline: true,
            allow_dirty: true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackageFiles {
    pub package: String,
    pub version: String,
    pub files: Vec<String>,
    pub license_files: Vec<String>,
    pub notice_files: Vec<String>,
    pub binary_assets: Vec<String>,
    pub excluded_from_analysis: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublishOrderEntry {
    pub name: String,
    pub version: String,
    pub internal_dependencies: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackageAuditReport {
    pub status: String,
    pub crates: Vec<PackageFiles>,
    pub publish_order: Vec<String>,
    pub publish_order_detail: Vec<PublishOrderEntry>,
    pub path_dependencies_without_version: Vec<String>,
    pub crate_name_availability: String,
    pub diagnostics: Vec<Diagnostic>,
    pub notes: Vec<String>,
}

fn run_cargo(args: &[&str], cwd: &std::path::Path) -> Result<String, String> {
    let output = Command::new("cargo")
        .args(args)
        .current_dir(cwd)
        .output()
        .map_err(|e| format!("cargo could not be executed: {e}"))?;
    if !output.status.success() {
        return Err(format!(
            "cargo {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    Ok(String::from_utf8_lossy(&output.stdout).to_string())
}

fn is_binary_asset(path: &str) -> bool {
    let ext = path.rsplit('.').next().unwrap_or("").to_ascii_lowercase();
    matches!(
        ext.as_str(),
        "png"
            | "jpg"
            | "jpeg"
            | "gif"
            | "webp"
            | "bmp"
            | "ico"
            | "pdf"
            | "zip"
            | "gz"
            | "xz"
            | "zst"
            | "7z"
            | "woff"
            | "woff2"
            | "ttf"
            | "otf"
            | "rom"
            | "bin"
            | "mp3"
            | "wav"
            | "ogg"
            | "mp4"
            | "so"
            | "dylib"
            | "dll"
            | "exe"
            | "a"
            | "rlib"
    )
}

/// Crate directory relative to the analysis root, normalized to `/`.
fn crate_dir_relative(
    root: &std::path::Path,
    manifest: &std::path::Path,
) -> Result<String, String> {
    let root = std::fs::canonicalize(root).map_err(|e| e.to_string())?;
    let manifest = std::fs::canonicalize(manifest).map_err(|e| e.to_string())?;
    let parent = manifest
        .parent()
        .ok_or_else(|| format!("manifest has no parent: {}", manifest.display()))?;
    parent
        .strip_prefix(&root)
        .map(|p| p.to_string_lossy().replace('\\', "/"))
        .map_err(|_| {
            format!(
                "crate directory {} is outside the analysis root {}",
                parent.display(),
                root.display()
            )
        })
}

fn matched_by_contract_exclude(contract: &Contract, path: &str) -> Option<String> {
    contract
        .scope
        .exclude
        .iter()
        .find(|ex| {
            glob::Pattern::new(&ex.pattern)
                .map(|p| p.matches(path) || p.matches_path(std::path::Path::new(path)))
                .unwrap_or(false)
        })
        .map(|ex| ex.pattern.clone())
}

/// Topological order of workspace crates by internal path dependencies.
fn publish_order(
    members: &[(String, String, BTreeSet<String>)],
) -> Result<(Vec<String>, Vec<PublishOrderEntry>), String> {
    let by_name: BTreeMap<&str, &(String, String, BTreeSet<String>)> =
        members.iter().map(|m| (m.0.as_str(), m)).collect();
    let mut remaining: BTreeSet<String> = members.iter().map(|m| m.0.clone()).collect();
    let mut order = Vec::new();
    let mut detail = Vec::new();
    while !remaining.is_empty() {
        let mut ready: Vec<String> = remaining
            .iter()
            .filter(|name| {
                by_name
                    .get(name.as_str())
                    .map(|m| m.2.iter().all(|d| !remaining.contains(d)))
                    .unwrap_or(false)
            })
            .cloned()
            .collect();
        ready.sort();
        if ready.is_empty() {
            return Err("internal dependency cycle in the workspace".into());
        }
        for name in ready {
            let member = by_name.get(name.as_str()).expect("member");
            detail.push(PublishOrderEntry {
                name: member.0.clone(),
                version: member.1.clone(),
                internal_dependencies: member.2.iter().cloned().collect(),
            });
            remaining.remove(&name);
            order.push(name);
        }
    }
    Ok((order, detail))
}

/// Audit the distribution file list of every workspace crate.
pub fn audit_packages(
    root: &SafeRoot,
    contract: &Contract,
    options: &PackageAuditOptions,
) -> PackageAuditReport {
    let mut diagnostics = Vec::new();
    let notes = vec![
        "cargo package --list reads the real packaging rules; the analysis scope is compared against it."
            .to_string(),
        "Crate name availability is not checked offline; confirm on crates.io before publishing."
            .to_string(),
    ];

    let mut cmd = MetadataCommand::new();
    cmd.current_dir(root.root()).no_deps();
    if options.offline {
        cmd.other_options(vec!["--offline".to_string()]);
    }
    let metadata = match cmd.exec() {
        Ok(m) => m,
        Err(err) => {
            diagnostics.push(
                Diagnostic::new(
                    "LIC080",
                    Severity::Major,
                    "Package audit could not read workspace metadata",
                    err.to_string(),
                )
                .disposition(Disposition::MergeBlocker)
                .rationale("Without workspace metadata the distribution set is unknown."),
            );
            return PackageAuditReport {
                status: "ANALYSIS_INCOMPLETE".into(),
                crates: Vec::new(),
                publish_order: Vec::new(),
                publish_order_detail: Vec::new(),
                path_dependencies_without_version: Vec::new(),
                crate_name_availability: "UNKNOWN".into(),
                diagnostics,
                notes,
            };
        }
    };

    let member_ids: BTreeSet<String> = metadata
        .workspace_members
        .iter()
        .map(|id| id.repr.clone())
        .collect();
    let members: Vec<&cargo_metadata::Package> = metadata
        .packages
        .iter()
        .filter(|p| member_ids.contains(&p.id.repr))
        .collect();
    let member_names: BTreeSet<&str> = members.iter().map(|p| p.name.as_str()).collect();

    let mut graph = Vec::new();
    let mut path_deps_without_version = Vec::new();
    for package in &members {
        let mut internal = BTreeSet::new();
        for dep in &package.dependencies {
            if dep.path.is_some() {
                if member_names.contains(dep.name.as_str()) {
                    internal.insert(dep.name.clone());
                }
                if dep.req.comparators.is_empty() {
                    path_deps_without_version.push(format!(
                        "{} -> {} (no version requirement)",
                        package.name, dep.name
                    ));
                }
            }
        }
        graph.push((package.name.clone(), package.version.to_string(), internal));
    }

    let (order, order_detail) = match publish_order(&graph) {
        Ok(v) => v,
        Err(err) => {
            diagnostics.push(
                Diagnostic::new(
                    "LIC080",
                    Severity::Critical,
                    "Publish order cannot be determined",
                    err,
                )
                .disposition(Disposition::MergeBlocker)
                .rationale("A cycle makes a consistent release impossible."),
            );
            (Vec::new(), Vec::new())
        }
    };

    for dep in &path_deps_without_version {
        diagnostics.push(
            Diagnostic::new(
                "LIC080",
                Severity::Major,
                "Internal path dependency has no version",
                dep.clone(),
            )
            .disposition(Disposition::MergeBlocker)
            .rationale("A path dependency without a version cannot be published or resolved from a registry.")
            .suggestion("add version = \"0.1.0\" to the internal dependency"),
        );
    }

    let mut crates = Vec::new();
    for package in &members {
        let mut args = vec!["package", "-p", package.name.as_str(), "--list"];
        if options.allow_dirty {
            args.push("--allow-dirty");
        }
        if options.offline {
            args.push("--offline");
        }
        match run_cargo(&args, root.root()) {
            Ok(stdout) => {
                let files: Vec<String> = stdout
                    .lines()
                    .map(|l| l.trim().to_string())
                    .filter(|l| !l.is_empty())
                    .collect();
                let basename = |f: &str| f.rsplit('/').next().unwrap_or(f).to_string();
                let license_files: Vec<String> = files
                    .iter()
                    .filter(|f| {
                        matches!(
                            license_core::detect::license_file_kind(&basename(f)),
                            Some(
                                license_core::detect::LicenseFileKind::License
                                    | license_core::detect::LicenseFileKind::Copying
                                    | license_core::detect::LicenseFileKind::Unlicense
                                    | license_core::detect::LicenseFileKind::Copyright
                            )
                        )
                    })
                    .cloned()
                    .collect();
                // An explicit manifest `license-file` is authoritative even
                // when its name is not conventional.
                let mut license_files = license_files;
                if let Some(declared) = &package.license_file {
                    let declared = basename(declared.as_str());
                    for file in &files {
                        if basename(file) == declared && !license_files.contains(file) {
                            license_files.push(file.clone());
                        }
                    }
                }
                let notice_files: Vec<String> = files
                    .iter()
                    .filter(|f| {
                        matches!(
                            license_core::detect::license_file_kind(&basename(f)),
                            Some(license_core::detect::LicenseFileKind::Notice)
                        )
                    })
                    .cloned()
                    .collect();
                let binary_assets: Vec<String> = files
                    .iter()
                    .filter(|f| is_binary_asset(f))
                    .cloned()
                    .collect();
                let crate_dir = match crate_dir_relative(
                    root.root(),
                    std::path::Path::new(&package.manifest_path),
                ) {
                    Ok(dir) => Some(dir),
                    Err(err) => {
                        diagnostics.push(
                            Diagnostic::new(
                                "LIC080",
                                Severity::Major,
                                "Crate directory could not be determined",
                                format!("{} {}: {err}", package.name, package.version),
                            )
                            .disposition(Disposition::MergeBlocker)
                            .rationale(
                                "Without the crate's root-relative directory, the distribution cannot be compared with the analyzed scope.",
                            ),
                        );
                        None
                    }
                };
                let excluded_from_analysis: Vec<String> = files
                    .iter()
                    .filter_map(|f| {
                        let dir = crate_dir.as_ref()?;
                        let full = if dir.is_empty() {
                            f.clone()
                        } else {
                            format!("{dir}/{f}")
                        };
                        matched_by_contract_exclude(contract, &full)
                            .map(|p| format!("{full} (excluded by {p})"))
                    })
                    .collect();

                if license_files.is_empty() {
                    diagnostics.push(
                        Diagnostic::new(
                            "LIC080",
                            Severity::Major,
                            "Package does not contain a license file",
                            format!(
                                "{} {} has no LICENSE/COPYING file in its package list",
                                package.name, package.version
                            ),
                        )
                        .disposition(Disposition::MergeBlocker)
                        .detected(package.name.clone())
                        .rationale("Published crates must carry their license text.")
                        .suggestion(
                            "set license-file (workspace inheritance) so Cargo includes LICENSE",
                        ),
                    );
                }
                if contract.policy.require_notice && notice_files.is_empty() {
                    diagnostics.push(
                        Diagnostic::new(
                            "LIC080",
                            Severity::Major,
                            "Package does not contain the required NOTICE",
                            format!("{} {} has no NOTICE file", package.name, package.version),
                        )
                        .disposition(Disposition::MergeBlocker)
                        .rationale("The contract requires NOTICE to be distributed."),
                    );
                }
                if !excluded_from_analysis.is_empty() {
                    diagnostics.push(
                        Diagnostic::new(
                            "LIC080",
                            Severity::Major,
                            "Distributed files are excluded from analysis",
                            format!(
                                "{} {} ships {} files excluded from the analysis scope (e.g. {})",
                                package.name,
                                package.version,
                                excluded_from_analysis.len(),
                                excluded_from_analysis.iter().take(3).cloned().collect::<Vec<_>>().join(", ")
                            ),
                        )
                        .disposition(Disposition::MergeBlocker)
                        .detected(format!("{} files", excluded_from_analysis.len()))
                        .rationale("A distributed file that is outside the analyzed scope cannot be covered by the license audit.")
                        .suggestion("include these paths in the contract scope or stop distributing them"),
                    );
                }
                if !binary_assets.is_empty() {
                    diagnostics.push(
                        Diagnostic::new(
                            "LIC081",
                            Severity::Medium,
                            "Binary assets are included in the package",
                            format!(
                                "{} {} ships {} binary assets (e.g. {})",
                                package.name,
                                package.version,
                                binary_assets.len(),
                                binary_assets.iter().take(3).cloned().collect::<Vec<_>>().join(", ")
                            ),
                        )
                        .disposition(Disposition::FollowUp)
                        .detected(format!("{} assets", binary_assets.len()))
                        .rationale("Binary assets need provenance and license review; their embedded license text is not recovered."),
                    );
                }

                crates.push(PackageFiles {
                    package: package.name.clone(),
                    version: package.version.to_string(),
                    files,
                    license_files,
                    notice_files,
                    binary_assets,
                    excluded_from_analysis,
                });
            }
            Err(err) => {
                diagnostics.push(
                    Diagnostic::new(
                        "LIC080",
                        Severity::Major,
                        "cargo package --list failed",
                        format!("{} {}: {err}", package.name, package.version),
                    )
                    .disposition(Disposition::MergeBlocker)
                    .rationale("The distribution contents of this crate are unknown."),
                );
            }
        }
    }

    let blocking = diagnostics
        .iter()
        .any(|d| matches!(d.severity, Severity::Critical | Severity::Major));
    PackageAuditReport {
        status: if blocking {
            "BLOCKED".into()
        } else {
            "READY_FOR_REVIEW".into()
        },
        crates,
        publish_order: order,
        publish_order_detail: order_detail,
        path_dependencies_without_version: path_deps_without_version,
        crate_name_availability: "NOT_CHECKED_OFFLINE".into(),
        diagnostics,
        notes,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn member(name: &str, deps: &[&str]) -> (String, String, BTreeSet<String>) {
        (
            name.to_string(),
            "0.1.0".to_string(),
            deps.iter().map(|d| d.to_string()).collect(),
        )
    }

    #[test]
    fn publish_order_is_dependency_first() {
        let (order, _) = publish_order(&[
            member("cli", &["mcp", "analyzer"]),
            member("mcp", &["analyzer"]),
            member("analyzer", &["contract", "core"]),
            member("contract", &["core"]),
            member("core", &[]),
        ])
        .unwrap();
        assert_eq!(order, vec!["core", "contract", "analyzer", "mcp", "cli"]);
    }

    #[test]
    fn publish_order_detects_cycles() {
        let err = publish_order(&[member("a", &["b"]), member("b", &["a"])]).unwrap_err();
        assert!(err.contains("cycle"));
    }

    #[test]
    fn crate_dir_prefix_is_relative() {
        let dir = tempfile::tempdir().unwrap();
        let crate_dir = dir.path().join("crates/foo");
        std::fs::create_dir_all(&crate_dir).unwrap();
        let manifest = crate_dir.join("Cargo.toml");
        std::fs::write(&manifest, "[package]\nname=\"foo\"\nversion=\"0.1.0\"\n").unwrap();
        assert_eq!(
            crate_dir_relative(dir.path(), &manifest).unwrap(),
            "crates/foo"
        );
    }

    #[test]
    fn contract_exclusion_matches_root_relative_path() {
        let mut contract = license_contract::default_contract();
        contract.scope.exclude.push(license_contract::ScopeExclude {
            pattern: "crates/foo/generated/**".into(),
            reason: "generated".into(),
        });
        assert!(matched_by_contract_exclude(&contract, "crates/foo/generated/x.rs").is_some());
        assert!(matched_by_contract_exclude(&contract, "generated/x.rs").is_none());
    }
}
