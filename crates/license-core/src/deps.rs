//! Cargo dependency analysis.
//!
//! `cargo metadata` is used as the authoritative resolver (it is an existing
//! Cargo feature, not reimplemented here). The invocation is read-only:
//! `--locked --offline` by default, so no lockfile is rewritten and no network
//! access happens. Lockfile consistency is checked separately.

use crate::diagnostic::{Diagnostic, Disposition, Severity};
use crate::fsutil::{read_text, SafeRoot};
use cargo_metadata::{CargoOpt, DependencyKind, Metadata, MetadataCommand};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone)]
pub struct DependencyOptions {
    pub offline: bool,
    pub locked: bool,
    pub all_features: bool,
    pub include_dev: bool,
    pub include_build: bool,
    pub max_lockfile_bytes: u64,
}

impl Default for DependencyOptions {
    fn default() -> Self {
        Self {
            offline: true,
            locked: true,
            all_features: false,
            include_dev: true,
            include_build: true,
            max_lockfile_bytes: 32 * 1024 * 1024,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeclaredDependency {
    pub from: String,
    pub name: String,
    pub rename: Option<String>,
    pub req: String,
    pub kind: String,
    pub optional: bool,
    pub target: Option<String>,
    pub source: Option<String>,
    pub path: Option<String>,
    /// Normalized package id that the declaration resolved to, when resolved.
    pub resolved: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DependencyPackage {
    pub id: String,
    pub raw_id: String,
    pub name: String,
    pub version: String,
    pub source: Option<String>,
    /// `registry`, `git`, `path`, `workspace` or `unknown`.
    pub source_kind: String,
    pub license: Option<String>,
    pub license_file: Option<String>,
    pub manifest_path: String,
    pub workspace_member: bool,
    pub direct: bool,
    pub kinds: Vec<String>,
    pub targets: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DependencyEdge {
    pub from: String,
    pub to: String,
    pub kinds: Vec<String>,
    pub targets: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LockPackage {
    pub name: String,
    pub version: String,
    pub source: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LockfileInfo {
    pub present: bool,
    pub packages: Vec<LockPackage>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parse_error: Option<String>,
}

impl LockfileInfo {
    pub fn is_empty(&self) -> bool {
        self.present && self.packages.is_empty()
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DependencyCounts {
    pub packages: usize,
    pub workspace_members: usize,
    pub direct: usize,
    pub transitive: usize,
    pub normal: usize,
    pub dev: usize,
    pub build: usize,
    pub optional_declared: usize,
    pub target_specific_declared: usize,
    pub git: usize,
    pub path: usize,
    pub duplicate_names: usize,
    pub packages_without_license: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DependencyReport {
    pub status: String,
    pub workspace_root: String,
    pub feature_selection: String,
    pub packages: Vec<DependencyPackage>,
    pub edges: Vec<DependencyEdge>,
    pub declared: Vec<DeclaredDependency>,
    pub lockfile: LockfileInfo,
    pub counts: DependencyCounts,
    pub diagnostics: Vec<Diagnostic>,
}

impl DependencyReport {
    pub fn package(&self, id: &str) -> Option<&DependencyPackage> {
        self.packages.iter().find(|p| p.id == id)
    }

    pub fn is_complete(&self) -> bool {
        self.status == "COMPLETE"
    }

    /// No Cargo manifest exists at the analysis root, so there is no dependency
    /// graph to resolve. This is not a failure and not a clean graph.
    pub fn is_not_applicable(&self) -> bool {
        self.status == "NOT_APPLICABLE"
    }
}

/// Normalize a package identity. Name alone is never used: version is always
/// part of the key, and a source suffix is added when two raw ids collide.
pub fn normalized_id(name: &str, version: &str, source: Option<&str>) -> String {
    let base = format!("{name}@{version}");
    match source {
        None => base,
        Some(s) if s.starts_with("registry+") => base,
        Some(s) if s.starts_with("git+") => format!("{base}+git"),
        Some(s) if s.starts_with("path+") => format!("{base}+path"),
        Some(_) => format!("{base}+local"),
    }
}

fn source_kind(source: Option<&str>) -> &'static str {
    match source {
        None => "path",
        Some(s) if s.starts_with("registry+") => "registry",
        Some(s) if s.starts_with("git+") => "git",
        Some(s) if s.starts_with("path+") => "path",
        Some(_) => "unknown",
    }
}

fn kind_name(kind: DependencyKind) -> &'static str {
    match kind {
        DependencyKind::Normal => "normal",
        DependencyKind::Development => "dev",
        DependencyKind::Build => "build",
        DependencyKind::Unknown => "unknown",
    }
}

/// Read and parse `Cargo.lock` without modifying it.
pub fn read_lockfile(root: &SafeRoot, max_bytes: u64) -> LockfileInfo {
    let path = root.root().join("Cargo.lock");
    if !path.exists() {
        return LockfileInfo::default();
    }
    let text = match read_text(&path, max_bytes) {
        Ok(t) => t,
        Err(e) => {
            return LockfileInfo {
                present: true,
                parse_error: Some(format!("cannot read Cargo.lock: {e}")),
                ..LockfileInfo::default()
            }
        }
    };
    if text.truncated {
        return LockfileInfo {
            present: true,
            parse_error: Some("Cargo.lock exceeded the size limit".into()),
            ..LockfileInfo::default()
        };
    }
    match toml::from_str::<toml::Value>(&text.content) {
        Ok(value) => {
            let mut packages = Vec::new();
            if let Some(items) = value.get("package").and_then(|p| p.as_array()) {
                for item in items {
                    let name = item.get("name").and_then(|v| v.as_str()).unwrap_or("");
                    let version = item.get("version").and_then(|v| v.as_str()).unwrap_or("");
                    let source = item
                        .get("source")
                        .and_then(|v| v.as_str())
                        .map(|s| s.to_string());
                    if !name.is_empty() && !version.is_empty() {
                        packages.push(LockPackage {
                            name: name.to_string(),
                            version: version.to_string(),
                            source,
                        });
                    }
                }
            }
            LockfileInfo {
                present: true,
                packages,
                parse_error: None,
            }
        }
        Err(e) => LockfileInfo {
            present: true,
            parse_error: Some(format!("invalid Cargo.lock: {e}")),
            ..LockfileInfo::default()
        },
    }
}

fn cargo_metadata(root: &SafeRoot, options: &DependencyOptions) -> Result<Metadata, String> {
    let mut cmd = MetadataCommand::new();
    cmd.current_dir(root.root());
    if options.all_features {
        cmd.features(CargoOpt::AllFeatures);
    }
    let mut extra = Vec::new();
    if options.offline {
        extra.push("--offline".to_string());
    }
    if options.locked {
        extra.push("--locked".to_string());
    }
    if !extra.is_empty() {
        cmd.other_options(extra);
    }
    cmd.exec().map_err(|e| match e {
        cargo_metadata::Error::CargoMetadata { stderr } => stderr,
        other => other.to_string(),
    })
}

/// Run dependency analysis. Failures are reported as diagnostics and an
/// incomplete status; they are never silently treated as an empty graph.
pub fn analyze_dependencies(root: &SafeRoot, options: &DependencyOptions) -> DependencyReport {
    let feature_selection = if options.all_features {
        "all-features"
    } else {
        "default-features"
    }
    .to_string();

    // A project without a Cargo manifest has no Rust dependency graph. Report
    // that explicitly: running `cargo metadata` here would only produce a
    // resolution failure, which is not the same thing as a missing analysis.
    // Only a definite NotFound counts as absent. An inaccessible manifest is
    // not evidence that this is a non-Rust project, so it falls through to
    // cargo metadata and is reported as a fail-closed LIC020 blocker.
    let manifest = root.root().join("Cargo.toml");
    let manifest_missing = matches!(
        std::fs::metadata(&manifest),
        Err(ref e) if e.kind() == std::io::ErrorKind::NotFound
    );
    if manifest_missing {
        return DependencyReport {
            status: "NOT_APPLICABLE".into(),
            workspace_root: root.root().display().to_string(),
            feature_selection,
            packages: Vec::new(),
            edges: Vec::new(),
            declared: Vec::new(),
            lockfile: LockfileInfo::default(),
            counts: DependencyCounts::default(),
            diagnostics: vec![Diagnostic::new(
                "LIC025",
                Severity::Info,
                "Dependency analysis not applicable",
                "No Cargo.toml at the analysis root; this is not a Rust/Cargo project.",
            )
            .disposition(Disposition::Optional)
            .detected("Cargo.toml not found")
            .rationale(
                "There is no Cargo dependency graph to resolve, so no dependency license \
                 conclusion is claimed.",
            )
            .unverified("dependency licenses (no Cargo manifest)")
            .suggestion("analyze dependencies with the project's actual package manager")],
        };
    }

    let mut diagnostics = Vec::new();
    let lockfile = read_lockfile(root, options.max_lockfile_bytes);
    if !lockfile.present {
        diagnostics.push(
            Diagnostic::new(
                "LIC021",
                Severity::Major,
                "Cargo.lock is missing",
                "Dependency resolution is not reproducible without a lockfile.",
            )
            .disposition(Disposition::MergeBlocker)
            .detected("Cargo.lock not found at the workspace root")
            .rationale(
                "Without a lockfile the resolved dependency set can change between runs, so \
                 license conclusions from this graph would be stale.",
            )
            .unverified("exact resolved dependency versions")
            .suggestion("commit Cargo.lock (workspace root) before the license audit"),
        );
    } else if lockfile.is_empty() {
        diagnostics.push(
            Diagnostic::new(
                "LIC021",
                Severity::Major,
                "Cargo.lock is empty",
                "An empty lockfile is not a valid dependency resolution.",
            )
            .disposition(Disposition::MergeBlocker)
            .detected("Cargo.lock contains zero [[package]] entries")
            .rationale("An empty lockfile would make the dependency graph look clean.")
            .suggestion("regenerate Cargo.lock with `cargo generate-lockfile`"),
        );
    } else if let Some(err) = &lockfile.parse_error {
        diagnostics.push(
            Diagnostic::new(
                "LIC021",
                Severity::Major,
                "Cargo.lock could not be parsed",
                err.clone(),
            )
            .disposition(Disposition::MergeBlocker)
            .detected(err.clone())
            .rationale("Lockfile consistency could not be checked."),
        );
    }

    let metadata = match cargo_metadata(root, options) {
        Ok(m) => Some(m),
        Err(stderr) => {
            diagnostics.push(
                Diagnostic::new(
                    "LIC020",
                    Severity::Major,
                    "Cargo metadata resolution failed",
                    "The dependency graph could not be resolved.",
                )
                .disposition(Disposition::MergeBlocker)
                .detected(stderr.trim().to_string())
                .rationale(
                    "Dependencies, their kinds and their licenses are unknown without a \
                     resolved graph. This is not an empty dependency set.",
                )
                .unverified("dependency graph, dependency licenses, feature/target variation")
                .suggestion("ensure the workspace builds with the pinned lockfile, or run with --no-locked after review"),
            );
            None
        }
    };

    let mut packages = Vec::new();
    let mut edges = Vec::new();
    let mut declared = Vec::new();
    let mut workspace_root = root.root().display().to_string();
    let mut workspace_members = BTreeSet::new();
    let mut kind_by_target: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut target_by_target: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut direct_targets = BTreeSet::new();

    if let Some(metadata) = &metadata {
        workspace_root = metadata.workspace_root.to_string();
        let raw_to_norm: BTreeMap<String, String> = metadata
            .packages
            .iter()
            .map(|p| {
                (
                    p.id.repr.clone(),
                    normalized_id(
                        &p.name,
                        &p.version.to_string(),
                        p.source.as_ref().map(|s| s.repr.as_str()),
                    ),
                )
            })
            .collect();
        // Collision handling: same normalized id from different sources.
        let mut seen: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for p in &metadata.packages {
            let norm = raw_to_norm.get(&p.id.repr).cloned().unwrap_or_default();
            seen.entry(norm).or_default().insert(
                p.source
                    .as_ref()
                    .map(|s| s.repr.clone())
                    .unwrap_or_else(|| "path".into()),
            );
        }
        let colliding: BTreeSet<String> = seen
            .into_iter()
            .filter(|(_, sources)| sources.len() > 1)
            .map(|(id, _)| id)
            .collect();

        for member in &metadata.workspace_members {
            workspace_members.insert(member.repr.clone());
        }

        if let Some(resolve) = &metadata.resolve {
            for node in &resolve.nodes {
                let from = raw_to_norm.get(&node.id.repr).cloned().unwrap_or_default();
                for dep in &node.deps {
                    let to = raw_to_norm.get(&dep.pkg.repr).cloned().unwrap_or_default();
                    let mut kinds = BTreeSet::new();
                    let mut targets = BTreeSet::new();
                    for info in &dep.dep_kinds {
                        kinds.insert(kind_name(info.kind).to_string());
                        if let Some(t) = &info.target {
                            targets.insert(t.to_string());
                        }
                    }
                    if workspace_members.contains(&node.id.repr) {
                        direct_targets.insert(to.clone());
                        kind_by_target
                            .entry(to.clone())
                            .or_default()
                            .extend(kinds.iter().cloned());
                        target_by_target
                            .entry(to.clone())
                            .or_default()
                            .extend(targets.iter().cloned());
                    }
                    edges.push(DependencyEdge {
                        from: from.clone(),
                        to: to.clone(),
                        kinds: kinds.into_iter().collect(),
                        targets: targets.into_iter().collect(),
                    });
                }
            }
        }

        for p in &metadata.packages {
            let mut norm = raw_to_norm.get(&p.id.repr).cloned().unwrap_or_default();
            if colliding.contains(&norm) {
                let suffix = crate::util::sha256_hex(
                    p.source
                        .as_ref()
                        .map(|s| s.repr.as_str())
                        .unwrap_or("path")
                        .as_bytes(),
                );
                norm = format!("{norm}#{}", &suffix[..8]);
            }
            let is_member = workspace_members.contains(&p.id.repr);
            packages.push(DependencyPackage {
                id: norm.clone(),
                raw_id: p.id.repr.clone(),
                name: p.name.clone(),
                version: p.version.to_string(),
                source: p.source.as_ref().map(|s| s.repr.clone()),
                source_kind: source_kind(p.source.as_ref().map(|s| s.repr.as_str())).to_string(),
                license: p.license.clone(),
                license_file: p.license_file.as_ref().map(|f| f.to_string()),
                manifest_path: p.manifest_path.to_string(),
                workspace_member: is_member,
                direct: direct_targets.contains(&norm),
                kinds: kind_by_target
                    .get(&norm)
                    .map(|k| k.iter().cloned().collect())
                    .unwrap_or_default(),
                targets: target_by_target
                    .get(&norm)
                    .map(|t| t.iter().cloned().collect())
                    .unwrap_or_default(),
            });
            if is_member {
                for d in &p.dependencies {
                    let resolved = packages
                        .iter()
                        .find(|candidate| {
                            candidate.name == d.name
                                && semver::Version::parse(&candidate.version)
                                    .map(|v| d.req.matches(&v))
                                    .unwrap_or(false)
                        })
                        .map(|candidate| candidate.id.clone());
                    declared.push(DeclaredDependency {
                        from: norm.clone(),
                        name: d.name.clone(),
                        rename: d.rename.clone(),
                        req: d.req.to_string(),
                        kind: kind_name(d.kind).to_string(),
                        optional: d.optional,
                        target: d.target.as_ref().map(|t| t.to_string()),
                        source: d.source.clone(),
                        path: d.path.as_ref().map(|p| p.to_string()),
                        resolved,
                    });
                }
            }
        }
        packages.sort_by(|a, b| a.id.cmp(&b.id));
        edges.sort_by(|a, b| (&a.from, &a.to, &a.kinds).cmp(&(&b.from, &b.to, &b.kinds)));
        declared.sort_by(|a, b| {
            (&a.from, &a.name, &a.kind, &a.target).cmp(&(&b.from, &b.name, &b.kind, &b.target))
        });
    }

    // Lockfile consistency: every resolved package must appear in the lockfile.
    if metadata.is_some() && lockfile.present && lockfile.parse_error.is_none() {
        let lock_keys: BTreeSet<(String, String)> = lockfile
            .packages
            .iter()
            .map(|p| (p.name.clone(), p.version.clone()))
            .collect();
        for p in &packages {
            if !lock_keys.contains(&(p.name.clone(), p.version.clone())) {
                diagnostics.push(
                    Diagnostic::new(
                        "LIC022",
                        Severity::Major,
                        "Resolved package missing from Cargo.lock",
                        format!("{} {} is in the resolve graph but not in Cargo.lock", p.name, p.version),
                    )
                    .disposition(Disposition::MergeBlocker)
                    .detected(format!("{}@{}", p.name, p.version))
                    .rationale("The lockfile does not describe the resolved graph; license evidence would be inconsistent.")
                    .suggestion("refresh Cargo.lock and re-run the audit"),
                );
            }
        }
    }

    let mut by_name: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    for p in &packages {
        by_name
            .entry(p.name.as_str())
            .or_default()
            .insert(p.version.as_str());
    }
    let duplicates: Vec<(&str, BTreeSet<&str>)> = by_name
        .into_iter()
        .filter(|(_, versions)| versions.len() > 1)
        .collect();
    for (name, versions) in &duplicates {
        diagnostics.push(
            Diagnostic::new(
                "LIC023",
                Severity::Info,
                "Multiple versions of the same crate",
                format!(
                    "{name} is resolved at {} versions: {}",
                    versions.len(),
                    versions.iter().copied().collect::<Vec<_>>().join(", ")
                ),
            )
            .disposition(Disposition::Optional)
            .detected(format!("{name}: {}", versions.iter().copied().collect::<Vec<_>>().join(", ")))
            .rationale("Name-only dependency matching would conflate these packages; package identity includes the version."),
        );
    }

    let mut without_license = 0usize;
    for p in &packages {
        if p.license.is_none() && p.license_file.is_none() {
            without_license += 1;
            diagnostics.push(
                Diagnostic::new(
                    "LIC024",
                    if p.direct { Severity::Major } else { Severity::Medium },
                    "Dependency license is unknown",
                    format!("{} {} declares neither license nor license-file", p.name, p.version),
                )
                .disposition(if p.direct {
                    Disposition::MergeBlocker
                } else {
                    Disposition::FollowUp
                })
                .detected(p.id.clone())
                .rationale("A missing license field does not prove there is no license, but it cannot be verified from metadata.")
                .unverified("license of this package")
                .suggestion("inspect the package manifest/license files and record the result"),
            );
        }
    }

    let counts = DependencyCounts {
        packages: packages.len(),
        workspace_members: workspace_members.len(),
        direct: packages.iter().filter(|p| p.direct).count(),
        transitive: packages
            .iter()
            .filter(|p| !p.direct && !p.workspace_member)
            .count(),
        normal: packages
            .iter()
            .filter(|p| p.kinds.iter().any(|k| k == "normal"))
            .count(),
        dev: packages
            .iter()
            .filter(|p| p.kinds.iter().any(|k| k == "dev"))
            .count(),
        build: packages
            .iter()
            .filter(|p| p.kinds.iter().any(|k| k == "build"))
            .count(),
        optional_declared: declared.iter().filter(|d| d.optional).count(),
        target_specific_declared: declared.iter().filter(|d| d.target.is_some()).count(),
        git: packages.iter().filter(|p| p.source_kind == "git").count(),
        path: packages.iter().filter(|p| p.source_kind == "path").count(),
        duplicate_names: duplicates.len(),
        packages_without_license: without_license,
    };

    let status = if diagnostics.iter().any(|d| {
        matches!(d.severity, Severity::Critical | Severity::Major)
            && matches!(d.id.as_str(), "LIC020" | "LIC021" | "LIC022")
    }) {
        "ANALYSIS_INCOMPLETE"
    } else if metadata.is_some() {
        "COMPLETE"
    } else {
        "ANALYSIS_INCOMPLETE"
    };

    DependencyReport {
        status: status.to_string(),
        workspace_root,
        feature_selection,
        packages,
        edges,
        declared,
        lockfile,
        counts,
        diagnostics,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::{Path, PathBuf};

    #[test]
    fn package_identity_includes_version() {
        assert_ne!(
            normalized_id("serde", "1.0.0", None),
            normalized_id("serde", "1.0.1", None)
        );
        assert_eq!(
            normalized_id("serde", "1.0.0", Some("registry+https://x")),
            "serde@1.0.0"
        );
        assert!(normalized_id("x", "1", Some("git+https://y")).ends_with("+git"));
    }

    #[test]
    fn empty_lockfile_is_not_valid() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("Cargo.lock"), "version = 4\n").unwrap();
        let root = SafeRoot::new(dir.path()).unwrap();
        let lock = read_lockfile(&root, 1024);
        assert!(lock.present);
        assert!(lock.is_empty());
    }

    #[test]
    fn missing_lockfile_is_recorded() {
        let dir = tempfile::tempdir().unwrap();
        let root = SafeRoot::new(dir.path()).unwrap();
        let lock = read_lockfile(&root, 1024);
        assert!(!lock.present);
    }

    #[test]
    fn missing_manifest_is_not_applicable_not_a_blocker() {
        let dir = tempfile::tempdir().unwrap();
        let root = SafeRoot::new(dir.path()).unwrap();
        let report = analyze_dependencies(&root, &DependencyOptions::default());
        assert_eq!(report.status, "NOT_APPLICABLE");
        assert!(report.is_not_applicable());
        assert!(!report.is_complete());
        assert!(report.packages.is_empty());
        assert!(report
            .diagnostics
            .iter()
            .any(|d| d.id == "LIC025" && d.severity == Severity::Info));
        assert!(!report
            .diagnostics
            .iter()
            .any(|d| d.id == "LIC020" || d.id == "LIC021"));
        assert!(report.diagnostics.iter().all(|d| !d.is_merge_blocker()));
    }

    #[test]
    fn metadata_failure_is_diagnostic_not_empty_success() {
        let dir = tempfile::tempdir().unwrap();
        // A manifest exists, so dependency analysis applies; the manifest is
        // deliberately invalid so cargo metadata fails.
        std::fs::write(dir.path().join("Cargo.toml"), "not a manifest").unwrap();
        let root = SafeRoot::new(dir.path()).unwrap();
        let report = analyze_dependencies(&root, &DependencyOptions::default());
        assert_eq!(report.status, "ANALYSIS_INCOMPLETE");
        assert!(report.diagnostics.iter().any(|d| d.id == "LIC020"));
        assert!(report.packages.is_empty());
    }

    fn write_package(dir: &Path, name: &str) {
        std::fs::create_dir_all(dir.join("src")).unwrap();
        std::fs::write(
            dir.join("Cargo.toml"),
            format!("[package]\nname = \"{name}\"\nversion = \"0.1.0\"\nedition = \"2021\"\n"),
        )
        .unwrap();
        std::fs::write(dir.join("src/lib.rs"), "pub fn f() {}\n").unwrap();
        std::fs::write(
            dir.join("Cargo.lock"),
            format!("version = 4\n\n[[package]]\nname = \"{name}\"\nversion = \"0.1.0\"\n"),
        )
        .unwrap();
    }

    #[test]
    fn mixed_language_project_with_manifest_is_analyzed_not_na() {
        let dir = tempfile::tempdir().unwrap();
        write_package(dir.path(), "mixed");
        std::fs::write(dir.path().join("main.c"), "int main(void) { return 0; }\n").unwrap();
        let root = SafeRoot::new(dir.path()).unwrap();
        let report = analyze_dependencies(&root, &DependencyOptions::default());
        assert!(report.is_complete(), "{:?}", report.diagnostics);
        assert!(!report.is_not_applicable());
        assert!(report.diagnostics.iter().all(|d| d.id != "LIC025"));
    }

    #[test]
    fn workspace_members_regression() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("Cargo.toml"),
            "[workspace]\nmembers = [\"a\", \"b\"]\nresolver = \"2\"\n",
        )
        .unwrap();
        for name in ["member-a", "member-b"] {
            let member = dir.path().join(name.trim_start_matches("member-"));
            std::fs::create_dir_all(member.join("src")).unwrap();
            std::fs::write(
                member.join("Cargo.toml"),
                format!("[package]\nname = \"{name}\"\nversion = \"0.1.0\"\nedition = \"2021\"\n"),
            )
            .unwrap();
            std::fs::write(member.join("src/main.rs"), "fn main() {}\n").unwrap();
        }
        std::fs::write(
            dir.path().join("Cargo.lock"),
            "version = 4\n\n[[package]]\nname = \"member-a\"\nversion = \"0.1.0\"\n\n[[package]]\nname = \"member-b\"\nversion = \"0.1.0\"\n",
        )
        .unwrap();
        let root = SafeRoot::new(dir.path()).unwrap();
        let report = analyze_dependencies(&root, &DependencyOptions::default());
        assert!(report.is_complete(), "{:?}", report.diagnostics);
        assert_eq!(report.counts.workspace_members, 2);
        assert!(report
            .packages
            .iter()
            .any(|p| p.name == "member-a" && p.workspace_member));
    }

    #[cfg(unix)]
    #[test]
    fn unreadable_manifest_is_incomplete_not_not_applicable() {
        use std::os::unix::fs::PermissionsExt;

        struct Restore(PathBuf);
        impl Drop for Restore {
            fn drop(&mut self) {
                let _ = std::fs::set_permissions(&self.0, std::fs::Permissions::from_mode(0o755));
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let locked = dir.path().join("locked");
        std::fs::create_dir(&locked).unwrap();
        std::fs::write(locked.join("Cargo.toml"), "[package]\nname = \"x\"\n").unwrap();
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o000)).unwrap();
        let _restore = Restore(locked.clone());

        let root = SafeRoot::new(&locked).unwrap();
        let report = analyze_dependencies(&root, &DependencyOptions::default());
        assert!(!report.is_not_applicable());
        assert_eq!(report.status, "ANALYSIS_INCOMPLETE");
        assert!(report
            .diagnostics
            .iter()
            .any(|d| d.id == "LIC020" && d.is_merge_blocker()));
    }
}
