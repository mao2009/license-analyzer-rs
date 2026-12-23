//! Provenance ledger model and validation.
//!
//! A ledger entry is a *claim* by the project. Validation checks that the
//! claim is structurally complete and internally consistent; it cannot prove
//! that the claim is true. AI-generated code is never treated as evidence of
//! independent implementation.

use crate::diagnostic::{Diagnostic, Disposition, Severity};
use crate::fsutil::SafeRoot;
use crate::spdx_expr::ParsedExpression;
use crate::util::normalize_rel_path;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub const LEDGER_SCHEMA_VERSION: &str = "1";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProvenanceKind {
    Own,
    ExternalOss,
    SpecReference,
    Translation,
    AiGenerated,
    GeneratedTool,
    TableConstant,
    BinaryAsset,
    Unknown,
}

impl ProvenanceKind {
    pub fn as_str(self) -> &'static str {
        match self {
            ProvenanceKind::Own => "own",
            ProvenanceKind::ExternalOss => "external_oss",
            ProvenanceKind::SpecReference => "spec_reference",
            ProvenanceKind::Translation => "translation",
            ProvenanceKind::AiGenerated => "ai_generated",
            ProvenanceKind::GeneratedTool => "generated_tool",
            ProvenanceKind::TableConstant => "table_constant",
            ProvenanceKind::BinaryAsset => "binary_asset",
            ProvenanceKind::Unknown => "unknown",
        }
    }

    pub fn requires_origin(self) -> bool {
        matches!(
            self,
            ProvenanceKind::ExternalOss
                | ProvenanceKind::Translation
                | ProvenanceKind::GeneratedTool
                | ProvenanceKind::TableConstant
                | ProvenanceKind::BinaryAsset
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Origin {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repository: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub commit: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub range: Option<String>,
}

impl Origin {
    pub fn has_locator(&self) -> bool {
        self.url.is_some() || self.repository.is_some()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum VerificationStatus {
    Verified,
    Unverified,
    Stale,
    Rejected,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Approval {
    pub approver: String,
    /// `owner`, `maintainer`, `legal`, ...
    pub role: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reference: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub conditions: Option<Vec<String>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProvenanceEntry {
    pub id: String,
    pub path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub region: Option<String>,
    pub kind: ProvenanceKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin: Option<Origin>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub license: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub usage: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub obligations: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub evidence: Vec<String>,
    pub verification: VerificationStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval: Option<Approval>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProvenanceLedger {
    pub schema_version: String,
    #[serde(default)]
    pub entries: Vec<ProvenanceEntry>,
}

#[derive(Debug, thiserror::Error)]
pub enum ProvenanceError {
    #[error("provenance ledger not found: {0}")]
    NotFound(String),
    #[error("provenance ledger path escapes the analysis root: {0}")]
    Escape(String),
    #[error("provenance ledger cannot be read (permission denied): {0}")]
    PermissionDenied(String),
    #[error("invalid provenance ledger TOML: {0}")]
    Toml(#[from] toml::de::Error),
    #[error("unsupported provenance schema_version '{0}' (supported: {LEDGER_SCHEMA_VERSION})")]
    SchemaVersion(String),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
}

fn has_glob(path: &str) -> bool {
    path.chars().any(|c| matches!(c, '*' | '?' | '['))
}

pub fn parse_ledger(text: &str) -> Result<ProvenanceLedger, ProvenanceError> {
    let ledger: ProvenanceLedger = toml::from_str(text)?;
    if ledger.schema_version != LEDGER_SCHEMA_VERSION {
        return Err(ProvenanceError::SchemaVersion(ledger.schema_version));
    }
    Ok(ledger)
}

pub fn load_ledger(root: &SafeRoot, rel: &str) -> Result<ProvenanceLedger, ProvenanceError> {
    let path = root.resolve(rel).map_err(|e| match e {
        // A missing ledger is a missing input, not a traversal attempt.
        crate::fsutil::PathError::NotFound(p) => ProvenanceError::NotFound(p),
        crate::fsutil::PathError::Io { path, source }
            if source.kind() == std::io::ErrorKind::PermissionDenied =>
        {
            ProvenanceError::PermissionDenied(path)
        }
        crate::fsutil::PathError::Io { path, source } => ProvenanceError::Io(std::io::Error::new(
            source.kind(),
            format!("{path}: {source}"),
        )),
        other => ProvenanceError::Escape(other.to_string()),
    })?;
    if !path.exists() {
        return Err(ProvenanceError::NotFound(rel.to_string()));
    }
    let text = std::fs::read_to_string(&path).map_err(|source| {
        if source.kind() == std::io::ErrorKind::PermissionDenied {
            ProvenanceError::PermissionDenied(rel.to_string())
        } else {
            ProvenanceError::Io(source)
        }
    })?;
    parse_ledger(&text)
}

/// Empty ledger template used by `init`.
pub fn empty_ledger() -> ProvenanceLedger {
    ProvenanceLedger {
        schema_version: LEDGER_SCHEMA_VERSION.to_string(),
        entries: Vec::new(),
    }
}

pub fn ledger_to_toml(ledger: &ProvenanceLedger) -> String {
    toml::to_string_pretty(ledger)
        .unwrap_or_else(|_| format!("schema_version = \"{LEDGER_SCHEMA_VERSION}\"\n"))
}

/// Validate ledger entries. `require_paths` controls whether referenced paths
/// must exist (false when validating an unapplied template).
pub fn validate_ledger(
    root: &SafeRoot,
    ledger: &ProvenanceLedger,
    require_paths: bool,
) -> Vec<Diagnostic> {
    let mut diagnostics = Vec::new();
    let mut ids: BTreeMap<&str, usize> = BTreeMap::new();
    let mut paths: BTreeSet<String> = BTreeSet::new();
    let needs_glob = ledger.entries.iter().any(|e| has_glob(&e.path));
    let glob_files: Vec<String> = if needs_glob {
        crate::fsutil::walk(root, &crate::fsutil::WalkOptions::default())
            .map(|r| r.files.into_iter().map(|f| f.relative).collect())
            .unwrap_or_default()
    } else {
        Vec::new()
    };

    for (index, entry) in ledger.entries.iter().enumerate() {
        let location = crate::diagnostic::Location::file(&entry.path);
        if entry.id.trim().is_empty() {
            diagnostics.push(
                Diagnostic::new(
                    "LIC040",
                    Severity::Major,
                    "Provenance entry has no id",
                    format!("entry #{index} has an empty id"),
                )
                .disposition(Disposition::MergeBlocker)
                .at(location.clone())
                .detected("empty id")
                .rationale("Entries must be addressable and unique for audit."),
            );
        } else if let Some(previous) = ids.insert(&entry.id, index) {
            diagnostics.push(
                Diagnostic::new(
                    "LIC040",
                    Severity::Major,
                    "Duplicate provenance id",
                    format!("{} is used by entries #{previous} and #{index}", entry.id),
                )
                .disposition(Disposition::MergeBlocker)
                .at(location.clone())
                .detected(entry.id.clone())
                .rationale("Duplicate ids make approvals and evidence ambiguous."),
            );
        }

        let normalized = normalize_rel_path(&entry.path);
        if normalized.is_empty() || normalized.starts_with('/') || normalized.contains("..") {
            diagnostics.push(
                Diagnostic::new(
                    "LIC040",
                    Severity::Major,
                    "Provenance path is invalid",
                    format!("entry {} references '{}'", entry.id, entry.path),
                )
                .disposition(Disposition::MergeBlocker)
                .at(location.clone())
                .detected(entry.path.clone())
                .rationale("Only relative paths inside the analysis root are valid."),
            );
        } else {
            paths.insert(normalized.clone());
            let path_exists = if has_glob(&normalized) {
                glob::Pattern::new(&normalized)
                    .map(|p| glob_files.iter().any(|f| p.matches(f)))
                    .unwrap_or(false)
            } else {
                // SafeRoot rejects drive-qualified/absolute paths and symlink
                // escapes on every platform.
                root.resolve(&normalized).is_ok()
            };
            if require_paths && !path_exists {
                diagnostics.push(
                    Diagnostic::new(
                        "LIC040",
                        Severity::Medium,
                        "Provenance entry references a missing path",
                        format!(
                            "entry {} references '{}' which does not exist",
                            entry.id, normalized
                        ),
                    )
                    .disposition(Disposition::FollowUp)
                    .at(location.clone())
                    .detected(normalized.clone())
                    .rationale("A stale ledger path cannot describe the current code."),
                );
            }
        }

        if entry.kind.requires_origin() {
            match &entry.origin {
                None => diagnostics.push(
                    Diagnostic::new(
                        "LIC040",
                        Severity::Major,
                        "Provenance entry has no origin",
                        format!(
                            "entry {} is {} but has no origin",
                            entry.id,
                            entry.kind.as_str()
                        ),
                    )
                    .disposition(Disposition::MergeBlocker)
                    .at(location.clone())
                    .detected(entry.kind.as_str().to_string())
                    .rationale("Third-party derived material must be traceable to a source."),
                ),
                Some(origin) if !origin.has_locator() => diagnostics.push(
                    Diagnostic::new(
                        "LIC040",
                        Severity::Major,
                        "Provenance origin has no locator",
                        format!("entry {} origin has neither url nor repository", entry.id),
                    )
                    .disposition(Disposition::MergeBlocker)
                    .at(location.clone())
                    .detected("origin without url/repository".to_string())
                    .rationale("A commit or file without a repository cannot be audited."),
                ),
                Some(origin) if origin.commit.is_none() => diagnostics.push(
                    Diagnostic::new(
                        "LIC041",
                        Severity::Minor,
                        "Provenance origin has no commit",
                        format!("entry {} origin has no pinned commit", entry.id),
                    )
                    .disposition(Disposition::FollowUp)
                    .at(location.clone())
                    .detected(entry.id.clone())
                    .rationale("Without a commit the referenced code may change."),
                ),
                _ => {}
            }
        }

        match &entry.license {
            Some(license) if !license.trim().is_empty() => {
                if !license.starts_with("LicenseRef-") {
                    if let Err(err) = ParsedExpression::parse(license) {
                        diagnostics.push(
                            Diagnostic::new(
                                "LIC040",
                                Severity::Major,
                                "Provenance license is not a valid SPDX expression",
                                format!("entry {}: {err}", entry.id),
                            )
                            .disposition(Disposition::MergeBlocker)
                            .at(location.clone())
                            .detected(license.clone())
                            .rationale("An invalid expression cannot be matched against policy."),
                        );
                    }
                } else {
                    diagnostics.push(
                        Diagnostic::new(
                            "LIC014",
                            Severity::Medium,
                            "Provenance uses a LicenseRef",
                            format!("entry {} references {}", entry.id, license),
                        )
                        .disposition(Disposition::FollowUp)
                        .at(location.clone())
                        .detected(license.clone())
                        .rationale("The referenced license text must be supplied and reviewed.")
                        .unverified("license terms behind the LicenseRef"),
                    );
                }
            }
            _ => diagnostics.push(
                Diagnostic::new(
                    "LIC041",
                    Severity::Minor,
                    "Provenance entry has no license",
                    format!("entry {} has no license recorded", entry.id),
                )
                .disposition(Disposition::FollowUp)
                .at(location.clone())
                .detected(entry.id.clone())
                .rationale("The ledger cannot be used for a license audit without this field."),
            ),
        }

        if entry.kind == ProvenanceKind::AiGenerated {
            diagnostics.push(
                Diagnostic::new(
                    "LIC041",
                    Severity::Info,
                    "AI-generated provenance",
                    format!("entry {} records AI-generated code", entry.id),
                )
                .disposition(Disposition::Optional)
                .at(location.clone())
                .detected("ai_generated")
                .rationale(
                    "AI generation is not evidence of independent implementation and does not \
                     prove license compatibility; the model, prompt and source influences are \
                     usually not auditable.",
                )
                .unverified("training data and source influences"),
            );
        }

        match entry.verification {
            VerificationStatus::Verified => {
                if entry.evidence.is_empty() {
                    diagnostics.push(
                        Diagnostic::new(
                            "LIC041",
                            Severity::Major,
                            "Verified provenance has no evidence",
                            format!("entry {} is VERIFIED but lists no evidence", entry.id),
                        )
                        .disposition(Disposition::MergeBlocker)
                        .at(location.clone())
                        .detected("verification=VERIFIED, evidence=[]")
                        .rationale("Verification without evidence is an unbacked claim."),
                    );
                }
                if entry.approval.is_none() {
                    diagnostics.push(
                        Diagnostic::new(
                            "LIC062",
                            Severity::Medium,
                            "Verified provenance has no approval",
                            format!("entry {} is VERIFIED but has no approval", entry.id),
                        )
                        .disposition(Disposition::FollowUp)
                        .at(location.clone())
                        .detected("approval missing")
                        .rationale("A human owner must accept provenance claims."),
                    );
                }
            }
            VerificationStatus::Unverified => diagnostics.push(
                Diagnostic::new(
                    "LIC041",
                    Severity::Medium,
                    "Provenance entry is unverified",
                    format!("entry {} is UNVERIFIED", entry.id),
                )
                .disposition(Disposition::FollowUp)
                .at(location.clone())
                .detected("verification=UNVERIFIED")
                .rationale("Presence in the ledger does not make the claim true."),
            ),
            VerificationStatus::Stale => diagnostics.push(
                Diagnostic::new(
                    "LIC063",
                    Severity::Major,
                    "Provenance evidence is stale",
                    format!("entry {} is marked STALE", entry.id),
                )
                .disposition(Disposition::MergeBlocker)
                .at(location.clone())
                .detected("verification=STALE")
                .rationale("Stale evidence must not be reused for a new HEAD.")
                .suggestion("re-verify the origin against the pinned commit"),
            ),
            VerificationStatus::Rejected => diagnostics.push(
                Diagnostic::new(
                    "LIC041",
                    Severity::Major,
                    "Provenance entry was rejected",
                    format!("entry {} is REJECTED", entry.id),
                )
                .disposition(Disposition::MergeBlocker)
                .at(location.clone())
                .detected("verification=REJECTED")
                .rationale("A rejected provenance claim must not be relied upon."),
            ),
        }

        if let Some(approval) = &entry.approval {
            if approval.approver.trim().is_empty() || approval.role.trim().is_empty() {
                diagnostics.push(
                    Diagnostic::new(
                        "LIC062",
                        Severity::Major,
                        "Approval is incomplete",
                        format!("entry {} approval has no approver or role", entry.id),
                    )
                    .disposition(Disposition::MergeBlocker)
                    .at(location.clone())
                    .detected("empty approver/role")
                    .rationale("An approval must identify who approved and in what role."),
                );
            }
        }
    }

    if ledger.entries.is_empty() {
        diagnostics.push(
            Diagnostic::new(
                "LIC041",
                Severity::Info,
                "Provenance ledger is empty",
                "No provenance entries are recorded.",
            )
            .disposition(Disposition::Optional)
            .detected("0 entries")
            .rationale("An empty ledger is not evidence that all code is original."),
        );
    }

    diagnostics
}

#[cfg(test)]
mod tests {
    use super::*;

    fn root() -> (tempfile::TempDir, SafeRoot) {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("a.c"), "int x;").unwrap();
        let root = SafeRoot::new(dir.path()).unwrap();
        (dir, root)
    }

    const VALID: &str = r#"
schema_version = "1"

[[entries]]
id = "P1"
path = "a.c"
kind = "external_oss"
license = "MIT"
verification = "UNVERIFIED"

[entries.origin]
repository = "https://example.com/repo"
commit = "abc123"
"#;

    #[test]
    fn parses_valid_ledger() {
        let ledger = parse_ledger(VALID).unwrap();
        assert_eq!(ledger.entries.len(), 1);
        let (_dir, root) = root();
        let diags = validate_ledger(&root, &ledger, true);
        assert!(diags.iter().all(|d| d.id != "LIC040"));
    }

    #[test]
    fn rejects_unknown_fields() {
        let bad = VALID.replace(
            "kind = \"external_oss\"",
            "kind = \"external_oss\"\nbogus = 1",
        );
        assert!(parse_ledger(&bad).is_err());
    }

    #[test]
    fn rejects_unsupported_schema() {
        let bad = VALID.replace("schema_version = \"1\"", "schema_version = \"2\"");
        assert!(matches!(
            parse_ledger(&bad),
            Err(ProvenanceError::SchemaVersion(_))
        ));
    }

    #[test]
    fn missing_ledger_is_reported_as_not_found() {
        let (_dir, root) = root();
        let err = load_ledger(&root, "provenance.toml").unwrap_err();
        assert!(
            matches!(err, ProvenanceError::NotFound(_)),
            "a missing ledger is not a traversal: {err}"
        );
    }

    #[test]
    fn traversal_ledger_is_reported_as_escape() {
        let (_dir, root) = root();
        let err = load_ledger(&root, "../provenance.toml").unwrap_err();
        assert!(matches!(err, ProvenanceError::Escape(_)), "{err}");
    }

    #[cfg(unix)]
    #[test]
    fn unreadable_ledger_is_permission_denied_not_escape() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("provenance.toml");
        std::fs::write(&path, "schema_version = \"1\"\n").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o000)).unwrap();
        let root = SafeRoot::new(dir.path()).unwrap();
        let result = load_ledger(&root, "provenance.toml");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        // A privileged user can still read the file; only assert the error
        // class when the read actually failed.
        match result {
            Ok(_) => {}
            Err(ProvenanceError::PermissionDenied(_)) => {}
            Err(other) => panic!("permission errors must keep their own class: {other}"),
        }
    }

    #[test]
    fn directory_ledger_is_an_io_error_not_escape() {
        let (dir, root) = root();
        std::fs::create_dir(dir.path().join("provenance.toml")).unwrap();
        let err = load_ledger(&root, "provenance.toml").unwrap_err();
        assert!(
            !matches!(
                err,
                ProvenanceError::Escape(_) | ProvenanceError::NotFound(_)
            ),
            "an unreadable ledger is not a traversal: {err}"
        );
    }

    #[test]
    fn missing_origin_is_blocking_for_external_code() {
        let ledger = parse_ledger(
            r#"
schema_version = "1"
[[entries]]
id = "P1"
path = "a.c"
kind = "translation"
license = "GPL-3.0-only"
verification = "UNVERIFIED"
"#,
        )
        .unwrap();
        let (_dir, root) = root();
        let diags = validate_ledger(&root, &ledger, true);
        assert!(diags
            .iter()
            .any(|d| d.id == "LIC040" && d.severity == Severity::Major));
    }

    #[test]
    fn verified_without_evidence_is_major() {
        let ledger = parse_ledger(&VALID.replace("UNVERIFIED", "VERIFIED")).unwrap();
        let (_dir, root) = root();
        let diags = validate_ledger(&root, &ledger, true);
        assert!(diags
            .iter()
            .any(|d| d.id == "LIC041" && d.severity == Severity::Major));
    }

    #[test]
    fn duplicate_ids_rejected() {
        let text = VALID.to_string()
            + "\n[[entries]]\nid=\"P1\"\npath=\"a.c\"\nkind=\"own\"\nverification=\"UNVERIFIED\"\n";
        let ledger = parse_ledger(&text).unwrap();
        let (_dir, root) = root();
        let diags = validate_ledger(&root, &ledger, true);
        assert!(diags.iter().any(|d| d.title.contains("Duplicate")));
    }

    #[test]
    fn missing_path_recorded() {
        let ledger = parse_ledger(&VALID.replace("a.c", "gone.c")).unwrap();
        let (_dir, root) = root();
        let diags = validate_ledger(&root, &ledger, true);
        assert!(diags
            .iter()
            .any(|d| d.id == "LIC040" && d.severity == Severity::Medium));
    }
}

#[cfg(test)]
mod glob_tests {
    use super::*;

    #[test]
    fn glob_path_is_checked_against_existing_files() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("a.c"), "int x;").unwrap();
        let root = SafeRoot::new(dir.path()).unwrap();
        let ledger = parse_ledger(
            r#"
schema_version = "1"
[[entries]]
id = "P1"
path = "*.c"
kind = "own"
license = "MIT"
verification = "UNVERIFIED"
"#,
        )
        .unwrap();
        let diags = validate_ledger(&root, &ledger, true);
        assert!(!diags
            .iter()
            .any(|d| d.id == "LIC040" && d.message.contains("missing path")));
        let missing = parse_ledger(
            r#"
schema_version = "1"
[[entries]]
id = "P2"
path = "*.zzz"
kind = "own"
license = "MIT"
verification = "UNVERIFIED"
"#,
        )
        .unwrap();
        let diags = validate_ledger(&root, &missing, true);
        assert!(diags.iter().any(|d| d.id == "LIC040"));
    }
}
