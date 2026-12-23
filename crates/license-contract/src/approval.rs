//! Trusted approval evidence.
//!
//! Approvals written inside the candidate contract are declarations by the
//! candidate and are never sufficient to clear a weakening. Evidence must be
//! supplied from outside the candidate worktree by a trusted workflow (for
//! example one that reads GitHub review state). This module defines the
//! minimal exchange format and its binding checks; it does not implement any
//! authentication, PKI or signature scheme.

use serde::{Deserialize, Serialize};

pub const APPROVAL_EVIDENCE_SCHEMA_VERSION: &str = "1";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrustedApprovalDocument {
    pub schema_version: String,
    /// Where the evidence came from, e.g. `github-reviews`. Informational.
    pub source: String,
    pub repository: String,
    /// Full candidate HEAD SHA (40 hex for SHA-1, 64 for SHA-256).
    pub target_head: String,
    /// Policy digest of the candidate contract (`sha256:...`).
    pub contract_digest: String,
    #[serde(default)]
    pub approvals: Vec<TrustedApproval>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrustedApproval {
    pub id: String,
    /// Exact change subject, or `*` for a wildcard approval.
    pub subject: String,
    pub approver: String,
    /// `owner` or `legal`.
    pub role: String,
    #[serde(default)]
    pub conditions: Vec<String>,
}

#[derive(Debug, thiserror::Error)]
pub enum ApprovalError {
    #[error("approval evidence not found: {0}")]
    NotFound(String),
    #[error("approval evidence must be supplied from outside the candidate worktree: {0}")]
    InsideWorktree(String),
    #[error("invalid approval evidence JSON: {0}")]
    Json(#[from] serde_json::Error),
    #[error("unsupported approval evidence schema_version '{0}'")]
    SchemaVersion(String),
    #[error("invalid approval evidence: {0}")]
    Invalid(String),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
}

pub fn normalize_repository(repo: &str) -> String {
    let mut r = repo.trim().to_ascii_lowercase();
    if let Some(rest) = r.strip_prefix("git@github.com:") {
        r = format!("https://github.com/{rest}");
    }
    r.trim_end_matches(".git").trim_end_matches('/').to_string()
}

fn normalize_digest(digest: &str) -> String {
    digest
        .trim()
        .strip_prefix("sha256:")
        .unwrap_or(digest.trim())
        .to_ascii_lowercase()
}

fn is_full_sha(value: &str) -> bool {
    (value.len() == 40 || value.len() == 64) && value.chars().all(|c| c.is_ascii_hexdigit())
}

impl TrustedApprovalDocument {
    pub fn validate(&self) -> Result<(), ApprovalError> {
        if self.schema_version != APPROVAL_EVIDENCE_SCHEMA_VERSION {
            return Err(ApprovalError::SchemaVersion(self.schema_version.clone()));
        }
        if self.repository.trim().is_empty() {
            return Err(ApprovalError::Invalid("repository is empty".into()));
        }
        if !is_full_sha(&self.target_head) {
            return Err(ApprovalError::Invalid(
                "target_head must be a full 40 or 64 hex SHA".into(),
            ));
        }
        if normalize_digest(&self.contract_digest).len() != 64 {
            return Err(ApprovalError::Invalid(
                "contract_digest must be a SHA-256 hex digest".into(),
            ));
        }
        let mut ids = std::collections::BTreeSet::new();
        for approval in &self.approvals {
            if approval.id.trim().is_empty() || !ids.insert(approval.id.clone()) {
                return Err(ApprovalError::Invalid(
                    "approval ids must be non-empty and unique".into(),
                ));
            }
            if approval.subject.trim().is_empty() {
                return Err(ApprovalError::Invalid(format!(
                    "approval {} has an empty subject",
                    approval.id
                )));
            }
            if approval.approver.trim().is_empty() {
                return Err(ApprovalError::Invalid(format!(
                    "approval {} has an empty approver",
                    approval.id
                )));
            }
        }
        Ok(())
    }

    /// Binding of the evidence document to the analyzed candidate. Exact HEAD
    /// equality is required: a prefix is never enough.
    pub fn check_binding(
        &self,
        repository: Option<&str>,
        head: Option<&str>,
        contract_digest: &str,
    ) -> Result<(), String> {
        let Some(actual_repo) = repository else {
            return Err(
                "repository identity is unknown; approval binding cannot be verified".into(),
            );
        };
        if normalize_repository(&self.repository) != normalize_repository(actual_repo) {
            return Err(format!(
                "approval evidence is for repository '{}' but analysis is for '{}'",
                self.repository, actual_repo
            ));
        }
        let Some(actual_head) = head else {
            return Err("candidate HEAD is unknown; approval binding cannot be verified".into());
        };
        if !is_full_sha(actual_head) {
            return Err(format!(
                "candidate HEAD '{actual_head}' is not a full SHA; approvals require a full SHA"
            ));
        }
        if !self.target_head.eq_ignore_ascii_case(actual_head) {
            return Err(format!(
                "approval evidence targets HEAD {} but the candidate is {actual_head}",
                self.target_head
            ));
        }
        if normalize_digest(&self.contract_digest) != normalize_digest(contract_digest) {
            return Err(format!(
                "approval evidence is for contract digest {} but the candidate is {contract_digest}",
                self.contract_digest
            ));
        }
        Ok(())
    }
}

/// Load approval evidence from a path that must be outside the analysis root.
pub fn load_trusted_approvals(
    path: &std::path::Path,
    analysis_root: &std::path::Path,
) -> Result<TrustedApprovalDocument, ApprovalError> {
    if !path.exists() {
        return Err(ApprovalError::NotFound(path.display().to_string()));
    }
    let canonical = std::fs::canonicalize(path)?;
    let root = std::fs::canonicalize(analysis_root)?;
    if canonical.starts_with(&root) {
        return Err(ApprovalError::InsideWorktree(
            canonical.display().to_string(),
        ));
    }
    let text = std::fs::read_to_string(&canonical)?;
    let doc: TrustedApprovalDocument = serde_json::from_str(&text)?;
    doc.validate()?;
    Ok(doc)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn doc() -> TrustedApprovalDocument {
        TrustedApprovalDocument {
            schema_version: "1".into(),
            source: "test".into(),
            repository: "https://github.com/mao2009/license-analyzer-rs".into(),
            target_head: "abcdef1234567890abcdef1234567890abcdef12".into(),
            contract_digest: format!("sha256:{}", "a".repeat(64)),
            approvals: vec![TrustedApproval {
                id: "AP-1".into(),
                subject: "license:GPL-2.0-only".into(),
                approver: "mao2009".into(),
                role: "owner".into(),
                conditions: vec![],
            }],
        }
    }

    #[test]
    fn binding_requires_exact_head_and_repository() {
        let d = doc();
        let head = d.target_head.clone();
        assert!(d
            .check_binding(
                Some("https://github.com/mao2009/license-analyzer-rs"),
                Some(&head),
                &d.contract_digest
            )
            .is_ok());
        let short = &head[..7];
        assert!(d
            .check_binding(
                Some("https://github.com/mao2009/license-analyzer-rs"),
                Some(short),
                &d.contract_digest
            )
            .is_err());
        assert!(d
            .check_binding(
                Some("https://github.com/other/repo"),
                Some(&head),
                &d.contract_digest
            )
            .is_err());
        assert!(d
            .check_binding(
                Some("https://github.com/mao2009/license-analyzer-rs"),
                Some(&head),
                &format!("sha256:{}", "b".repeat(64))
            )
            .is_err());
    }

    #[test]
    fn repository_normalization() {
        assert_eq!(
            normalize_repository("git@github.com:mao2009/license-analyzer-rs.git"),
            normalize_repository("https://github.com/mao2009/license-analyzer-rs")
        );
    }

    #[test]
    fn evidence_inside_worktree_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("approvals.json");
        std::fs::write(&path, serde_json::to_vec(&doc()).unwrap()).unwrap();
        let err = load_trusted_approvals(&path, dir.path()).unwrap_err();
        assert!(matches!(err, ApprovalError::InsideWorktree(_)));
    }

    #[test]
    fn rejects_short_target_head() {
        let mut d = doc();
        d.target_head = "abcdef1".into();
        assert!(d.validate().is_err());
    }
}
