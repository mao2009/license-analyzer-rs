use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// A license that is allowed only under explicit conditions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConditionalLicense {
    pub license: String,
    #[serde(default)]
    pub conditions: Vec<String>,
    #[serde(default)]
    pub obligations: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    /// Licenses that are acceptable for distribution.
    #[serde(default)]
    pub allowed: Vec<String>,
    /// Licenses that must not be distributed with the project.
    #[serde(default)]
    pub denied: Vec<String>,
    /// Licenses allowed only when the listed conditions are met.
    #[serde(default)]
    pub conditional: Vec<ConditionalLicense>,
    /// Require a NOTICE file to be present and shipped.
    #[serde(default)]
    pub require_notice: bool,
    /// Provenance kinds that every covered file must account for.
    #[serde(default)]
    pub require_provenance: Vec<String>,
    /// Origins that may be referenced by the provenance ledger.
    #[serde(default)]
    pub allowed_origins: Vec<String>,
    /// Whether SPDX `LicenseRef-` identifiers are acceptable without an
    /// attached license text.
    #[serde(default)]
    pub allow_license_ref: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScopeExclude {
    pub pattern: String,
    pub reason: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScopeConfig {
    /// Relative paths or globs that are in scope. Empty means the whole tree.
    #[serde(default)]
    pub include: Vec<String>,
    #[serde(default)]
    pub exclude: Vec<ScopeExclude>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExceptionApproval {
    pub approver: String,
    pub role: String,
    #[serde(default)]
    pub reference: Option<String>,
    #[serde(default)]
    pub conditions: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Exception {
    pub id: String,
    #[serde(default)]
    pub license: Option<String>,
    #[serde(default)]
    pub package: Option<String>,
    #[serde(default)]
    pub path: Option<String>,
    pub reason: String,
    #[serde(default)]
    pub approval: Option<ExceptionApproval>,
    /// Optional HEAD binding. When set, the exception is valid only for that
    /// full SHA (prevents reuse after the code changed).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_head: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvidenceConfig {
    #[serde(default = "default_true")]
    pub require_head: bool,
    #[serde(default = "default_true")]
    pub require_contract_digest: bool,
    #[serde(default = "default_true")]
    pub require_tool_versions: bool,
    /// Evidence must be bound to this HEAD; an approval for another HEAD is
    /// stale and is rejected.
    #[serde(default = "default_true")]
    pub reject_stale_head: bool,
}

fn default_true() -> bool {
    true
}

impl Default for EvidenceConfig {
    fn default() -> Self {
        Self {
            require_head: true,
            require_contract_digest: true,
            require_tool_versions: true,
            reject_stale_head: true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CoverageConfig {
    /// Minimum number of files that must be analyzed for a complete result.
    #[serde(default)]
    pub min_files: usize,
    #[serde(default)]
    pub require_dependency_analysis: bool,
    #[serde(default)]
    pub require_provenance: bool,
    #[serde(default)]
    pub require_similarity: bool,
    /// Maximum number of files whose license is unknown.
    #[serde(default)]
    pub max_unknown_license_files: usize,
}

impl Default for CoverageConfig {
    fn default() -> Self {
        Self {
            min_files: 0,
            require_dependency_analysis: true,
            require_provenance: false,
            require_similarity: false,
            max_unknown_license_files: 0,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AnalysisConfig {
    #[serde(default = "default_true")]
    pub dependencies: bool,
    #[serde(default)]
    pub similarity: bool,
    /// Reference directories used for similarity comparison (relative paths).
    #[serde(default)]
    pub similarity_references: Vec<String>,
    /// Minimum containment to report a similarity finding.
    #[serde(default = "default_similarity_threshold")]
    pub similarity_threshold_percent: u8,
    /// Read the first N bytes of source files for license headers.
    #[serde(default = "default_header_bytes")]
    pub header_scan_bytes: u64,
}

fn default_similarity_threshold() -> u8 {
    60
}

fn default_header_bytes() -> u64 {
    16 * 1024
}

impl Default for AnalysisConfig {
    fn default() -> Self {
        Self {
            dependencies: true,
            similarity: false,
            similarity_references: Vec::new(),
            similarity_threshold_percent: default_similarity_threshold(),
            header_scan_bytes: default_header_bytes(),
        }
    }
}

/// Approval for a contract change. It is bound to repository, HEAD, contract
/// digest and subject so that it cannot be reused for another change.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContractApproval {
    pub id: String,
    /// e.g. `license:MPL-2.0`, `scope:exclude:vendor/**`, `*`.
    pub subject: String,
    pub repository: String,
    pub target_head: String,
    pub contract_digest: String,
    pub approver: String,
    /// Must be `owner` or `legal` for weakening changes.
    pub role: String,
    #[serde(default)]
    pub conditions: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Contract {
    pub schema_version: String,
    #[serde(default)]
    pub name: Option<String>,
    /// SPDX expression the project intends to be distributed under.
    pub project_license: String,
    #[serde(default)]
    pub policy: Policy,
    #[serde(default)]
    pub scope: ScopeConfig,
    #[serde(default)]
    pub exceptions: Vec<Exception>,
    #[serde(default)]
    pub evidence: EvidenceConfig,
    #[serde(default)]
    pub coverage: CoverageConfig,
    #[serde(default)]
    pub analysis: AnalysisConfig,
    /// Per-diagnostic severity overrides. Lowering a severity is a weakening.
    #[serde(default)]
    pub severity: BTreeMap<String, String>,
    /// Owner approvals for deliberate contract changes.
    #[serde(default)]
    pub approvals: Vec<ContractApproval>,
}
