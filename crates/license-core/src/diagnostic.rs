//! Shared diagnostic, scope, evidence and report model.
//!
//! This is the wire format for CLI JSON output and MCP tool results. Field
//! names are part of the public contract and are validated against
//! `schemas/report.schema.json`.

use serde::{Deserialize, Serialize};

pub const SCHEMA_VERSION: &str = "1";
pub const TOOL_NAME: &str = "license-analyzer";
pub const TOOL_VERSION: &str = env!("CARGO_PKG_VERSION");
/// Human-readable build stamp: version, commit, dirty flag and profile.
///
/// It contains no timestamp, so it is reproducible for a given tree.
pub fn build_stamp() -> String {
    format!(
        "{TOOL_VERSION} (commit {}, dirty {}, profile {})",
        option_env!("LICENSE_ANALYZER_GIT_COMMIT").unwrap_or("unknown"),
        option_env!("LICENSE_ANALYZER_GIT_DIRTY").unwrap_or("unknown"),
        option_env!("LICENSE_ANALYZER_BUILD_PROFILE").unwrap_or("unknown"),
    )
}

/// Severity of a diagnostic. Severity is never silently lowered: contract
/// change detection treats a downgrade as a weakening.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Severity {
    Info,
    Minor,
    Medium,
    Major,
    Critical,
}

impl Severity {
    pub fn as_str(self) -> &'static str {
        match self {
            Severity::Info => "INFO",
            Severity::Minor => "MINOR",
            Severity::Medium => "MEDIUM",
            Severity::Major => "MAJOR",
            Severity::Critical => "CRITICAL",
        }
    }

    pub fn rank(self) -> u8 {
        match self {
            Severity::Info => 0,
            Severity::Minor => 1,
            Severity::Medium => 2,
            Severity::Major => 3,
            Severity::Critical => 4,
        }
    }
}

/// Triage disposition used by reports. It is advisory metadata, not a legal
/// conclusion.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Disposition {
    MergeBlocker,
    FollowUp,
    Optional,
}

/// Overall analysis status. A successful run with no findings is `COMPLETE`.
/// Anything that could not be analyzed must be `ANALYSIS_INCOMPLETE`, never a
/// silent pass.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum AnalysisStatus {
    Complete,
    AnalysisIncomplete,
    Failed,
}

/// Location of a finding.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Location {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub line: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub end_line: Option<u32>,
    /// Free-form region such as `dependency:serde@1.0.228` or `tokens 10..42`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub region: Option<String>,
}

impl Location {
    pub fn file(path: impl Into<String>) -> Self {
        Self {
            path: Some(path.into()),
            ..Self::default()
        }
    }

    pub fn at(path: impl Into<String>, line: u32) -> Self {
        Self {
            path: Some(path.into()),
            line: Some(line),
            ..Self::default()
        }
    }

    pub fn region(region: impl Into<String>) -> Self {
        Self {
            region: Some(region.into()),
            ..Self::default()
        }
    }
}

/// One diagnostic. `id` is stable and documented in `docs/diagnostics.md`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Diagnostic {
    pub id: String,
    pub severity: Severity,
    pub disposition: Disposition,
    pub title: String,
    pub message: String,
    pub location: Location,
    /// What was actually observed.
    pub detected: String,
    /// Why the observation leads to this diagnostic.
    pub rationale: String,
    /// Conditions under which the finding applies.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub conditions: Vec<String>,
    /// Facts that could not be verified.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unverified: Vec<String>,
    /// Concrete remediation candidates. Suggestions are not guarantees.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub suggestions: Vec<String>,
    /// External references (SPDX ids, docs, URLs).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub references: Vec<String>,
    /// Evidence identifiers or short evidence statements.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub evidence: Vec<String>,
}

impl Diagnostic {
    pub fn new(
        id: &str,
        severity: Severity,
        title: impl Into<String>,
        message: impl Into<String>,
    ) -> Self {
        Self {
            id: id.to_string(),
            severity,
            disposition: Disposition::FollowUp,
            title: title.into(),
            message: message.into(),
            location: Location::default(),
            detected: String::new(),
            rationale: String::new(),
            conditions: Vec::new(),
            unverified: Vec::new(),
            suggestions: Vec::new(),
            references: Vec::new(),
            evidence: Vec::new(),
        }
    }

    pub fn at(mut self, location: Location) -> Self {
        self.location = location;
        self
    }

    pub fn disposition(mut self, disposition: Disposition) -> Self {
        self.disposition = disposition;
        self
    }

    pub fn detected(mut self, detected: impl Into<String>) -> Self {
        self.detected = detected.into();
        self
    }

    pub fn rationale(mut self, rationale: impl Into<String>) -> Self {
        self.rationale = rationale.into();
        self
    }

    pub fn condition(mut self, condition: impl Into<String>) -> Self {
        self.conditions.push(condition.into());
        self
    }

    pub fn unverified(mut self, item: impl Into<String>) -> Self {
        self.unverified.push(item.into());
        self
    }

    pub fn suggestion(mut self, suggestion: impl Into<String>) -> Self {
        self.suggestions.push(suggestion.into());
        self
    }

    pub fn reference(mut self, reference: impl Into<String>) -> Self {
        self.references.push(reference.into());
        self
    }

    pub fn evidence(mut self, evidence: impl Into<String>) -> Self {
        self.evidence.push(evidence.into());
        self
    }

    pub fn is_merge_blocker(&self) -> bool {
        self.disposition == Disposition::MergeBlocker
    }

    pub fn disposition_tag(&self) -> &'static str {
        match self.disposition {
            Disposition::MergeBlocker => "MERGE_BLOCKER",
            Disposition::FollowUp => "FOLLOW_UP",
            Disposition::Optional => "OPTIONAL",
        }
    }
}

/// Why a path or area was not analyzed. Exclusions are always explicit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScopeExclusion {
    pub pattern: String,
    pub reason: String,
    pub origin: String,
}

/// A concrete file that was skipped, with a machine readable reason.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScopeSkip {
    pub path: String,
    pub reason: String,
}

/// An area for which no complete analysis was performed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnsupportedArea {
    pub area: String,
    pub reason: String,
}

/// The analyzed scope. An empty scope is never treated as a pass: the analyzer
/// emits an explicit diagnostic when nothing was analyzed.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Scope {
    pub root: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub included: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub excluded: Vec<ScopeExclusion>,
    #[serde(default)]
    pub analyzed_files: usize,
    #[serde(default)]
    pub analyzed_bytes: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub skipped: Vec<ScopeSkip>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unsupported: Vec<UnsupportedArea>,
    #[serde(default)]
    pub limits: ScopeLimits,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScopeLimits {
    pub max_file_bytes: u64,
    pub max_files: usize,
}

impl Default for ScopeLimits {
    fn default() -> Self {
        Self {
            max_file_bytes: 8 * 1024 * 1024,
            max_files: 200_000,
        }
    }
}

/// Runtime evidence for a tool invocation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolEvidence {
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// `USED`, `UNAVAILABLE`, `FAILED`, `SKIPPED`.
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// A tool or sub-analysis that failed. It must be surfaced, never swallowed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutionFailure {
    pub tool: String,
    pub message: String,
}

/// Evidence attached to a report. Everything needed to judge staleness is
/// recorded here: HEAD, worktree state, contract digest, input digest and tool
/// versions.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Evidence {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub head_sha: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub worktree_dirty: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub contract_digest: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub input_digest: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub compared_ref: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tools: Vec<ToolEvidence>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub execution_failures: Vec<ExecutionFailure>,
    /// Approval binding, when a contract change relies on an approval.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub approval: Option<ApprovalBinding>,
}

/// Approval is bound to concrete artifacts, never to a vague statement.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalBinding {
    pub repository: String,
    pub target_head: String,
    pub contract_digest: String,
    pub subject: String,
    pub approver: String,
    pub approver_role: String,
    pub conditions: Vec<String>,
}

/// Aggregate counters. They are derived from `diagnostics`, never hand-set.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Summary {
    pub diagnostics: usize,
    pub merge_blockers: usize,
    pub critical: usize,
    pub major: usize,
    pub medium: usize,
    pub minor: usize,
    pub info: usize,
    #[serde(default)]
    pub by_id: std::collections::BTreeMap<String, usize>,
}

impl Summary {
    pub fn from_diagnostics(diagnostics: &[Diagnostic]) -> Self {
        let mut summary = Summary {
            diagnostics: diagnostics.len(),
            ..Summary::default()
        };
        for d in diagnostics {
            if d.is_merge_blocker() {
                summary.merge_blockers += 1;
            }
            match d.severity {
                Severity::Critical => summary.critical += 1,
                Severity::Major => summary.major += 1,
                Severity::Medium => summary.medium += 1,
                Severity::Minor => summary.minor += 1,
                Severity::Info => summary.info += 1,
            }
            *summary.by_id.entry(d.id.clone()).or_insert(0) += 1;
        }
        summary
    }
}

/// Stable top-level JSON document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Report {
    pub schema_version: String,
    pub tool: String,
    pub tool_version: String,
    pub status: AnalysisStatus,
    pub analysis_scope: Scope,
    pub evidence: Evidence,
    pub summary: Summary,
    pub diagnostics: Vec<Diagnostic>,
}

impl Report {
    pub fn new(scope: Scope, evidence: Evidence, diagnostics: Vec<Diagnostic>) -> Self {
        let status = if diagnostics
            .iter()
            .any(|d| d.id == "LIC000" || d.id == "LIC020")
        {
            AnalysisStatus::AnalysisIncomplete
        } else {
            AnalysisStatus::Complete
        };
        Self {
            schema_version: SCHEMA_VERSION.to_string(),
            tool: TOOL_NAME.to_string(),
            tool_version: TOOL_VERSION.to_string(),
            status,
            analysis_scope: scope,
            evidence,
            summary: Summary::from_diagnostics(&diagnostics),
            diagnostics,
        }
    }

    pub fn with_status(mut self, status: AnalysisStatus) -> Self {
        self.status = status;
        self
    }

    /// Exit code convention shared with the other Analyzer tools:
    /// 0 = no findings, 1 = findings, 2 = configuration/input/analysis error.
    /// `strict` promotes incomplete analysis to exit code 2.
    pub fn exit_code(&self, strict: bool) -> i32 {
        let has_blockers = self.diagnostics.iter().any(|d| {
            matches!(d.severity, Severity::Critical | Severity::Major)
                || d.disposition == Disposition::MergeBlocker
        });
        let incomplete = self.status != AnalysisStatus::Complete
            || self
                .diagnostics
                .iter()
                .any(|d| d.id == "LIC000" || d.id == "LIC060");
        if self.status == AnalysisStatus::Failed {
            return 2;
        }
        // Configuration/input errors are always exit code 2, never a finding.
        if self
            .diagnostics
            .iter()
            .any(|d| d.id == "LIC060" || d.id == "LIC000")
        {
            return 2;
        }
        if strict && incomplete {
            return 2;
        }
        if has_blockers {
            return 1;
        }
        0
    }

    pub fn has_merge_blockers(&self) -> bool {
        self.summary.merge_blockers > 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn diag(id: &str, severity: Severity) -> Diagnostic {
        Diagnostic::new(id, severity, "t", "m")
    }

    #[test]
    fn summary_is_derived() {
        let ds = vec![
            diag("LIC001", Severity::Major).disposition(Disposition::MergeBlocker),
            diag("LIC002", Severity::Info),
        ];
        let s = Summary::from_diagnostics(&ds);
        assert_eq!(s.diagnostics, 2);
        assert_eq!(s.merge_blockers, 1);
        assert_eq!(s.major, 1);
        assert_eq!(s.info, 1);
        assert_eq!(s.by_id.get("LIC001"), Some(&1));
    }

    #[test]
    fn empty_report_exits_zero() {
        let r = Report::new(Scope::default(), Evidence::default(), vec![]);
        assert_eq!(r.exit_code(false), 0);
        assert_eq!(r.exit_code(true), 0);
    }

    #[test]
    fn findings_exit_one_and_strict_incomplete_exits_two() {
        let r = Report::new(
            Scope::default(),
            Evidence::default(),
            vec![diag("LIC010", Severity::Minor)],
        );
        // Minor/medium follow-ups are reported but do not fail the process.
        assert_eq!(r.exit_code(false), 0);
        let r = Report::new(
            Scope::default(),
            Evidence::default(),
            vec![diag("LIC010", Severity::Medium)],
        );
        assert_eq!(r.exit_code(false), 0);
        let r = Report::new(
            Scope::default(),
            Evidence::default(),
            vec![diag("LIC010", Severity::Major)],
        );
        assert_eq!(r.exit_code(false), 1);
        let r = Report::new(
            Scope::default(),
            Evidence::default(),
            vec![diag("LIC020", Severity::Major)],
        );
        assert_eq!(r.status, AnalysisStatus::AnalysisIncomplete);
        assert_eq!(r.exit_code(false), 1);
        assert_eq!(r.exit_code(true), 2);
    }
}
