//! Trusted-base vs candidate contract comparison.
//!
//! Only the trusted base defines what was previously accepted. A candidate
//! contract cannot make a change acceptable by editing its own text: every
//! weakening must be matched by an owner approval bound to the candidate HEAD
//! and the policy digest.

use crate::approval::{TrustedApproval, TrustedApprovalDocument};
use crate::load::contract_digest;
use crate::model::Contract;
use license_core::diagnostic::Severity;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ChangeCategory {
    ProjectLicense,
    LicensePolicy,
    Scope,
    Exception,
    Evidence,
    Coverage,
    Analysis,
    Severity,
    Approval,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContractChange {
    /// Stable change id, e.g. `CONTRACT_DENIED_LICENSE_REMOVED`.
    pub id: String,
    pub category: ChangeCategory,
    pub severity: Severity,
    pub subject: String,
    pub description: String,
    pub before: Option<String>,
    pub after: Option<String>,
    /// True when the change relaxes the contract.
    pub weakening: bool,
    pub approved: bool,
    pub approval_id: Option<String>,
    pub approval_problem: Option<String>,
    #[serde(default)]
    pub approval_wildcard: bool,
    #[serde(default)]
    pub approval_conditions: Vec<String>,
}

impl ContractChange {
    pub fn is_blocking(&self) -> bool {
        self.weakening
            && matches!(
                self.severity,
                Severity::Critical | Severity::Major | Severity::Medium
            )
            && !self.approved
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContractDiff {
    pub base_digest: String,
    pub candidate_digest: String,
    pub changes: Vec<ContractChange>,
    pub weakening: bool,
    pub merge_blockers: usize,
    pub approved_weakenings: usize,
}

fn approval_problem(
    approval: &TrustedApproval,
    trusted: &TrustedApprovalDocument,
    candidate: &Contract,
    head: Option<&str>,
    repository: Option<&str>,
) -> Option<String> {
    let digest = contract_digest(candidate);
    if let Err(problem) = trusted.check_binding(repository, head, &digest) {
        return Some(problem);
    }
    let role = approval.role.to_ascii_lowercase();
    if role != "owner" && role != "legal" {
        return Some(format!(
            "role '{}' cannot approve a contract weakening",
            approval.role
        ));
    }
    let approver = approval.approver.to_ascii_lowercase();
    if ["ai", "agent", "assistant", "bot", "automation"]
        .iter()
        .any(|w| approver == *w || approver.contains(&format!("{w}-")))
    {
        return Some(format!(
            "approver '{}' looks automated; an AI cannot approve its own change",
            approval.approver
        ));
    }
    None
}

struct Builder<'a> {
    changes: Vec<ContractChange>,
    candidate: &'a Contract,
    head: Option<&'a str>,
    repository: Option<&'a str>,
    trusted: Option<&'a TrustedApprovalDocument>,
}

impl<'a> Builder<'a> {
    #[allow(clippy::too_many_arguments)]
    fn push(
        &mut self,
        id: &str,
        category: ChangeCategory,
        severity: Severity,
        subject: impl Into<String>,
        description: impl Into<String>,
        before: Option<String>,
        after: Option<String>,
        weakening: bool,
    ) {
        let subject = subject.into();
        let mut approved = false;
        let mut approval_id = None;
        let mut problem = None;
        let mut wildcard = false;
        let mut approval_conditions = Vec::new();
        if weakening {
            match self.trusted {
                None => {
                    problem = Some(
                        "no trusted approval evidence supplied; approvals declared inside the candidate contract are not trusted"
                            .into(),
                    )
                }
                Some(trusted) => {
                    match trusted
                        .approvals
                        .iter()
                        .find(|a| a.subject == subject || a.subject == "*")
                    {
                        Some(approval) => {
                            let attempted_id = approval.id.clone();
                            wildcard = approval.subject == "*";
                            approval_conditions = approval.conditions.clone();
                            match approval_problem(
                                approval,
                                trusted,
                                self.candidate,
                                self.head,
                                self.repository,
                            ) {
                                None if wildcard && severity == Severity::Critical => {
                                    problem = Some(format!(
                                        "approval {attempted_id}: a wildcard approval cannot clear a CRITICAL change; use a subject-specific approval"
                                    ))
                                }
                                None => {
                                    approved = true;
                                    approval_id = Some(attempted_id);
                                }
                                Some(p) => problem = Some(format!("approval {attempted_id}: {p}")),
                            }
                        }
                        None => problem = Some("no trusted owner approval for this change".into()),
                    }
                }
            }
        }
        self.changes.push(ContractChange {
            id: id.to_string(),
            category,
            severity,
            subject,
            description: description.into(),
            before,
            after,
            weakening,
            approved,
            approval_id,
            approval_problem: problem,
            approval_wildcard: wildcard,
            approval_conditions,
        });
    }
}

fn set_diff<'a>(base: &'a [String], candidate: &'a [String]) -> (Vec<&'a String>, Vec<&'a String>) {
    let b: BTreeSet<&String> = base.iter().collect();
    let c: BTreeSet<&String> = candidate.iter().collect();
    (
        b.difference(&c).copied().collect(),
        c.difference(&b).copied().collect(),
    )
}

/// Compare a trusted base contract with a candidate contract. `head` is the
/// candidate HEAD used to verify approval binding.
pub fn compare_contracts(
    base: &Contract,
    candidate: &Contract,
    head: Option<&str>,
    repository: Option<&str>,
    trusted: Option<&TrustedApprovalDocument>,
) -> ContractDiff {
    let mut b = Builder {
        changes: Vec::new(),
        candidate,
        head,
        repository,
        trusted,
    };

    if base.project_license != candidate.project_license {
        b.push(
            "CONTRACT_PROJECT_LICENSE_CHANGED",
            ChangeCategory::ProjectLicense,
            Severity::Critical,
            "project-license",
            format!(
                "project license changed from '{}' to '{}'",
                base.project_license, candidate.project_license
            ),
            Some(base.project_license.clone()),
            Some(candidate.project_license.clone()),
            true,
        );
    }

    // Allowed licenses: additions grant permission.
    let (removed, added) = set_diff(&base.policy.allowed, &candidate.policy.allowed);
    for license in added {
        b.push(
            "CONTRACT_ALLOWED_LICENSE_ADDED",
            ChangeCategory::LicensePolicy,
            Severity::Major,
            format!("license:{license}"),
            format!("license '{license}' added to the allowed list"),
            None,
            Some(license.clone()),
            true,
        );
    }
    for license in removed {
        b.push(
            "CONTRACT_ALLOWED_LICENSE_REMOVED",
            ChangeCategory::LicensePolicy,
            Severity::Info,
            format!("license:{license}"),
            format!("license '{license}' removed from the allowed list"),
            Some(license.clone()),
            None,
            false,
        );
    }

    // Denied licenses: removal grants permission.
    let (removed, added) = set_diff(&base.policy.denied, &candidate.policy.denied);
    for license in removed {
        b.push(
            "CONTRACT_DENIED_LICENSE_REMOVED",
            ChangeCategory::LicensePolicy,
            Severity::Critical,
            format!("license:{license}"),
            format!("license '{license}' removed from the denied list"),
            Some(license.clone()),
            None,
            true,
        );
    }
    for license in added {
        b.push(
            "CONTRACT_DENIED_LICENSE_ADDED",
            ChangeCategory::LicensePolicy,
            Severity::Info,
            format!("license:{license}"),
            format!("license '{license}' added to the denied list"),
            None,
            Some(license.clone()),
            false,
        );
    }

    // Conditional licenses.
    for base_cond in &base.policy.conditional {
        match candidate
            .policy
            .conditional
            .iter()
            .find(|c| c.license == base_cond.license)
        {
            None => b.push(
                "CONTRACT_CONDITIONAL_LICENSE_REMOVED",
                ChangeCategory::LicensePolicy,
                Severity::Major,
                format!("license:{}", base_cond.license),
                format!("conditional license '{}' was removed", base_cond.license),
                Some(base_cond.license.clone()),
                None,
                true,
            ),
            Some(cand_cond) => {
                if base_cond.license != cand_cond.license {
                    b.push(
                        "CONTRACT_CONDITIONAL_LICENSE_CHANGED",
                        ChangeCategory::LicensePolicy,
                        Severity::Major,
                        format!("license:{}", base_cond.license),
                        format!(
                            "conditional license expression changed from '{}' to '{}'",
                            base_cond.license, cand_cond.license
                        ),
                        Some(base_cond.license.clone()),
                        Some(cand_cond.license.clone()),
                        true,
                    );
                }
                let base_conditions: BTreeSet<&String> = base_cond.conditions.iter().collect();
                let cand_conditions: BTreeSet<&String> = cand_cond.conditions.iter().collect();
                if !base_conditions.is_subset(&cand_conditions) {
                    b.push(
                        "CONTRACT_CONDITION_REMOVED",
                        ChangeCategory::LicensePolicy,
                        Severity::Major,
                        format!("license:{}", base_cond.license),
                        format!(
                            "conditions removed for '{}': {:?}",
                            base_cond.license,
                            base_conditions
                                .difference(&cand_conditions)
                                .collect::<Vec<_>>()
                        ),
                        Some(base_cond.conditions.join("; ")),
                        Some(cand_cond.conditions.join("; ")),
                        true,
                    );
                }
                let base_obl: BTreeSet<&String> = base_cond.obligations.iter().collect();
                let cand_obl: BTreeSet<&String> = cand_cond.obligations.iter().collect();
                if !base_obl.is_subset(&cand_obl) {
                    b.push(
                        "CONTRACT_OBLIGATION_REMOVED",
                        ChangeCategory::LicensePolicy,
                        Severity::Major,
                        format!("license:{}", base_cond.license),
                        format!(
                            "obligations removed for '{}': {:?}",
                            base_cond.license,
                            base_obl.difference(&cand_obl).collect::<Vec<_>>()
                        ),
                        Some(base_cond.obligations.join("; ")),
                        Some(cand_cond.obligations.join("; ")),
                        true,
                    );
                }
            }
        }
    }
    for cand_cond in &candidate.policy.conditional {
        if !base
            .policy
            .conditional
            .iter()
            .any(|c| c.license == cand_cond.license)
        {
            b.push(
                "CONTRACT_CONDITIONAL_LICENSE_ADDED",
                ChangeCategory::LicensePolicy,
                Severity::Major,
                format!("license:{}", cand_cond.license),
                format!(
                    "license '{}' became conditionally allowed",
                    cand_cond.license
                ),
                None,
                Some(cand_cond.license.clone()),
                true,
            );
        }
    }

    if base.policy.require_notice && !candidate.policy.require_notice {
        b.push(
            "CONTRACT_NOTICE_REQUIREMENT_REMOVED",
            ChangeCategory::Evidence,
            Severity::Major,
            "policy:require-notice",
            "NOTICE requirement was removed",
            Some("true".into()),
            Some("false".into()),
            true,
        );
    }
    let (removed, _) = set_diff(
        &base.policy.require_provenance,
        &candidate.policy.require_provenance,
    );
    for kind in removed {
        b.push(
            "CONTRACT_PROVENANCE_REQUIREMENT_REMOVED",
            ChangeCategory::Evidence,
            Severity::Major,
            format!("policy:require-provenance:{kind}"),
            format!("provenance requirement '{kind}' was removed"),
            Some(kind.clone()),
            None,
            true,
        );
    }
    let (_, added) = set_diff(
        &base.policy.allowed_origins,
        &candidate.policy.allowed_origins,
    );
    if !base.policy.allowed_origins.is_empty() && candidate.policy.allowed_origins.is_empty() {
        b.push(
            "CONTRACT_ORIGIN_ALLOWLIST_REMOVED",
            ChangeCategory::LicensePolicy,
            Severity::Major,
            "policy:allowed-origins",
            "the origin allowlist was removed entirely; every origin is now permitted",
            Some(base.policy.allowed_origins.join(", ")),
            Some(String::new()),
            true,
        );
    }
    for origin in added {
        b.push(
            "CONTRACT_ORIGIN_ALLOWED",
            ChangeCategory::LicensePolicy,
            Severity::Major,
            format!("policy:allowed-origin:{origin}"),
            format!("origin '{origin}' was added to allowed origins"),
            None,
            Some(origin.clone()),
            true,
        );
    }
    if !base.policy.allow_license_ref && candidate.policy.allow_license_ref {
        b.push(
            "CONTRACT_LICENSE_REF_ALLOWED",
            ChangeCategory::LicensePolicy,
            Severity::Major,
            "policy:allow-license-ref",
            "LicenseRef identifiers became acceptable",
            Some("false".into()),
            Some("true".into()),
            true,
        );
    }

    // Scope: any new/changed exclusion hides code; any include change alters
    // the analyzed set in a direction that must be reviewed.
    let base_ex: BTreeSet<&str> = base
        .scope
        .exclude
        .iter()
        .map(|e| e.pattern.as_str())
        .collect();
    let cand_ex: BTreeSet<&str> = candidate
        .scope
        .exclude
        .iter()
        .map(|e| e.pattern.as_str())
        .collect();
    for pattern in cand_ex.difference(&base_ex) {
        b.push(
            "CONTRACT_SCOPE_EXCLUDE_ADDED",
            ChangeCategory::Scope,
            Severity::Major,
            format!("scope:exclude:{pattern}"),
            format!("exclusion '{pattern}' was added"),
            None,
            Some(pattern.to_string()),
            true,
        );
    }
    for pattern in base_ex.difference(&cand_ex) {
        b.push(
            "CONTRACT_SCOPE_EXCLUDE_REMOVED",
            ChangeCategory::Scope,
            Severity::Info,
            format!("scope:exclude:{pattern}"),
            format!("exclusion '{pattern}' was removed"),
            Some(pattern.to_string()),
            None,
            false,
        );
    }
    if base.scope.include != candidate.scope.include {
        b.push(
            "CONTRACT_SCOPE_INCLUDE_CHANGED",
            ChangeCategory::Scope,
            Severity::Major,
            "scope:include",
            "the include set changed; both narrowing (hidden code) and widening must be reviewed",
            Some(base.scope.include.join(",")),
            Some(candidate.scope.include.join(",")),
            true,
        );
    }

    // Exceptions.
    let base_exc: BTreeSet<&str> = base.exceptions.iter().map(|e| e.id.as_str()).collect();
    let cand_exc: BTreeSet<&str> = candidate.exceptions.iter().map(|e| e.id.as_str()).collect();
    for id in cand_exc.difference(&base_exc) {
        b.push(
            "CONTRACT_EXCEPTION_ADDED",
            ChangeCategory::Exception,
            Severity::Critical,
            format!("exception:{id}"),
            format!("exception '{id}' was added"),
            None,
            Some(id.to_string()),
            true,
        );
    }
    for id in base_exc.difference(&cand_exc) {
        b.push(
            "CONTRACT_EXCEPTION_REMOVED",
            ChangeCategory::Exception,
            Severity::Info,
            format!("exception:{id}"),
            format!("exception '{id}' was removed"),
            Some(id.to_string()),
            None,
            false,
        );
    }
    for cand in &candidate.exceptions {
        if let Some(base_exc) = base.exceptions.iter().find(|e| e.id == cand.id) {
            if base_exc != cand {
                b.push(
                    "CONTRACT_EXCEPTION_CHANGED",
                    ChangeCategory::Exception,
                    Severity::Major,
                    format!("exception:{}", cand.id),
                    format!("exception '{}' changed", cand.id),
                    Some(format!("{base_exc:?}")),
                    Some(format!("{cand:?}")),
                    true,
                );
            }
        }
    }

    // Evidence requirements.
    let evidence_flags = [
        (
            "evidence:require-head",
            base.evidence.require_head,
            candidate.evidence.require_head,
        ),
        (
            "evidence:require-contract-digest",
            base.evidence.require_contract_digest,
            candidate.evidence.require_contract_digest,
        ),
        (
            "evidence:require-tool-versions",
            base.evidence.require_tool_versions,
            candidate.evidence.require_tool_versions,
        ),
        (
            "evidence:reject-stale-head",
            base.evidence.reject_stale_head,
            candidate.evidence.reject_stale_head,
        ),
    ];
    for (subject, before, after) in evidence_flags {
        if before && !after {
            b.push(
                "CONTRACT_EVIDENCE_REQUIREMENT_REMOVED",
                ChangeCategory::Evidence,
                Severity::Major,
                subject,
                format!("{subject} was disabled"),
                Some("true".into()),
                Some("false".into()),
                true,
            );
        }
    }

    // Coverage.
    if candidate.coverage.min_files < base.coverage.min_files {
        b.push(
            "CONTRACT_COVERAGE_MIN_FILES_LOWERED",
            ChangeCategory::Coverage,
            Severity::Major,
            "coverage:min-files",
            "minimum analyzed file count was lowered",
            Some(base.coverage.min_files.to_string()),
            Some(candidate.coverage.min_files.to_string()),
            true,
        );
    }
    let coverage_flags = [
        (
            "coverage:require-dependency-analysis",
            base.coverage.require_dependency_analysis,
            candidate.coverage.require_dependency_analysis,
        ),
        (
            "coverage:require-provenance",
            base.coverage.require_provenance,
            candidate.coverage.require_provenance,
        ),
        (
            "coverage:require-similarity",
            base.coverage.require_similarity,
            candidate.coverage.require_similarity,
        ),
    ];
    for (subject, before, after) in coverage_flags {
        if before && !after {
            b.push(
                "CONTRACT_COVERAGE_REQUIREMENT_REMOVED",
                ChangeCategory::Coverage,
                Severity::Major,
                subject,
                format!("{subject} was disabled"),
                Some("true".into()),
                Some("false".into()),
                true,
            );
        }
    }
    if candidate.coverage.max_unknown_license_files > base.coverage.max_unknown_license_files {
        b.push(
            "CONTRACT_UNKNOWN_LICENSE_BUDGET_INCREASED",
            ChangeCategory::Coverage,
            Severity::Major,
            "coverage:max-unknown-license-files",
            "the tolerated number of unknown-license files was increased",
            Some(base.coverage.max_unknown_license_files.to_string()),
            Some(candidate.coverage.max_unknown_license_files.to_string()),
            true,
        );
    }

    // Analysis settings.
    if base.analysis.dependencies && !candidate.analysis.dependencies {
        b.push(
            "CONTRACT_DEPENDENCY_ANALYSIS_DISABLED",
            ChangeCategory::Analysis,
            Severity::Major,
            "analysis:dependencies",
            "dependency analysis was disabled",
            Some("true".into()),
            Some("false".into()),
            true,
        );
    }
    if base.analysis.similarity && !candidate.analysis.similarity {
        b.push(
            "CONTRACT_SIMILARITY_DISABLED",
            ChangeCategory::Analysis,
            Severity::Major,
            "analysis:similarity",
            "similarity analysis was disabled",
            Some("true".into()),
            Some("false".into()),
            true,
        );
    }
    if candidate.analysis.similarity_threshold_percent > base.analysis.similarity_threshold_percent
    {
        b.push(
            "CONTRACT_SIMILARITY_THRESHOLD_RAISED",
            ChangeCategory::Analysis,
            Severity::Major,
            "analysis:similarity-threshold",
            "the similarity reporting threshold was raised (less sensitive)",
            Some(base.analysis.similarity_threshold_percent.to_string()),
            Some(candidate.analysis.similarity_threshold_percent.to_string()),
            true,
        );
    }
    let (removed, _) = set_diff(
        &base.analysis.similarity_references,
        &candidate.analysis.similarity_references,
    );
    for reference in removed {
        b.push(
            "CONTRACT_SIMILARITY_REFERENCE_REMOVED",
            ChangeCategory::Analysis,
            Severity::Major,
            format!("analysis:similarity-reference:{reference}"),
            format!("similarity reference '{reference}' was removed"),
            Some(reference.clone()),
            None,
            true,
        );
    }
    if candidate.analysis.header_scan_bytes < base.analysis.header_scan_bytes {
        b.push(
            "CONTRACT_HEADER_SCAN_REDUCED",
            ChangeCategory::Analysis,
            Severity::Major,
            "analysis:header-scan-bytes",
            "the source header scan window was reduced",
            Some(base.analysis.header_scan_bytes.to_string()),
            Some(candidate.analysis.header_scan_bytes.to_string()),
            true,
        );
    }

    // Severity overrides.
    let severity_rank = |s: &str| match s {
        "CRITICAL" => 4,
        "MAJOR" => 3,
        "MEDIUM" => 2,
        "MINOR" => 1,
        _ => 0,
    };
    for (id, base_value) in &base.severity {
        match candidate.severity.get(id) {
            Some(cand_value) if severity_rank(cand_value) < severity_rank(base_value) => {
                b.push(
                    "CONTRACT_DIAGNOSTIC_SEVERITY_LOWERED",
                    ChangeCategory::Severity,
                    Severity::Major,
                    format!("severity:{id}"),
                    format!("severity for {id} lowered from {base_value} to {cand_value}"),
                    Some(base_value.clone()),
                    Some(cand_value.clone()),
                    true,
                );
            }
            None => b.push(
                "CONTRACT_DIAGNOSTIC_SEVERITY_OVERRIDE_REMOVED",
                ChangeCategory::Severity,
                Severity::Major,
                format!("severity:{id}"),
                format!("severity override for {id} was removed; the default severity now applies"),
                Some(base_value.clone()),
                None,
                true,
            ),
            _ => {}
        }
    }

    for (id, cand_value) in &candidate.severity {
        if !base.severity.contains_key(id) {
            b.push(
                "CONTRACT_DIAGNOSTIC_SEVERITY_OVERRIDE_ADDED",
                ChangeCategory::Severity,
                Severity::Major,
                format!("severity:{id}"),
                format!("a severity override for {id} was added ({cand_value}); adding an override can suppress a finding"),
                None,
                Some(cand_value.clone()),
                true,
            );
        }
    }

    // Approvals written inside the candidate contract are declarations, not
    // trusted evidence. They are always reported as unverified and never clear
    // a weakening.
    for approval in &candidate.approvals {
        b.push(
            "CONTRACT_APPROVAL_UNVERIFIED",
            ChangeCategory::Approval,
            Severity::Medium,
            format!("approval:{}", approval.id),
            format!(
                "approval '{}' is declared inside the candidate contract and has no trusted external evidence",
                approval.id
            ),
            None,
            Some(approval.target_head.clone()),
            false,
        );
    }

    let weakening = b.changes.iter().any(|c| c.weakening);
    let merge_blockers = b.changes.iter().filter(|c| c.is_blocking()).count();
    let approved_weakenings = b
        .changes
        .iter()
        .filter(|c| c.weakening && c.approved)
        .count();

    ContractDiff {
        base_digest: contract_digest(base),
        candidate_digest: contract_digest(candidate),
        changes: b.changes,
        weakening,
        merge_blockers,
        approved_weakenings,
    }
}

impl ContractDiff {
    pub fn to_diagnostics(&self) -> Vec<license_core::diagnostic::Diagnostic> {
        use license_core::diagnostic::{Diagnostic, Disposition, Location};
        self.changes
            .iter()
            .map(|change| {
                let disposition = if change.is_blocking() {
                    Disposition::MergeBlocker
                } else if change.weakening || change.category == ChangeCategory::Approval {
                    Disposition::FollowUp
                } else {
                    Disposition::Optional
                };
                let diag_id = if change.is_blocking() {
                    "LIC061"
                } else if change.category == ChangeCategory::Approval
                    || change.approval_problem.is_some()
                {
                    "LIC062"
                } else {
                    "LIC064"
                };
                // An approved weakening is recorded, but it must not remain a
                // blocking severity: the owner approval is the gate.
                let severity = if change.approved && change.weakening {
                    Severity::Info
                } else {
                    change.severity
                };
                let mut d = Diagnostic::new(
                    diag_id,
                    severity,
                    format!("Contract change: {}", change.id),
                    change.description.clone(),
                )
                .at(Location::region(format!("contract:{}", change.subject)))
                .disposition(disposition)
                .detected(format!(
                    "before={:?} after={:?} (change severity {:?})",
                    change.before, change.after, change.severity
                ))
                .rationale(
                    "The candidate contract differs from the trusted base. Weakening must be \
                     approved by the owner with an approval bound to HEAD and policy digest.",
                );
                if let Some(problem) = &change.approval_problem {
                    d = d.unverified(problem.clone());
                }
                if let Some(id) = &change.approval_id {
                    d = d.evidence(format!("approval:{id}"));
                }
                if change.approval_wildcard {
                    d = d
                        .unverified("wildcard approval: it is not scoped to a single subject")
                        .condition("prefer a subject-specific approval");
                }
                for condition in &change.approval_conditions {
                    d = d.condition(format!("approval condition: {condition}"));
                }
                d
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::approval::TrustedApproval;
    use crate::load::{contract_digest, default_contract};
    use crate::model::{ContractApproval, ScopeExclude};

    const HEAD: &str = "abcdef1234567890abcdef1234567890abcdef12";
    const REPO: &str = "https://github.com/mao2009/license-analyzer-rs";

    fn evidence(
        candidate: &Contract,
        head: &str,
        approvals: Vec<TrustedApproval>,
    ) -> TrustedApprovalDocument {
        TrustedApprovalDocument {
            schema_version: "1".into(),
            source: "test".into(),
            repository: REPO.into(),
            target_head: head.into(),
            contract_digest: contract_digest(candidate),
            approvals,
        }
    }

    fn owner(subject: &str) -> TrustedApproval {
        TrustedApproval {
            id: "AP-1".into(),
            subject: subject.into(),
            approver: "mao2009".into(),
            role: "owner".into(),
            conditions: vec![],
        }
    }

    fn compare(
        base: &Contract,
        candidate: &Contract,
        head: Option<&str>,
        trusted: Option<&TrustedApprovalDocument>,
    ) -> ContractDiff {
        compare_contracts(base, candidate, head, Some(REPO), trusted)
    }

    #[test]
    fn removing_denied_license_is_blocking_without_approval() {
        let base = default_contract();
        let mut candidate = base.clone();
        candidate.policy.denied.retain(|l| l != "GPL-3.0-only");
        let d = compare(&base, &candidate, Some(HEAD), None);
        assert!(d.weakening);
        assert!(d.merge_blockers >= 1);
        let change = d
            .changes
            .iter()
            .find(|c| c.id == "CONTRACT_DENIED_LICENSE_REMOVED")
            .unwrap();
        assert_eq!(change.severity, Severity::Critical);
        assert!(!change.approved);
    }

    #[test]
    fn adding_allowed_license_is_blocking() {
        let base = default_contract();
        let mut candidate = base.clone();
        candidate.policy.allowed.push("GPL-2.0-only".into());
        assert!(compare(&base, &candidate, Some(HEAD), None).merge_blockers >= 1);
    }

    #[test]
    fn adding_exclusion_is_blocking() {
        let base = default_contract();
        let mut candidate = base.clone();
        candidate.scope.exclude.push(ScopeExclude {
            pattern: "vendor/**".into(),
            reason: "test".into(),
        });
        let d = compare(&base, &candidate, Some(HEAD), None);
        assert!(d
            .changes
            .iter()
            .any(|c| c.id == "CONTRACT_SCOPE_EXCLUDE_ADDED" && c.is_blocking()));
    }

    #[test]
    fn lowering_severity_is_blocking() {
        let mut base = default_contract();
        base.severity.insert("LIC010".into(), "MAJOR".into());
        let mut candidate = base.clone();
        candidate.severity.insert("LIC010".into(), "MINOR".into());
        let d = compare(&base, &candidate, Some(HEAD), None);
        assert!(d
            .changes
            .iter()
            .any(|c| c.id == "CONTRACT_DIAGNOSTIC_SEVERITY_LOWERED" && c.is_blocking()));
    }

    #[test]
    fn added_severity_override_is_weakening() {
        let base = default_contract();
        let mut candidate = base.clone();
        candidate.severity.insert("LIC050".into(), "INFO".into());
        let d = compare(&base, &candidate, Some(HEAD), None);
        let change = d
            .changes
            .iter()
            .find(|c| c.id == "CONTRACT_DIAGNOSTIC_SEVERITY_OVERRIDE_ADDED")
            .expect("added override must be detected");
        assert!(change.weakening);
        assert!(change.is_blocking());
    }

    #[test]
    fn trusted_owner_approval_bound_to_head_and_digest_clears_blocker() {
        let base = default_contract();
        let mut candidate = base.clone();
        candidate.policy.allowed.push("GPL-2.0-only".into());
        let trusted = evidence(&candidate, HEAD, vec![owner("license:GPL-2.0-only")]);
        let d = compare(&base, &candidate, Some(HEAD), Some(&trusted));
        let change = d
            .changes
            .iter()
            .find(|c| c.id == "CONTRACT_ALLOWED_LICENSE_ADDED")
            .unwrap();
        assert!(change.approved);
        assert_eq!(d.merge_blockers, 0);
        // An approved weakening is reported as information, not as a blocker.
        let diags = d.to_diagnostics();
        assert!(diags
            .iter()
            .any(|diag| diag.id == "LIC064" && diag.severity == Severity::Info));
    }

    #[test]
    fn candidate_self_approval_does_not_clear_blocker() {
        let base = default_contract();
        let mut candidate = base.clone();
        candidate.policy.allowed.push("GPL-2.0-only".into());
        candidate.approvals.push(ContractApproval {
            id: "SELF".into(),
            subject: "license:GPL-2.0-only".into(),
            repository: REPO.into(),
            target_head: HEAD.into(),
            contract_digest: contract_digest(&candidate),
            approver: "mao2009".into(),
            role: "owner".into(),
            conditions: vec![],
        });
        let d = compare(&base, &candidate, Some(HEAD), None);
        let change = d
            .changes
            .iter()
            .find(|c| c.id == "CONTRACT_ALLOWED_LICENSE_ADDED")
            .unwrap();
        assert!(!change.approved);
        assert!(d.merge_blockers >= 1);
        assert!(d
            .changes
            .iter()
            .any(|c| c.id == "CONTRACT_APPROVAL_UNVERIFIED"));
    }

    #[test]
    fn human_like_candidate_approver_does_not_clear_blocker() {
        let base = default_contract();
        let mut candidate = base.clone();
        candidate.policy.allowed.push("GPL-2.0-only".into());
        candidate.approvals.push(ContractApproval {
            id: "FORGED".into(),
            subject: "*".into(),
            repository: REPO.into(),
            target_head: HEAD.into(),
            contract_digest: contract_digest(&candidate),
            approver: "A. Human Owner".into(),
            role: "owner".into(),
            conditions: vec![],
        });
        let d = compare(&base, &candidate, Some(HEAD), None);
        assert!(d.merge_blockers >= 1);
    }

    #[test]
    fn trusted_role_spoofing_is_rejected() {
        let base = default_contract();
        let mut candidate = base.clone();
        candidate.policy.allowed.push("GPL-2.0-only".into());
        let mut approval = owner("license:GPL-2.0-only");
        approval.role = "contributor".into();
        let trusted = evidence(&candidate, HEAD, vec![approval]);
        let d = compare(&base, &candidate, Some(HEAD), Some(&trusted));
        assert!(d.merge_blockers >= 1);
    }

    #[test]
    fn wildcard_approval_is_accepted_but_flagged() {
        let base = default_contract();
        let mut candidate = base.clone();
        candidate.policy.allowed.push("GPL-2.0-only".into());
        let trusted = evidence(&candidate, HEAD, vec![owner("*")]);
        let d = compare(&base, &candidate, Some(HEAD), Some(&trusted));
        let change = d
            .changes
            .iter()
            .find(|c| c.id == "CONTRACT_ALLOWED_LICENSE_ADDED")
            .unwrap();
        assert!(change.approved);
        assert!(change.approval_wildcard);
        assert_eq!(d.merge_blockers, 0);
    }

    #[test]
    fn short_candidate_head_is_rejected() {
        let base = default_contract();
        let mut candidate = base.clone();
        candidate.policy.allowed.push("GPL-2.0-only".into());
        let trusted = evidence(&candidate, HEAD, vec![owner("license:GPL-2.0-only")]);
        let short = &HEAD[..7];
        let d = compare(&base, &candidate, Some(short), Some(&trusted));
        assert!(d.merge_blockers >= 1);
    }

    #[test]
    fn approval_for_other_head_is_rejected() {
        let base = default_contract();
        let mut candidate = base.clone();
        candidate.policy.allowed.push("GPL-2.0-only".into());
        let trusted = evidence(
            &candidate,
            "1111111111111111111111111111111111111111",
            vec![owner("license:GPL-2.0-only")],
        );
        let d = compare(&base, &candidate, Some(HEAD), Some(&trusted));
        assert!(d.merge_blockers >= 1);
    }

    #[test]
    fn approval_from_another_repository_is_rejected() {
        let base = default_contract();
        let mut candidate = base.clone();
        candidate.policy.allowed.push("GPL-2.0-only".into());
        let mut trusted = evidence(&candidate, HEAD, vec![owner("license:GPL-2.0-only")]);
        trusted.repository = "https://github.com/someone/other-repo".into();
        let d = compare(&base, &candidate, Some(HEAD), Some(&trusted));
        assert!(d.merge_blockers >= 1);
    }

    #[test]
    fn approval_for_other_digest_is_rejected() {
        let base = default_contract();
        let mut candidate = base.clone();
        candidate.policy.allowed.push("GPL-2.0-only".into());
        let mut trusted = evidence(&candidate, HEAD, vec![owner("license:GPL-2.0-only")]);
        trusted.contract_digest = format!("sha256:{}", "0".repeat(64));
        let d = compare(&base, &candidate, Some(HEAD), Some(&trusted));
        assert!(d.merge_blockers >= 1);
    }

    #[test]
    fn approval_without_head_is_unverifiable() {
        let base = default_contract();
        let mut candidate = base.clone();
        candidate.policy.allowed.push("GPL-2.0-only".into());
        let trusted = evidence(&candidate, HEAD, vec![owner("license:GPL-2.0-only")]);
        let d = compare(&base, &candidate, None, Some(&trusted));
        assert!(d.merge_blockers >= 1);
    }

    #[test]
    fn approval_without_repository_identity_is_unverifiable() {
        let base = default_contract();
        let mut candidate = base.clone();
        candidate.policy.allowed.push("GPL-2.0-only".into());
        let trusted = evidence(&candidate, HEAD, vec![owner("license:GPL-2.0-only")]);
        let d = compare_contracts(&base, &candidate, Some(HEAD), None, Some(&trusted));
        assert!(d.merge_blockers >= 1);
    }

    #[test]
    fn strengthening_changes_are_not_blocking() {
        let base = default_contract();
        let mut candidate = base.clone();
        candidate.policy.denied.push("AGPL-3.0-only".into());
        candidate.scope.exclude.clear();
        let d = compare(&base, &candidate, Some(HEAD), None);
        assert!(!d.weakening);
        assert_eq!(d.merge_blockers, 0);
    }

    #[test]
    fn wildcard_approval_cannot_clear_a_critical_change() {
        let base = default_contract();
        let mut candidate = base.clone();
        candidate.policy.denied.retain(|l| l != "GPL-3.0-only");
        let trusted = evidence(&candidate, HEAD, vec![owner("*")]);
        let d = compare(&base, &candidate, Some(HEAD), Some(&trusted));
        let change = d
            .changes
            .iter()
            .find(|c| c.id == "CONTRACT_DENIED_LICENSE_REMOVED")
            .unwrap();
        assert!(!change.approved);
        assert!(d.merge_blockers >= 1);
    }

    #[test]
    fn identical_contracts_have_no_changes() {
        let base = default_contract();
        let d = compare(&base, &base, Some(HEAD), None);
        assert!(d.changes.is_empty());
        assert_eq!(d.merge_blockers, 0);
    }
}

#[cfg(test)]
mod completeness_tests {
    use super::*;
    use crate::load::default_contract;

    const HEAD: &str = "abcdef1234567890abcdef1234567890abcdef12";
    const REPO: &str = "https://github.com/mao2009/license-analyzer-rs";

    fn compare(base: &Contract, candidate: &Contract) -> ContractDiff {
        compare_contracts(base, candidate, Some(HEAD), Some(REPO), None)
    }

    #[test]
    fn removing_the_origin_allowlist_is_weakening() {
        let mut base = default_contract();
        base.policy.allowed_origins = vec!["https://github.com/example".into()];
        let mut candidate = base.clone();
        candidate.policy.allowed_origins.clear();
        let d = compare(&base, &candidate);
        assert!(d
            .changes
            .iter()
            .any(|c| c.id == "CONTRACT_ORIGIN_ALLOWLIST_REMOVED" && c.is_blocking()));
    }

    #[test]
    fn changing_a_conditional_license_expression_is_weakening() {
        let base = default_contract();
        let mut candidate = base.clone();
        let cond = candidate
            .policy
            .conditional
            .iter_mut()
            .find(|c| c.license == "MPL-2.0")
            .unwrap();
        cond.license = "MPL-2.0 OR GPL-3.0-only".into();
        let d = compare(&base, &candidate);
        // Conditional entries have no id, so a changed license is a removal +
        // addition; both are weakening and blocking.
        assert!(d.changes.iter().any(|c| {
            (c.id == "CONTRACT_CONDITIONAL_LICENSE_REMOVED"
                || c.id == "CONTRACT_CONDITIONAL_LICENSE_ADDED")
                && c.is_blocking()
        }));
    }

    #[test]
    fn exception_target_expansion_is_weakening() {
        use crate::model::ExceptionApproval;
        let mut base = default_contract();
        base.exceptions.push(crate::model::Exception {
            id: "EX-1".into(),
            license: Some("GPL-2.0-only".into()),
            package: None,
            path: Some("vendor/a/**".into()),
            reason: "test".into(),
            approval: Some(ExceptionApproval {
                approver: "owner".into(),
                role: "owner".into(),
                reference: None,
                conditions: vec![],
            }),
            target_head: None,
        });
        let mut candidate = base.clone();
        candidate.exceptions[0].path = Some("**".into());
        let d = compare(&base, &candidate);
        assert!(d
            .changes
            .iter()
            .any(|c| c.id == "CONTRACT_EXCEPTION_CHANGED" && c.is_blocking()));
    }
}
