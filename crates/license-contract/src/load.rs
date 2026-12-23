use crate::model::{
    AnalysisConfig, Contract, ContractApproval, CoverageConfig, EvidenceConfig, Exception,
    ExceptionApproval, Policy, ScopeConfig, ScopeExclude,
};
use crate::{diff, model};
use license_core::fsutil::SafeRoot;
use license_core::provenance::ProvenanceKind;
use license_core::spdx_expr::ParsedExpression;
use license_core::util::sha256_hex;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

pub const CONTRACT_SCHEMA_VERSION: &str = "1";

#[derive(Debug, thiserror::Error)]
pub enum ContractError {
    #[error("contract not found: {0}")]
    NotFound(String),
    #[error("contract path is outside the analysis root: {0}")]
    Escape(String),
    #[error("unsupported contract schema_version '{0}' (supported: {CONTRACT_SCHEMA_VERSION})")]
    SchemaVersion(String),
    #[error("invalid contract TOML: {0}")]
    Toml(#[from] toml::de::Error),
    #[error("invalid contract: {0}")]
    Invalid(String),
    #[error("io error while reading contract: {0}")]
    Io(#[from] std::io::Error),
}

fn invalid(message: impl Into<String>) -> ContractError {
    ContractError::Invalid(message.into())
}

/// Parse and validate a contract. Unknown fields are rejected by serde's
/// `deny_unknown_fields`; semantic checks follow.
pub fn parse_contract(text: &str) -> Result<Contract, ContractError> {
    let contract: Contract = toml::from_str(text)?;
    validate_contract(&contract)?;
    Ok(contract)
}

pub fn load_contract(root: &SafeRoot, rel: &str) -> Result<Contract, ContractError> {
    let path = root
        .resolve(rel)
        .map_err(|e| ContractError::Escape(format!("{rel}: {e}")))?;
    if !path.exists() {
        return Err(ContractError::NotFound(rel.to_string()));
    }
    let text = std::fs::read_to_string(path)?;
    parse_contract(&text)
}

fn check_license(
    field: &str,
    value: &str,
    allow_license_ref: bool,
) -> Result<ParsedExpression, ContractError> {
    let parsed = ParsedExpression::parse(value).map_err(|e| invalid(format!("{field}: {e}")))?;
    if parsed.has_license_ref() && !allow_license_ref {
        return Err(invalid(format!(
            "{field}: '{value}' uses a LicenseRef but policy.allow_license_ref is false"
        )));
    }
    Ok(parsed)
}

fn check_glob(field: &str, pattern: &str) -> Result<(), ContractError> {
    if pattern.trim().is_empty() {
        return Err(invalid(format!("{field}: empty glob pattern")));
    }
    glob::Pattern::new(pattern)
        .map_err(|e| invalid(format!("{field}: invalid glob '{pattern}': {e}")))?;
    Ok(())
}

pub fn validate_contract(contract: &Contract) -> Result<(), ContractError> {
    if contract.schema_version != CONTRACT_SCHEMA_VERSION {
        return Err(ContractError::SchemaVersion(
            contract.schema_version.clone(),
        ));
    }
    if contract.project_license.trim().is_empty() {
        return Err(invalid("project_license is required"));
    }
    check_license(
        "project_license",
        &contract.project_license,
        contract.policy.allow_license_ref,
    )?;

    let mut seen: BTreeSet<String> = BTreeSet::new();
    let mut check_list = |field: &str, list: &[String]| -> Result<(), ContractError> {
        for item in list {
            let parsed = check_license(field, item, contract.policy.allow_license_ref)?;
            for id in parsed.license_ids() {
                if !seen.insert(format!("{field}:{id}")) {
                    return Err(invalid(format!("{field}: duplicate license '{id}'")));
                }
            }
        }
        Ok(())
    };
    check_list("policy.allowed", &contract.policy.allowed)?;
    check_list("policy.denied", &contract.policy.denied)?;
    for (i, conditional) in contract.policy.conditional.iter().enumerate() {
        check_license(
            &format!("policy.conditional[{i}].license"),
            &conditional.license,
            contract.policy.allow_license_ref,
        )?;
        if conditional.conditions.is_empty() {
            return Err(invalid(format!(
                "policy.conditional[{i}] ('{}') must list at least one condition",
                conditional.license
            )));
        }
        if conditional.obligations.is_empty() {
            return Err(invalid(format!(
                "policy.conditional[{i}] ('{}') must list at least one obligation",
                conditional.license
            )));
        }
    }

    let allowed: BTreeSet<String> = contract
        .policy
        .allowed
        .iter()
        .flat_map(|e| {
            ParsedExpression::parse(e)
                .map(|p| p.license_ids())
                .unwrap_or_default()
        })
        .collect();
    let denied: BTreeSet<String> = contract
        .policy
        .denied
        .iter()
        .flat_map(|e| {
            ParsedExpression::parse(e)
                .map(|p| p.license_ids())
                .unwrap_or_default()
        })
        .collect();
    let conditional: BTreeSet<String> = contract
        .policy
        .conditional
        .iter()
        .filter_map(|c| ParsedExpression::parse(&c.license).ok())
        .flat_map(|p| p.license_ids())
        .collect();
    if let Some(id) = allowed.intersection(&denied).next() {
        return Err(invalid(format!(
            "license '{id}' is both allowed and denied; resolve the contradiction explicitly"
        )));
    }
    if let Some(id) = allowed.intersection(&conditional).next() {
        return Err(invalid(format!(
            "license '{id}' is both allowed and conditional; remove one"
        )));
    }
    if let Some(id) = denied.intersection(&conditional).next() {
        return Err(invalid(format!(
            "license '{id}' is both denied and conditional; remove one"
        )));
    }

    for (i, item) in contract.scope.include.iter().enumerate() {
        check_glob(&format!("scope.include[{i}]"), item)?;
    }
    for (i, item) in contract.scope.exclude.iter().enumerate() {
        check_glob(&format!("scope.exclude[{i}].pattern"), &item.pattern)?;
        if item.reason.trim().is_empty() {
            return Err(invalid(format!(
                "scope.exclude[{i}] ('{}') needs a non-empty reason",
                item.pattern
            )));
        }
    }

    for (i, exception) in contract.exceptions.iter().enumerate() {
        if exception.id.trim().is_empty() {
            return Err(invalid(format!("exceptions[{i}].id is empty")));
        }
        if exception.reason.trim().is_empty() {
            return Err(invalid(format!(
                "exceptions[{i}] ('{}') needs a reason",
                exception.id
            )));
        }
        if exception.license.is_none() && exception.package.is_none() && exception.path.is_none() {
            return Err(invalid(format!(
                "exceptions[{i}] ('{}') must target a license, package or path",
                exception.id
            )));
        }
        if let Some(license) = &exception.license {
            check_license(
                &format!("exceptions[{i}].license"),
                license,
                contract.policy.allow_license_ref,
            )?;
        }
        if let Some(path) = &exception.path {
            check_glob(&format!("exceptions[{i}].path"), path)?;
        }
        if let Some(head) = &exception.target_head {
            license_core::util::validate_full_head_sha(head)
                .map_err(|e| invalid(format!("exceptions[{i}].target_head: {e}")))?;
        }
        match &exception.approval {
            None => {
                return Err(invalid(format!(
                    "exceptions[{i}] ('{}') has no owner approval; an unapproved exception would suppress a finding",
                    exception.id
                )))
            }
            Some(approval) => validate_exception_approval(i, exception, approval)?,
        }
    }

    let mut exception_ids = BTreeSet::new();
    for exception in &contract.exceptions {
        if !exception_ids.insert(exception.id.clone()) {
            return Err(invalid(format!(
                "duplicate exception id '{}'",
                exception.id
            )));
        }
    }

    for (i, approval) in contract.approvals.iter().enumerate() {
        if approval.id.trim().is_empty() {
            return Err(invalid(format!("approvals[{i}].id is empty")));
        }
        if approval.subject.trim().is_empty() {
            return Err(invalid(format!(
                "approvals[{i}] ('{}') has no subject",
                approval.id
            )));
        }
        if approval.repository.trim().is_empty() {
            return Err(invalid(format!(
                "approvals[{i}] ('{}') has no repository",
                approval.id
            )));
        }
        if approval.target_head.trim().is_empty()
            || !approval.target_head.chars().all(|c| c.is_ascii_hexdigit())
            || !(7..=64).contains(&approval.target_head.len())
        {
            return Err(invalid(format!(
                "approvals[{i}] ('{}') target_head must be a git SHA (7-64 hex characters)",
                approval.id
            )));
        }
        let role = approval.role.to_ascii_lowercase();
        if role != "owner" && role != "legal" {
            return Err(invalid(format!(
                "approvals[{i}] ('{}') role '{}' cannot approve contract changes; owner or legal is required",
                approval.id, approval.role
            )));
        }
        if approval.approver.trim().is_empty() {
            return Err(invalid(format!(
                "approvals[{i}] ('{}') has no approver",
                approval.id
            )));
        }
        let expected = contract_digest(contract);
        let expected_hex = expected.strip_prefix("sha256:").unwrap_or(&expected);
        let given = normalize_digest(&approval.contract_digest);
        if given != expected_hex {
            return Err(invalid(format!(
                "approvals[{i}] ('{}') contract_digest does not match the current contract policy digest (expected {expected})",
                approval.id
            )));
        }
    }

    for origin in &contract.policy.allowed_origins {
        let ok = origin.starts_with("https://")
            || origin.starts_with("http://")
            || origin.starts_with("git+")
            || origin.starts_with("ssh://");
        if !ok {
            return Err(invalid(format!(
                "policy.allowed_origins: '{origin}' is not an http(s), git+ or ssh origin"
            )));
        }
    }
    for kind in &contract.policy.require_provenance {
        let known = [
            "own",
            "external_oss",
            "spec_reference",
            "translation",
            "ai_generated",
            "generated_tool",
            "table_constant",
            "binary_asset",
            "unknown",
        ];
        if !known.contains(&kind.as_str()) {
            return Err(invalid(format!(
                "policy.require_provenance: unknown provenance kind '{kind}'"
            )));
        }
        let _ = ProvenanceKind::Own;
    }
    if !(0..=100).contains(&contract.analysis.similarity_threshold_percent) {
        return Err(invalid(
            "analysis.similarity_threshold_percent must be between 0 and 100",
        ));
    }
    if contract.coverage.require_similarity {
        if !contract.analysis.similarity {
            return Err(invalid(
                "coverage.require_similarity is true but analysis.similarity is false",
            ));
        }
        if contract.analysis.similarity_references.is_empty() {
            return Err(invalid(
                "coverage.require_similarity is true but analysis.similarity_references is empty",
            ));
        }
    }
    if contract.exceptions.iter().any(|e| e.approval.is_some())
        && contract.approvals.is_empty()
        && contract.exceptions.iter().any(|e| e.license.is_some())
    {
        // Exception-level approvals are allowed, but a license exception that
        // skips the policy should also be visible as a contract approval.
        // This is a warning-level condition, not an error: record it in docs.
    }

    for (id, severity) in &contract.severity {
        if !matches!(
            severity.as_str(),
            "CRITICAL" | "MAJOR" | "MEDIUM" | "MINOR" | "INFO"
        ) {
            return Err(invalid(format!(
                "severity['{id}']: unknown severity '{severity}'"
            )));
        }
        if id.trim().is_empty() {
            return Err(invalid("severity map has an empty diagnostic id"));
        }
    }

    // A contract that permits everything is not a policy.
    if !contract.policy.denied.is_empty()
        && contract.policy.allowed.iter().any(|a| {
            contract
                .policy
                .denied
                .iter()
                .any(|d| a.eq_ignore_ascii_case(d))
        })
    {
        return Err(invalid("policy.allowed and policy.denied overlap"));
    }

    Ok(())
}

fn validate_exception_approval(
    index: usize,
    exception: &Exception,
    approval: &ExceptionApproval,
) -> Result<(), ContractError> {
    if approval.approver.trim().is_empty() {
        return Err(invalid(format!(
            "exceptions[{index}] ('{}') approval has no approver",
            exception.id
        )));
    }
    let role = approval.role.to_ascii_lowercase();
    if role != "owner" && role != "legal" {
        return Err(invalid(format!(
            "exceptions[{index}] ('{}') approval role '{}' is not allowed; owner or legal is required",
            exception.id, approval.role
        )));
    }
    let ai_like = ["ai", "agent", "assistant", "bot", "automation"];
    let approver = approval.approver.to_ascii_lowercase();
    if ai_like
        .iter()
        .any(|w| approver == *w || approver.contains(&format!("{w}-")))
    {
        return Err(invalid(format!(
            "exceptions[{index}] ('{}') approver '{}' looks like an automated agent; an AI cannot approve its own exception",
            exception.id, approval.approver
        )));
    }
    Ok(())
}

fn normalize_digest(value: &str) -> String {
    let v = value.trim();
    match v.strip_prefix("sha256:") {
        Some(hex) => hex.to_ascii_lowercase(),
        None => v.to_ascii_lowercase(),
    }
}

/// Digest of the policy body. `approvals` are excluded so that adding an
/// approval cannot invalidate the digest it approves. This is documented in
/// `docs/contract.md`.
pub fn contract_digest(contract: &Contract) -> String {
    let mut body = contract.clone();
    body.approvals.clear();
    let canonical = serde_json::to_vec(&body).expect("contract is serializable");
    format!("sha256:{}", sha256_hex(&canonical))
}

/// Digest including approvals, used when recording evidence of the exact file.
pub fn contract_full_digest(contract: &Contract) -> String {
    let canonical = serde_json::to_vec(contract).expect("contract is serializable");
    format!("sha256:{}", sha256_hex(&canonical))
}

pub fn contract_to_toml(contract: &Contract) -> String {
    toml::to_string_pretty(contract).unwrap_or_else(|_| String::new())
}

/// Minimal contract used by `init`. It is intentionally small: a project can
/// start with it and add policy as it learns.
pub fn default_contract() -> Contract {
    Contract {
        schema_version: CONTRACT_SCHEMA_VERSION.to_string(),
        name: None,
        project_license: "MIT".to_string(),
        policy: Policy {
            allowed: vec![
                "MIT".into(),
                "Apache-2.0".into(),
                "BSD-2-Clause".into(),
                "BSD-3-Clause".into(),
                "ISC".into(),
                "Zlib".into(),
                "Unlicense".into(),
                "CC0-1.0".into(),
            ],
            denied: vec![
                "GPL-2.0-only".into(),
                "GPL-3.0-only".into(),
                "AGPL-3.0-only".into(),
            ],
            conditional: vec![
                model::ConditionalLicense {
                    license: "MPL-2.0".into(),
                    conditions: vec![
                        "covered files' source is made available".into(),
                        "modifications are documented".into(),
                    ],
                    obligations: vec!["SOURCE_FILES".into(), "ATTRIBUTION".into()],
                },
                model::ConditionalLicense {
                    license: "LGPL-2.1-only".into(),
                    conditions: vec![
                        "dynamic linking only, or relinkable objects are provided".into()
                    ],
                    obligations: vec!["RELINK".into(), "SOURCE_FILES".into()],
                },
                model::ConditionalLicense {
                    license: "LGPL-3.0-only".into(),
                    conditions: vec![
                        "dynamic linking only, or relinkable objects are provided".into()
                    ],
                    obligations: vec!["RELINK".into(), "SOURCE_FILES".into()],
                },
            ],
            require_notice: false,
            require_provenance: Vec::new(),
            allowed_origins: Vec::new(),
            allow_license_ref: false,
        },
        scope: ScopeConfig {
            include: Vec::new(),
            exclude: vec![ScopeExclude {
                pattern: "target/**".into(),
                reason: "build artifacts are not source".into(),
            }],
        },
        exceptions: Vec::new(),
        evidence: EvidenceConfig::default(),
        coverage: CoverageConfig {
            min_files: 1,
            require_dependency_analysis: true,
            require_provenance: false,
            require_similarity: false,
            max_unknown_license_files: 0,
        },
        analysis: AnalysisConfig::default(),
        severity: Default::default(),
        approvals: Vec::<ContractApproval>::new(),
    }
}

/// Serialization view used by the JSON report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContractSummary {
    pub name: Option<String>,
    pub project_license: String,
    pub digest: String,
    pub allowed: usize,
    pub denied: usize,
    pub conditional: usize,
    pub exceptions: usize,
    pub approvals: usize,
}

pub fn summarize(contract: &Contract) -> ContractSummary {
    ContractSummary {
        name: contract.name.clone(),
        project_license: contract.project_license.clone(),
        digest: contract_digest(contract),
        allowed: contract.policy.allowed.len(),
        denied: contract.policy.denied.len(),
        conditional: contract.policy.conditional.len(),
        exceptions: contract.exceptions.len(),
        approvals: contract.approvals.len(),
    }
}

/// Convenience: validate and compare against a trusted base.
pub fn check_change(
    trusted_base: &Contract,
    candidate: &Contract,
    head: Option<&str>,
    repository: Option<&str>,
    trusted: Option<&crate::approval::TrustedApprovalDocument>,
) -> Result<diff::ContractDiff, ContractError> {
    validate_contract(trusted_base)?;
    validate_contract(candidate)?;
    Ok(diff::compare_contracts(
        trusted_base,
        candidate,
        head,
        repository,
        trusted,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn default_toml() -> String {
        contract_to_toml(&default_contract())
    }

    #[test]
    fn default_contract_roundtrips_and_validates() {
        let c = default_contract();
        validate_contract(&c).unwrap();
        let text = contract_to_toml(&c);
        let parsed = parse_contract(&text).unwrap();
        assert_eq!(contract_digest(&c), contract_digest(&parsed));
    }

    #[test]
    fn unknown_fields_are_rejected() {
        let text = default_toml() + "\nunknown_key = 1\n";
        assert!(parse_contract(&text).is_err());
    }

    #[test]
    fn unknown_schema_version_is_rejected() {
        let text = default_toml().replace("schema_version = \"1\"", "schema_version = \"2\"");
        assert!(matches!(
            parse_contract(&text),
            Err(ContractError::SchemaVersion(_))
        ));
    }

    #[test]
    fn invalid_spdx_is_rejected() {
        let text =
            default_toml().replace("project_license = \"MIT\"", "project_license = \"MIT OR\"");
        assert!(parse_contract(&text).is_err());
    }

    #[test]
    fn allow_deny_overlap_is_rejected() {
        let mut c = default_contract();
        c.policy.denied.push("MIT".into());
        assert!(validate_contract(&c).is_err());
    }

    #[test]
    fn invalid_glob_is_rejected() {
        let mut c = default_contract();
        c.scope.exclude.push(ScopeExclude {
            pattern: "[".into(),
            reason: "test".into(),
        });
        assert!(validate_contract(&c).is_err());
    }

    #[test]
    fn exclusion_without_reason_is_rejected() {
        let mut c = default_contract();
        c.scope.exclude.push(ScopeExclude {
            pattern: "vendor/**".into(),
            reason: " ".into(),
        });
        assert!(validate_contract(&c).is_err());
    }

    #[test]
    fn exception_without_approval_is_rejected() {
        let mut c = default_contract();
        c.exceptions.push(Exception {
            id: "EX-1".into(),
            license: Some("GPL-3.0-only".into()),
            package: None,
            path: None,
            reason: "test".into(),
            approval: None,
            target_head: None,
        });
        let err = validate_contract(&c).unwrap_err();
        assert!(err.to_string().contains("no owner approval"));
    }

    #[test]
    fn ai_cannot_approve_exception() {
        let mut c = default_contract();
        c.exceptions.push(Exception {
            id: "EX-1".into(),
            license: Some("GPL-3.0-only".into()),
            package: None,
            path: None,
            reason: "test".into(),
            approval: Some(ExceptionApproval {
                approver: "ai-agent".into(),
                role: "owner".into(),
                reference: None,
                conditions: vec![],
            }),
            target_head: None,
        });
        assert!(validate_contract(&c).is_err());
    }

    #[test]
    fn approval_digest_must_match() {
        let mut c = default_contract();
        c.approvals.push(ContractApproval {
            id: "AP-1".into(),
            subject: "*".into(),
            repository: "https://github.com/mao2009/license-analyzer-rs".into(),
            target_head: "abcdef1234567890".into(),
            contract_digest: "sha256:0000".into(),
            approver: "mao2009".into(),
            role: "owner".into(),
            conditions: vec![],
        });
        assert!(validate_contract(&c).is_err());
    }

    #[test]
    fn valid_owner_approval_is_accepted() {
        let mut c = default_contract();
        let digest = contract_digest(&c);
        c.approvals.push(ContractApproval {
            id: "AP-1".into(),
            subject: "*".into(),
            repository: "https://github.com/mao2009/license-analyzer-rs".into(),
            target_head: "abcdef1234567890".into(),
            contract_digest: digest,
            approver: "mao2009".into(),
            role: "owner".into(),
            conditions: vec![],
        });
        validate_contract(&c).unwrap();
        // Adding the approval must not change the policy digest it approves.
        assert_eq!(contract_digest(&c), {
            let mut body = c.clone();
            body.approvals.clear();
            contract_digest(&body)
        });
    }

    #[test]
    fn missing_contract_is_not_silently_defaulted() {
        let dir = tempfile::tempdir().unwrap();
        let root = SafeRoot::new(dir.path()).unwrap();
        assert!(matches!(
            load_contract(&root, "license.contract.toml"),
            Err(ContractError::Escape(_)) | Err(ContractError::NotFound(_))
        ));
    }
}
