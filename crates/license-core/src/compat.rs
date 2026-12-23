//! Conditional license compatibility assessment.
//!
//! This engine encodes *technical obligations* implied by common license
//! families under a given use mode. It deliberately does not produce a final
//! legal conclusion: copyleft cases always carry an explicit legal-review
//! condition, and unknown facts produce `ANALYSIS_INCOMPLETE` rather than a
//! pass.

use crate::spdx_expr::{ParsedExpression, SpdxParseError};
use serde::{Deserialize, Serialize};
use std::fmt;

/// How the dependency is used by the analyzed project.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum UseMode {
    /// Source code copied or adapted into the project.
    SourceReuse,
    StaticLink,
    DynamicLink,
    SeparateProcess,
    /// Distribution facts only (no linking statement).
    BinaryDistribution,
    SourceDistribution,
}

impl UseMode {
    pub fn as_str(self) -> &'static str {
        match self {
            UseMode::SourceReuse => "SOURCE_REUSE",
            UseMode::StaticLink => "STATIC_LINK",
            UseMode::DynamicLink => "DYNAMIC_LINK",
            UseMode::SeparateProcess => "SEPARATE_PROCESS",
            UseMode::BinaryDistribution => "BINARY_DISTRIBUTION",
            UseMode::SourceDistribution => "SOURCE_DISTRIBUTION",
        }
    }

    fn links(self) -> bool {
        matches!(self, UseMode::StaticLink | UseMode::DynamicLink)
    }

    fn is_distribution(self) -> bool {
        matches!(
            self,
            UseMode::BinaryDistribution | UseMode::SourceDistribution
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum CompatibilityStatus {
    PolicySatisfied,
    ConditionallyCompatible,
    ObligationRequired,
    PotentialConflict,
    ProvenanceUnknown,
    LegalReviewRequired,
    Unsupported,
    AnalysisIncomplete,
}

impl CompatibilityStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            CompatibilityStatus::PolicySatisfied => "POLICY_SATISFIED",
            CompatibilityStatus::ConditionallyCompatible => "CONDITIONALLY_COMPATIBLE",
            CompatibilityStatus::ObligationRequired => "OBLIGATION_REQUIRED",
            CompatibilityStatus::PotentialConflict => "POTENTIAL_CONFLICT",
            CompatibilityStatus::ProvenanceUnknown => "PROVENANCE_UNKNOWN",
            CompatibilityStatus::LegalReviewRequired => "LEGAL_REVIEW_REQUIRED",
            CompatibilityStatus::Unsupported => "UNSUPPORTED",
            CompatibilityStatus::AnalysisIncomplete => "ANALYSIS_INCOMPLETE",
        }
    }

    /// Lower is more favorable. Used to choose an OR branch.
    pub fn rank(&self) -> u8 {
        match self {
            CompatibilityStatus::PolicySatisfied => 0,
            CompatibilityStatus::ObligationRequired => 1,
            CompatibilityStatus::ConditionallyCompatible => 2,
            CompatibilityStatus::LegalReviewRequired => 3,
            CompatibilityStatus::ProvenanceUnknown => 4,
            CompatibilityStatus::Unsupported => 5,
            CompatibilityStatus::PotentialConflict => 6,
            CompatibilityStatus::AnalysisIncomplete => 7,
        }
    }

    pub fn is_blocking(&self) -> bool {
        matches!(
            self,
            CompatibilityStatus::PotentialConflict | CompatibilityStatus::AnalysisIncomplete
        )
    }
}

impl fmt::Display for CompatibilityStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Obligation {
    pub id: String,
    pub description: String,
    /// Whether the obligation is definitely required or depends on facts.
    pub required: bool,
}

impl Obligation {
    fn new(id: &str, description: &str) -> Self {
        Self {
            id: id.to_string(),
            description: description.to_string(),
            required: true,
        }
    }

    fn conditional(id: &str, description: &str) -> Self {
        Self {
            id: id.to_string(),
            description: description.to_string(),
            required: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompatibilityAssessment {
    pub license: String,
    pub target_license: String,
    pub use_mode: String,
    pub status: CompatibilityStatus,
    pub obligations: Vec<Obligation>,
    pub conditions: Vec<String>,
    pub rationale: String,
    pub references: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LicenseFamily {
    Permissive,
    WeakCopyleft,
    StrongCopyleft,
    NetworkCopyleft,
    PublicDomain,
    Unknown,
}

/// Reduce an SPDX id (including `-only`, `-or-later`, `+`) to a family.
pub fn family_of(id: &str) -> LicenseFamily {
    let upper = id.to_ascii_uppercase();
    let base = upper
        .trim_end_matches('+')
        .trim_end_matches("-OR-LATER")
        .trim_end_matches("-ONLY");
    if base.starts_with("LICENSEREF") || base.contains(":LICENSEREF") {
        return LicenseFamily::Unknown;
    }
    match base {
        "MIT"
        | "APACHE-2.0"
        | "BSD-2-CLAUSE"
        | "BSD-3-CLAUSE"
        | "ISC"
        | "ZLIB"
        | "BSD-2-CLAUSE-PATENT"
        | "BSL-1.0"
        | "0BSD"
        | "MIT-0" => LicenseFamily::Permissive,
        "MPL-2.0" | "EPL-2.0" | "LGPL-2.1" | "LGPL-3.0" => LicenseFamily::WeakCopyleft,
        "GPL-2.0" | "GPL-3.0" => LicenseFamily::StrongCopyleft,
        "AGPL-3.0" => LicenseFamily::NetworkCopyleft,
        "UNLICENSE" | "CC0-1.0" | "WTFPL" => LicenseFamily::PublicDomain,
        _ => LicenseFamily::Unknown,
    }
}

fn target_family(id: &str) -> LicenseFamily {
    family_of(id)
}

fn obligation_for_family(family: LicenseFamily) -> Vec<Obligation> {
    match family {
        LicenseFamily::Permissive => vec![
            Obligation::new(
                "ATTRIBUTION",
                "preserve copyright notices and the license text of the dependency",
            ),
            Obligation::new(
                "LICENSE_TEXT",
                "include the dependency license text in the distribution",
            ),
        ],
        LicenseFamily::WeakCopyleft => vec![
            Obligation::new("ATTRIBUTION", "preserve copyright and license notices"),
            Obligation::new(
                "SOURCE_FILES",
                "provide the source of modified files covered by the weak copyleft license",
            ),
            Obligation::conditional(
                "RELINK",
                "for LGPL linking, allow the recipient to relink against a modified library",
            ),
        ],
        LicenseFamily::StrongCopyleft => vec![
            Obligation::new(
                "CORRESPONDING_SOURCE",
                "provide the complete corresponding source under the same license",
            ),
            Obligation::new("LICENSE_TEXT", "include the full license text and notices"),
            Obligation::new(
                "NO_ADDITIONAL_RESTRICTIONS",
                "do not add restrictions beyond the copyleft license",
            ),
        ],
        LicenseFamily::NetworkCopyleft => vec![
            Obligation::new(
                "NETWORK_SOURCE",
                "offer the corresponding source to users interacting over a network",
            ),
            Obligation::new(
                "CORRESPONDING_SOURCE",
                "provide the complete corresponding source under the same license",
            ),
        ],
        LicenseFamily::PublicDomain | LicenseFamily::Unknown => Vec::new(),
    }
}

#[derive(Debug, Clone)]
pub struct CompatibilityContext {
    pub target_license: String,
    pub use_mode: UseMode,
    pub modified: bool,
    pub provides_notice: bool,
    pub distributes_binary: bool,
    pub distributes_source: bool,
}

impl CompatibilityContext {
    pub fn new(target_license: impl Into<String>, use_mode: UseMode) -> Self {
        Self {
            target_license: target_license.into(),
            use_mode,
            modified: false,
            provides_notice: false,
            distributes_binary: true,
            distributes_source: false,
        }
    }
}

/// Assess one dependency license term against the project target license.
pub fn assess(license: &str, ctx: &CompatibilityContext) -> CompatibilityAssessment {
    let dep_family = family_of(license);
    let target = target_family(&ctx.target_license);
    let mut obligations = obligation_for_family(dep_family);
    let mut conditions = Vec::new();
    let mut rationale;
    let mut status;

    if ctx.target_license.trim().is_empty() {
        return CompatibilityAssessment {
            license: license.to_string(),
            target_license: ctx.target_license.clone(),
            use_mode: ctx.use_mode.as_str().to_string(),
            status: CompatibilityStatus::AnalysisIncomplete,
            obligations: Vec::new(),
            conditions: vec!["project target license is not configured".into()],
            rationale: "No target license was provided, so compatibility cannot be assessed."
                .into(),
            references: vec![],
        };
    }

    if target == LicenseFamily::Unknown {
        return CompatibilityAssessment {
            license: license.to_string(),
            target_license: ctx.target_license.clone(),
            use_mode: ctx.use_mode.as_str().to_string(),
            status: CompatibilityStatus::Unsupported,
            obligations,
            conditions: vec![format!(
                "target license '{}' is not in the supported set",
                ctx.target_license
            )],
            rationale: "The project target license is not supported by the built-in matrix.".into(),
            references: vec![],
        };
    }

    if dep_family == LicenseFamily::Unknown {
        return CompatibilityAssessment {
            license: license.to_string(),
            target_license: ctx.target_license.clone(),
            use_mode: ctx.use_mode.as_str().to_string(),
            status: CompatibilityStatus::ProvenanceUnknown,
            obligations: Vec::new(),
            conditions: vec![
                "the dependency license is a LicenseRef, custom text or not in the SPDX list"
                    .into(),
                "legal review is required before relying on this dependency".into(),
            ],
            rationale: "The dependency license could not be mapped to a known family; it is not treated as permissive.".into(),
            references: vec![],
        };
    }

    match (target, dep_family) {
        (_, LicenseFamily::PublicDomain) => {
            status = CompatibilityStatus::PolicySatisfied;
            rationale = format!(
                "{license} is a public-domain dedication; no attribution obligation is encoded."
            );
        }
        (LicenseFamily::Permissive, LicenseFamily::Permissive) => {
            status = CompatibilityStatus::ObligationRequired;
            rationale = format!(
                "{license} is permissive and can be distributed with a {} project, subject to notice obligations.",
                ctx.target_license
            );
            if license.to_ascii_uppercase().starts_with("APACHE-2.0") {
                obligations.push(Obligation::new(
                    "NOTICE",
                    "include the dependency NOTICE file if one exists",
                ));
                obligations.push(Obligation::new(
                    "STATE_CHANGES",
                    "state significant changes made to Apache-2.0 licensed files",
                ));
            }
        }
        (LicenseFamily::Permissive, LicenseFamily::WeakCopyleft) => {
            status = if ctx.modified {
                CompatibilityStatus::ConditionallyCompatible
            } else {
                CompatibilityStatus::ObligationRequired
            };
            rationale = format!(
                "{license} is weak copyleft. Distribution with a {} project is possible if the covered files' source is made available.",
                ctx.target_license
            );
            conditions.push("identify which files are covered by the weak copyleft license".into());
        }
        (LicenseFamily::Permissive, LicenseFamily::StrongCopyleft)
        | (LicenseFamily::Permissive, LicenseFamily::NetworkCopyleft) => {
            if ctx.use_mode == UseMode::SeparateProcess {
                status = CompatibilityStatus::ConditionallyCompatible;
                rationale = format!(
                    "{license} is copyleft. A separate process may be mere aggregation, but this depends on how the programs communicate and are distributed."
                );
                conditions
                    .push("confirm the separate-process boundary and distribution model".into());
                conditions.push("legal review required".into());
            } else if ctx.use_mode.is_distribution() && !ctx.use_mode.links() {
                status = CompatibilityStatus::PotentialConflict;
                rationale = format!(
                    "{license} is copyleft and is distributed together with a {} project; the combined distribution likely triggers copyleft obligations.",
                    ctx.target_license
                );
                conditions.push("legal review required".into());
            } else {
                status = CompatibilityStatus::PotentialConflict;
                rationale = format!(
                    "{license} is copyleft; {} use with a {} project conflicts with the target license unless the project relicenses.",
                    ctx.use_mode.as_str(),
                    ctx.target_license
                );
                conditions.push("legal review required".into());
            }
        }
        (LicenseFamily::WeakCopyleft, LicenseFamily::Permissive) => {
            status = CompatibilityStatus::ObligationRequired;
            rationale =
                "Permissive dependency can be used in a weak-copyleft project with attribution."
                    .to_string();
        }
        (LicenseFamily::WeakCopyleft, LicenseFamily::WeakCopyleft) => {
            status = CompatibilityStatus::ConditionallyCompatible;
            rationale =
                "Both licenses are weak copyleft; file-level obligations must be kept separate."
                    .into();
            conditions.push("keep covered files separate and provide their source".into());
        }
        (LicenseFamily::WeakCopyleft, LicenseFamily::StrongCopyleft)
        | (LicenseFamily::WeakCopyleft, LicenseFamily::NetworkCopyleft) => {
            status = CompatibilityStatus::PotentialConflict;
            rationale = format!(
                "{license} (copyleft) combined with a {} project raises strong copyleft obligations.",
                ctx.target_license
            );
            conditions.push("legal review required".into());
        }
        (LicenseFamily::PublicDomain, _) => {
            status = CompatibilityStatus::ConditionallyCompatible;
            rationale = "The project dedicates its own code to the public domain; dependency obligations still apply to the combined distribution.".into();
        }
        (_, LicenseFamily::Unknown) => {
            unreachable!("unknown dependency family is handled before the matrix")
        }
        (LicenseFamily::Unknown, _) => {
            unreachable!("unknown target family is handled before the matrix")
        }
        (LicenseFamily::StrongCopyleft, _) | (LicenseFamily::NetworkCopyleft, _) => {
            // A copyleft project can absorb most licenses, with obligations.
            status = CompatibilityStatus::ObligationRequired;
            rationale = format!(
                "The project is copyleft ({}); the dependency's obligations must be satisfied in addition.",
                ctx.target_license
            );
            conditions.push(
                "verify one-way compatibility of the dependency with the project license".into(),
            );
        }
    }

    // Missing NOTICE is an unresolved obligation, not a pass.
    if obligations.iter().any(|o| o.id == "NOTICE") && !ctx.provides_notice {
        conditions.push("NOTICE file was not found; the NOTICE obligation is unverified".into());
    }
    if !ctx.distributes_binary && !ctx.distributes_source {
        conditions.push("no distribution form was declared; obligations differ for SaaS".into());
    }
    if status == CompatibilityStatus::PolicySatisfied && !obligations.is_empty() {
        status = CompatibilityStatus::ObligationRequired;
    }

    obligations.sort_by(|a, b| a.id.cmp(&b.id));
    obligations.dedup_by(|a, b| a.id == b.id);
    conditions.sort();
    conditions.dedup();
    rationale.push_str(" This is a technical assessment, not a legal opinion.");

    CompatibilityAssessment {
        license: license.to_string(),
        target_license: ctx.target_license.clone(),
        use_mode: ctx.use_mode.as_str().to_string(),
        status,
        obligations,
        conditions,
        rationale,
        references: vec![],
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExpressionAssessment {
    pub expression: String,
    pub target_license: String,
    pub status: CompatibilityStatus,
    pub selected_licenses: Vec<String>,
    pub per_term: Vec<CompatibilityAssessment>,
    pub notes: Vec<String>,
}

/// Assess a whole SPDX expression. OR picks the most favorable branch; AND
/// requires every branch and therefore takes the worst status.
pub fn assess_expression(
    expression: &str,
    ctx: &CompatibilityContext,
) -> Result<ExpressionAssessment, SpdxParseError> {
    let parsed = ParsedExpression::parse(expression)?;
    let per_term: Vec<CompatibilityAssessment> = parsed
        .terms()
        .iter()
        .map(|term| assess(&term.display(), ctx))
        .collect();
    let mut notes = Vec::new();
    if parsed.has_or() {
        notes.push("OR expression: the most favorable alternative is reported, but the project may choose any alternative".into());
    }
    if parsed.has_and() {
        notes.push("AND expression: every term applies".into());
    }
    if parsed.has_with() {
        notes.push("WITH exception: the exception text was not analyzed in detail".into());
    }
    if parsed.has_license_ref() {
        notes.push("LicenseRef: the referenced text is not in the SPDX list and must be supplied separately".into());
    }

    let status = if per_term.is_empty() {
        CompatibilityStatus::AnalysisIncomplete
    } else if parsed.has_or() && !parsed.has_and() {
        per_term
            .iter()
            .map(|a| a.status.clone())
            .min_by_key(|s| s.rank())
            .unwrap_or(CompatibilityStatus::AnalysisIncomplete)
    } else {
        per_term
            .iter()
            .map(|a| a.status.clone())
            .max_by_key(|s| s.rank())
            .unwrap_or(CompatibilityStatus::AnalysisIncomplete)
    };

    let selected_licenses = per_term
        .iter()
        .filter(|a| a.status.rank() == status.rank())
        .map(|a| a.license.clone())
        .collect();

    Ok(ExpressionAssessment {
        expression: expression.to_string(),
        target_license: ctx.target_license.clone(),
        status,
        selected_licenses,
        per_term,
        notes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ctx(mode: UseMode) -> CompatibilityContext {
        CompatibilityContext::new("MIT", mode)
    }

    #[test]
    fn permissive_into_mit_needs_obligations() {
        let a = assess("Apache-2.0", &ctx(UseMode::StaticLink));
        assert_eq!(a.status, CompatibilityStatus::ObligationRequired);
        assert!(a.obligations.iter().any(|o| o.id == "NOTICE"));
    }

    #[test]
    fn gpl_static_link_is_potential_conflict() {
        let a = assess("GPL-3.0-only", &ctx(UseMode::StaticLink));
        assert_eq!(a.status, CompatibilityStatus::PotentialConflict);
        assert!(a.conditions.iter().any(|c| c.contains("legal review")));
    }

    #[test]
    fn gpl_separate_process_is_conditional_not_pass() {
        let a = assess("GPL-3.0-only", &ctx(UseMode::SeparateProcess));
        assert_eq!(a.status, CompatibilityStatus::ConditionallyCompatible);
        assert!(!a.conditions.is_empty());
    }

    #[test]
    fn unknown_license_is_provenance_unknown() {
        let a = assess("LicenseRef-Acme", &ctx(UseMode::StaticLink));
        assert_eq!(a.status, CompatibilityStatus::ProvenanceUnknown);
    }

    #[test]
    fn unknown_target_is_unsupported() {
        let mut c = ctx(UseMode::StaticLink);
        c.target_license = "Not-A-License".into();
        assert_eq!(assess("MIT", &c).status, CompatibilityStatus::Unsupported);
    }

    #[test]
    fn or_picks_best_branch_and_and_takes_worst() {
        let a = assess_expression("GPL-3.0-only OR MIT", &ctx(UseMode::StaticLink)).unwrap();
        assert_eq!(a.status, CompatibilityStatus::ObligationRequired);
        assert!(a.selected_licenses.iter().any(|l| l == "MIT"));
        let a = assess_expression("GPL-3.0-only AND MIT", &ctx(UseMode::StaticLink)).unwrap();
        assert_eq!(a.status, CompatibilityStatus::PotentialConflict);
    }

    #[test]
    fn invalid_expression_is_error() {
        assert!(assess_expression("MIT OR", &ctx(UseMode::StaticLink)).is_err());
    }

    #[test]
    fn public_domain_is_policy_satisfied() {
        assert_eq!(
            assess("CC0-1.0", &ctx(UseMode::SourceReuse)).status,
            CompatibilityStatus::PolicySatisfied
        );
    }
}
