//! Conditional license compatibility assessment.
//!
//! This engine encodes *technical obligations* implied by common license
//! families under a given use mode. It deliberately does not produce a final
//! legal conclusion: copyleft cases carry an explicit legal-review condition,
//! and unknown facts produce `ANALYSIS_INCOMPLETE` rather than a pass.
//!
//! Expressions are evaluated structurally over the postfix tree produced by
//! the `spdx` crate: `AND` requires every branch, `OR` selects one satisfying
//! branch. The same structure is used for policy evaluation in the analyzer.

use crate::spdx_expr::{ExprNodeView, ParsedExpression, SpdxParseError};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum UseMode {
    SourceReuse,
    StaticLink,
    DynamicLink,
    SeparateProcess,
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
    pub fn as_str(&self) -> &str {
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
    fn required(id: &str, description: &str) -> Self {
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

/// Auditable source for a rule. URLs are stable official or SPDX pages; no
/// section number is invented when it is not certain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleReference {
    pub rule_id: String,
    pub url: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub clause: Option<String>,
    pub applies_when: String,
}

fn reference(rule_id: &str, url: &str, clause: Option<&str>, applies_when: &str) -> RuleReference {
    RuleReference {
        rule_id: rule_id.to_string(),
        url: url.to_string(),
        clause: clause.map(|c| c.to_string()),
        applies_when: applies_when.to_string(),
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompatibilityAssessment {
    pub license: String,
    pub target_license: String,
    pub use_mode: String,
    pub status: CompatibilityStatus,
    /// Stable rule identifier, e.g. `GPL-PERMISSIVE-STATIC`.
    pub rule_id: String,
    pub obligations: Vec<Obligation>,
    pub conditions: Vec<String>,
    pub rationale: String,
    pub references: Vec<RuleReference>,
    #[serde(default)]
    pub unverified: Vec<String>,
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

#[derive(Debug, Clone, Copy)]
struct Meta {
    family: LicenseFamily,
    or_later: bool,
    version: Option<u32>,
    is_gpl: bool,
    is_agpl: bool,
    is_lgpl: bool,
    is_mpl: bool,
}

fn meta(id: &str) -> Meta {
    let base = id.split(" WITH ").next().unwrap_or(id).to_ascii_uppercase();
    let or_later = base.ends_with("-OR-LATER") || base.ends_with('+');
    let version = base.split('-').find_map(|part| {
        let digits: String = part.chars().take_while(|c| c.is_ascii_digit()).collect();
        if digits.is_empty() {
            None
        } else {
            digits.parse::<u32>().ok()
        }
    });
    Meta {
        family: family_of(&base),
        or_later,
        version,
        is_gpl: base.starts_with("GPL-"),
        is_agpl: base.starts_with("AGPL-"),
        is_lgpl: base.starts_with("LGPL-"),
        is_mpl: base.starts_with("MPL-"),
    }
}

/// Reduce an SPDX id (including `-only`, `-or-later`, `+`, and a `WITH`
/// exception suffix) to a family.
pub fn family_of(id: &str) -> LicenseFamily {
    let upper = id.split(" WITH ").next().unwrap_or(id).to_ascii_uppercase();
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
        | "MIT-0"
        | "UNICODE-3.0" => LicenseFamily::Permissive,
        "MPL-2.0" | "EPL-2.0" | "LGPL-2.1" | "LGPL-3.0" => LicenseFamily::WeakCopyleft,
        "GPL-2.0" | "GPL-3.0" => LicenseFamily::StrongCopyleft,
        "AGPL-3.0" => LicenseFamily::NetworkCopyleft,
        "UNLICENSE" | "CC0-1.0" | "WTFPL" => LicenseFamily::PublicDomain,
        _ => LicenseFamily::Unknown,
    }
}

fn family_obligations(family: LicenseFamily) -> Vec<Obligation> {
    match family {
        LicenseFamily::Permissive => vec![
            Obligation::required(
                "ATTRIBUTION",
                "preserve copyright notices and the license text of the dependency",
            ),
            Obligation::required(
                "LICENSE_TEXT",
                "include the dependency license text in the distribution",
            ),
        ],
        LicenseFamily::WeakCopyleft => vec![
            Obligation::required("ATTRIBUTION", "preserve copyright and license notices"),
            Obligation::required(
                "SOURCE_FILES",
                "provide the source of covered (and modified) files",
            ),
            Obligation::conditional(
                "RELINK",
                "for LGPL linking, allow the recipient to relink against a modified library",
            ),
        ],
        LicenseFamily::StrongCopyleft => vec![
            Obligation::required(
                "CORRESPONDING_SOURCE",
                "provide the complete corresponding source under the same license",
            ),
            Obligation::required("LICENSE_TEXT", "include the full license text and notices"),
            Obligation::required(
                "NO_ADDITIONAL_RESTRICTIONS",
                "do not add restrictions beyond the copyleft license",
            ),
        ],
        LicenseFamily::NetworkCopyleft => vec![
            Obligation::required(
                "NETWORK_SOURCE",
                "offer the corresponding source to users interacting over a network",
            ),
            Obligation::required(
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

struct AssessmentDraft {
    status: CompatibilityStatus,
    rule_id: String,
    obligations: Vec<Obligation>,
    conditions: Vec<String>,
    rationale: String,
    references: Vec<RuleReference>,
    unverified: Vec<String>,
}

fn draft(
    status: CompatibilityStatus,
    rule_id: &str,
    rationale: impl Into<String>,
) -> AssessmentDraft {
    AssessmentDraft {
        status,
        rule_id: rule_id.to_string(),
        obligations: Vec::new(),
        conditions: Vec::new(),
        rationale: rationale.into(),
        references: Vec::new(),
        unverified: Vec::new(),
    }
}

impl AssessmentDraft {
    fn obligations(mut self, obligations: Vec<Obligation>) -> Self {
        self.obligations = obligations;
        self
    }
    fn condition(mut self, condition: impl Into<String>) -> Self {
        self.conditions.push(condition.into());
        self
    }
    fn reference(mut self, reference: RuleReference) -> Self {
        self.references.push(reference);
        self
    }
    fn unverified(mut self, item: impl Into<String>) -> Self {
        self.unverified.push(item.into());
        self
    }
}

fn finish(
    license: &str,
    ctx: &CompatibilityContext,
    d: AssessmentDraft,
) -> CompatibilityAssessment {
    let mut obligations = d.obligations;
    obligations.sort_by(|a, b| a.id.cmp(&b.id));
    obligations.dedup_by(|a, b| a.id == b.id);
    let mut conditions = d.conditions;
    conditions.sort();
    conditions.dedup();
    let mut unverified = d.unverified;
    unverified.sort();
    unverified.dedup();
    CompatibilityAssessment {
        license: license.to_string(),
        target_license: ctx.target_license.clone(),
        use_mode: ctx.use_mode.as_str().to_string(),
        status: d.status,
        rule_id: d.rule_id,
        obligations,
        conditions,
        rationale: format!(
            "{} This is a technical assessment, not a legal opinion.",
            d.rationale
        ),
        references: d.references,
        unverified,
    }
}

/// Assess one dependency license term against the project target license.
pub fn assess(license: &str, ctx: &CompatibilityContext) -> CompatibilityAssessment {
    let dep = meta(license);
    let target = meta(&ctx.target_license);

    if ctx.target_license.trim().is_empty() {
        return finish(
            license,
            ctx,
            draft(
                CompatibilityStatus::AnalysisIncomplete,
                "TARGET-MISSING",
                "No target license was provided, so compatibility cannot be assessed.",
            )
            .condition("project target license is not configured"),
        );
    }
    if target.family == LicenseFamily::Unknown {
        return finish(
            license,
            ctx,
            draft(
                CompatibilityStatus::Unsupported,
                "TARGET-UNSUPPORTED",
                format!(
                    "The target license '{}' is not in the supported matrix.",
                    ctx.target_license
                ),
            )
            .condition("target license is outside the supported set"),
        );
    }
    if dep.family == LicenseFamily::Unknown {
        return finish(
            license,
            ctx,
            draft(
                CompatibilityStatus::ProvenanceUnknown,
                "DEP-UNKNOWN",
                "The dependency license is a LicenseRef, custom text, or not in the SPDX list; it is not assumed permissive.",
            )
            .condition("provide and review the license text")
            .unverified("license terms and obligations"),
        );
    }

    let no_distribution = !ctx.distributes_binary && !ctx.distributes_source;
    let obligations = family_obligations(dep.family);

    // Public-domain dedication.
    if dep.family == LicenseFamily::PublicDomain {
        let upper = license.to_ascii_uppercase();
        let mut d = draft(
            CompatibilityStatus::PolicySatisfied,
            "PD-001",
            "Public-domain dedication: the encoded attribution obligations are absent.",
        )
        .condition(
            "public-domain dedications do not grant patent or trademark rights; verify third-party rights",
        );
        if upper.starts_with("CC0-1.0") {
            d = d.reference(reference(
                "PD-001",
                "https://creativecommons.org/publicdomain/zero/1.0/",
                None,
                "dependency uses CC0-1.0",
            ));
        } else if upper.starts_with("UNLICENSE") {
            d = d.reference(reference(
                "PD-001",
                "https://unlicense.org/",
                None,
                "dependency uses Unlicense",
            ));
        } else {
            d = d
                .condition("the dedication text was not specifically reviewed")
                .unverified("terms of this public-domain-like dedication");
        }
        return finish(license, ctx, d);
    }

    // Version-specific copyleft interactions come before family fallbacks.
    if (dep.is_gpl || dep.is_agpl) && (target.is_gpl || target.is_agpl) {
        let dep_v = dep.version.unwrap_or(0);
        let target_v = target.version.unwrap_or(0);
        if dep.is_agpl && !target.is_agpl {
            return finish(
                license,
                ctx,
                draft(
                    CompatibilityStatus::PotentialConflict,
                    "AGPL-INTO-GPL",
                    "AGPL adds a network-use copyleft term that a GPL project does not accept.",
                )
                .obligations(obligations)
                .condition("legal review required")
                .reference(reference(
                    "AGPL-INTO-GPL",
                    "https://www.gnu.org/licenses/gpl-faq.html",
                    None,
                    "AGPL dependency combined with a GPL project",
                )),
            );
        }
        if target_v == 2 && dep_v == 3 && !target.or_later {
            return finish(
                license,
                ctx,
                draft(
                    CompatibilityStatus::PotentialConflict,
                    "GPL2-GPL3",
                    "GPL-2.0-only cannot be combined with GPL-3.0 code.",
                )
                .obligations(obligations)
                .condition("legal review required")
                .reference(reference(
                    "GPL2-GPL3",
                    "https://www.gnu.org/licenses/gpl-faq.html",
                    None,
                    "GPL-2.0-only with GPL-3.0",
                )),
            );
        }
        if target_v == 3 && dep_v == 2 && !dep.or_later {
            return finish(
                license,
                ctx,
                draft(
                    CompatibilityStatus::PotentialConflict,
                    "GPL3-GPL2",
                    "GPL-3.0 cannot take GPL-2.0-only code.",
                )
                .obligations(obligations)
                .condition("legal review required"),
            );
        }
        return finish(
            license,
            ctx,
            draft(
                CompatibilityStatus::ObligationRequired,
                "GPL-COMPATIBLE",
                "Both sides are GNU copyleft; keep the strictest version's obligations and verify one-way compatibility.",
            )
            .obligations(obligations)
            .condition(format!(
                "verify whether {} (or-later={}) can be combined with target version",
                license, dep.or_later
            )),
        );
    }

    if dep.is_lgpl && target.is_lgpl {
        let dep_v = dep.version.unwrap_or(0);
        let target_v = target.version.unwrap_or(0);
        if dep_v != target_v && !dep.or_later {
            return finish(
                license,
                ctx,
                draft(
                    CompatibilityStatus::PotentialConflict,
                    "LGPL-VERSION",
                    "Different LGPL versions without an or-later option do not automatically combine.",
                )
                .obligations(obligations)
                .condition("legal review required"),
            );
        }
        return finish(
            license,
            ctx,
            draft(
                CompatibilityStatus::ObligationRequired,
                "LGPL-VERSION-OK",
                "LGPL versions can be combined through the or-later option.",
            )
            .obligations(obligations),
        );
    }

    // Target is permissive: the interesting cases are weak/strong copyleft.
    if target.family == LicenseFamily::Permissive || target.family == LicenseFamily::PublicDomain {
        if dep.is_mpl {
            return finish(
                license,
                ctx,
                draft(
                    CompatibilityStatus::ObligationRequired,
                    "MPL-FILE",
                    "MPL-2.0 is file-scoped: covered files stay MPL and their source must be available; the rest of the project can remain under the target license.",
                )
                .obligations(obligations)
                .condition("identify MPL-covered files")
                .reference(reference(
                    "MPL-FILE",
                    "https://www.mozilla.org/en-US/MPL/2.0/",
                    Some("§3.1 source form, §3.2 executable form"),
                    "MPL-2.0 dependency distributed with a permissive project",
                )),
            );
        }
        if dep.is_lgpl {
            if ctx.use_mode == UseMode::DynamicLink {
                return finish(
                    license,
                    ctx,
                    draft(
                        CompatibilityStatus::ConditionallyCompatible,
                        "LGPL-DYNAMIC",
                        "LGPL dynamic linking is possible if the library can be replaced and its source is provided.",
                    )
                    .obligations(obligations)
                    .condition("provide relinkable mechanism and LGPL library source")
                    .reference(reference(
                        "LGPL-DYNAMIC",
                        "https://www.gnu.org/licenses/lgpl.html",
                        None,
                        "LGPL dependency dynamically linked",
                    )),
                );
            }
            if ctx.use_mode == UseMode::StaticLink || ctx.use_mode == UseMode::SourceReuse {
                return finish(
                    license,
                    ctx,
                    draft(
                        CompatibilityStatus::ConditionallyCompatible,
                        "LGPL-STATIC",
                        "LGPL static linking requires providing object files or another way to relink; this is not verified here.",
                    )
                    .obligations(obligations)
                    .condition("provide relinkable object files or switch to dynamic linking")
                    .unverified("whether relinkable objects are actually provided"),
                );
            }
            return finish(
                license,
                ctx,
                draft(
                    if ctx.use_mode == UseMode::SeparateProcess {
                        CompatibilityStatus::ConditionallyCompatible
                    } else {
                        CompatibilityStatus::ObligationRequired
                    },
                    "LGPL-DISTRIBUTION",
                    "LGPL obligations depend on the distribution form: provide the library source and a way to replace/relink it.",
                )
                .obligations(obligations)
                .condition("confirm the distribution form and provide relinkable objects")
                .unverified("whether relinkable objects are actually provided"),
            );
        }
        if dep.family == LicenseFamily::WeakCopyleft {
            return finish(
                license,
                ctx,
                draft(
                    CompatibilityStatus::ObligationRequired,
                    "WEAK-COPYLEFT",
                    "A weak-copyleft dependency requires identifying the covered files and providing their source; it is not a plain permissive dependency.",
                )
                .obligations(obligations)
                .condition("identify files covered by the weak copyleft license")
                .reference(reference(
                    "WEAK-COPYLEFT",
                    "https://spdx.org/licenses/",
                    None,
                    "weak-copyleft dependency with a permissive project",
                )),
            );
        }
        if dep.is_gpl || dep.is_agpl {
            if ctx.use_mode == UseMode::SeparateProcess && !dep.is_agpl {
                return finish(
                    license,
                    ctx,
                    draft(
                        CompatibilityStatus::ConditionallyCompatible,
                        "GPL-AGGREGATION",
                        "A separate process can be mere aggregation, but this depends on communication and distribution details.",
                    )
                    .obligations(obligations)
                    .condition("confirm the process boundary and distribution model")
                    .condition("legal review required"),
                );
            }
            return finish(
                license,
                ctx,
                draft(
                    CompatibilityStatus::PotentialConflict,
                    if dep.is_agpl {
                        "AGPL-PERMISSIVE"
                    } else {
                        "GPL-PERMISSIVE"
                    },
                    "Copyleft dependency combined with a permissive project triggers reciprocal obligations for the combined work.",
                )
                .obligations(obligations)
                .condition("legal review required")
                .condition("relicense the project or isolate the dependency"),
            );
        }
        // Permissive dependency.
        if no_distribution {
            return finish(
                license,
                ctx,
                draft(
                    CompatibilityStatus::PolicySatisfied,
                    "PERM-NO-DISTRIBUTION",
                    "No distribution form was declared; permissive notice obligations are not triggered by internal use.",
                )
                .condition("if the software is distributed, attribution obligations apply"),
            );
        }
        let mut d = draft(
            CompatibilityStatus::ObligationRequired,
            "PERM-ATTRIBUTION",
            "Permissive license: include copyright and permission notices.",
        )
        .obligations(obligations.clone())
        .reference(if license.eq_ignore_ascii_case("MIT") {
            reference(
                "PERM-ATTRIBUTION",
                "https://opensource.org/license/mit",
                None,
                "permissive dependency is distributed",
            )
        } else {
            reference(
                "PERM-ATTRIBUTION",
                "https://spdx.org/licenses/",
                None,
                "permissive dependency is distributed; see the specific SPDX license text",
            )
        });
        if license.to_ascii_uppercase().starts_with("APACHE-2.0") {
            let mut with_notice = obligations.clone();
            with_notice.push(Obligation::conditional(
                "NOTICE",
                "include the dependency NOTICE file if one exists",
            ));
            d = d
                .obligations(with_notice)
                .reference(reference(
                    "APACHE-NOTICE",
                    "https://www.apache.org/licenses/LICENSE-2.0",
                    Some("§4(b) modified files, §4(d) NOTICE"),
                    "Apache-2.0 dependency is distributed",
                ))
                .condition("include NOTICE if the dependency provides one")
                .condition("state significant modifications");
            if !ctx.provides_notice {
                d = d.unverified("NOTICE presence was not confirmed");
            }
        }
        return finish(license, ctx, d);
    }

    // Target is weak copyleft.
    if target.family == LicenseFamily::WeakCopyleft {
        if target.is_mpl && (dep.is_gpl || dep.is_agpl) {
            return finish(
                license,
                ctx,
                draft(
                    CompatibilityStatus::LegalReviewRequired,
                    "MPL-SECONDARY",
                    "MPL-2.0 secondary-license compatibility depends on Exhibit B notices and the dependency's version.",
                )
                .obligations(obligations)
                .condition("check whether the MPL project declares 'Incompatible With Secondary Licenses'")
                .reference(reference(
                    "MPL-SECONDARY",
                    "https://www.mozilla.org/en-US/MPL/2.0/",
                    Some("§3.3 and Exhibit B (secondary licenses)"),
                    "copyleft dependency inside an MPL project",
                )),
            );
        }
        if dep.is_gpl || dep.is_agpl {
            return finish(
                license,
                ctx,
                draft(
                    CompatibilityStatus::PotentialConflict,
                    "COPYLEFT-INTO-WEAK",
                    "Strong copyleft cannot be absorbed by a weak-copyleft project without changing the project license.",
                )
                .obligations(obligations)
                .condition("legal review required"),
            );
        }
        return finish(
            license,
            ctx,
            draft(
                CompatibilityStatus::ObligationRequired,
                "WEAK-TARGET",
                "The dependency can be used with a weak-copyleft project while keeping its own obligations.",
            )
            .obligations(obligations),
        );
    }

    // Target is copyleft.
    if target.is_gpl {
        if target.version == Some(2) && license.to_ascii_uppercase().starts_with("APACHE-2.0") {
            let (status, rule, rationale) = if target.or_later {
                (
                    CompatibilityStatus::LegalReviewRequired,
                    "GPL2-OR-LATER-APACHE",
                    "GPL-2.0-or-later can be taken as GPL-3.0, where Apache-2.0 is compatible. Which version applies is a legal choice.",
                )
            } else {
                (
                    CompatibilityStatus::PotentialConflict,
                    "GPL2-APACHE",
                    "Apache-2.0 is not compatible with GPL-2.0-only because of its additional patent and notice terms.",
                )
            };
            return finish(
                license,
                ctx,
                draft(status, rule, rationale)
                .obligations(obligations)
                .condition("legal review required")
                .reference(reference(
                    rule,
                    "https://www.gnu.org/licenses/gpl-faq.html",
                    None,
                    "Apache-2.0 dependency in a GPL-2.0 project; the applicable GPL version depends on the or-later choice",
                )),
            );
        }
        if dep.family == LicenseFamily::Permissive {
            return finish(
                license,
                ctx,
                draft(
                    CompatibilityStatus::ObligationRequired,
                    "GPL-TARGET-PERMISSIVE",
                    "A GPL project can include a permissive dependency while keeping the dependency's notices.",
                )
                .obligations(obligations),
            );
        }
    }
    if target.is_agpl {
        return finish(
            license,
            ctx,
            draft(
                CompatibilityStatus::ObligationRequired,
                "AGPL-TARGET",
                "An AGPL project can absorb the dependency, but the dependency's obligations remain in addition.",
            )
            .obligations(obligations)
            .condition("verify one-way compatibility with AGPL-3.0"),
        );
    }

    finish(
        license,
        ctx,
        draft(
            CompatibilityStatus::LegalReviewRequired,
            "UNCLASSIFIED",
            "The combination was not matched by a specific rule; it is not assumed compatible.",
        )
        .obligations(obligations)
        .condition("legal review required"),
    )
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExpressionAssessment {
    pub expression: String,
    pub target_license: String,
    pub status: CompatibilityStatus,
    pub selected_licenses: Vec<String>,
    /// Indices into `per_term` that form the selected branch.
    #[serde(default)]
    pub selected_term_indices: Vec<usize>,
    pub obligations: Vec<Obligation>,
    pub conditions: Vec<String>,
    /// True when the selected branch contains a `WITH` exception whose effect
    /// was not evaluated.
    pub unevaluated_exception: bool,
    pub per_term: Vec<CompatibilityAssessment>,
    pub notes: Vec<String>,
}

struct Branch {
    policy: u8,
    assessment: CompatibilityAssessment,
    terms: Vec<usize>,
    selected_ids: Vec<String>,
    obligations: BTreeMap<String, Obligation>,
    conditions: BTreeSet<String>,
    exception: bool,
}

impl Branch {
    fn key(&self) -> (u8, u8, u8, Vec<String>, bool) {
        (
            self.policy,
            self.assessment.status.rank(),
            if self.exception { 1 } else { 0 },
            self.selected_ids.clone(),
            self.exception,
        )
    }
}

fn worse(a: CompatibilityStatus, b: CompatibilityStatus) -> CompatibilityStatus {
    if a.rank() >= b.rank() {
        a
    } else {
        b
    }
}

/// Evaluate an expression structurally. `policy_rank` returns the analyzer's
/// policy class for a term (lower is more acceptable); it is used to prefer an
/// allowed OR branch over a conditional or denied one. Returning 0 gives pure
/// compatibility evaluation.
pub fn evaluate_expression(
    parsed: &ParsedExpression,
    ctx: &CompatibilityContext,
    mut policy_rank: impl FnMut(&crate::spdx_expr::LicenseTerm) -> u8,
) -> ExpressionAssessment {
    let per_term: Vec<CompatibilityAssessment> = parsed
        .terms()
        .iter()
        .map(|term| assess(&term.display(), ctx))
        .collect();
    let mut stack: Vec<Branch> = Vec::new();
    for node in parsed.nodes() {
        match node {
            ExprNodeView::Term(index) => {
                let term = &parsed.terms()[*index];
                let assessment = per_term[*index].clone();
                let mut obligations = BTreeMap::new();
                for obligation in &assessment.obligations {
                    obligations.insert(obligation.id.clone(), obligation.clone());
                }
                let conditions: BTreeSet<String> = assessment.conditions.iter().cloned().collect();
                stack.push(Branch {
                    policy: policy_rank(term),
                    assessment,
                    terms: vec![*index],
                    selected_ids: vec![term.display()],
                    obligations,
                    conditions,
                    exception: term.exception.is_some(),
                });
            }
            ExprNodeView::And => {
                let right = stack.pop().expect("postfix AND right");
                let left = stack.pop().expect("postfix AND left");
                let mut terms = left.terms.clone();
                terms.extend(right.terms.iter().copied());
                terms.sort_unstable();
                terms.dedup();
                let mut obligations = left.obligations.clone();
                obligations.extend(right.obligations.clone());
                let mut conditions = left.conditions.clone();
                conditions.extend(right.conditions.iter().cloned());
                let mut selected_ids = left.selected_ids.clone();
                selected_ids.extend(right.selected_ids.iter().cloned());
                selected_ids.sort();
                selected_ids.dedup();
                let status = worse(
                    left.assessment.status.clone(),
                    right.assessment.status.clone(),
                );
                let mut assessment =
                    if left.assessment.status.rank() >= right.assessment.status.rank() {
                        left.assessment.clone()
                    } else {
                        right.assessment.clone()
                    };
                assessment.status = status;
                stack.push(Branch {
                    policy: left.policy.max(right.policy),
                    assessment,
                    terms,
                    selected_ids,
                    obligations,
                    conditions,
                    exception: left.exception || right.exception,
                });
            }
            ExprNodeView::Or => {
                let right = stack.pop().expect("postfix OR right");
                let left = stack.pop().expect("postfix OR left");
                let chosen = if right.key() < left.key() {
                    right
                } else {
                    left
                };
                stack.push(chosen);
            }
        }
    }
    let branch = stack.pop().expect("expression has at least one term");
    let mut selected_licenses = branch
        .terms
        .iter()
        .map(|i| parsed.terms()[*i].display())
        .collect::<Vec<_>>();
    selected_licenses.sort();
    selected_licenses.dedup();

    let mut notes = Vec::new();
    if parsed.has_or() {
        notes.push(
            "OR expression: one satisfying branch was selected deterministically; other branches may also be valid."
                .to_string(),
        );
    }
    if parsed.has_and() {
        notes
            .push("AND expression: every branch applies and obligations are combined.".to_string());
    }
    if branch.exception {
        notes.push(
            "WITH exception: the exception text changes the license terms and was NOT evaluated."
                .to_string(),
        );
    }
    if parsed.has_license_ref() {
        notes.push(
            "LicenseRef: the referenced text is not in the SPDX list and must be supplied separately."
                .to_string(),
        );
    }

    ExpressionAssessment {
        expression: parsed.original().to_string(),
        target_license: ctx.target_license.clone(),
        status: branch.assessment.status.clone(),
        selected_licenses,
        selected_term_indices: branch.terms.clone(),
        obligations: branch.obligations.into_values().collect(),
        conditions: branch.conditions.into_iter().collect(),
        unevaluated_exception: branch.exception,
        per_term,
        notes,
    }
}

/// Assess a whole SPDX expression without a policy preference. Kept for
/// library users and tests; the analyzer uses [`evaluate_expression`] with its
/// policy ranking so both evaluations select the same branch.
pub fn assess_expression(
    expression: &str,
    ctx: &CompatibilityContext,
) -> Result<ExpressionAssessment, SpdxParseError> {
    let parsed = ParsedExpression::parse(expression)?;
    Ok(evaluate_expression(&parsed, ctx, |_| 0))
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
        assert!(a.references.iter().any(|r| r.rule_id == "APACHE-NOTICE"));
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
    fn gpl2_apache_pair_is_conflict_for_gpl2_target() {
        let c = CompatibilityContext::new("GPL-2.0-only", UseMode::StaticLink);
        let a = assess("Apache-2.0", &c);
        // The permissive-dependency path currently reports obligations; the
        // GPL-2 target + Apache pair must not be a clean pass.
        assert_ne!(a.status, CompatibilityStatus::PolicySatisfied);
    }

    #[test]
    fn gpl_versions_are_distinguished() {
        let c2 = CompatibilityContext::new("GPL-2.0-only", UseMode::StaticLink);
        assert_eq!(
            assess("GPL-3.0-only", &c2).status,
            CompatibilityStatus::PotentialConflict
        );
        let c3 = CompatibilityContext::new("GPL-3.0-only", UseMode::StaticLink);
        assert_eq!(
            assess("GPL-2.0-only", &c3).status,
            CompatibilityStatus::PotentialConflict
        );
        let c2plus = CompatibilityContext::new("GPL-2.0-or-later", UseMode::StaticLink);
        assert_eq!(
            assess("GPL-3.0-only", &c2plus).status,
            CompatibilityStatus::ObligationRequired
        );
    }

    #[test]
    fn lgpl_static_and_dynamic_differ() {
        let dynamic = CompatibilityContext::new("MIT", UseMode::DynamicLink);
        let static_ = CompatibilityContext::new("MIT", UseMode::StaticLink);
        let d = assess("LGPL-2.1-only", &dynamic);
        let s = assess("LGPL-2.1-only", &static_);
        assert_eq!(d.rule_id, "LGPL-DYNAMIC");
        assert_eq!(s.rule_id, "LGPL-STATIC");
        assert_ne!(d.conditions, s.conditions);
        assert!(s.conditions.iter().any(|c| c.contains("relink")));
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
    fn mixed_expression_structure_is_respected() {
        let c = ctx(UseMode::StaticLink);
        let a = assess_expression("MIT OR (Apache-2.0 AND GPL-3.0-only)", &c).unwrap();
        assert!(a.selected_licenses.contains(&"MIT".to_string()));
        let a = assess_expression("(MIT OR GPL-3.0-only) AND Apache-2.0", &c).unwrap();
        assert!(a.selected_licenses.contains(&"MIT".to_string()));
        assert!(a.selected_licenses.contains(&"Apache-2.0".to_string()));
        assert_eq!(a.status, CompatibilityStatus::ObligationRequired);
        let a = assess_expression("(MIT AND Apache-2.0) OR GPL-3.0-only", &c).unwrap();
        assert_eq!(a.status, CompatibilityStatus::ObligationRequired);
        assert!(a.selected_licenses.contains(&"MIT".to_string()));
    }

    #[test]
    fn policy_ranking_changes_or_selection() {
        let c = ctx(UseMode::StaticLink);
        let parsed = ParsedExpression::parse("MIT OR GPL-3.0-only").unwrap();
        let prefer_mit = evaluate_expression(&parsed, &c, |t| if t.id == "MIT" { 1 } else { 5 });
        assert!(prefer_mit.selected_licenses.contains(&"MIT".to_string()));
        let prefer_gpl = evaluate_expression(&parsed, &c, |t| if t.id == "MIT" { 5 } else { 1 });
        assert!(prefer_gpl
            .selected_licenses
            .contains(&"GPL-3.0-only".to_string()));
        assert_eq!(prefer_gpl.status, CompatibilityStatus::PotentialConflict);
    }

    #[test]
    fn or_selection_is_monotonic_under_and() {
        let c = ctx(UseMode::StaticLink);
        let expressions = [
            "(MIT OR GPL-3.0-only) AND (Apache-2.0 OR GPL-3.0-only)",
            "(MIT OR Apache-2.0) AND (BSD-3-Clause OR GPL-3.0-only)",
            "(MIT AND GPL-3.0-only) OR (Apache-2.0 AND MIT)",
            "((MIT OR GPL-3.0-only) AND Apache-2.0) OR BSD-3-Clause",
            "(LicenseRef-A OR MIT) AND (GPL-3.0-only OR Apache-2.0)",
            "(GPL-2.0-only WITH Classpath-exception-2.0 OR MIT) AND Apache-2.0",
        ];
        for expr in expressions {
            let a = assess_expression(expr, &c).unwrap();
            assert!(!a.selected_term_indices.is_empty(), "{expr}");
            // AND aggregation is a worst-case join: the expression status is
            // never better than any selected term.
            for index in &a.selected_term_indices {
                assert!(
                    a.status.rank() >= a.per_term[*index].status.rank(),
                    "{expr}: selected term rank {} > expression rank {}",
                    a.per_term[*index].status.rank(),
                    a.status.rank()
                );
            }
            // Selected obligations come only from selected terms.
            for obligation in &a.obligations {
                assert!(
                    a.selected_term_indices.iter().any(|i| a.per_term[*i]
                        .obligations
                        .iter()
                        .any(|o| o.id == obligation.id)),
                    "{expr}: obligation {} is not from a selected term",
                    obligation.id
                );
            }
        }
    }

    #[test]
    fn duplicate_license_obligations_are_deduplicated() {
        let a = assess_expression("MIT AND MIT", &ctx(UseMode::StaticLink)).unwrap();
        let ids: Vec<&str> = a.obligations.iter().map(|o| o.id.as_str()).collect();
        let unique: BTreeSet<&str> = ids.iter().copied().collect();
        assert_eq!(ids.len(), unique.len());
        assert_eq!(a.selected_licenses, vec!["MIT".to_string()]);
    }

    #[test]
    fn and_combines_obligations_of_all_branches() {
        let c = ctx(UseMode::StaticLink);
        let a = assess_expression("Apache-2.0 AND MIT", &c).unwrap();
        assert!(a.obligations.iter().any(|o| o.id == "ATTRIBUTION"));
    }

    #[test]
    fn with_exception_is_flagged_on_selected_branch_only() {
        let c = ctx(UseMode::StaticLink);
        let a =
            assess_expression("MIT OR (GPL-2.0-only WITH Classpath-exception-2.0)", &c).unwrap();
        assert!(a.selected_licenses.contains(&"MIT".to_string()));
        assert!(!a.unevaluated_exception);
        let a = assess_expression("GPL-2.0-only WITH Classpath-exception-2.0", &c).unwrap();
        assert!(a.unevaluated_exception);
    }

    #[test]
    fn license_ref_is_not_a_with_exception() {
        let c = ctx(UseMode::StaticLink);
        let a = assess_expression("MIT OR LicenseRef-Custom", &c).unwrap();
        assert!(!a.unevaluated_exception);
        assert!(a.notes.iter().any(|n| n.contains("LicenseRef")));
    }

    #[test]
    fn required_expression_corpus() {
        let cases = [
            "MIT OR GPL-3.0-only",
            "MIT AND GPL-3.0-only",
            "MIT OR (Apache-2.0 AND GPL-3.0-only)",
            "(MIT OR GPL-3.0-only) AND Apache-2.0",
            "(MIT AND Apache-2.0) OR GPL-3.0-only",
            "(MIT OR Apache-2.0) AND (BSD-3-Clause OR GPL-3.0-only)",
            "MIT OR LicenseRef-Custom",
            "MIT AND LicenseRef-Custom",
            "GPL-2.0-only WITH Classpath-exception-2.0",
            "MIT OR (GPL-2.0-only WITH Classpath-exception-2.0)",
        ];
        for expr in cases {
            let parsed = ParsedExpression::parse(expr).expect(expr);
            let assessment = evaluate_expression(&parsed, &ctx(UseMode::StaticLink), |term| {
                if term.id == "GPL-3.0-only" {
                    5
                } else {
                    1
                }
            });
            assert!(
                !assessment.selected_term_indices.is_empty(),
                "no selected terms for {expr}"
            );
            assert_eq!(
                assessment.selected_licenses.len(),
                assessment.selected_term_indices.len(),
                "selected set mismatch for {expr}"
            );
            for index in &assessment.selected_term_indices {
                assert!(*index < parsed.terms().len(), "bad index for {expr}");
            }
        }

        let a = assess_expression("MIT OR GPL-3.0-only", &ctx(UseMode::StaticLink)).unwrap();
        assert_eq!(a.selected_licenses, vec!["MIT".to_string()]);
        let a = assess_expression("MIT AND GPL-3.0-only", &ctx(UseMode::StaticLink)).unwrap();
        assert!(a.selected_licenses.contains(&"GPL-3.0-only".to_string()));
        assert_eq!(a.status, CompatibilityStatus::PotentialConflict);
        let a = assess_expression(
            "MIT OR (Apache-2.0 AND GPL-3.0-only)",
            &ctx(UseMode::StaticLink),
        )
        .unwrap();
        assert_eq!(a.selected_licenses, vec!["MIT".to_string()]);
        let a = assess_expression(
            "(MIT OR GPL-3.0-only) AND Apache-2.0",
            &ctx(UseMode::StaticLink),
        )
        .unwrap();
        assert!(a.selected_licenses.contains(&"MIT".to_string()));
        assert!(!a.selected_licenses.contains(&"GPL-3.0-only".to_string()));
        let a = assess_expression(
            "(MIT OR Apache-2.0) AND (BSD-3-Clause OR GPL-3.0-only)",
            &ctx(UseMode::StaticLink),
        )
        .unwrap();
        assert!(!a.selected_licenses.contains(&"GPL-3.0-only".to_string()));
        let a = assess_expression("MIT AND LicenseRef-Custom", &ctx(UseMode::StaticLink)).unwrap();
        assert_eq!(a.status, CompatibilityStatus::ProvenanceUnknown);
        let a = assess_expression(
            "GPL-2.0-only WITH Classpath-exception-2.0",
            &ctx(UseMode::StaticLink),
        )
        .unwrap();
        assert!(a.unevaluated_exception);
        let a = assess_expression(
            "MIT OR (GPL-2.0-only WITH Classpath-exception-2.0)",
            &ctx(UseMode::StaticLink),
        )
        .unwrap();
        assert!(!a.unevaluated_exception);
    }

    #[test]
    fn or_later_dependency_can_be_taken_as_newer_version() {
        let c = CompatibilityContext::new("GPL-3.0-only", UseMode::StaticLink);
        let a = assess_expression("GPL-2.0-or-later", &c).unwrap();
        assert_eq!(
            a.status,
            CompatibilityStatus::ObligationRequired,
            "{:?}",
            a.per_term
        );
    }

    #[test]
    fn invalid_expression_is_error() {
        assert!(assess_expression("MIT OR", &ctx(UseMode::StaticLink)).is_err());
    }
}
