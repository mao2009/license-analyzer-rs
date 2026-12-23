use crate::context::{
    git_path_ever_existed, git_path_exists, git_prefix, git_show, AnalysisContext, AnalysisRequest,
};
use crate::package_audit::{audit_packages, PackageAuditOptions, PackageAuditReport};
use crate::scan::{scan_project, ScanOptions, ScanResult};
use license_contract::{
    compare_contracts, default_contract, load_contract, load_trusted_approvals, parse_contract,
    Contract, ContractApproval, ContractDiff, Exception, TrustedApprovalDocument,
};
use license_core::compat::{
    evaluate_expression, CompatibilityContext, CompatibilityStatus, ExpressionAssessment, UseMode,
};
use license_core::deps::{
    analyze_dependencies, DependencyOptions, DependencyPackage, DependencyReport,
};
use license_core::diagnostic::{
    AnalysisIdentity, AnalysisStatus, ApprovalBinding, Diagnostic, Disposition, Evidence,
    ExecutionFailure, Location, Report, Scope, Severity, Summary, ToolEvidence,
};
use license_core::fsutil::{walk, SafeRoot, WalkOptions};
use license_core::provenance::{
    load_ledger, validate_ledger, ProvenanceEntry, ProvenanceError, ProvenanceLedger,
};
use license_core::similarity::{
    compare_sources, IdentifierMode, SimilarityOptions, SimilarityReport,
};
use license_core::spdx_expr::{parse_lenient, ParsedExpression};
use license_core::util::{normalize_rel_path, quote_short};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

#[derive(Debug)]
pub struct AnalysisOutcome {
    pub report: Report,
    pub contract: Option<Contract>,
    pub contract_diff: Option<ContractDiff>,
    pub dependencies: Option<DependencyReport>,
    pub similarity: Option<SimilarityReport>,
    pub provenance: Option<ProvenanceLedger>,
    pub scan: Option<ScanResult>,
    pub package_audit: Option<PackageAuditReport>,
    pub compatibility: Vec<ExpressionAssessment>,
}

impl AnalysisOutcome {
    pub fn json(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string_pretty(&self.report)
    }
}

struct OutcomeBuilder {
    kind: &'static str,
    ctx: AnalysisContext,
    diagnostics: Vec<Diagnostic>,
    scan: Option<ScanResult>,
    package_audit: Option<PackageAuditReport>,
    dependencies: Option<DependencyReport>,
    provenance: Option<ProvenanceLedger>,
    similarity: Option<SimilarityReport>,
    contract_diff: Option<ContractDiff>,
    compatibility: Vec<ExpressionAssessment>,
    scope: Scope,
    input_digest: Option<String>,
    extra_tools: Vec<ToolEvidence>,
    extra_failures: Vec<ExecutionFailure>,
    trusted_approval: Option<TrustedApprovalDocument>,
    incomplete: bool,
    failed: bool,
}

impl OutcomeBuilder {
    fn new(request: AnalysisRequest, kind: &'static str) -> Self {
        let ctx = AnalysisContext::load(request);
        let diagnostics = ctx.init_diagnostics.clone();
        let incomplete = ctx.contract.is_none() && ctx.request.require_contract;
        Self {
            kind,
            ctx,
            diagnostics,
            scan: None,
            package_audit: None,
            dependencies: None,
            provenance: None,
            similarity: None,
            contract_diff: None,
            compatibility: Vec::new(),
            scope: Scope {
                root: ".".into(),
                ..Scope::default()
            },
            input_digest: None,
            extra_tools: Vec::new(),
            extra_failures: Vec::new(),
            trusted_approval: None,
            incomplete,
            failed: false,
        }
    }

    fn contract(&self) -> Option<&Contract> {
        self.ctx.contract.as_ref()
    }

    fn contract_or_default(&self) -> Contract {
        self.contract().cloned().unwrap_or_else(default_contract)
    }

    fn add(&mut self, diagnostics: impl IntoIterator<Item = Diagnostic>) {
        self.diagnostics.extend(diagnostics);
    }

    fn merge_scope(&mut self, other: &Scope) {
        let mut excluded: BTreeMap<(String, String), ()> = BTreeMap::new();
        for ex in self.scope.excluded.iter().chain(other.excluded.iter()) {
            excluded.insert((ex.pattern.clone(), ex.reason.clone()), ());
        }
        self.scope.excluded = excluded
            .into_keys()
            .map(
                |(pattern, reason)| license_core::diagnostic::ScopeExclusion {
                    pattern,
                    reason,
                    origin: "merged".into(),
                },
            )
            .collect();
        let mut included: BTreeSet<String> = self.scope.included.iter().cloned().collect();
        included.extend(other.included.iter().cloned());
        self.scope.included = included.into_iter().collect();
        self.scope.analyzed_files += other.analyzed_files;
        self.scope.analyzed_bytes += other.analyzed_bytes;
        self.scope.skipped.extend(other.skipped.iter().cloned());
        self.scope
            .skipped
            .sort_by(|a, b| (&a.path, &a.reason).cmp(&(&b.path, &b.reason)));
        self.scope.skipped.dedup();
        self.scope
            .unsupported
            .extend(other.unsupported.iter().cloned());
        self.scope.unsupported.sort_by(|a, b| a.area.cmp(&b.area));
        self.scope.unsupported.dedup_by(|a, b| a.area == b.area);
        if other.limits.max_files > 0 {
            self.scope.limits = other.limits.clone();
        }
    }

    fn apply_severity_overrides(&mut self) {
        let Some(contract) = &self.ctx.contract else {
            return;
        };
        if contract.severity.is_empty() {
            return;
        }
        for d in &mut self.diagnostics {
            if let Some(value) = contract.severity.get(&d.id) {
                d.severity = match value.as_str() {
                    "CRITICAL" => Severity::Critical,
                    "MAJOR" => Severity::Major,
                    "MEDIUM" => Severity::Medium,
                    "MINOR" => Severity::Minor,
                    _ => Severity::Info,
                };
                // Disposition is intentionally not overridden: lowering a
                // severity cannot turn a merge blocker into a pass.
            }
        }
    }

    fn finish(mut self) -> AnalysisOutcome {
        self.apply_severity_overrides();
        let mut evidence = self.ctx.evidence(self.scope.clone());
        evidence.input_digest = self.input_digest;
        evidence.tools.extend(self.extra_tools);
        evidence.execution_failures.extend(self.extra_failures);
        if let (Some(trusted), Some(diff)) = (&self.trusted_approval, &self.contract_diff) {
            // Only report the approval that actually cleared a weakening.
            if let Some(change) = diff.changes.iter().find(|c| c.approved && c.weakening) {
                if let Some(approval) = trusted
                    .approvals
                    .iter()
                    .find(|a| change.approval_id.as_deref() == Some(a.id.as_str()))
                {
                    evidence.approval = Some(ApprovalBinding {
                        repository: trusted.repository.clone(),
                        target_head: trusted.target_head.clone(),
                        contract_digest: trusted.contract_digest.clone(),
                        subject: approval.subject.clone(),
                        approver: approval.approver.clone(),
                        approver_role: approval.role.clone(),
                        conditions: approval.conditions.clone(),
                    });
                }
            }
        }
        let mut report = Report::new(self.scope, evidence, self.diagnostics);
        report.analysis = AnalysisIdentity::new(
            self.kind,
            self.ctx.git.repository.clone(),
            self.ctx.head.clone(),
            Some(git_prefix(self.ctx.root.root())),
            self.ctx.contract_digest(),
            report.evidence.input_digest.clone(),
        );
        if self.incomplete {
            report.status = AnalysisStatus::AnalysisIncomplete;
        }
        if self.failed {
            report.status = AnalysisStatus::Failed;
        }
        // Keep summary consistent with diagnostics after status handling.
        report.summary = Summary::from_diagnostics(&report.diagnostics);
        // Detail payloads are serialized separately from the report; their
        // diagnostics must carry the same stable fingerprints.
        if let Some(dependencies) = &mut self.dependencies {
            for diagnostic in &mut dependencies.diagnostics {
                diagnostic.finalize();
            }
        }
        if let Some(audit) = &mut self.package_audit {
            for diagnostic in &mut audit.diagnostics {
                diagnostic.finalize();
            }
        }
        AnalysisOutcome {
            report,
            contract: self.ctx.contract,
            contract_diff: self.contract_diff,
            dependencies: self.dependencies,
            similarity: self.similarity,
            provenance: self.provenance,
            scan: self.scan,
            package_audit: self.package_audit,
            compatibility: self.compatibility,
        }
    }
}

/// License scan only (no policy verdict).
pub fn run_scan(request: AnalysisRequest) -> AnalysisOutcome {
    let mut b = OutcomeBuilder::new(request, "scan");
    let contract = b.contract_or_default();
    let scan = scan_project(
        &b.ctx.root,
        &contract,
        &ScanOptions {
            max_file_bytes: b.ctx.request.max_file_bytes,
            header_scan_bytes: contract.analysis.header_scan_bytes,
            max_files: 200_000,
        },
    );
    b.add(scan.diagnostics.clone());
    b.merge_scope(&scan.scope);
    b.input_digest = scan.input_digest.clone();
    if scan
        .diagnostics
        .iter()
        .any(|d| d.id == "LIC001" && d.severity >= Severity::Major)
    {
        b.incomplete = true;
    }
    if scan.scope.analyzed_files == 0 {
        b.incomplete = true;
        b.add([Diagnostic::new(
            "LIC070",
            Severity::Major,
            "Nothing was analyzed",
            "The analyzed file count is zero; an empty result is not a pass.",
        )
        .disposition(Disposition::MergeBlocker)
        .rationale("A tool that analyzed nothing cannot conclude anything.")]);
    }
    b.scan = Some(scan);
    b.finish()
}

/// Dependency graph only.
pub fn run_dependencies(request: AnalysisRequest) -> AnalysisOutcome {
    let mut b = OutcomeBuilder::new(request, "dependencies");
    let report = analyze_dependencies(
        &b.ctx.root,
        &DependencyOptions {
            offline: b.ctx.request.offline,
            all_features: b.ctx.request.all_features,
            ..DependencyOptions::default()
        },
    );
    b.add(report.diagnostics.clone());
    b.extra_tools.push(ToolEvidence {
        name: "cargo metadata".into(),
        version: None,
        status: if report.is_complete() {
            "USED"
        } else {
            "FAILED"
        }
        .into(),
        detail: Some(format!(
            "{} packages, feature selection {}",
            report.counts.packages, report.feature_selection
        )),
    });
    if !report.is_complete() {
        b.incomplete = true;
    }
    b.scope.analyzed_files = report.counts.packages;
    b.scope
        .unsupported
        .push(license_core::diagnostic::UnsupportedArea {
            area: "non-Cargo ecosystems".into(),
            reason: "v0.1.0 officially analyzes Rust/Cargo dependencies only".into(),
        });
    b.dependencies = Some(report);
    b.finish()
}

fn source_paths_for_provenance(root: &SafeRoot, contract: &Contract, max: usize) -> Vec<String> {
    let excludes = contract
        .scope
        .exclude
        .iter()
        .map(|e| license_core::diagnostic::ScopeExclusion {
            pattern: e.pattern.clone(),
            reason: e.reason.clone(),
            origin: "contract".into(),
        })
        .collect();
    match walk(
        root,
        &WalkOptions {
            excludes,
            max_files: max,
            ..WalkOptions::default()
        },
    ) {
        Ok(result) => result
            .files
            .into_iter()
            .filter(|f| {
                let ext = f.relative.rsplit('.').next().unwrap_or("");
                license_core::detect::is_source_extension(ext)
            })
            .map(|f| f.relative)
            .collect(),
        Err(_) => Vec::new(),
    }
}

fn entry_matches_path(entry: &ProvenanceEntry, path: &str) -> bool {
    let pattern = normalize_rel_path(&entry.path);
    let path = normalize_rel_path(path);
    glob::Pattern::new(&pattern)
        .map(|p| p.matches(&path) || path.starts_with(&format!("{pattern}/")))
        .unwrap_or(pattern == path)
}

fn provenance_analysis(
    b: &mut OutcomeBuilder,
    ledger_path: Option<&str>,
    source_paths: Vec<String>,
) {
    let contract = b.contract_or_default();
    let rel = ledger_path
        .map(|s| s.to_string())
        .or_else(|| b.ctx.request.provenance_path.clone())
        .unwrap_or_else(|| "provenance.toml".to_string());
    let required =
        contract.coverage.require_provenance || !contract.policy.require_provenance.is_empty();
    match load_ledger(&b.ctx.root, &rel) {
        Ok(ledger) => {
            b.add(validate_ledger(&b.ctx.root, &ledger, true));
            // Origin allow-list.
            if !contract.policy.allowed_origins.is_empty() {
                for entry in &ledger.entries {
                    if let Some(origin) = &entry.origin {
                        for locator in [origin.url.as_ref(), origin.repository.as_ref()]
                            .into_iter()
                            .flatten()
                        {
                            let allowed = contract
                                .policy
                                .allowed_origins
                                .iter()
                                .any(|prefix| locator.starts_with(prefix));
                            if !allowed {
                                b.add([Diagnostic::new(
                                    "LIC040",
                                    Severity::Major,
                                    "Provenance origin is not allowed",
                                    format!(
                                        "entry {} references {locator}, which is not in policy.allowed_origins",
                                        entry.id
                                    ),
                                )
                                .at(Location::file(&entry.path))
                                .disposition(Disposition::MergeBlocker)
                                .detected(locator.clone())
                                .rationale("The contract restricts which external origins may be used.")]);
                            }
                        }
                    }
                }
            }
            // Required provenance kinds.
            for kind in &contract.policy.require_provenance {
                if !ledger
                    .entries
                    .iter()
                    .any(|e| e.kind.as_str() == kind.as_str())
                {
                    b.add([Diagnostic::new(
                        "LIC041",
                        Severity::Major,
                        "Required provenance kind is missing",
                        format!("no ledger entry of kind '{kind}'"),
                    )
                    .disposition(Disposition::MergeBlocker)
                    .detected(kind.clone())
                    .rationale("The contract requires this provenance category.")]);
                }
            }
            // File coverage.
            if required {
                let uncovered: Vec<&String> = source_paths
                    .iter()
                    .filter(|p| !ledger.entries.iter().any(|e| entry_matches_path(e, p)))
                    .collect();
                if !uncovered.is_empty() {
                    let sample = uncovered
                        .iter()
                        .take(15)
                        .map(|p| p.as_str())
                        .collect::<Vec<_>>()
                        .join(", ");
                    b.add([Diagnostic::new(
                        "LIC041",
                        Severity::Major,
                        "Source files without provenance coverage",
                        format!(
                            "{} of {} source files are not covered by the provenance ledger (e.g. {sample})",
                            uncovered.len(),
                            source_paths.len()
                        ),
                    )
                    .disposition(Disposition::MergeBlocker)
                    .detected(format!("{} uncovered files", uncovered.len()))
                    .rationale("The contract requires provenance records for analyzed source.")
                    .unverified("provenance of uncovered files")]);
                }
            }
            b.provenance = Some(ledger);
        }
        Err(err) => {
            let not_found = matches!(err, ProvenanceError::NotFound(_));
            if required || !not_found {
                b.incomplete = true;
                b.add([Diagnostic::new(
                    "LIC041",
                    Severity::Major,
                    if not_found {
                        "Provenance ledger is required but unavailable"
                    } else {
                        "Provenance ledger could not be read"
                    },
                    err.to_string(),
                )
                .disposition(Disposition::MergeBlocker)
                .detected(rel.clone())
                .rationale(
                    "A required ledger, or a present but unreadable/invalid ledger, is not an absent optional input.",
                )
                .suggestion("fix provenance.toml, or disable coverage.require_provenance with owner approval")]);
            } else {
                b.add([Diagnostic::new(
                    "LIC041",
                    Severity::Info,
                    "No provenance ledger",
                    err.to_string(),
                )
                .disposition(Disposition::Optional)
                .detected(rel.clone())
                .rationale("Provenance analysis was not requested and no ledger exists.")]);
            }
        }
    }
}

/// Provenance ledger validation and coverage.
pub fn run_provenance(request: AnalysisRequest) -> AnalysisOutcome {
    let mut b = OutcomeBuilder::new(request, "provenance");
    let contract = b.contract_or_default();
    let paths = source_paths_for_provenance(&b.ctx.root, &contract, 200_000);
    provenance_analysis(&mut b, None, paths);
    b.finish()
}

fn read_compare_tree(
    root: &Path,
    max_bytes: u64,
    max_files: usize,
    path_prefix: &str,
) -> (Vec<(String, String)>, Vec<String>, bool) {
    let mut files = Vec::new();
    let mut skipped = Vec::new();
    let mut truncated = false;
    let walker = walkdir::WalkDir::new(root)
        .follow_links(false)
        .sort_by_file_name()
        .into_iter()
        .filter_entry(|e| {
            let name = e.file_name().to_string_lossy();
            !(e.file_type().is_dir()
                && (name == ".git" || name == "target" || name == "node_modules"))
        });
    for entry in walker {
        let Ok(entry) = entry else {
            continue;
        };
        if !entry.file_type().is_file() {
            continue;
        }
        if files.len() >= max_files {
            truncated = true;
            break;
        }
        let ext = entry
            .path()
            .extension()
            .map(|e| e.to_string_lossy().to_string())
            .unwrap_or_default();
        if !license_core::detect::is_source_extension(&ext) {
            continue;
        }
        match license_core::fsutil::read_text(entry.path(), max_bytes) {
            Ok(text) if !text.binary && !text.truncated => {
                let rel = entry
                    .path()
                    .strip_prefix(root)
                    .unwrap_or(entry.path())
                    .to_string_lossy()
                    .replace('\\', "/");
                files.push((format!("{path_prefix}{rel}"), text.content));
            }
            Ok(_) => skipped.push(entry.path().display().to_string()),
            Err(err) => skipped.push(format!("{}: {err}", entry.path().display())),
        }
    }
    (files, skipped, truncated)
}

fn similarity_analysis(
    b: &mut OutcomeBuilder,
    reference_override: Option<&Path>,
    in_root_only: bool,
) {
    let contract = b.contract_or_default();
    let options = if b.ctx.request.cross_language {
        // Cross-language translation loses syntactic scaffolding, so shorter
        // token windows are required to see structural correspondence.
        SimilarityOptions {
            identifier_mode: IdentifierMode::Erase,
            kgram: 4,
            min_match_tokens: 4,
            ..SimilarityOptions::default()
        }
    } else {
        SimilarityOptions::default()
    };
    let max_bytes = b.ctx.request.max_file_bytes;
    let (sources, source_skipped, source_truncated) =
        read_compare_tree(b.ctx.root.root(), max_bytes, 2000, "");
    let mut references: Vec<(String, String)> = Vec::new();
    let mut reference_skipped = Vec::new();
    let mut reference_truncated = false;
    let mut reference_notes = Vec::new();

    if let Some(reference) = reference_override {
        let canonical = match std::fs::canonicalize(reference) {
            Ok(p) => p,
            Err(err) => {
                b.add([Diagnostic::new(
                    "LIC070",
                    Severity::Major,
                    "Reference path is not readable",
                    format!("{}: {err}", reference.display()),
                )
                .disposition(Disposition::MergeBlocker)]);
                b.incomplete = true;
                return;
            }
        };
        let inside = canonical.starts_with(b.ctx.root.root());
        if !inside && in_root_only {
            b.add([Diagnostic::new(
                "LIC070",
                Severity::Major,
                "Reference path escapes the analysis root",
                canonical.display().to_string(),
            )
            .disposition(Disposition::MergeBlocker)
            .rationale("MCP tools only accept paths inside the project root.")]);
            b.incomplete = true;
            return;
        }
        if !inside {
            reference_notes.push(format!(
                "reference tree {} is outside the analysis root (explicit CLI input)",
                canonical.display()
            ));
        }
        let (files, skipped, truncated) = read_compare_tree(&canonical, max_bytes, 2000, "@ref/");
        references.extend(files);
        reference_skipped = skipped;
        reference_truncated = truncated;
    } else {
        for rel in &contract.analysis.similarity_references {
            match b.ctx.root.resolve(rel) {
                Ok(path) => {
                    let (files, skipped, truncated) = read_compare_tree(&path, max_bytes, 2000, "");
                    references.extend(files);
                    reference_skipped.extend(skipped);
                    reference_truncated |= truncated;
                }
                Err(err) => {
                    b.add([Diagnostic::new(
                        "LIC070",
                        Severity::Major,
                        "Similarity reference is not readable",
                        format!("{rel}: {err}"),
                    )
                    .disposition(Disposition::MergeBlocker)
                    .rationale("A configured reference that cannot be read makes the comparison incomplete.")]);
                    b.incomplete = true;
                }
            }
        }
    }

    if sources.is_empty() || references.is_empty() {
        b.add([Diagnostic::new(
            "LIC070",
            Severity::Major,
            "Similarity comparison has no input",
            format!(
                "{} source files, {} reference files",
                sources.len(),
                references.len()
            ),
        )
        .disposition(Disposition::MergeBlocker)
        .rationale("An empty comparison is not evidence that no copied code exists.")]);
        b.incomplete = true;
    }

    let report = compare_sources(&sources, &references, &options);
    let threshold = contract.analysis.similarity_threshold_percent as f64 / 100.0;
    let mut findings = 0usize;
    for comparison in &report.comparisons {
        if comparison.source_tokens < 20 {
            continue;
        }
        if comparison.containment >= threshold && comparison.containment > 0.0 {
            findings += 1;
            if findings > 100 {
                continue;
            }
            let region = comparison
                .matched_regions
                .first()
                .map(|r| {
                    format!(
                        "{}:{}-{} vs {}:{}-{}",
                        comparison.source,
                        r.source_start_line,
                        r.source_end_line,
                        comparison.reference,
                        r.reference_start_line,
                        r.reference_end_line
                    )
                })
                .unwrap_or_else(|| format!("{} vs {}", comparison.source, comparison.reference));
            b.add([Diagnostic::new(
                "LIC050",
                if comparison.exact_token_match {
                    Severity::Major
                } else {
                    Severity::Medium
                },
                "Code similarity above threshold",
                format!(
                    "{} resembles {} (containment {:.2}, similarity {:.2}, literal {:.2})",
                    comparison.source,
                    comparison.reference,
                    comparison.containment,
                    comparison.similarity,
                    comparison.literal_similarity
                ),
            )
            .at(Location::region(region))
            .disposition(Disposition::FollowUp)
            .detected(format!(
                "containment={:.4} similarity={:.4} literal={:.4}",
                comparison.containment, comparison.similarity, comparison.literal_similarity
            ))
            .rationale(
                "Similarity is a triage signal. It does not prove copying and a low score does not prove independence.",
            )
            .unverified("authorship, access to the reference, and legal copying status")]);
        }
    }
    if findings > 100 {
        b.add([Diagnostic::new(
            "LIC050",
            Severity::Medium,
            "Similarity findings were capped",
            format!("{findings} matches exceeded the 100 diagnostic display cap"),
        )
        .disposition(Disposition::FollowUp)
        .rationale("The full list is in the similarity report.")]);
    }

    b.scope.analyzed_files += sources.len() + references.len();
    for path in source_skipped.iter().chain(reference_skipped.iter()) {
        b.scope.skipped.push(license_core::diagnostic::ScopeSkip {
            path: path.clone(),
            reason: "not text or too large for similarity".into(),
        });
    }
    if source_truncated || reference_truncated {
        b.incomplete = true;
        b.add([Diagnostic::new(
            "LIC070",
            Severity::Major,
            "Similarity file limit reached",
            "Only the first 2000 files per tree were compared.",
        )
        .disposition(Disposition::MergeBlocker)
        .rationale("The comparison does not cover the whole tree.")]);
    }
    b.scope
        .unsupported
        .push(license_core::diagnostic::UnsupportedArea {
            area: "semantic similarity".into(),
            reason: "token-based comparison only; no cross-language semantic engine in v0.1.0"
                .into(),
        });
    for note in reference_notes {
        b.scope
            .unsupported
            .push(license_core::diagnostic::UnsupportedArea {
                area: "reference scope".into(),
                reason: note,
            });
    }
    b.similarity = Some(report);
}

/// Similarity comparison. `in_root_only` must be true for MCP callers.
pub fn run_compare(request: AnalysisRequest, in_root_only: bool) -> AnalysisOutcome {
    let mut b = OutcomeBuilder::new(request, "compare");
    let reference = b.ctx.request.reference.clone();
    similarity_analysis(&mut b, reference.as_deref(), in_root_only);
    b.finish()
}

/// Path relative to the analysis root, with Windows verbatim prefixes and
/// separators normalized. Falls back to the normalized absolute path when the
/// manifest is outside the root (a relative glob then simply cannot match).
fn relative_to_root(root: &Path, path: &str) -> String {
    let path = std::fs::canonicalize(path).unwrap_or_else(|_| Path::new(path).to_path_buf());
    let root = std::fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    path.strip_prefix(&root)
        .unwrap_or(&path)
        .to_string_lossy()
        .replace('\\', "/")
}

fn exception_package_path_matches(
    exception: &Exception,
    package: &DependencyPackage,
    manifest_rel: &str,
) -> bool {
    if let Some(pkg) = &exception.package {
        if pkg != &package.name {
            return false;
        }
    }
    if let Some(path) = &exception.path {
        if !glob::Pattern::new(path)
            .map(|p| p.matches(manifest_rel))
            .unwrap_or(false)
        {
            return false;
        }
    }
    true
}

fn license_key(id: &str) -> String {
    let mut key = id.trim().to_ascii_uppercase();
    if let Some(stripped) = key.strip_suffix('+') {
        key = stripped.to_string();
    }
    for suffix in ["-OR-LATER", "-ONLY"] {
        if let Some(stripped) = key.strip_suffix(suffix) {
            key = stripped.to_string();
        }
    }
    key
}

fn policy_term_class(contract: &Contract, id: &str) -> (u8, &'static str) {
    let key = license_key(id);
    let contains = |list: &[String]| {
        list.iter().any(|e| {
            ParsedExpression::parse(e)
                .map(|p| p.license_ids().iter().any(|x| license_key(x) == key))
                .unwrap_or_else(|_| license_key(e) == key)
        })
    };
    if contains(&contract.policy.denied) {
        return (5, "DENIED");
    }
    if contract.policy.conditional.iter().any(|c| {
        ParsedExpression::parse(&c.license)
            .map(|p| p.license_ids().iter().any(|x| license_key(x) == key))
            .unwrap_or(false)
    }) {
        return (3, "CONDITIONAL");
    }
    if contains(&contract.policy.allowed) {
        return (1, "ALLOWED");
    }
    (4, "NOT_COVERED")
}

fn evaluate_dependency_policy(b: &mut OutcomeBuilder, deps: &DependencyReport) {
    let contract = b.contract_or_default();
    let notice_present = b.scan.as_ref().map(|s| s.notice_present).unwrap_or(false);
    let mut obligations: Vec<(String, Vec<String>)> = Vec::new();
    let mut exception_notes = 0usize;

    for package in &deps.packages {
        let Some(license) = &package.license else {
            continue;
        };
        let parsed = match parse_lenient(license) {
            Ok(p) => {
                if let Some(note) = &p.note {
                    b.add([Diagnostic::new(
                        "LIC011",
                        Severity::Info,
                        "Non-SPDX legacy dependency license",
                        format!("{} {}: {note}", package.name, package.version),
                    )
                    .at(Location::file(&package.manifest_path))
                    .disposition(Disposition::FollowUp)
                    .detected(license.clone())
                    .rationale("The legacy slash form is interpreted as OR; the original string is retained.")]);
                }
                p.expression
            }
            Err(err) => {
                b.add([Diagnostic::new(
                    "LIC011",
                    Severity::Major,
                    "Dependency license is not a valid SPDX expression",
                    format!("{} {}: {err}", package.name, package.version),
                )
                .at(Location::file(&package.manifest_path))
                .disposition(Disposition::MergeBlocker)
                .detected(license.clone())
                .rationale("The license cannot be matched against policy.")]);
                continue;
            }
        };

        let manifest_rel = relative_to_root(b.ctx.root.root(), &package.manifest_path);
        let mut exception_candidates: Vec<&Exception> = Vec::new();
        for exception in &contract.exceptions {
            if !exception_package_path_matches(exception, package, &manifest_rel) {
                continue;
            }
            if let Some(target) = &exception.target_head {
                if b.ctx.head.as_deref() != Some(target.as_str()) {
                    b.add([Diagnostic::new(
                        "LIC062",
                        Severity::Major,
                        "Exception is bound to another HEAD",
                        format!(
                            "{} {}: exception {} targets {} but HEAD is {}",
                            package.name,
                            package.version,
                            exception.id,
                            target,
                            b.ctx.head.as_deref().unwrap_or("<unknown>")
                        ),
                    )
                    .at(Location::file(&package.manifest_path))
                    .disposition(Disposition::FollowUp)
                    .detected(exception.id.clone())
                    .rationale("A stale exception must not suppress a finding.")
                    .unverified("whether the owner re-approved the exception for this HEAD")]);
                    continue;
                }
            }
            exception_candidates.push(exception);
        }

        // Dev/build-only dependencies are not assumed to be distributed.
        let only_tooling =
            !package.kinds.is_empty() && package.kinds.iter().all(|k| k == "dev" || k == "build");
        let use_mode = if only_tooling {
            UseMode::SeparateProcess
        } else {
            b.ctx.request.use_mode
        };
        let mut compat_ctx = CompatibilityContext::new(&contract.project_license, use_mode);
        compat_ctx.provides_notice = notice_present;
        compat_ctx.distributes_binary = true;
        compat_ctx.distributes_source = true;
        let assessment = evaluate_expression(&parsed, &compat_ctx, |term| {
            policy_term_class(&contract, &term.id).0
        });
        b.compatibility.push(assessment.clone());

        // An exception suppresses only the policy verdict for the terms it
        // targets. Compatibility, obligations, WITH state and LicenseRef
        // review still run below.
        let mut suppressed: BTreeSet<usize> = BTreeSet::new();
        let mut applied_exceptions: Vec<String> = Vec::new();
        for exception in &exception_candidates {
            let mut matched_term = false;
            for index in &assessment.selected_term_indices {
                let term = &parsed.terms()[*index];
                let license_ok = match &exception.license {
                    None => true,
                    Some(target) => ParsedExpression::parse(target)
                        .map(|p| {
                            p.license_ids()
                                .iter()
                                .any(|x| license_key(x) == license_key(&term.id))
                        })
                        .unwrap_or(false),
                };
                if license_ok {
                    suppressed.insert(*index);
                    matched_term = true;
                }
            }
            if matched_term {
                applied_exceptions.push(exception.id.clone());
            }
        }
        applied_exceptions.sort();
        applied_exceptions.dedup();
        if !applied_exceptions.is_empty() {
            exception_notes += 1;
            b.add([Diagnostic::new(
                "LIC034",
                Severity::Info,
                "Contract exception applied",
                format!(
                    "{} {}: exceptions [{}] suppressed the policy verdict for matching terms",
                    package.name,
                    package.version,
                    applied_exceptions.join(", ")
                ),
            )
            .at(Location::file(&package.manifest_path))
            .disposition(Disposition::Optional)
            .detected(applied_exceptions.join(", "))
            .rationale("An owner-approved exception suppresses only the matching policy finding; it does NOT make the license compatible and does not remove obligations.")
            .unverified("approval authenticity is not established by this run; whether the exception conditions still hold")]);
        }

        let mut worst = (0u8, "ALLOWED");
        let mut conditional_conditions: Vec<String> = Vec::new();
        for index in &assessment.selected_term_indices {
            let term = &parsed.terms()[*index];
            if term.is_license_ref {
                b.add([Diagnostic::new(
                    "LIC014",
                    Severity::Medium,
                    "Dependency uses a LicenseRef",
                    format!("{} {}: {}", package.name, package.version, term.display()),
                )
                .at(Location::file(&package.manifest_path))
                .disposition(Disposition::FollowUp)
                .detected(term.display())
                .unverified("the referenced license text and its obligations")
                .rationale(
                    "LicenseRef terms are not in the SPDX list and must be reviewed manually.",
                )]);
                continue;
            }
            if suppressed.contains(index) {
                continue;
            }
            let class = policy_term_class(&contract, &term.id);
            if class.0 > worst.0 {
                worst = class;
            }
            if class.1 == "CONDITIONAL" {
                conditional_conditions.extend(
                    contract
                        .policy
                        .conditional
                        .iter()
                        .filter(|c| {
                            ParsedExpression::parse(&c.license)
                                .map(|p| p.license_ids().contains(&term.id))
                                .unwrap_or(false)
                        })
                        .flat_map(|c| c.conditions.iter().cloned()),
                );
            }
        }
        conditional_conditions.sort();
        conditional_conditions.dedup();
        match worst.1 {
            "DENIED" => b.add([Diagnostic::new(
                "LIC030",
                Severity::Critical,
                "Denied license in dependency",
                format!("{} {} uses {license}", package.name, package.version),
            )
            .at(Location::file(&package.manifest_path))
            .disposition(Disposition::MergeBlocker)
            .detected(license.clone())
            .rationale("The contract explicitly denies this license.")
            .suggestion("remove the dependency, or add an owner-approved exception")]),
            "NOT_COVERED" => b.add([Diagnostic::new(
                "LIC032",
                Severity::Major,
                "Dependency license is not covered by policy",
                format!("{} {} uses {license}", package.name, package.version),
            )
            .at(Location::file(&package.manifest_path))
            .disposition(if package.direct {
                Disposition::MergeBlocker
            } else {
                Disposition::FollowUp
            })
            .detected(license.clone())
            .rationale("Fail-closed: a license that is neither allowed, denied nor conditional is not a pass.")]),
            "CONDITIONAL" => b.add([Diagnostic::new(
                "LIC031",
                Severity::Major,
                "Conditional license requires verification",
                format!(
                    "{} {} uses {license}; conditions: {}",
                    package.name,
                    package.version,
                    if conditional_conditions.is_empty() {
                        "see contract".to_string()
                    } else {
                        conditional_conditions.join("; ")
                    }
                ),
            )
            .at(Location::file(&package.manifest_path))
            .disposition(Disposition::FollowUp)
            .detected(license.clone())
            .rationale("The selected license branch is allowed only when the contract conditions are met; this run did not verify them.")
            .unverified(conditional_conditions.join("; "))]),
            _ => {}
        }

        if assessment.unevaluated_exception {
            b.add([Diagnostic::new(
                "LIC033",
                Severity::Info,
                "License exception was not analyzed",
                format!("{} {} uses {license}", package.name, package.version),
            )
            .at(Location::file(&package.manifest_path))
            .disposition(Disposition::FollowUp)
            .detected("WITH exception")
            .rationale("The selected branch contains an SPDX exception whose terms this tool does not evaluate; the result is NOT a confirmed license determination.")
            .unverified("effect of the SPDX exception")]);
        }

        let assessment_rationale: String = assessment
            .selected_term_indices
            .iter()
            .filter_map(|i| assessment.per_term.get(*i))
            .map(|t| format!("[{}] {} ({})", t.rule_id, t.rationale, t.status))
            .collect::<Vec<_>>()
            .join(" | ");
        match assessment.status {
            CompatibilityStatus::PotentialConflict => {
                let mut d = Diagnostic::new(
                    "LIC033",
                    Severity::Critical,
                    "Potential license conflict",
                    format!(
                        "{} {} ({license}) under {}",
                        package.name,
                        package.version,
                        use_mode.as_str()
                    ),
                )
                .at(Location::file(&package.manifest_path))
                .disposition(Disposition::MergeBlocker)
                .detected(assessment.status.to_string())
                .rationale(assessment_rationale.clone());
                d.conditions = assessment.conditions.clone();
                b.add([d]);
            }
            CompatibilityStatus::LegalReviewRequired => {
                let mut d = Diagnostic::new(
                    "LIC033",
                    Severity::Major,
                    "Legal review required",
                    format!("{} {} ({license})", package.name, package.version),
                )
                .at(Location::file(&package.manifest_path))
                .disposition(Disposition::FollowUp)
                .detected(assessment.status.to_string())
                .rationale(assessment_rationale.clone());
                d.conditions = assessment.conditions.clone();
                b.add([d]);
            }
            CompatibilityStatus::AnalysisIncomplete | CompatibilityStatus::Unsupported => {
                b.incomplete = true;
                b.add([Diagnostic::new(
                    "LIC033",
                    Severity::Major,
                    "Compatibility assessment is incomplete",
                    format!("{} {} ({license})", package.name, package.version),
                )
                .at(Location::file(&package.manifest_path))
                .disposition(Disposition::MergeBlocker)
                .detected(assessment.status.to_string())
                .rationale(assessment_rationale)]);
            }
            CompatibilityStatus::ProvenanceUnknown => {
                let mut d = Diagnostic::new(
                    "LIC033",
                    Severity::Major,
                    "License compatibility is unknown",
                    format!("{} {} ({license})", package.name, package.version),
                )
                .at(Location::file(&package.manifest_path))
                .disposition(Disposition::FollowUp)
                .detected(assessment.status.to_string())
                .rationale(assessment_rationale);
                d.conditions = assessment.conditions.clone();
                d.unverified = vec![
                    "the license is not in the compatibility matrix; it was not assumed compatible"
                        .into(),
                ];
                b.add([d]);
            }
            CompatibilityStatus::ConditionallyCompatible => {
                let mut d = Diagnostic::new(
                    "LIC031",
                    Severity::Medium,
                    "License compatibility is conditional",
                    format!("{} {} ({license})", package.name, package.version),
                )
                .at(Location::file(&package.manifest_path))
                .disposition(Disposition::FollowUp)
                .detected(assessment.status.to_string())
                .rationale(assessment_rationale);
                d.conditions = assessment.conditions.clone();
                b.add([d]);
            }
            _ => {}
        }

        let assessment_obligations: Vec<String> = assessment
            .obligations
            .iter()
            .map(|o| o.id.clone())
            .collect();
        if !assessment_obligations.is_empty() {
            obligations.push((
                format!("{}@{}", package.name, package.version),
                assessment_obligations,
            ));
        }
    }

    if !obligations.is_empty() {
        let mut by_obligation: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for (package, ids) in &obligations {
            for id in ids {
                by_obligation
                    .entry(id.clone())
                    .or_default()
                    .push(package.clone());
            }
        }
        let mut evidence = Vec::new();
        for (id, packages) in by_obligation.iter().take(12) {
            evidence.push(format!(
                "{id}: {} packages (e.g. {})",
                packages.len(),
                packages
                    .iter()
                    .take(3)
                    .cloned()
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
        b.add([Diagnostic::new(
            "LIC031",
            Severity::Medium,
            "Distribution obligations collected",
            format!(
                "{} dependency packages carry at least one recorded obligation",
                obligations.len()
            ),
        )
        .disposition(Disposition::FollowUp)
        .detected(format!("{} obligation groups", by_obligation.len()))
        .rationale("These are technical obligations implied by license families; satisfying them is not verified by this tool.")
        .evidence(evidence.join("; "))]);
    }
    if exception_notes > 0 {
        b.add([Diagnostic::new(
            "LIC034",
            Severity::Info,
            "Exceptions were applied",
            format!("{exception_notes} packages were covered by contract exceptions"),
        )
        .disposition(Disposition::Optional)
        .rationale("Exceptions require owner approval and periodic re-review.")]);
    }
}

fn contract_change_analysis(b: &mut OutcomeBuilder) {
    let Some(base_ref) = b.ctx.request.base_ref.clone() else {
        return;
    };
    let Some(candidate) = b.ctx.contract.clone() else {
        return;
    };
    let contract_path = b.ctx.request.contract_path.clone();
    // contract_path is relative to the analysis root; git resolves it against
    // the worktree root.
    let prefix = git_prefix(b.ctx.root.root());
    let base_contract_path = format!("{prefix}{contract_path}");

    let base_has_contract = match git_path_exists(b.ctx.root.root(), &base_ref, &base_contract_path)
    {
        Ok(value) => value,
        Err(err) => {
            b.incomplete = true;
            b.add([Diagnostic::new(
                "LIC060",
                Severity::Critical,
                "Trusted base could not be inspected",
                format!("{base_ref}:{base_contract_path}: {err}"),
            )
            .disposition(Disposition::MergeBlocker)
            .rationale("An unreadable base cannot be treated as an initial contract.")]);
            return;
        }
    };

    if !base_has_contract {
        match git_path_ever_existed(b.ctx.root.root(), &base_ref, &base_contract_path) {
            Ok(true) => {
                b.incomplete = true;
                b.add([Diagnostic::new(
                    "LIC060",
                    Severity::Critical,
                    "Base contract was deleted",
                    format!("{base_ref}:{base_contract_path} existed in history but is absent at the base"),
                )
                .disposition(Disposition::MergeBlocker)
                .rationale("Deletion of the contract is not a bootstrap and must not skip verification.")]);
                return;
            }
            Err(err) => {
                b.incomplete = true;
                b.add([Diagnostic::new(
                    "LIC060",
                    Severity::Critical,
                    "Base contract history could not be inspected",
                    err,
                )
                .disposition(Disposition::MergeBlocker)]);
                return;
            }
            Ok(false) => {}
        }

        let approved = b.ctx.request.bootstrap_approved_head.as_deref();
        let head = b.ctx.head.as_deref();
        let approved_valid = approved
            .map(|a| {
                license_core::util::validate_full_head_sha(a).is_ok()
                    && head.map(|h| a.eq_ignore_ascii_case(h)).unwrap_or(false)
            })
            .unwrap_or(false);
        if approved_valid {
            b.add([Diagnostic::new(
                "LIC064",
                Severity::Info,
                "Initial contract bootstrap approved",
                format!(
                    "Owner-approved bootstrap for HEAD {} (base has no contract)",
                    head.unwrap_or("<unknown>")
                ),
            )
            .disposition(Disposition::Optional)
            .detected(approved.unwrap_or("").to_string())
            .rationale(
                "This is the single owner-approved bootstrap. It is not a trusted-base verification.",
            )]);
        } else {
            b.incomplete = true;
            b.add([Diagnostic::new(
                "LIC060",
                Severity::Critical,
                "No trusted base contract and no valid bootstrap approval",
                format!(
                    "base has no contract; approved HEAD = {:?}; candidate HEAD = {:?}",
                    approved, head
                ),
            )
            .disposition(Disposition::MergeBlocker)
            .rationale(
                "The first contract requires an owner approval bound to the full candidate HEAD. \
                 Short SHAs, wildcards, booleans and approvals for another HEAD are rejected.",
            )
            .suggestion("set LICENSE_ANALYZER_BOOTSTRAP_APPROVED_HEAD to the full HEAD SHA after owner review")]);
        }
        return;
    }

    // The base has a contract: bootstrap is never allowed.
    if let Some(approved) = &b.ctx.request.bootstrap_approved_head {
        b.incomplete = true;
        b.add([Diagnostic::new(
            "LIC060",
            Severity::Critical,
            "Bootstrap approval is not valid here",
            format!(
                "base {base_ref} already has {base_contract_path}; bootstrap approval {approved} was ignored"
            ),
        )
        .disposition(Disposition::MergeBlocker)
        .rationale("Bootstrap approval is only valid when the base has no contract.")]);
        return;
    }

    match git_show(b.ctx.root.root(), &base_ref, &base_contract_path) {
        Ok(text) => match parse_contract(&text) {
            Ok(base) => {
                let trusted = match &b.ctx.request.approval_evidence {
                    Some(path) => match load_trusted_approvals(path, b.ctx.root.root()) {
                        Ok(doc) => {
                            b.trusted_approval = Some(doc.clone());
                            Some(doc)
                        }
                        Err(err) => {
                            b.incomplete = true;
                            b.add([Diagnostic::new(
                                "LIC062",
                                Severity::Major,
                                "Trusted approval evidence is unusable",
                                err.to_string(),
                            )
                            .disposition(Disposition::MergeBlocker)
                            .detected(path.display().to_string())
                            .rationale(
                                "Candidate-declared approvals are not trusted. Without external \
                                 evidence, contract weakenings stay blocked.",
                            )]);
                            None
                        }
                    },
                    None => None,
                };
                let diff = compare_contracts(
                    &base,
                    &candidate,
                    b.ctx.head.as_deref(),
                    b.ctx.git.repository.as_deref(),
                    trusted.as_ref(),
                );
                b.add(diff.to_diagnostics());
                if diff.merge_blockers > 0 {
                    b.incomplete = true;
                }
                b.contract_diff = Some(diff);
            }
            Err(err) => {
                b.incomplete = true;
                b.add([Diagnostic::new(
                    "LIC060",
                    Severity::Critical,
                    "Trusted base contract is invalid",
                    format!("{base_ref}:{contract_path}: {err}"),
                )
                .disposition(Disposition::MergeBlocker)
                .rationale("A valid trusted base is required to judge whether the candidate weakened the contract.")]);
            }
        },
        Err(err) => {
            b.incomplete = true;
            b.add([Diagnostic::new(
                "LIC060",
                Severity::Critical,
                "Trusted base contract could not be read",
                format!("{base_ref}:{base_contract_path}: {err}"),
            )
            .disposition(Disposition::MergeBlocker)
            .rationale(
                "The base contract exists but could not be read; this is not a bootstrap.",
            )]);
        }
    }
}

fn file_exception_check(
    contract: &Contract,
    path: &str,
    license_id: &str,
    head: Option<&str>,
) -> (Option<String>, Option<String>) {
    for exception in &contract.exceptions {
        // Package-scoped exceptions do not suppress file-level findings.
        if exception.package.is_some() {
            continue;
        }
        let path_ok = exception
            .path
            .as_ref()
            .map(|p| {
                glob::Pattern::new(p)
                    .map(|g| g.matches(path))
                    .unwrap_or(false)
            })
            .unwrap_or(false);
        if !path_ok {
            continue;
        }
        let license_ok = exception
            .license
            .as_ref()
            .map(|l| {
                ParsedExpression::parse(l)
                    .map(|p| {
                        p.license_ids()
                            .iter()
                            .any(|x| license_key(x) == license_key(license_id))
                    })
                    .unwrap_or(false)
            })
            .unwrap_or(true);
        if !license_ok {
            continue;
        }
        if let Some(target) = &exception.target_head {
            if head != Some(target.as_str()) {
                return (None, Some(exception.id.clone()));
            }
        }
        return (Some(exception.id.clone()), None);
    }
    (None, None)
}

fn evaluate_file_policy(b: &mut OutcomeBuilder, scan: &ScanResult, contract: &Contract) {
    let mut seen: BTreeSet<(String, String)> = BTreeSet::new();
    let mut evaluate = |b: &mut OutcomeBuilder,
                        path: &str,
                        line: Option<u32>,
                        license_id: &str,
                        source: &str| {
        if !seen.insert((path.to_string(), license_id.to_string())) {
            return;
        }
        let (applied, stale) =
            file_exception_check(contract, path, license_id, b.ctx.head.as_deref());
        if let Some(exception) = stale {
            b.add([Diagnostic::new(
                "LIC062",
                Severity::Major,
                "File exception is bound to another HEAD",
                format!("{path}: exception {exception} does not match the current HEAD"),
            )
            .at(Location::file(path))
            .disposition(Disposition::FollowUp)
            .detected(exception)
            .rationale("A stale exception must not suppress a finding.")]);
        }
        if let Some(exception) = applied {
            let location = match line {
                Some(line) => Location::at(path, line),
                None => Location::file(path),
            };
            b.add([Diagnostic::new(
                "LIC034",
                Severity::Info,
                "Contract exception applied to a file",
                format!("{path}: {license_id} is covered by exception {exception}"),
            )
            .at(location)
            .disposition(Disposition::Optional)
            .detected(exception)
            .rationale("The exception suppresses only the matching policy verdict; obligations and compatibility still apply.")
            .unverified("approval authenticity is not established by this run")]);
            return;
        }
        let (rank, class) = policy_term_class(contract, license_id);
        let location = match line {
            Some(line) => Location::at(path, line),
            None => Location::file(path),
        };
        match class {
            "DENIED" => b.add([Diagnostic::new(
                "LIC030",
                Severity::Critical,
                "Denied license in file",
                format!("{path}: {license_id} ({source})"),
            )
            .at(location)
            .disposition(Disposition::MergeBlocker)
            .detected(license_id.to_string())
            .rationale("The contract explicitly denies this license, and this file carries it.")]),
            "NOT_COVERED" => b.add([Diagnostic::new(
                "LIC032",
                Severity::Major,
                "File license is not covered by policy",
                format!("{path}: {license_id} ({source})"),
            )
            .at(location)
            .disposition(Disposition::MergeBlocker)
            .detected(license_id.to_string())
            .rationale("Fail-closed: a file license that is neither allowed, denied nor conditional is not a pass.")]),
            "CONDITIONAL" => {
                let conditions: Vec<String> = contract
                    .policy
                    .conditional
                    .iter()
                    .filter(|c| {
                        ParsedExpression::parse(&c.license)
                            .map(|p| p.license_ids().iter().any(|x| license_key(x) == license_key(license_id)))
                            .unwrap_or(false)
                    })
                    .flat_map(|c| c.conditions.iter().cloned())
                    .collect();
                b.add([Diagnostic::new(
                    "LIC031",
                    Severity::Major,
                    "Conditional license in file requires verification",
                    format!(
                        "{path}: {license_id}; conditions: {}",
                        if conditions.is_empty() {
                            "see contract".to_string()
                        } else {
                            conditions.join("; ")
                        }
                    ),
                )
                .at(location)
                .disposition(Disposition::FollowUp)
                .detected(license_id.to_string())
                .rationale("The contract allows this license only under conditions that this run did not verify.")
                .unverified(conditions.join("; "))]);
            }
            _ => {
                let _ = rank;
            }
        }
    };

    for file in &scan.license_files {
        for m in file
            .detected
            .iter()
            .filter(|m| m.confidence != license_core::detect::Confidence::Low)
        {
            evaluate(b, &file.path, None, &m.id, "license text");
        }
    }
    for file in &scan.license_files {
        for expression in &file.header_expressions {
            match ParsedExpression::parse(expression) {
                Ok(expr) => {
                    for term in expr.terms() {
                        if term.is_license_ref {
                            b.add([Diagnostic::new(
                                "LIC014",
                                Severity::Medium,
                                "License file header uses a LicenseRef",
                                format!("{}: {}", file.path, term.display()),
                            )
                            .at(Location::file(&file.path))
                            .disposition(Disposition::FollowUp)
                            .unverified("the referenced license text")]);
                            continue;
                        }
                        evaluate(b, &file.path, None, &term.id, "license file header");
                    }
                    if expr.has_with() {
                        b.add([Diagnostic::new(
                            "LIC033",
                            Severity::Info,
                            "License file header has an unevaluated exception",
                            format!("{}: {expression}", file.path),
                        )
                        .at(Location::file(&file.path))
                        .disposition(Disposition::FollowUp)
                        .rationale("The SPDX exception text was not evaluated.")
                        .unverified("effect of the SPDX exception")]);
                    }
                }
                Err(err) => b.add([Diagnostic::new(
                    "LIC011",
                    Severity::Major,
                    "Invalid SPDX header in license file",
                    format!("{}: {err}", file.path),
                )
                .at(Location::file(&file.path))
                .disposition(Disposition::MergeBlocker)]),
            }
        }
    }
    for header in &scan.source_headers {
        match ParsedExpression::parse(&header.expression) {
            Ok(expr) => {
                for term in expr.terms() {
                    if term.is_license_ref {
                        b.add([Diagnostic::new(
                            "LIC014",
                            Severity::Medium,
                            "Source header uses a LicenseRef",
                            format!("{}:{}: {}", header.path, header.line, term.display()),
                        )
                        .at(Location::at(&header.path, header.line))
                        .disposition(Disposition::FollowUp)
                        .unverified("the referenced license text")]);
                        continue;
                    }
                    evaluate(b, &header.path, Some(header.line), &term.id, "SPDX header");
                }
                if expr.has_with() {
                    b.add([Diagnostic::new(
                        "LIC033",
                        Severity::Info,
                        "Source header has an unevaluated exception",
                        format!("{}:{}: {}", header.path, header.line, header.expression),
                    )
                    .at(Location::at(&header.path, header.line))
                    .disposition(Disposition::FollowUp)
                    .rationale("The SPDX exception text was not evaluated.")
                    .unverified("effect of the SPDX exception")]);
                }
            }
            Err(err) => b.add([Diagnostic::new(
                "LIC011",
                Severity::Major,
                "Invalid SPDX header",
                format!("{}:{}: {err}", header.path, header.line),
            )
            .at(Location::at(&header.path, header.line))
            .disposition(Disposition::MergeBlocker)]),
        }
    }
}

fn coverage_checks(b: &mut OutcomeBuilder) {
    let contract = b.contract_or_default();
    let analyzed = b.scope.analyzed_files;
    if analyzed == 0 {
        b.incomplete = true;
        b.add([Diagnostic::new(
            "LIC070",
            Severity::Critical,
            "Nothing was analyzed",
            "The analyzed file count is zero; an empty result is not a pass.",
        )
        .disposition(Disposition::MergeBlocker)
        .rationale("A tool that analyzed nothing cannot conclude anything.")]);
    } else if analyzed < contract.coverage.min_files {
        b.incomplete = true;
        b.add([Diagnostic::new(
            "LIC070",
            Severity::Major,
            "Coverage below the contract minimum",
            format!(
                "{analyzed} files analyzed, contract requires {}",
                contract.coverage.min_files
            ),
        )
        .disposition(Disposition::MergeBlocker)
        .rationale("The contract sets a minimum analyzed scope.")]);
    }
    if contract.coverage.require_dependency_analysis && b.dependencies.is_none() {
        b.incomplete = true;
        b.add([Diagnostic::new(
            "LIC070",
            Severity::Major,
            "Dependency analysis is required but was not run",
            "coverage.require_dependency_analysis = true",
        )
        .disposition(Disposition::MergeBlocker)]);
    }
    if contract.coverage.require_provenance && b.provenance.is_none() {
        b.add([Diagnostic::new(
            "LIC041",
            Severity::Major,
            "Provenance coverage is required but no ledger was loaded",
            "coverage.require_provenance = true",
        )
        .disposition(Disposition::MergeBlocker)]);
    }
    if contract.coverage.require_similarity && b.similarity.is_none() {
        b.incomplete = true;
        b.add([Diagnostic::new(
            "LIC070",
            Severity::Major,
            "Similarity analysis is required but was not run",
            "coverage.require_similarity = true",
        )
        .disposition(Disposition::MergeBlocker)]);
    }
    let unknown = b
        .scan
        .as_ref()
        .map(|s| s.unknown_license_files.len())
        .unwrap_or(0);
    if unknown > contract.coverage.max_unknown_license_files {
        b.add([Diagnostic::new(
            "LIC070",
            Severity::Major,
            "Too many unknown license files",
            format!(
                "{unknown} unknown license files exceed the contract budget of {}",
                contract.coverage.max_unknown_license_files
            ),
        )
        .disposition(Disposition::MergeBlocker)
        .rationale("Unknown licenses cannot be assumed acceptable.")]);
    }
}

/// Full check: license scan, dependencies, policy, provenance, optional
/// similarity and contract change detection.
pub fn run_check(request: AnalysisRequest) -> AnalysisOutcome {
    let mut b = OutcomeBuilder::new(request, "check");
    if b.ctx.contract.is_none() {
        return b.finish();
    }
    let contract = b.ctx.contract.clone().expect("checked above");

    let scan = scan_project(
        &b.ctx.root,
        &contract,
        &ScanOptions {
            max_file_bytes: b.ctx.request.max_file_bytes,
            header_scan_bytes: contract.analysis.header_scan_bytes,
            max_files: 200_000,
        },
    );
    b.add(scan.diagnostics.clone());
    b.merge_scope(&scan.scope);
    b.input_digest = scan.input_digest.clone();
    if scan
        .diagnostics
        .iter()
        .any(|d| d.id == "LIC001" && d.severity >= Severity::Major)
    {
        b.incomplete = true;
    }

    if contract.analysis.dependencies {
        let deps = analyze_dependencies(
            &b.ctx.root,
            &DependencyOptions {
                offline: b.ctx.request.offline,
                all_features: b.ctx.request.all_features,
                ..DependencyOptions::default()
            },
        );
        b.add(deps.diagnostics.clone());
        b.extra_tools.push(ToolEvidence {
            name: "cargo metadata".into(),
            version: None,
            status: if deps.is_complete() { "USED" } else { "FAILED" }.into(),
            detail: Some(format!(
                "{} packages, feature selection {}",
                deps.counts.packages, deps.feature_selection
            )),
        });
        if !deps.is_complete() {
            b.incomplete = true;
        }
        evaluate_dependency_policy(&mut b, &deps);
        b.dependencies = Some(deps);
    }

    evaluate_file_policy(&mut b, &scan, &contract);
    let source_paths = scan.source_paths.clone();
    b.scan = Some(scan);
    provenance_analysis(&mut b, None, source_paths);

    let want_similarity = b
        .ctx
        .request
        .similarity
        .unwrap_or(contract.analysis.similarity);
    if want_similarity {
        similarity_analysis(&mut b, None, true);
    }

    contract_change_analysis(&mut b);
    coverage_checks(&mut b);
    b.finish()
}

/// Distribution audit: package file lists, license/NOTICE inclusion, publish
/// order and internal dependency versions.
pub fn run_package_audit(request: AnalysisRequest) -> AnalysisOutcome {
    let mut b = OutcomeBuilder::new(request, "package-audit");
    if b.ctx.contract.is_none() {
        return b.finish();
    }
    let contract = b.ctx.contract.clone().expect("checked above");
    let report = audit_packages(
        &b.ctx.root,
        &contract,
        &PackageAuditOptions {
            offline: b.ctx.request.offline,
            allow_dirty: true,
        },
    );
    b.add(report.diagnostics.clone());
    if report.status != "READY_FOR_REVIEW" {
        b.incomplete = true;
    }
    b.package_audit = Some(report);
    b.finish()
}

/// Validate the contract only. A valid contract yields no findings.
pub fn run_validate_contract(request: AnalysisRequest) -> AnalysisOutcome {
    let b = OutcomeBuilder::new(request, "validate-contract");
    b.finish()
}

/// Compare a trusted base contract against the candidate contract.
pub fn run_contract_change(request: AnalysisRequest) -> AnalysisOutcome {
    let mut b = OutcomeBuilder::new(request, "contract-change");
    if b.ctx.contract.is_none() {
        return b.finish();
    }
    if b.ctx.request.base_ref.is_none() {
        b.incomplete = true;
        b.add([Diagnostic::new(
            "LIC060",
            Severity::Critical,
            "No trusted base was supplied",
            "check-contract-change requires --base; without it no contract comparison is possible.",
        )
        .disposition(Disposition::MergeBlocker)
        .rationale("A command whose purpose is comparison must not report a clean result when it compared nothing.")]);
        return b.finish();
    }
    contract_change_analysis(&mut b);
    b.finish()
}

/// Convenience for MCP: load and validate a contract file inside the root.
pub fn validate_contract_at(root: &SafeRoot, rel: &str) -> Result<Contract, String> {
    load_contract(root, rel).map_err(|e| e.to_string())
}

/// Approval helper used by reports: describe the binding of an approval.
pub fn describe_approval(approval: &ContractApproval) -> String {
    format!(
        "{} approved {} for {} at {} ({})",
        approval.approver, approval.subject, approval.repository, approval.target_head, approval.id
    )
}

/// The fixed diagnostic catalog. Used by `explain`.
#[derive(Debug, Clone, Serialize)]
pub struct DiagnosticDoc {
    pub id: &'static str,
    pub title: &'static str,
    pub meaning: &'static str,
}

pub const DIAGNOSTIC_CATALOG: &[DiagnosticDoc] = &[
    DiagnosticDoc { id: "LIC000", title: "Internal/root error", meaning: "The analysis root or tool state is unusable." },
    DiagnosticDoc { id: "LIC001", title: "Input could not be read", meaning: "A file or tree was unreadable, invalid UTF-8, or over a limit. The affected scope is incomplete." },
    DiagnosticDoc { id: "LIC010", title: "Unknown or empty license text", meaning: "A license carrier did not match a known SPDX signature or was empty. It is not assumed permissive." },
    DiagnosticDoc { id: "LIC011", title: "Invalid SPDX or manifest", meaning: "A declared license expression or Cargo manifest could not be parsed." },
    DiagnosticDoc { id: "LIC012", title: "Declaration/text mismatch", meaning: "A declared license contradicts the detected license text." },
    DiagnosticDoc { id: "LIC013", title: "Custom or modified terms", meaning: "A heuristic found wording outside a standard license, or a modified standard text. Legal meaning is unverified." },
    DiagnosticDoc { id: "LIC014", title: "LicenseRef", meaning: "A non-SPDX-list license reference must carry its own text and be reviewed." },
    DiagnosticDoc { id: "LIC015", title: "Required NOTICE missing", meaning: "The contract requires a NOTICE file but none exists." },
    DiagnosticDoc { id: "LIC016", title: "Header coverage information", meaning: "Some source files have no SPDX header. This is informational." },
    DiagnosticDoc { id: "LIC020", title: "Dependency resolution failed", meaning: "cargo metadata failed; the dependency graph is unknown, not empty." },
    DiagnosticDoc { id: "LIC021", title: "Lockfile problem", meaning: "Cargo.lock is missing, empty, invalid or inconsistent." },
    DiagnosticDoc { id: "LIC022", title: "Package missing from lockfile", meaning: "The resolve graph and Cargo.lock disagree." },
    DiagnosticDoc { id: "LIC023", title: "Duplicate crate names", meaning: "Multiple versions of one crate are resolved; identity must include the version." },
    DiagnosticDoc { id: "LIC024", title: "Dependency license unknown", meaning: "A package declares neither license nor license-file." },
    DiagnosticDoc { id: "LIC030", title: "Denied license", meaning: "A dependency or file uses a license the contract denies." },
    DiagnosticDoc { id: "LIC031", title: "Conditional license / obligations", meaning: "A license is allowed only under conditions that were not verified, or technical obligations were collected." },
    DiagnosticDoc { id: "LIC032", title: "License not covered by policy", meaning: "Fail-closed: no allow/deny/conditional rule matched." },
    DiagnosticDoc { id: "LIC033", title: "Compatibility conflict or legal review", meaning: "The technical compatibility matrix found a potential conflict or requires legal review." },
    DiagnosticDoc { id: "LIC034", title: "Exception applied", meaning: "An owner-approved exception suppressed a policy finding. It does not make the license compatible." },
    DiagnosticDoc { id: "LIC040", title: "Provenance entry invalid", meaning: "A provenance entry is malformed, untraceable, duplicated or references a missing path." },
    DiagnosticDoc { id: "LIC041", title: "Provenance unverified or incomplete", meaning: "A provenance claim lacks evidence, approval, a required kind, or file coverage." },
    DiagnosticDoc { id: "LIC050", title: "Code similarity", meaning: "Token-based similarity exceeded the threshold. It is a triage signal, not proof of copying." },
    DiagnosticDoc { id: "LIC060", title: "Contract missing or invalid", meaning: "The contract could not be loaded, parsed or validated, or the trusted base is unavailable." },
    DiagnosticDoc { id: "LIC061", title: "Contract weakening", meaning: "The candidate contract weakened the trusted base and has no valid owner approval." },
    DiagnosticDoc { id: "LIC062", title: "Approval problem", meaning: "An approval is missing, incomplete, automated, or bound to another HEAD/digest." },
    DiagnosticDoc { id: "LIC063", title: "Stale evidence", meaning: "Evidence was produced for another HEAD or an earlier tool/contract version." },
    DiagnosticDoc { id: "LIC064", title: "Contract change information", meaning: "A non-blocking contract change was recorded." },
    DiagnosticDoc { id: "LIC070", title: "Scope or coverage problem", meaning: "The analyzed scope is empty, too small, excluded, or a required analysis did not run." },
    DiagnosticDoc { id: "LIC080", title: "Distribution package problem", meaning: "A license or NOTICE file is missing from the distribution, a shipped file is excluded from analysis, or an internal dependency cannot be published." },
    DiagnosticDoc { id: "LIC081", title: "Binary asset", meaning: "A binary/generated asset needs provenance and license review." },
];

/// Explain a diagnostic id.
pub fn explain(id: &str) -> Option<DiagnosticDoc> {
    DIAGNOSTIC_CATALOG
        .iter()
        .find(|d| d.id.eq_ignore_ascii_case(id))
        .cloned()
}

/// Build the evidence block for a report from existing pieces (used by MCP).
pub fn evidence_for(
    head: Option<String>,
    contract_digest: Option<String>,
    input_digest: Option<String>,
) -> Evidence {
    Evidence {
        head_sha: head,
        contract_digest,
        input_digest,
        ..Evidence::default()
    }
}

/// Quote helper re-exported for CLI human output.
pub fn short(s: &str) -> String {
    quote_short(s, 120)
}
