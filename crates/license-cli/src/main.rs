use clap::{Parser, Subcommand, ValueEnum};
use license_analyzer::{
    explain, init_project, run_check, run_compare, run_contract_change, run_dependencies,
    run_package_audit, run_provenance, run_scan, run_validate_contract, AnalysisOutcome,
    AnalysisRequest,
};
use license_core::compat::UseMode;
use license_core::diagnostic::{Diagnostic, Report, Severity};
use serde::Serialize;
use std::path::PathBuf;

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum OutputFormat {
    Human,
    Json,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum UseModeArg {
    StaticLink,
    DynamicLink,
    SeparateProcess,
    SourceReuse,
    BinaryDistribution,
    SourceDistribution,
}

impl From<UseModeArg> for UseMode {
    fn from(value: UseModeArg) -> Self {
        match value {
            UseModeArg::StaticLink => UseMode::StaticLink,
            UseModeArg::DynamicLink => UseMode::DynamicLink,
            UseModeArg::SeparateProcess => UseMode::SeparateProcess,
            UseModeArg::SourceReuse => UseMode::SourceReuse,
            UseModeArg::BinaryDistribution => UseMode::BinaryDistribution,
            UseModeArg::SourceDistribution => UseMode::SourceDistribution,
        }
    }
}

#[derive(Debug, Parser)]
#[command(
    name = "license-analyzer",
    version,
    long_version = license_core::diagnostic::build_stamp().leak() as &'static str,
    about = "Deterministic license, dependency, provenance and contract analysis for Rust projects",
    long_about = "license-analyzer is a static, deterministic analysis tool. It reports technical \
                  license evidence and never replaces legal advice. An empty or incomplete analysis \
                  is never reported as a pass."
)]
struct Cli {
    /// Project root to analyze.
    #[arg(long, global = true, default_value = ".")]
    path: PathBuf,
    /// Contract path, relative to the project root.
    #[arg(long, global = true, default_value = "license.contract.toml")]
    contract: String,
    /// Provenance ledger path, relative to the project root.
    #[arg(long, global = true)]
    provenance: Option<String>,
    /// Trusted base git ref for contract change detection.
    #[arg(long, global = true)]
    base: Option<String>,
    /// Candidate HEAD used for approval binding (defaults to git HEAD).
    #[arg(long, global = true)]
    head: Option<String>,
    /// Trusted approval evidence JSON, supplied from outside the candidate worktree.
    #[arg(long, global = true)]
    approval_evidence: Option<PathBuf>,
    /// Allow network access for cargo metadata (offline by default).
    #[arg(long, global = true)]
    allow_network: bool,
    /// Resolve all Cargo features.
    #[arg(long, global = true)]
    all_features: bool,
    /// Treat incomplete analysis as an error (exit code 2).
    #[arg(long, global = true)]
    strict: bool,
    /// Full HEAD SHA approved by the owner for the one-time bootstrap.
    #[arg(long, global = true)]
    bootstrap_approved_head: Option<String>,
    /// Output format.
    #[arg(long, global = true, value_enum, default_value_t = OutputFormat::Human)]
    format: OutputFormat,
    /// Assumed dependency use mode for compatibility assessment.
    #[arg(long, global = true, value_enum, default_value_t = UseModeArg::StaticLink)]
    use_mode: UseModeArg,
    /// Maximum size of a file analyzed as text.
    #[arg(long, global = true, default_value_t = 8 * 1024 * 1024)]
    max_file_bytes: u64,
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Create a minimal contract and provenance ledger.
    Init {
        /// Overwrite existing files.
        #[arg(long)]
        force: bool,
    },
    /// Detect license files, declarations and SPDX headers.
    Scan,
    /// Full policy check (scan, dependencies, provenance, optional similarity).
    Check,
    /// Explain a stable diagnostic id.
    Explain { id: String },
    /// Analyze the Cargo dependency graph.
    Dependencies,
    /// Validate the provenance ledger and its coverage.
    Provenance,
    /// Compare source files against a reference tree.
    Compare {
        /// Reference directory or file (CLI may point outside the project).
        #[arg(long)]
        reference: Option<PathBuf>,
        /// Erase identifiers for cross-language comparison.
        #[arg(long)]
        cross_language: bool,
    },
    /// Validate the contract only.
    ValidateContract,
    /// Compare a trusted base contract against the candidate contract.
    CheckContractChange,
    /// Full analysis report.
    Report,
    /// Audit distribution file lists and publish preparation.
    PackageAudit,
    /// Run the read-only MCP server over stdio.
    Mcp,
}

#[derive(Serialize)]
struct Envelope<'a> {
    #[serde(flatten)]
    report: &'a Report,
    #[serde(skip_serializing_if = "Option::is_none")]
    details: Option<serde_json::Value>,
}

fn request_from(cli: &Cli, require_contract: bool) -> AnalysisRequest {
    AnalysisRequest {
        root: cli.path.clone(),
        contract_path: cli.contract.clone(),
        provenance_path: cli.provenance.clone(),
        base_ref: cli.base.clone(),
        head: cli.head.clone(),
        offline: !cli.allow_network,
        all_features: cli.all_features,
        strict: cli.strict,
        similarity: None,
        reference: None,
        use_mode: cli.use_mode.into(),
        max_file_bytes: cli.max_file_bytes,
        require_contract,
        bootstrap_approved_head: cli.bootstrap_approved_head.clone(),
        cross_language: false,
        approval_evidence: cli.approval_evidence.clone(),
    }
}

fn details_for(outcome: &AnalysisOutcome, command: &Command) -> Option<serde_json::Value> {
    match command {
        Command::Dependencies => outcome
            .dependencies
            .as_ref()
            .and_then(|d| serde_json::to_value(d).ok()),
        Command::Compare { .. } => outcome
            .similarity
            .as_ref()
            .and_then(|s| serde_json::to_value(s).ok()),
        Command::Provenance => outcome
            .provenance
            .as_ref()
            .and_then(|p| serde_json::to_value(p).ok()),
        Command::PackageAudit => outcome
            .package_audit
            .as_ref()
            .and_then(|p| serde_json::to_value(p).ok()),
        Command::Check | Command::Report => {
            let mut map = serde_json::Map::new();
            if let Some(diff) = &outcome.contract_diff {
                if let Ok(v) = serde_json::to_value(diff) {
                    map.insert("contract_diff".into(), v);
                }
            }
            if !outcome.compatibility.is_empty() {
                if let Ok(v) = serde_json::to_value(&outcome.compatibility) {
                    map.insert("compatibility".into(), v);
                }
            }
            if map.is_empty() {
                None
            } else {
                Some(serde_json::Value::Object(map))
            }
        }
        _ => None,
    }
}

fn severity_tag(severity: Severity) -> &'static str {
    match severity {
        Severity::Critical => "CRITICAL",
        Severity::Major => "MAJOR",
        Severity::Medium => "MEDIUM",
        Severity::Minor => "MINOR",
        Severity::Info => "INFO",
    }
}

fn render_diagnostic(d: &Diagnostic) -> String {
    let mut out = String::new();
    let location = match (&d.location.path, d.location.line, &d.location.region) {
        (Some(path), Some(line), _) => format!(" {path}:{line}"),
        (Some(path), None, _) => format!(" {path}"),
        (None, _, Some(region)) => format!(" {region}"),
        _ => String::new(),
    };
    out.push_str(&format!(
        "[{}/{}] {}{}\n  {}\n",
        severity_tag(d.severity),
        d.disposition_tag(),
        d.id,
        location,
        d.message
    ));
    if !d.detected.is_empty() {
        out.push_str(&format!("  detected: {}\n", d.detected));
    }
    if !d.rationale.is_empty() {
        out.push_str(&format!("  rationale: {}\n", d.rationale));
    }
    for c in &d.conditions {
        out.push_str(&format!("  condition: {c}\n"));
    }
    for u in &d.unverified {
        out.push_str(&format!("  unverified: {u}\n"));
    }
    for s in &d.suggestions {
        out.push_str(&format!("  suggestion: {s}\n"));
    }
    for e in &d.evidence {
        out.push_str(&format!("  evidence: {e}\n"));
    }
    out
}

fn render_report(report: &Report) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "{} {} (schema {})\n",
        report.tool, report.tool_version, report.schema_version
    ));
    out.push_str(&format!("status: {:?}\n", report.status));
    out.push_str(&format!(
        "scope: {} files, {} bytes; {} excluded patterns; {} skipped; {} unsupported areas\n",
        report.analysis_scope.analyzed_files,
        report.analysis_scope.analyzed_bytes,
        report.analysis_scope.excluded.len(),
        report.analysis_scope.skipped.len(),
        report.analysis_scope.unsupported.len()
    ));
    out.push_str(&format!(
        "summary: {} diagnostics, {} merge blockers (critical {}, major {}, medium {}, minor {}, info {})\n",
        report.summary.diagnostics,
        report.summary.merge_blockers,
        report.summary.critical,
        report.summary.major,
        report.summary.medium,
        report.summary.minor,
        report.summary.info
    ));
    for d in &report.diagnostics {
        out.push_str(&render_diagnostic(d));
    }
    if !report.evidence.tools.is_empty() {
        out.push_str("tools:\n");
        for t in &report.evidence.tools {
            out.push_str(&format!(
                "  {} {} {}\n",
                t.name,
                t.version.clone().unwrap_or_default(),
                t.status
            ));
        }
    }
    if let Some(head) = &report.evidence.head_sha {
        out.push_str(&format!("head: {head}\n"));
    }
    if let Some(digest) = &report.evidence.contract_digest {
        out.push_str(&format!("contract: {digest}\n"));
    }
    if let Some(digest) = &report.evidence.input_digest {
        out.push_str(&format!("input: {digest}\n"));
    }
    for failure in &report.evidence.execution_failures {
        out.push_str(&format!(
            "execution failure ({}): {}\n",
            failure.tool, failure.message
        ));
    }
    out
}

fn render_details(details: &serde_json::Value) -> String {
    let mut out = String::new();
    if let Some(counts) = details.get("counts") {
        out.push_str(&format!(
            "dependencies: {} packages, {} direct, {} transitive; normal {}, dev {}, build {}; {} without license; {} duplicate names\n",
            counts.get("packages").and_then(|v| v.as_u64()).unwrap_or(0),
            counts.get("direct").and_then(|v| v.as_u64()).unwrap_or(0),
            counts.get("transitive").and_then(|v| v.as_u64()).unwrap_or(0),
            counts.get("normal").and_then(|v| v.as_u64()).unwrap_or(0),
            counts.get("dev").and_then(|v| v.as_u64()).unwrap_or(0),
            counts.get("build").and_then(|v| v.as_u64()).unwrap_or(0),
            counts.get("packages_without_license").and_then(|v| v.as_u64()).unwrap_or(0),
            counts.get("duplicate_names").and_then(|v| v.as_u64()).unwrap_or(0),
        ));
    }
    if let Some(comparisons) = details.get("comparisons").and_then(|v| v.as_array()) {
        out.push_str(&format!("similarity: {} comparisons\n", comparisons.len()));
        for c in comparisons.iter().take(10) {
            out.push_str(&format!(
                "  {} vs {} containment={} similarity={}\n",
                c.get("source").and_then(|v| v.as_str()).unwrap_or("?"),
                c.get("reference").and_then(|v| v.as_str()).unwrap_or("?"),
                c.get("containment").and_then(|v| v.as_f64()).unwrap_or(0.0),
                c.get("similarity").and_then(|v| v.as_f64()).unwrap_or(0.0),
            ));
        }
    }
    if let Some(entries) = details.get("entries").and_then(|v| v.as_array()) {
        out.push_str(&format!("provenance: {} entries\n", entries.len()));
    }
    if let Some(changes) = details
        .get("contract_diff")
        .and_then(|d| d.get("changes"))
        .and_then(|v| v.as_array())
    {
        out.push_str(&format!("contract changes: {}\n", changes.len()));
    }
    out
}

fn emit(outcome: &AnalysisOutcome, format: OutputFormat, command: &Command) {
    let details = details_for(outcome, command);
    match format {
        OutputFormat::Json => {
            let envelope = Envelope {
                report: &outcome.report,
                details,
            };
            match serde_json::to_string_pretty(&envelope) {
                Ok(text) => println!("{text}"),
                Err(err) => {
                    eprintln!("failed to serialize report: {err}");
                }
            }
        }
        OutputFormat::Human => {
            print!("{}", render_report(&outcome.report));
            if let Some(details) = &details {
                print!("{}", render_details(details));
            }
        }
    }
}

fn run() -> i32 {
    let cli = Cli::parse();
    match &cli.command {
        Command::Init { force } => {
            match init_project(&cli.path, *force) {
                Ok(written) => {
                    match cli.format {
                        OutputFormat::Json => println!(
                            "{}",
                            serde_json::json!({"status": "OK", "written": written})
                        ),
                        OutputFormat::Human => {
                            println!("initialized: {}", written.join(", "));
                            println!("next: review license.contract.toml, then run `license-analyzer check`");
                        }
                    }
                    0
                }
                Err(err) => {
                    eprintln!("init failed: {err}");
                    if cli.format == OutputFormat::Json {
                        println!(
                            "{}",
                            serde_json::json!({"status": "ERROR", "error": err.to_string()})
                        );
                    }
                    2
                }
            }
        }
        Command::Explain { id } => match explain(id) {
            Some(doc) => {
                match cli.format {
                    OutputFormat::Json => {
                        println!("{}", serde_json::to_string_pretty(&doc).unwrap_or_default())
                    }
                    OutputFormat::Human => {
                        println!("{}: {}", doc.id, doc.title);
                        println!("{}", doc.meaning);
                    }
                }
                0
            }
            None => {
                eprintln!("unknown diagnostic id: {id}");
                2
            }
        },
        Command::Mcp => {
            let root = match license_core::fsutil::SafeRoot::new(&cli.path) {
                Ok(root) => root,
                Err(err) => {
                    eprintln!("invalid MCP root: {err}");
                    return 2;
                }
            };
            match license_mcp::serve(root, cli.contract.clone()) {
                Ok(()) => 0,
                Err(err) => {
                    eprintln!("MCP server failed: {err}");
                    2
                }
            }
        }
        Command::Scan => {
            let outcome = run_scan(request_from(&cli, false));
            emit(&outcome, cli.format, &cli.command);
            outcome.report.exit_code(cli.strict)
        }
        Command::Dependencies => {
            let outcome = run_dependencies(request_from(&cli, false));
            emit(&outcome, cli.format, &cli.command);
            outcome.report.exit_code(cli.strict)
        }
        Command::Provenance => {
            let outcome = run_provenance(request_from(&cli, false));
            emit(&outcome, cli.format, &cli.command);
            outcome.report.exit_code(cli.strict)
        }
        Command::Compare {
            reference,
            cross_language,
        } => {
            let mut request = request_from(&cli, false);
            request.reference = reference.clone();
            request.cross_language = *cross_language;
            let outcome = run_compare(request, false);
            emit(&outcome, cli.format, &cli.command);
            outcome.report.exit_code(cli.strict)
        }
        Command::ValidateContract => {
            let outcome = run_validate_contract(request_from(&cli, true));
            emit(&outcome, cli.format, &cli.command);
            outcome.report.exit_code(cli.strict)
        }
        Command::CheckContractChange => {
            let outcome = run_contract_change(request_from(&cli, true));
            emit(&outcome, cli.format, &cli.command);
            outcome.report.exit_code(cli.strict)
        }
        Command::PackageAudit => {
            let outcome = run_package_audit(request_from(&cli, true));
            emit(&outcome, cli.format, &cli.command);
            outcome.report.exit_code(cli.strict)
        }
        Command::Check | Command::Report => {
            let outcome = run_check(request_from(&cli, true));
            emit(&outcome, cli.format, &cli.command);
            outcome.report.exit_code(cli.strict)
        }
    }
}

fn main() {
    let code = run();
    std::process::exit(code);
}
