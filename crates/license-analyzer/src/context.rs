use license_contract::{contract_digest, load_contract, Contract};
use license_core::compat::UseMode;
use license_core::diagnostic::{
    build_stamp, ApprovalBinding, Diagnostic, Disposition, Evidence, ExecutionFailure, Scope,
    Severity, ToolEvidence, SCHEMA_VERSION,
};
use license_core::fsutil::SafeRoot;
use std::path::PathBuf;
use std::process::Command;

#[derive(Debug, Clone)]
pub struct AnalysisRequest {
    pub root: PathBuf,
    pub contract_path: String,
    pub provenance_path: Option<String>,
    /// Trusted base ref for contract change detection (`origin/main`, a SHA...).
    pub base_ref: Option<String>,
    /// Override for the candidate HEAD used in approval binding.
    pub head: Option<String>,
    pub offline: bool,
    pub all_features: bool,
    pub strict: bool,
    /// Override for contract `analysis.similarity`.
    pub similarity: Option<bool>,
    /// Explicit reference path for `compare` (may be outside the root).
    pub reference: Option<PathBuf>,
    pub use_mode: UseMode,
    pub max_file_bytes: u64,
    /// Whether a missing/invalid contract is an analysis error for this command.
    pub require_contract: bool,
    /// Full HEAD SHA approved by the owner for the one-time bootstrap.
    pub bootstrap_approved_head: Option<String>,
    /// Use identifier-erasing mode for cross-language similarity.
    pub cross_language: bool,
    /// Externally supplied approval evidence (must be outside the root).
    pub approval_evidence: Option<PathBuf>,
}

impl Default for AnalysisRequest {
    fn default() -> Self {
        Self {
            root: PathBuf::from("."),
            contract_path: "license.contract.toml".into(),
            provenance_path: None,
            base_ref: None,
            head: None,
            offline: true,
            all_features: false,
            strict: false,
            similarity: None,
            reference: None,
            use_mode: UseMode::StaticLink,
            max_file_bytes: 8 * 1024 * 1024,
            require_contract: true,
            bootstrap_approved_head: None,
            cross_language: false,
            approval_evidence: None,
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct GitInfo {
    pub available: bool,
    pub head: Option<String>,
    pub dirty: Option<bool>,
    /// Origin remote URL, used to bind approvals to a repository.
    pub repository: Option<String>,
    pub detail: Option<String>,
}

fn run_git(root: &std::path::Path, args: &[&str]) -> Result<String, String> {
    let output = Command::new("git")
        .arg("-C")
        .arg(root)
        .args(args)
        .output()
        .map_err(|e| format!("git could not be executed: {e}"))?;
    if !output.status.success() {
        return Err(String::from_utf8_lossy(&output.stderr).trim().to_string());
    }
    Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
}

pub fn git_info(root: &std::path::Path) -> GitInfo {
    match run_git(root, &["rev-parse", "HEAD"]) {
        Ok(head) => {
            let dirty = run_git(root, &["status", "--porcelain"])
                .map(|s| !s.is_empty())
                .ok();
            GitInfo {
                available: true,
                head: Some(head),
                dirty,
                repository: run_git(root, &["remote", "get-url", "origin"]).ok(),
                detail: None,
            }
        }
        Err(err) => GitInfo {
            available: false,
            head: None,
            dirty: None,
            repository: None,
            detail: Some(err),
        },
    }
}

pub fn git_show(root: &std::path::Path, reference: &str, path: &str) -> Result<String, String> {
    license_core::util::validate_git_ref(reference)?;
    run_git(root, &["show", &format!("{reference}:{path}")])
}

/// Whether a path exists in a git tree. `Ok(false)` only for a genuine absence;
/// other git failures stay errors so they cannot be mistaken for bootstrap.
pub fn git_path_exists(
    root: &std::path::Path,
    reference: &str,
    path: &str,
) -> Result<bool, String> {
    license_core::util::validate_git_ref(reference)?;
    let output = Command::new("git")
        .arg("-C")
        .arg(root)
        .args(["cat-file", "-e", &format!("{reference}:{path}")])
        .output()
        .map_err(|e| format!("git could not be executed: {e}"))?;
    if output.status.success() {
        return Ok(true);
    }
    let stderr = String::from_utf8_lossy(&output.stderr);
    if stderr.contains("does not exist") || stderr.contains("exists on disk, but not in") {
        Ok(false)
    } else {
        Err(stderr.trim().to_string())
    }
}

/// Whether a path ever existed in the history reachable from a ref.
pub fn git_path_ever_existed(
    root: &std::path::Path,
    reference: &str,
    path: &str,
) -> Result<bool, String> {
    license_core::util::validate_git_ref(reference)?;
    let output = Command::new("git")
        .arg("-C")
        .arg(root)
        .args(["rev-list", "-1", reference, "--", path])
        .output()
        .map_err(|e| format!("git could not be executed: {e}"))?;
    if !output.status.success() {
        return Err(String::from_utf8_lossy(&output.stderr).trim().to_string());
    }
    Ok(!String::from_utf8_lossy(&output.stdout).trim().is_empty())
}

/// Prefix of the analysis root inside the git worktree (empty at the top).
pub fn git_prefix(root: &std::path::Path) -> String {
    run_git(root, &["rev-parse", "--show-prefix"]).unwrap_or_default()
}

pub struct AnalysisContext {
    pub request: AnalysisRequest,
    pub root: SafeRoot,
    pub contract: Option<Contract>,
    pub contract_error: Option<String>,
    pub git: GitInfo,
    pub head: Option<String>,
    pub head_source: String,
    pub init_diagnostics: Vec<Diagnostic>,
}

impl AnalysisContext {
    pub fn load(request: AnalysisRequest) -> Self {
        let mut diagnostics = Vec::new();
        let root = match SafeRoot::new(&request.root) {
            Ok(root) => root,
            Err(err) => {
                // A missing root is fatal; keep a best-effort current dir root so
                // the caller can still produce a structured report.
                let fallback = SafeRoot::new(".").expect("current directory");
                diagnostics.push(
                    Diagnostic::new(
                        "LIC000",
                        Severity::Critical,
                        "Analysis root is not usable",
                        err.to_string(),
                    )
                    .disposition(Disposition::MergeBlocker)
                    .detected(request.root.display().to_string())
                    .rationale("Nothing can be analyzed without a valid root."),
                );
                fallback
            }
        };
        let git = git_info(root.root());
        // A caller-supplied HEAD is only a claim. If it disagrees with the
        // actual checkout, the actual HEAD wins and the mismatch is reported.
        let (head, head_source) = match (&request.head, &git.head) {
            (Some(claimed), Some(actual)) if claimed != actual => {
                diagnostics.push(
                    Diagnostic::new(
                        "LIC063",
                        Severity::Major,
                        "Supplied HEAD does not match the checkout",
                        format!("--head {claimed} but git HEAD is {actual}"),
                    )
                    .disposition(Disposition::MergeBlocker)
                    .detected(claimed.clone())
                    .rationale(
                        "Approval binding against a claimed HEAD that is not checked out would be meaningless.",
                    ),
                );
                (
                    Some(actual.clone()),
                    "git rev-parse HEAD (--head rejected)".to_string(),
                )
            }
            (Some(claimed), _) => (Some(claimed.clone()), "explicit --head".to_string()),
            (None, Some(actual)) => (Some(actual.clone()), "git rev-parse HEAD".to_string()),
            (None, None) => (None, "unavailable".to_string()),
        };

        let (contract, contract_error) = match load_contract(&root, &request.contract_path) {
            Ok(contract) => (Some(contract), None),
            Err(err) => {
                let message = err.to_string();
                if request.require_contract {
                    diagnostics.push(
                        Diagnostic::new(
                            "LIC060",
                            Severity::Critical,
                            "License contract is missing or invalid",
                            message.clone(),
                        )
                        .disposition(Disposition::MergeBlocker)
                        .detected(request.contract_path.clone())
                        .rationale(
                            "Without a valid contract there is no policy to check against. \
                         A missing contract is not treated as an empty policy.",
                        )
                        .suggestion(
                            "run `license-analyzer init` and review the generated contract",
                        ),
                    );
                }
                (None, Some(message))
            }
        };

        Self {
            request,
            root,
            contract,
            contract_error,
            git,
            head,
            head_source,
            init_diagnostics: diagnostics,
        }
    }

    pub fn contract_digest(&self) -> Option<String> {
        self.contract.as_ref().map(contract_digest)
    }

    pub fn evidence(&self, _scope: Scope) -> Evidence {
        let mut tools = Vec::new();
        if let Ok(v) = run_git(self.root.root(), &["--version"]) {
            tools.push(ToolEvidence {
                name: "git".into(),
                version: Some(v),
                status: "USED".into(),
                detail: Some(self.head_source.clone()),
            });
        }
        tools.push(ToolEvidence {
            name: "license-analyzer".into(),
            version: Some(build_stamp()),
            status: "USED".into(),
            detail: Some(format!("report schema {SCHEMA_VERSION}")),
        });
        tools.push(ToolEvidence {
            name: "cargo".into(),
            version: Command::new("cargo")
                .arg("--version")
                .output()
                .ok()
                .filter(|o| o.status.success())
                .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string()),
            status: "USED".into(),
            detail: Some("cargo metadata (offline, locked)".into()),
        });
        tools.push(ToolEvidence {
            name: "spdx".into(),
            version: Some(license_core::spdx_expr::spdx_license_list_version().to_string()),
            status: "USED".into(),
            detail: Some("SPDX license list".into()),
        });
        let mut failures = Vec::new();
        if !self.git.available {
            if let Some(detail) = &self.git.detail {
                failures.push(ExecutionFailure {
                    tool: "git".into(),
                    message: detail.clone(),
                });
            }
        }
        if let Some(err) = &self.contract_error {
            failures.push(ExecutionFailure {
                tool: "contract".into(),
                message: err.clone(),
            });
        }
        // Approval evidence is only reported when it came from the trusted
        // external document; candidate-declared approvals are never presented
        // as verified evidence.
        let approval: Option<ApprovalBinding> = None;
        Evidence {
            head_sha: self.head.clone(),
            worktree_dirty: self.git.dirty,
            contract_digest: self.contract_digest(),
            input_digest: None,
            compared_ref: self.request.base_ref.clone(),
            tools,
            execution_failures: failures,
            approval,
        }
    }
}
