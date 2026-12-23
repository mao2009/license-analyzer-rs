//! Analysis orchestration for license-analyzer-rs.

pub mod check;
pub mod context;
pub mod init;
pub mod package_audit;
pub mod scan;

pub use check::{
    describe_approval, evidence_for, explain, run_check, run_compare, run_contract_change,
    run_dependencies, run_package_audit, run_provenance, run_scan, run_validate_contract,
    validate_contract_at, AnalysisOutcome, DiagnosticDoc, DIAGNOSTIC_CATALOG,
};
pub use context::{git_info, git_show, AnalysisContext, AnalysisRequest, GitInfo};
pub use init::{init_project, InitError, DEFAULT_CONTRACT_PATH, DEFAULT_PROVENANCE_PATH};
pub use package_audit::{
    audit_packages, PackageAuditOptions, PackageAuditReport, PackageFiles, PublishOrderEntry,
};
pub use scan::{scan_project, LicenseFileEvidence, ScanOptions, ScanResult, SourceHeaderEvidence};
