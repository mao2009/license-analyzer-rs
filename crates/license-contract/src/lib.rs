//! Owner-managed license contract: model, validation, digest and weakening
//! detection.
//!
//! The contract is the single source of truth for what the project accepts.
//! Validation is fail-closed: unknown fields, unknown schema versions, invalid
//! globs and dangling references are errors, never silently ignored.

pub mod approval;
pub mod diff;
pub mod load;
pub mod model;

pub use approval::{
    load_trusted_approvals, ApprovalError, TrustedApproval, TrustedApprovalDocument,
};
pub use diff::{compare_contracts, ChangeCategory, ContractChange, ContractDiff};
pub use load::{
    contract_digest, contract_to_toml, default_contract, load_contract, parse_contract,
    validate_contract, ContractError, CONTRACT_SCHEMA_VERSION,
};
pub use model::{
    AnalysisConfig, Contract, ContractApproval, CoverageConfig, EvidenceConfig, Exception,
    ExceptionApproval, Policy, ScopeConfig, ScopeExclude,
};
