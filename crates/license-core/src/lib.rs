//! Core models and deterministic analysis primitives for license-analyzer-rs.
//!
//! The crate deliberately separates *technical license evidence* from *legal
//! judgement*. Nothing in this crate declares a distribution legally compliant;
//! it records what was observed, what was inferred, and what remains unknown.

pub mod compat;
pub mod deps;
pub mod detect;
pub mod diagnostic;
pub mod fsutil;
pub mod provenance;
pub mod similarity;
pub mod spdx_expr;
pub mod util;

pub use diagnostic::{
    AnalysisStatus, Diagnostic, Disposition, Evidence, ExecutionFailure, Report, Scope,
    ScopeExclusion, ScopeSkip, Severity, Summary, ToolEvidence, UnsupportedArea, SCHEMA_VERSION,
    TOOL_NAME, TOOL_VERSION,
};
