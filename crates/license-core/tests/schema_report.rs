use license_core::diagnostic::{
    AnalysisStatus, Diagnostic, Disposition, Evidence, ExecutionFailure, Location, Report, Scope,
    ScopeExclusion, ScopeLimits, ScopeSkip, Severity, ToolEvidence, UnsupportedArea,
};
use serde_json::Value;

fn schema() -> Value {
    let path = format!(
        "{}/../../schemas/report.schema.json",
        env!("CARGO_MANIFEST_DIR")
    );
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn full_report() -> Report {
    let scope = Scope {
        root: ".".into(),
        included: vec!["src/**".into()],
        excluded: vec![ScopeExclusion {
            pattern: "target/**".into(),
            reason: "build artifacts".into(),
            origin: "contract".into(),
        }],
        analyzed_files: 3,
        analyzed_bytes: 100,
        skipped: vec![ScopeSkip {
            path: "a.bin".into(),
            reason: "binary".into(),
        }],
        unsupported: vec![UnsupportedArea {
            area: "binary".into(),
            reason: "not recovered".into(),
        }],
        limits: ScopeLimits::default(),
    };
    let evidence = Evidence {
        head_sha: Some("abcdef1".into()),
        worktree_dirty: Some(false),
        contract_digest: Some("sha256:abc".into()),
        input_digest: Some("sha256:def".into()),
        compared_ref: Some("origin/main".into()),
        tools: vec![ToolEvidence {
            name: "cargo".into(),
            version: Some("1.0".into()),
            status: "USED".into(),
            detail: None,
        }],
        execution_failures: vec![ExecutionFailure {
            tool: "x".into(),
            message: "y".into(),
        }],
        approval: None,
    };
    let diagnostics = vec![Diagnostic::new("LIC010", Severity::Major, "t", "m")
        .at(Location::at("LICENSE", 3))
        .disposition(Disposition::MergeBlocker)
        .detected("d")
        .rationale("r")
        .condition("c")
        .unverified("u")
        .suggestion("s")
        .reference("ref")
        .evidence("e")];
    let mut report = Report::new(scope, evidence, diagnostics);
    report.status = AnalysisStatus::AnalysisIncomplete;
    report
}

#[test]
fn report_output_validates_against_schema() {
    let report = full_report();
    let instance = serde_json::to_value(&report).unwrap();
    let compiled = jsonschema::JSONSchema::compile(&schema()).unwrap();
    let validation = compiled.validate(&instance);
    if let Err(errors) = validation {
        let messages: Vec<String> = errors.map(|e| e.to_string()).collect();
        panic!("schema validation failed:\n{}", messages.join("\n"));
    };
}

#[test]
fn minimal_report_validates() {
    let report = Report::new(Scope::default(), Evidence::default(), vec![]);
    let instance = serde_json::to_value(&report).unwrap();
    let compiled = jsonschema::JSONSchema::compile(&schema()).unwrap();
    let validation = compiled.validate(&instance);
    assert!(validation.is_ok());
}
