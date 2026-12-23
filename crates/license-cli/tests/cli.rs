use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_license-analyzer")
}

fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn fixture_project() -> PathBuf {
    workspace_root().join("fixtures/project")
}

fn run(args: &[&str]) -> Output {
    Command::new(bin()).args(args).output().unwrap()
}

fn run_in(dir: &Path, args: &[&str]) -> Output {
    Command::new(bin())
        .current_dir(dir)
        .args(args)
        .output()
        .unwrap()
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).to_string()
}

#[test]
fn help_and_version() {
    let out = run(&["--help"]);
    assert!(out.status.success());
    let text = stdout(&out);
    assert!(text.contains("scan"));
    assert!(text.contains("check"));
    assert!(text.contains("mcp"));
    let out = run(&["--version"]);
    assert!(out.status.success());
    assert!(stdout(&out).contains("license-analyzer"));
}

#[test]
fn init_creates_files_and_refuses_overwrite() {
    let dir = tempfile::tempdir().unwrap();
    let out = run_in(dir.path(), &["init"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(dir.path().join("license.contract.toml").exists());
    assert!(dir.path().join("provenance.toml").exists());
    let out = run_in(dir.path(), &["init"]);
    assert_eq!(out.status.code(), Some(2));
    let out = run_in(dir.path(), &["init", "--force"]);
    assert!(out.status.success());
}

#[test]
fn scan_json_is_pure_json_and_schema_shaped() {
    let project = fixture_project();
    let out = run(&[
        "--path",
        project.to_str().unwrap(),
        "--contract",
        "strict.toml",
        "--format",
        "json",
        "scan",
    ]);
    let value: serde_json::Value =
        serde_json::from_str(&stdout(&out)).expect("stdout must be pure JSON");
    for key in [
        "schema_version",
        "tool",
        "tool_version",
        "status",
        "analysis_scope",
        "evidence",
        "summary",
        "diagnostics",
    ] {
        assert!(value.get(key).is_some(), "missing {key}");
    }
    assert_eq!(value["tool"], "license-analyzer");
}

#[test]
fn dependencies_without_cargo_manifest_are_not_applicable() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("main.c"), "int main(void) { return 0; }\n").unwrap();
    let out = run_in(dir.path(), &["--format", "json", "dependencies"]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let value: serde_json::Value = serde_json::from_str(&stdout(&out)).unwrap();
    assert_eq!(value["status"], "COMPLETE");
    assert_eq!(value["details"]["status"], "NOT_APPLICABLE");
    let diagnostics = value["diagnostics"].as_array().unwrap();
    assert!(diagnostics.iter().any(|d| d["id"] == "LIC025"));
    assert!(!diagnostics
        .iter()
        .any(|d| d["id"] == "LIC020" || d["id"] == "LIC021"));
    assert_eq!(value["summary"]["merge_blockers"], 0);
    let tools = value["evidence"]["tools"].as_array().unwrap();
    assert!(tools
        .iter()
        .any(|t| t["name"] == "cargo metadata" && t["status"] == "SKIPPED"));
}

#[test]
fn check_on_fixture_reports_denied_license_and_exits_one() {
    let project = fixture_project();
    let out = run(&[
        "--path",
        project.to_str().unwrap(),
        "--contract",
        "strict.toml",
        "--format",
        "json",
        "check",
    ]);
    let value: serde_json::Value = serde_json::from_str(&stdout(&out)).unwrap();
    let diagnostics = value["diagnostics"].as_array().unwrap();
    assert!(diagnostics.iter().any(|d| d["id"] == "LIC030"));
    assert_eq!(out.status.code(), Some(1));
}

#[test]
fn invalid_contract_is_exit_two() {
    let project = fixture_project();
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("bad.toml"), "schema_version = \"1\"\n").unwrap();
    let out = run(&[
        "--path",
        project.to_str().unwrap(),
        "--contract",
        dir.path().join("bad.toml").to_str().unwrap(),
        "check",
    ]);
    assert_eq!(out.status.code(), Some(2));
}

#[test]
fn contract_traversal_is_exit_two() {
    let project = fixture_project();
    let out = run(&[
        "--path",
        project.to_str().unwrap(),
        "--contract",
        "../strict.toml",
        "check",
    ]);
    assert_eq!(out.status.code(), Some(2));
}

#[test]
fn explain_known_and_unknown() {
    let out = run(&["explain", "LIC030"]);
    assert!(out.status.success());
    assert!(stdout(&out).contains("Denied license"));
    let out = run(&["explain", "LIC999"]);
    assert_eq!(out.status.code(), Some(2));
}

#[test]
fn scan_on_empty_project_is_not_a_pass() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("license.contract.toml"),
        std::fs::read_to_string(workspace_root().join("fixtures/project/strict.toml")).unwrap(),
    )
    .unwrap();
    let out = run(&[
        "--path",
        dir.path().to_str().unwrap(),
        "--format",
        "json",
        "check",
    ]);
    let value: serde_json::Value = serde_json::from_str(&stdout(&out)).unwrap();
    assert!(value["diagnostics"]
        .as_array()
        .unwrap()
        .iter()
        .any(|d| d["id"] == "LIC070"));
    assert_eq!(out.status.code(), Some(1));
}

#[test]
fn human_output_goes_to_stdout_and_logs_to_stderr() {
    let project = fixture_project();
    let out = run(&[
        "--path",
        project.to_str().unwrap(),
        "--contract",
        "strict.toml",
        "scan",
    ]);
    let text = stdout(&out);
    assert!(text.contains("license-analyzer"));
    assert!(text.contains("summary:"));
    // stdout must not contain JSON log lines or tracing noise.
    assert!(!text.contains("\"level\""));
}

#[test]
fn mcp_read_only_tools_only() {
    let project = fixture_project();
    let mut child = Command::new(bin())
        .args([
            "--path",
            project.to_str().unwrap(),
            "--contract",
            "strict.toml",
            "mcp",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let input = concat!(
        "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{}}\n",
        "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\"}\n",
        "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/call\",\"params\":{\"name\":\"scan_licenses\",\"arguments\":{\"path\":\".\"}}}\n",
        "{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"tools/call\",\"params\":{\"name\":\"init\",\"arguments\":{}}}\n",
        "{\"jsonrpc\":\"2.0\",\"id\":5,\"method\":\"tools/call\",\"params\":{\"name\":\"compare_sources\",\"arguments\":{\"path\":\".\",\"reference\":\"../../../../..\"}}}\n"
    );
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(input.as_bytes())
        .unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success());
    let lines: Vec<serde_json::Value> = String::from_utf8_lossy(&output.stdout)
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(lines.len(), 5);
    let tools = lines[1]["result"]["tools"].as_array().unwrap();
    let names: Vec<&str> = tools.iter().map(|t| t["name"].as_str().unwrap()).collect();
    assert!(!names.contains(&"init"));
    assert!(!names
        .iter()
        .any(|n| n.contains("write") || n.contains("approve")));
    assert_eq!(lines[2]["result"]["isError"], false);
    assert_eq!(lines[3]["result"]["isError"], true);
    assert_eq!(
        lines[4]["result"]["isError"], true,
        "traversal must be rejected"
    );
}

fn assert_report_schema(value: &serde_json::Value) {
    let path = format!(
        "{}/../../schemas/report.schema.json",
        env!("CARGO_MANIFEST_DIR")
    );
    let schema: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let compiled = jsonschema::JSONSchema::compile(&schema).unwrap();
    let validation = compiled.validate(value);
    if let Err(errors) = validation {
        let messages: Vec<String> = errors.map(|e| e.to_string()).collect();
        panic!(
            "CLI JSON does not match the report schema: {}",
            messages.join("; ")
        );
    }
}

#[test]
fn every_analysis_command_emits_schema_valid_json() {
    let project = fixture_project();
    let p = project.to_str().unwrap();
    let commands: &[&[&str]] = &[
        &[
            "--path",
            p,
            "--contract",
            "strict.toml",
            "--format",
            "json",
            "scan",
        ],
        &[
            "--path",
            p,
            "--contract",
            "strict.toml",
            "--format",
            "json",
            "check",
        ],
        &[
            "--path",
            p,
            "--contract",
            "strict.toml",
            "--format",
            "json",
            "dependencies",
        ],
        &[
            "--path",
            p,
            "--contract",
            "strict.toml",
            "--format",
            "json",
            "provenance",
        ],
        &[
            "--path",
            p,
            "--contract",
            "strict.toml",
            "--format",
            "json",
            "package-audit",
        ],
        &[
            "--path",
            p,
            "--contract",
            "strict.toml",
            "--format",
            "json",
            "validate-contract",
        ],
    ];
    for args in commands {
        let out = run(args);
        let value: serde_json::Value = serde_json::from_str(&stdout(&out))
            .unwrap_or_else(|e| panic!("{args:?} did not emit JSON: {e}"));
        assert_report_schema(&value);
    }
}

#[test]
fn package_audit_reports_order_and_license_inclusion() {
    let project = fixture_project();
    let out = run(&[
        "--path",
        project.to_str().unwrap(),
        "--contract",
        "strict.toml",
        "--format",
        "json",
        "package-audit",
    ]);
    let value: serde_json::Value = serde_json::from_str(&stdout(&out)).unwrap();
    let details = value["details"].as_object().expect("package details");
    // The fixture has path dependencies without version requirements, so the
    // audit must block rather than report readiness.
    assert_eq!(details["status"], "BLOCKED");
    let order = details["publish_order"].as_array().unwrap();
    assert!(order.iter().any(|v| v == "fixture-project"));
    assert!(!details["path_dependencies_without_version"]
        .as_array()
        .unwrap()
        .is_empty());
    assert!(value["diagnostics"]
        .as_array()
        .unwrap()
        .iter()
        .any(|d| d["id"] == "LIC080"));
}
