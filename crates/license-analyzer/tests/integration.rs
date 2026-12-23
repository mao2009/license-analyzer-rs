use license_analyzer::{
    run_check, run_compare, run_contract_change, run_provenance, run_scan, AnalysisRequest,
};
use license_core::compat::UseMode;
use license_core::diagnostic::Severity;
use std::path::{Path, PathBuf};
use std::process::Command;

fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn copy_dir(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for entry in std::fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let target = to.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_dir(&entry.path(), &target);
        } else {
            std::fs::copy(entry.path(), &target).unwrap();
        }
    }
}

fn project_fixture() -> (tempfile::TempDir, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let target = dir.path().join("project");
    copy_dir(&workspace_root().join("fixtures/project"), &target);
    (dir, target)
}

fn request(root: PathBuf) -> AnalysisRequest {
    AnalysisRequest {
        root,
        contract_path: "strict.toml".into(),
        provenance_path: Some("provenance.toml".into()),
        use_mode: UseMode::StaticLink,
        ..AnalysisRequest::default()
    }
}

#[test]
fn scan_detects_license_and_headers() {
    let (_dir, root) = project_fixture();
    let outcome = run_scan(request(root));
    let scan = outcome.scan.unwrap();
    assert!(scan
        .license_files
        .iter()
        .any(|f| f.path == "LICENSE" && f.detected.iter().any(|m| m.id == "MIT")));
    assert!(scan
        .source_headers
        .iter()
        .any(|h| h.path == "src/lib.rs" && h.expression == "MIT"));
    assert!(!scan.unknown_license_files.contains(&"LICENSE".to_string()));
}

#[test]
fn dependency_policy_denies_gpl() {
    let (_dir, root) = project_fixture();
    let outcome = run_check(request(root));
    let deps = outcome.dependencies.unwrap();
    assert!(deps
        .packages
        .iter()
        .any(|p| p.name == "gpl-dep" && p.direct));
    assert!(deps.packages.iter().any(|p| p.name == "mit-dep"));
    assert!(
        deps.diagnostics
            .iter()
            .all(|d| d.fingerprint.starts_with("sha256:")),
        "detail diagnostics carry fingerprints too"
    );
    assert!(outcome
        .report
        .diagnostics
        .iter()
        .any(|d| d.id == "LIC030" && d.message.contains("gpl-dep")));
    assert!(outcome.report.summary.merge_blockers > 0);
    // Apache NOTICE obligation is aggregated from the selected branch.
    assert!(outcome
        .compatibility
        .iter()
        .flat_map(|a| a.per_term.iter())
        .any(|t| t.license.starts_with("Apache-2.0")
            && t.obligations.iter().any(|o| o.id == "NOTICE")));
}

#[test]
fn permissive_contract_does_not_erase_compatibility_conflict() {
    let (_dir, root) = project_fixture();
    let mut req = request(root);
    req.contract_path = "permissive.toml".into();
    let outcome = run_check(req);
    // GPL is allowed by this contract, but MIT distribution + static link is
    // still a technical compatibility conflict.
    assert!(!outcome.report.diagnostics.iter().any(|d| d.id == "LIC030"));
    assert!(outcome
        .report
        .diagnostics
        .iter()
        .any(|d| d.id == "LIC033" && d.severity == Severity::Critical));
}

#[test]
fn provenance_valid_but_unverified_is_reported() {
    let (_dir, root) = project_fixture();
    let outcome = run_provenance(request(root));
    let ledger = outcome.provenance.unwrap();
    assert_eq!(ledger.entries.len(), 2);
    assert!(outcome
        .report
        .diagnostics
        .iter()
        .any(|d| d.id == "LIC041" && d.message.contains("UNVERIFIED")));
    assert!(!outcome
        .report
        .diagnostics
        .iter()
        .any(|d| d.id == "LIC040" && d.severity == Severity::Major));
}

#[test]
fn provenance_missing_origin_is_blocking() {
    let (_dir, root) = project_fixture();
    std::fs::write(
        root.join("bad-provenance.toml"),
        r#"
schema_version = "1"
[[entries]]
id = "P1"
path = "src/lib.rs"
kind = "translation"
license = "GPL-3.0-only"
verification = "UNVERIFIED"
"#,
    )
    .unwrap();
    let mut req = request(root);
    req.provenance_path = Some("bad-provenance.toml".into());
    let outcome = run_provenance(req);
    assert!(outcome
        .report
        .diagnostics
        .iter()
        .any(|d| d.id == "LIC040" && d.severity == Severity::Major));
}

#[test]
fn similarity_separates_translation_from_independent_implementation() {
    let source_dir = tempfile::tempdir().unwrap();
    let reference_dir = tempfile::tempdir().unwrap();
    std::fs::copy(
        workspace_root().join("fixtures/c-to-rust/translated.rs"),
        source_dir.path().join("translated.rs"),
    )
    .unwrap();
    std::fs::copy(
        workspace_root().join("fixtures/c-to-rust/original.c"),
        reference_dir.path().join("original.c"),
    )
    .unwrap();
    let mut req = request(source_dir.path().to_path_buf());
    req.require_contract = false;
    req.reference = Some(reference_dir.path().to_path_buf());
    req.cross_language = true;
    let outcome = run_compare(req, false);
    let report = outcome.similarity.unwrap();
    let translated = report
        .comparisons
        .iter()
        .find(|c| c.source.contains("translated") && c.reference.contains("original"))
        .expect("translated comparison");
    // Cross-language token comparison is deliberately limited in v0.1.0, but
    // the shared table and loop structure must produce a visible signal.
    assert!(
        translated.containment > 0.25,
        "containment={}",
        translated.containment
    );
    assert!(
        translated.literal_similarity > 0.5,
        "literal={}",
        translated.literal_similarity
    );

    let source_dir2 = tempfile::tempdir().unwrap();
    std::fs::copy(
        workspace_root().join("fixtures/c-to-rust/independent.rs"),
        source_dir2.path().join("independent.rs"),
    )
    .unwrap();
    let mut req = request(source_dir2.path().to_path_buf());
    req.require_contract = false;
    req.reference = Some(reference_dir.path().to_path_buf());
    req.cross_language = true;
    let independent = run_compare(req, false).similarity.unwrap();
    let independent_match = independent
        .comparisons
        .iter()
        .find(|c| c.source.contains("independent"));
    if let Some(m) = independent_match {
        assert!(
            m.containment < translated.containment,
            "independent={} translated={}",
            m.containment,
            translated.containment
        );
    }
}

fn git(dir: &Path, args: &[&str]) -> String {
    let output = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(args)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "git {:?} failed: {}",
        args,
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stdout).trim().to_string()
}

#[test]
fn contract_weakening_needs_head_bound_owner_approval() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("repo");
    std::fs::create_dir_all(&root).unwrap();
    std::fs::write(root.join("Cargo.toml"), "[workspace]\nmembers=[]\n").unwrap();
    let contract =
        std::fs::read_to_string(workspace_root().join("fixtures/project/strict.toml")).unwrap();
    std::fs::write(root.join("license.contract.toml"), &contract).unwrap();
    git(&root, &["init", "-q"]);
    git(
        &root,
        &["remote", "add", "origin", "https://example.invalid/repo"],
    );
    git(&root, &["add", "."]);
    git(
        &root,
        &[
            "-c",
            "user.email=test@example.invalid",
            "-c",
            "user.name=Test",
            "commit",
            "-q",
            "-m",
            "base",
        ],
    );
    let head = git(&root, &["rev-parse", "HEAD"]);

    // Weaken: remove the denied GPL license.
    let weakened = contract.replace("denied = [\"GPL-3.0-only\"]", "denied = []");
    std::fs::write(root.join("license.contract.toml"), &weakened).unwrap();

    let mut req = AnalysisRequest {
        root: root.clone(),
        base_ref: Some("HEAD".into()),
        head: Some(head.clone()),
        ..AnalysisRequest::default()
    };
    let outcome = run_contract_change(req.clone());
    assert!(outcome
        .report
        .diagnostics
        .iter()
        .any(|d| d.id == "LIC061" && d.severity == Severity::Critical));

    // A candidate-declared approval must not clear the blocker.
    let candidate: license_contract::Contract =
        license_contract::parse_contract(&weakened).unwrap();
    let digest = license_contract::contract_digest(&candidate);
    let self_approved = format!(
        "{weakened}\n[[approvals]]\nid = \"SELF\"\nsubject = \"license:GPL-3.0-only\"\nrepository = \"https://example.invalid/repo\"\ntarget_head = \"{head}\"\ncontract_digest = \"{digest}\"\napprover = \"owner\"\nrole = \"owner\"\nconditions = []\n"
    );
    std::fs::write(root.join("license.contract.toml"), &self_approved).unwrap();
    let outcome = run_contract_change(req.clone());
    assert!(outcome
        .report
        .diagnostics
        .iter()
        .any(|d| d.id == "LIC061" && d.severity == Severity::Critical));

    // Trusted evidence is supplied from outside the candidate worktree.
    let evidence_dir = tempfile::tempdir().unwrap();
    let evidence_path = evidence_dir.path().join("approvals.json");
    let evidence = serde_json::json!({
        "schema_version": "1",
        "source": "integration-test",
        "repository": "https://example.invalid/repo",
        "target_head": head,
        "contract_digest": digest,
        "approvals": [{
            "id": "AP-1",
            "subject": "license:GPL-3.0-only",
            "approver": "owner",
            "role": "owner",
            "conditions": []
        }]
    });
    std::fs::write(
        &evidence_path,
        serde_json::to_vec_pretty(&evidence).unwrap(),
    )
    .unwrap();
    std::fs::write(root.join("license.contract.toml"), &weakened).unwrap();
    req.head = Some(head);
    req.approval_evidence = Some(evidence_path);
    let outcome = run_contract_change(req);
    assert!(!outcome
        .report
        .diagnostics
        .iter()
        .any(|d| d.id == "LIC061" && d.severity == Severity::Critical));
    assert!(outcome.contract_diff.unwrap().approved_weakenings >= 1);
}

#[test]
fn missing_contract_is_incomplete_not_clean() {
    let dir = tempfile::tempdir().unwrap();
    let outcome = run_check(request(dir.path().to_path_buf()));
    assert_eq!(
        outcome.report.status,
        license_core::diagnostic::AnalysisStatus::AnalysisIncomplete
    );
    assert!(outcome.report.diagnostics.iter().any(|d| d.id == "LIC060"));
}

#[test]
fn empty_project_is_not_a_pass() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("license.contract.toml"),
        license_contract::contract_to_toml(&license_contract::default_contract()),
    )
    .unwrap();
    let outcome = run_check(AnalysisRequest {
        root: dir.path().to_path_buf(),
        ..AnalysisRequest::default()
    });
    assert!(outcome
        .report
        .diagnostics
        .iter()
        .any(|d| d.id == "LIC070" && d.severity == Severity::Critical));
}

#[test]
fn contract_path_traversal_is_rejected() {
    let (_dir, root) = project_fixture();
    let mut req = request(root);
    req.contract_path = "../strict.toml".into();
    let outcome = run_check(req);
    assert!(outcome.report.diagnostics.iter().any(|d| d.id == "LIC060"));
}

#[test]
fn adversarial_inputs_are_reported_not_ignored() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("adversarial");
    std::fs::create_dir_all(root.join("src")).unwrap();
    std::fs::copy(
        workspace_root().join("fixtures/licenses/MIT.txt"),
        root.join("LICENSE"),
    )
    .unwrap();
    std::fs::copy(
        workspace_root().join("fixtures/project/strict.toml"),
        root.join("license.contract.toml"),
    )
    .unwrap();
    // Invalid TOML.
    std::fs::write(root.join("Cargo.toml"), "this is not = [valid toml").unwrap();
    // Invalid UTF-8 source.
    std::fs::write(root.join("src/bad.rs"), [0xff, 0xfe, 0x00, 0x41]).unwrap();
    // Oversized source (limit is lowered below).
    std::fs::write(root.join("src/big.rs"), "x".repeat(4096)).unwrap();
    // Binary asset.
    std::fs::write(root.join("asset.bin"), [0u8, 1, 2, 3]).unwrap();

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let outside = tempfile::tempdir().unwrap();
        std::fs::write(outside.path().join("secret.rs"), "fn secret() {}").unwrap();
        symlink(outside.path().join("secret.rs"), root.join("src/link.rs")).unwrap();
    }

    let mut req = request(root);
    req.max_file_bytes = 2048;
    let outcome = run_scan(req);
    let scan = outcome.scan.unwrap();
    assert!(scan
        .diagnostics
        .iter()
        .any(|d| d.id == "LIC011" && d.message.contains("Cargo.toml")));
    assert!(scan
        .diagnostics
        .iter()
        .any(|d| d.id == "LIC001" && d.message.contains("bad.rs")));
    assert!(scan.diagnostics.iter().any(|d| d.id == "LIC081"));
    assert!(scan
        .scope
        .skipped
        .iter()
        .any(|s| s.path.contains("big.rs") && s.reason.contains("too large")));
    #[cfg(unix)]
    assert!(scan
        .scope
        .skipped
        .iter()
        .any(|s| s.path.contains("link.rs") && s.reason.contains("symlink")));
}

#[cfg(unix)]
#[test]
fn unreadable_subtree_is_not_a_pass() {
    use std::os::unix::fs::PermissionsExt;
    let (_dir, root) = project_fixture();
    let hidden = root.join("hidden");
    std::fs::create_dir_all(&hidden).unwrap();
    std::fs::write(hidden.join("GPL.txt"), "GNU General Public License").unwrap();
    std::fs::set_permissions(&hidden, std::fs::Permissions::from_mode(0o000)).unwrap();
    let permissions_enforced = std::fs::read_dir(&hidden).is_err();
    let outcome = run_scan(request(root.clone()));
    std::fs::set_permissions(&hidden, std::fs::Permissions::from_mode(0o755)).unwrap();
    if !permissions_enforced {
        eprintln!("skipping: running as root or permissions not enforced");
        return;
    }
    let scan = outcome.scan.unwrap();
    assert!(scan
        .scope
        .skipped
        .iter()
        .any(|s| s.reason.starts_with("walk error")));
    assert!(scan
        .diagnostics
        .iter()
        .any(|d| d.id == "LIC001" && d.severity == Severity::Major));
    assert_eq!(
        outcome.report.status,
        license_core::diagnostic::AnalysisStatus::AnalysisIncomplete
    );
}

#[test]
fn exception_path_is_matched_relative_to_root() {
    let (_dir, root) = project_fixture();
    let contract = std::fs::read_to_string(root.join("strict.toml")).unwrap()
        + r#"

[[exceptions]]
id = "EX-PATH"
path = "vendor/gpl-dep/**"
reason = "path-scoped test exception"

[exceptions.approval]
approver = "owner"
role = "owner"
"#;
    std::fs::write(root.join("exception.toml"), contract).unwrap();
    let mut req = request(root);
    req.contract_path = "exception.toml".into();
    let outcome = run_check(req);
    assert!(outcome
        .report
        .diagnostics
        .iter()
        .any(|d| d.id == "LIC034" && d.detected.contains("EX-PATH")));
    assert!(!outcome
        .report
        .diagnostics
        .iter()
        .any(|d| d.id == "LIC030" && d.message.contains("gpl-dep")));
    // The exception suppresses the policy verdict only; compatibility still runs.
    assert!(outcome
        .report
        .diagnostics
        .iter()
        .any(|d| d.id == "LIC033" && d.severity == Severity::Critical));
}

#[test]
fn or_expression_satisfied_by_conditional_still_reports_conditions() {
    let (_dir, root) = project_fixture();
    let dep_manifest = root.join("vendor/gpl-dep/Cargo.toml");
    let text = std::fs::read_to_string(&dep_manifest).unwrap().replace(
        "license = \"GPL-3.0-only\"",
        "license = \"MPL-2.0 OR BSD-4-Clause\"",
    );
    std::fs::write(&dep_manifest, text).unwrap();
    std::fs::write(
        root.join("vendor/gpl-dep/LICENSE"),
        "Mozilla Public License Version 2.0\n\nThis Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.",
    )
    .unwrap();
    let contract = std::fs::read_to_string(root.join("strict.toml")).unwrap()
        + r#"

[[policy.conditional]]
license = "MPL-2.0"
conditions = ["provide the source of covered files"]
obligations = ["SOURCE_FILES"]
"#;
    std::fs::write(root.join("conditional.toml"), contract).unwrap();
    let mut req = request(root);
    req.contract_path = "conditional.toml".into();
    let outcome = run_check(req);
    let conditional = outcome
        .report
        .diagnostics
        .iter()
        .find(|d| d.id == "LIC031" && d.message.contains("MPL-2.0"));
    assert_eq!(outcome.report.exit_code(false), 1);
    assert_eq!(outcome.report.exit_code(true), 1);
    assert_eq!(
        outcome.report.status,
        license_core::diagnostic::AnalysisStatus::Complete,
        "COMPLETE means the analysis ran; it is not a policy pass"
    );
    assert!(
        conditional.is_some(),
        "conditional branch conditions must be surfaced: {:?}",
        outcome
            .report
            .diagnostics
            .iter()
            .map(|d| (&d.id, &d.message))
            .collect::<Vec<_>>()
    );
}

#[test]
fn scan_on_empty_project_reports_nothing_analyzed() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("license.contract.toml"),
        std::fs::read_to_string(workspace_root().join("fixtures/project/strict.toml")).unwrap(),
    )
    .unwrap();
    let outcome = run_scan(AnalysisRequest {
        root: dir.path().to_path_buf(),
        ..AnalysisRequest::default()
    });
    assert!(outcome
        .report
        .diagnostics
        .iter()
        .any(|d| d.id == "LIC070" && d.severity == Severity::Major));
    assert_eq!(
        outcome.report.status,
        license_core::diagnostic::AnalysisStatus::AnalysisIncomplete
    );
}

#[test]
fn corrupt_provenance_ledger_is_not_an_optional_input() {
    let (_dir, root) = project_fixture();
    std::fs::write(
        root.join("broken-provenance.toml"),
        "schema_version = \"1\"\nbroken = [\n",
    )
    .unwrap();
    let mut req = request(root);
    req.provenance_path = Some("broken-provenance.toml".into());
    let outcome = run_provenance(req);
    assert!(outcome
        .report
        .diagnostics
        .iter()
        .any(|d| d.id == "LIC041" && d.severity == Severity::Major));
    assert_eq!(
        outcome.report.status,
        license_core::diagnostic::AnalysisStatus::AnalysisIncomplete
    );
}

#[test]
fn conflicting_head_override_is_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("repo");
    std::fs::create_dir_all(&root).unwrap();
    std::fs::write(root.join("Cargo.toml"), "[workspace]\nmembers=[]\n").unwrap();
    std::fs::copy(
        workspace_root().join("fixtures/project/strict.toml"),
        root.join("license.contract.toml"),
    )
    .unwrap();
    git(&root, &["init", "-q"]);
    git(&root, &["add", "."]);
    git(
        &root,
        &[
            "-c",
            "user.email=test@example.invalid",
            "-c",
            "user.name=Test",
            "commit",
            "-q",
            "-m",
            "base",
        ],
    );
    let mut req = request(root);
    req.head = Some("1111111111111111111111111111111111111111".into());
    let outcome = run_scan(req);
    assert!(outcome
        .report
        .diagnostics
        .iter()
        .any(|d| d.id == "LIC063" && d.severity == Severity::Major));
}

fn bootstrap_repo(contract_at_base: Option<&str>) -> (tempfile::TempDir, PathBuf, String) {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("repo");
    std::fs::create_dir_all(&root).unwrap();
    std::fs::write(root.join("Cargo.toml"), "[workspace]\nmembers=[]\n").unwrap();
    if let Some(contract) = contract_at_base {
        std::fs::write(root.join("license.contract.toml"), contract).unwrap();
    }
    git(&root, &["init", "-q"]);
    git(&root, &["add", "."]);
    git(
        &root,
        &[
            "-c",
            "user.email=test@example.invalid",
            "-c",
            "user.name=Test",
            "commit",
            "-q",
            "-m",
            "base",
        ],
    );
    let head = git(&root, &["rev-parse", "HEAD"]);
    // Candidate contract is present in the working tree from here on.
    std::fs::write(
        root.join("license.contract.toml"),
        license_contract::contract_to_toml(&license_contract::default_contract()),
    )
    .unwrap();
    (dir, root, head)
}

fn bootstrap_request(root: PathBuf, head: String, approved: Option<&str>) -> AnalysisRequest {
    AnalysisRequest {
        root,
        base_ref: Some("HEAD".into()),
        head: Some(head),
        bootstrap_approved_head: approved.map(|s| s.to_string()),
        ..AnalysisRequest::default()
    }
}

#[test]
fn bootstrap_accepts_only_the_full_matching_head() {
    let (_dir, root, head) = bootstrap_repo(None);
    let outcome = run_contract_change(bootstrap_request(root.clone(), head.clone(), Some(&head)));
    assert!(outcome.report.diagnostics.iter().any(|d| d.id == "LIC064"));
    assert!(!outcome.report.diagnostics.iter().any(|d| d.id == "LIC060"));

    for bad in [
        &head[..7],
        "1111111111111111111111111111111111111111",
        "true",
        "*",
        "",
    ] {
        let outcome = run_contract_change(bootstrap_request(root.clone(), head.clone(), Some(bad)));
        assert!(
            outcome.report.diagnostics.iter().any(|d| d.id == "LIC060"),
            "approved head {bad:?} should be rejected"
        );
    }
}

#[test]
fn bootstrap_is_rejected_when_base_has_a_contract() {
    let contract = license_contract::contract_to_toml(&license_contract::default_contract());
    let (_dir, root, head) = bootstrap_repo(Some(&contract));
    let outcome = run_contract_change(bootstrap_request(root, head.clone(), Some(&head)));
    assert!(outcome
        .report
        .diagnostics
        .iter()
        .any(|d| d.id == "LIC060" && d.title.contains("Bootstrap")));
}

#[test]
fn bootstrap_is_rejected_when_base_contract_was_deleted() {
    let contract = license_contract::contract_to_toml(&license_contract::default_contract());
    let (_dir, root, _head) = bootstrap_repo(Some(&contract));
    std::fs::remove_file(root.join("license.contract.toml")).unwrap();
    git(&root, &["add", "-A"]);
    git(
        &root,
        &[
            "-c",
            "user.email=test@example.invalid",
            "-c",
            "user.name=Test",
            "commit",
            "-q",
            "-m",
            "delete contract",
        ],
    );
    let head = git(&root, &["rev-parse", "HEAD"]);
    std::fs::write(
        root.join("license.contract.toml"),
        license_contract::contract_to_toml(&license_contract::default_contract()),
    )
    .unwrap();
    let outcome = run_contract_change(bootstrap_request(root, head.clone(), Some(&head)));
    assert!(outcome
        .report
        .diagnostics
        .iter()
        .any(|d| d.id == "LIC060" && d.title.contains("deleted")));
}

#[test]
fn exception_does_not_hide_with_exception_state() {
    let (_dir, root) = project_fixture();
    let dep_manifest = root.join("vendor/gpl-dep/Cargo.toml");
    let text = std::fs::read_to_string(&dep_manifest).unwrap().replace(
        "license = \"GPL-3.0-only\"",
        "license = \"GPL-2.0-only WITH Classpath-exception-2.0\"",
    );
    std::fs::write(&dep_manifest, text).unwrap();
    let contract = std::fs::read_to_string(root.join("strict.toml")).unwrap()
        + r#"

[[exceptions]]
id = "EX-WITH"
path = "vendor/gpl-dep/Cargo.toml"
reason = "test exception"

[exceptions.approval]
approver = "owner"
role = "owner"
"#;
    std::fs::write(root.join("with-exception.toml"), contract).unwrap();
    let mut req = request(root);
    req.contract_path = "with-exception.toml".into();
    let outcome = run_check(req);
    assert!(outcome.report.diagnostics.iter().any(|d| d.id == "LIC034"));
    assert!(outcome
        .report
        .diagnostics
        .iter()
        .any(|d| d.id == "LIC033" && d.title.contains("exception was not analyzed")));
}

#[test]
fn exception_bound_to_another_head_does_not_suppress() {
    let (_dir, root) = project_fixture();
    let contract = std::fs::read_to_string(root.join("strict.toml")).unwrap()
        + r#"

[[exceptions]]
id = "EX-OLD"
path = "vendor/gpl-dep/Cargo.toml"
reason = "stale exception"
target_head = "1111111111111111111111111111111111111111"

[exceptions.approval]
approver = "owner"
role = "owner"
"#;
    std::fs::write(root.join("stale-exception.toml"), contract).unwrap();
    let mut req = request(root);
    req.contract_path = "stale-exception.toml".into();
    let outcome = run_check(req);
    assert!(outcome.report.diagnostics.iter().any(|d| d.id == "LIC062"));
    assert!(outcome
        .report
        .diagnostics
        .iter()
        .any(|d| d.id == "LIC030" && d.message.contains("gpl-dep")));
}

#[test]
fn exception_suppresses_only_the_terms_it_targets() {
    let (_dir, root) = project_fixture();
    let dep_manifest = root.join("vendor/gpl-dep/Cargo.toml");
    let text = std::fs::read_to_string(&dep_manifest).unwrap().replace(
        "license = \"GPL-3.0-only\"",
        "license = \"MIT AND GPL-3.0-only\"",
    );
    std::fs::write(&dep_manifest, text).unwrap();
    let contract = std::fs::read_to_string(root.join("strict.toml")).unwrap()
        + r#"

[[exceptions]]
id = "EX-MIT-ONLY"
license = "MIT"
package = "gpl-dep"
reason = "targets MIT only"

[exceptions.approval]
approver = "owner"
role = "owner"
"#;
    std::fs::write(root.join("and-exception.toml"), contract).unwrap();
    let mut req = request(root);
    req.contract_path = "and-exception.toml".into();
    let outcome = run_check(req);
    // The GPL term is not covered by the MIT exception and must still block.
    assert!(outcome
        .report
        .diagnostics
        .iter()
        .any(|d| d.id == "LIC030" && d.message.contains("gpl-dep")));
}

#[test]
fn low_confidence_license_candidate_does_not_satisfy_a_declaration() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("low-confidence");
    std::fs::create_dir_all(&root).unwrap();
    std::fs::copy(
        workspace_root().join("fixtures/licenses/bsd-4-clause.txt"),
        root.join("LICENSE"),
    )
    .unwrap();
    std::fs::write(
        root.join("Cargo.toml"),
        "[package]\nname=\"low\"\nversion=\"0.1.0\"\nlicense=\"BSD-3-Clause\"\n",
    )
    .unwrap();
    std::fs::write(
        root.join("license.contract.toml"),
        r#"
schema_version = "1"
project_license = "MIT"
[policy]
allowed = ["BSD-3-Clause"]
"#,
    )
    .unwrap();
    let outcome = run_scan(AnalysisRequest {
        root,
        ..AnalysisRequest::default()
    });
    let scan = outcome.scan.unwrap();
    let license = scan
        .license_files
        .iter()
        .find(|f| f.path == "LICENSE")
        .expect("LICENSE analyzed");
    assert!(license
        .detected
        .iter()
        .all(|m| m.confidence == license_core::detect::Confidence::Low));
    assert!(scan
        .diagnostics
        .iter()
        .any(|d| d.id == "LIC010" && d.title.contains("Unconfirmed")));
    assert!(scan
        .diagnostics
        .iter()
        .any(|d| { d.id == "LIC012" && d.title.contains("low-confidence") }));
}

#[test]
fn file_level_policy_classifies_denied_not_covered_and_conditional() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("files");
    std::fs::create_dir_all(root.join("src")).unwrap();
    std::fs::copy(
        workspace_root().join("fixtures/licenses/MIT.txt"),
        root.join("LICENSE"),
    )
    .unwrap();
    for (name, id) in [
        ("a.rs", "GPL-3.0-only"),
        ("b.rs", "BSD-4-Clause"),
        ("c.rs", "MPL-2.0"),
        ("d.rs", "MIT"),
    ] {
        std::fs::write(
            root.join("src").join(name),
            format!("// SPDX-License-Identifier: {id}\nfn x() {{}}\n"),
        )
        .unwrap();
    }
    std::fs::write(
        root.join("license.contract.toml"),
        r#"
schema_version = "1"
project_license = "MIT"
[policy]
allowed = ["MIT"]
denied = ["GPL-3.0-only"]
[[policy.conditional]]
license = "MPL-2.0"
conditions = ["provide source"]
obligations = ["SOURCE_FILES"]
[analysis]
dependencies = false
[coverage]
min_files = 1
require_dependency_analysis = false
"#,
    )
    .unwrap();
    let outcome = run_check(AnalysisRequest {
        root,
        ..AnalysisRequest::default()
    });
    let find = |id: &str, path: &str| {
        outcome
            .report
            .diagnostics
            .iter()
            .any(|d| d.id == id && d.location.path.as_deref() == Some(path))
    };
    assert!(find("LIC030", "src/a.rs"), "denied header not reported");
    assert!(
        find("LIC032", "src/b.rs"),
        "not-covered header not reported"
    );
    assert!(
        find("LIC031", "src/c.rs"),
        "conditional header not reported"
    );
    assert!(!find("LIC030", "src/d.rs"));
    assert!(!find("LIC032", "src/d.rs"));
    assert!(!find("LIC031", "src/d.rs"));
}

#[test]
fn license_carriers_are_text_documents_and_structured_license_info_is_parsed() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("project");
    std::fs::create_dir_all(root.join("src")).unwrap();
    std::fs::create_dir_all(root.join("scripts")).unwrap();
    std::fs::write(
        root.join("Cargo.toml"),
        "[package]\nname = \"carrier-demo\"\nversion = \"0.1.0\"\nlicense-file = \"COPYRIGHT-CUSTOM\"\n",
    )
    .unwrap();
    // An explicit license-file is authoritative even without a conventional name.
    std::fs::write(
        root.join("COPYRIGHT-CUSTOM"),
        "MIT License\n\nCopyright (c) 2026 Example\n\nPermission is hereby granted, free of charge, to any person obtaining a copy of this software and associated documentation files (the \"Software\"), to deal in the Software without restriction, including without limitation the rights to use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of the Software, and to permit persons to whom the Software is furnished to do so, subject to the following conditions:\n\nThe above copyright notice and this permission notice shall be included in all copies or substantial portions of the Software.\n\nTHE SOFTWARE IS PROVIDED \"AS IS\", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.\n",
    )
    .unwrap();
    // Structured license metadata is a carrier and its expression is extracted.
    std::fs::write(
        root.join("LICENSE.json"),
        r#"{"spdxVersion":"SPDX-2.3","licenseConcluded":"Apache-2.0"}"#,
    )
    .unwrap();
    // A program whose name mentions "license" is not a carrier.
    std::fs::write(
        root.join("scripts/license-analyze.sh"),
        "#!/bin/sh\necho license\n",
    )
    .unwrap();
    // A sub-crate may reference a license file with `..`; it still names a
    // file inside the tree and must be treated as authoritative.
    std::fs::create_dir_all(root.join("crates/inner/src")).unwrap();
    std::fs::write(
        root.join("crates/inner/Cargo.toml"),
        "[package]\nname = \"inner\"\nversion = \"0.1.0\"\nlicense-file = \"../../SUB-LICENSE\"\n",
    )
    .unwrap();
    std::fs::write(root.join("crates/inner/src/lib.rs"), "pub fn y() {}\n").unwrap();
    std::fs::write(
        root.join("SUB-LICENSE"),
        "MIT License\n\nCopyright (c) 2026 Example\n\nPermission is hereby granted, free of charge, to any person obtaining a copy of this software and associated documentation files (the \"Software\"), to deal in the Software without restriction, including without limitation the rights to use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of the Software, and to permit persons to whom the Software is furnished to do so, subject to the following conditions:\n\nThe above copyright notice and this permission notice shall be included in all copies or substantial portions of the Software.\n\nTHE SOFTWARE IS PROVIDED \"AS IS\", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.\n",
    )
    .unwrap();
    std::fs::write(root.join("src/lib.rs"), "pub fn x() {}\n").unwrap();
    // Build output is not source, wherever the target directory lives.
    std::fs::create_dir_all(root.join("fuzz/target/release")).unwrap();
    std::fs::write(
        root.join("fuzz/target/release/blob.rlib"),
        [0u8, 159, 146, 150],
    )
    .unwrap();
    std::fs::create_dir_all(root.join("scripts/__pycache__")).unwrap();
    std::fs::write(
        root.join("scripts/__pycache__/gate.pyc"),
        [0u8, 159, 146, 150],
    )
    .unwrap();

    let mut req = request(root);
    req.contract_path = "missing.toml".into();
    req.require_contract = false;
    let outcome = run_scan(req);
    let scan = outcome.scan.unwrap();
    assert!(
        scan.license_files.iter().any(|f| f.path == "SUB-LICENSE"),
        "a license-file with `..` must resolve inside the tree"
    );
    assert!(
        scan.license_files
            .iter()
            .any(|f| f.path == "COPYRIGHT-CUSTOM"),
        "an explicit license-file must be analyzed: {:?}",
        scan.license_files
            .iter()
            .map(|f| &f.path)
            .collect::<Vec<_>>()
    );
    let structured = scan
        .license_files
        .iter()
        .find(|f| f.path == "LICENSE.json")
        .expect("structured license document");
    assert!(structured
        .header_expressions
        .iter()
        .any(|e| e == "Apache-2.0"));
    assert!(!scan
        .unknown_license_files
        .contains(&"LICENSE.json".to_string()));
    assert!(!scan
        .license_files
        .iter()
        .any(|f| f.path == "scripts/license-analyze.sh"));
    assert!(!outcome.report.diagnostics.iter().any(|d| d
        .location
        .path
        .as_deref()
        .map(|p| p == "scripts/license-analyze.sh")
        .unwrap_or(false)));
    assert!(!scan
        .binary_assets
        .iter()
        .any(|p| p.starts_with("fuzz/target/") || p.starts_with("scripts/__pycache__/")));
}
