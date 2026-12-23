use license_core::detect::classify_license_text;
use serde_json::Value;
use std::path::PathBuf;

fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

#[test]
fn detection_golden() {
    let root = workspace_root();
    let golden: Value = serde_json::from_str(
        &std::fs::read_to_string(root.join("fixtures/golden/detection.json")).unwrap(),
    )
    .unwrap();
    let mut checked = 0;
    for case in golden["cases"].as_array().unwrap() {
        let file = case["file"].as_str().unwrap();
        let text = std::fs::read_to_string(root.join(file)).unwrap();
        let analysis = classify_license_text(&text);
        let mut ids: Vec<String> = analysis.ids();
        ids.sort();
        ids.dedup();
        let mut expected: Vec<String> = case["ids"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap().to_string())
            .collect();
        expected.sort();
        assert_eq!(ids, expected, "license ids mismatch for {file}");
        let mut custom: Vec<String> = analysis
            .custom_terms
            .iter()
            .map(|t| t.category.clone())
            .collect();
        custom.sort();
        custom.dedup();
        let mut expected_custom: Vec<String> = case["custom"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap().to_string())
            .collect();
        expected_custom.sort();
        assert_eq!(custom, expected_custom, "custom terms mismatch for {file}");
        assert_eq!(
            analysis.modified_standard_text,
            case["modified"].as_bool().unwrap(),
            "modified flag mismatch for {file}"
        );
        checked += 1;
    }
    assert_eq!(checked, 6);
}
