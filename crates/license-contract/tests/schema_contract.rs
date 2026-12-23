use license_contract::{default_contract, validate_contract};
use serde_json::Value;

#[test]
fn default_contract_validates_against_schema() {
    let path = format!(
        "{}/../../schemas/contract.schema.json",
        env!("CARGO_MANIFEST_DIR")
    );
    let schema: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let contract = default_contract();
    validate_contract(&contract).unwrap();
    let instance = serde_json::to_value(&contract).unwrap();
    let compiled = jsonschema::JSONSchema::compile(&schema).unwrap();
    let validation = compiled.validate(&instance);
    if let Err(errors) = validation {
        let messages: Vec<String> = errors.map(|e| e.to_string()).collect();
        panic!("schema validation failed:\n{}", messages.join("\n"));
    };
}
