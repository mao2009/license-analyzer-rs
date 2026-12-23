//! Minimal, read-only MCP server over stdio.
//!
//! The server shares the same analysis engine as the CLI. It exposes no tool
//! that can edit the contract, approve an exception, change a license or
//! overwrite the provenance ledger. All paths are resolved under a single
//! trusted root; traversal and symlink escapes are rejected.

use license_analyzer::{
    explain, run_check, run_compare, run_dependencies, run_provenance, run_scan,
    run_validate_contract, AnalysisOutcome, AnalysisRequest,
};
use license_core::compat::UseMode;
use license_core::fsutil::SafeRoot;
use serde::Deserialize;
use serde_json::{json, Value};
use std::io::{BufRead, Write};

pub const PROTOCOL_VERSION: &str = "2024-11-05";

#[derive(Debug, thiserror::Error)]
pub enum McpError {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("invalid root: {0}")]
    Root(String),
}

#[derive(Debug, Deserialize)]
struct RpcRequest {
    #[serde(default)]
    id: Option<Value>,
    method: String,
    #[serde(default)]
    params: Value,
}

struct Server {
    root: SafeRoot,
    contract: String,
}

impl Server {
    fn resolve_project(&self, args: &Value) -> Result<std::path::PathBuf, String> {
        let rel = args
            .get("path")
            .and_then(|v| v.as_str())
            .unwrap_or(".")
            .trim();
        let rel = if rel.is_empty() { "." } else { rel };
        self.root
            .resolve(rel)
            .map_err(|e| format!("invalid path '{rel}': {e}"))
    }

    fn request(&self, args: &Value, require_contract: bool) -> Result<AnalysisRequest, String> {
        let root = self.resolve_project(args)?;
        let contract = args
            .get("contract")
            .and_then(|v| v.as_str())
            .unwrap_or(&self.contract)
            .to_string();
        let base_ref = args
            .get("base")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string());
        if let Some(base) = &base_ref {
            validate_git_ref(base)?;
        }
        let head = args
            .get("head")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string());
        if let Some(head) = &head {
            if head.len() < 7 || head.len() > 64 || !head.chars().all(|c| c.is_ascii_hexdigit()) {
                return Err("head must be a git SHA (7-64 hex characters)".into());
            }
        }
        Ok(AnalysisRequest {
            root,
            contract_path: contract,
            provenance_path: args
                .get("provenance")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string()),
            base_ref,
            head,
            offline: true,
            all_features: args
                .get("all_features")
                .and_then(|v| v.as_bool())
                .unwrap_or(false),
            strict: false,
            similarity: None,
            reference: None,
            use_mode: UseMode::StaticLink,
            max_file_bytes: 8 * 1024 * 1024,
            require_contract,
            allow_initial_contract: false,
            cross_language: false,
            approval_evidence: None,
        })
    }

    fn tool_result(&self, name: &str, args: &Value) -> Result<Value, String> {
        match name {
            "scan_licenses" => {
                let outcome = run_scan(self.request(args, false)?);
                Ok(json!({"report": outcome.report}))
            }
            "analyze_dependencies" => {
                let outcome = run_dependencies(self.request(args, false)?);
                Ok(json!({
                    "report": outcome.report,
                    "dependencies": outcome.dependencies,
                }))
            }
            "check_policy" => {
                let outcome = run_check(self.request(args, true)?);
                Ok(policy_value(&outcome))
            }
            "explain_finding" => {
                let id = args
                    .get("id")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| "missing required argument: id".to_string())?;
                match explain(id) {
                    Some(doc) => Ok(serde_json::to_value(doc).map_err(|e| e.to_string())?),
                    None => Err(format!("unknown diagnostic id: {id}")),
                }
            }
            "get_provenance" => {
                let outcome = run_provenance(self.request(args, false)?);
                Ok(json!({
                    "report": outcome.report,
                    "provenance": outcome.provenance,
                }))
            }
            "compare_sources" => {
                let mut request = self.request(args, false)?;
                if let Some(reference) = args.get("reference").and_then(|v| v.as_str()) {
                    let resolved = self
                        .root
                        .resolve(reference)
                        .map_err(|e| format!("invalid reference path: {e}"))?;
                    request.reference = Some(resolved);
                }
                request.cross_language = args
                    .get("cross_language")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                let outcome = run_compare(request, true);
                Ok(json!({
                    "report": outcome.report,
                    "similarity": outcome.similarity,
                }))
            }
            "validate_contract" => {
                let outcome = run_validate_contract(self.request(args, true)?);
                Ok(json!({"report": outcome.report}))
            }
            "get_analysis_scope" => {
                let outcome = run_scan(self.request(args, false)?);
                Ok(json!({
                    "analysis_scope": outcome.report.analysis_scope,
                    "status": outcome.report.status,
                }))
            }
            "get_evidence" => {
                let outcome = run_check(self.request(args, true)?);
                Ok(json!({
                    "evidence": outcome.report.evidence,
                    "status": outcome.report.status,
                }))
            }
            "generate_report" => {
                let outcome = run_check(self.request(args, true)?);
                Ok(json!({"report": outcome.report}))
            }
            other => Err(format!("unknown tool: {other}")),
        }
    }

    fn tools(&self) -> Value {
        let base = json!({
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Project path relative to the server root (default '.')"},
                "contract": {"type": "string", "description": "Contract path relative to the project (default from --contract)"},
                "provenance": {"type": "string", "description": "Provenance ledger path relative to the project"},
                "base": {"type": "string", "description": "Trusted base git ref"},
                "head": {"type": "string", "description": "Candidate HEAD SHA for approval binding"}
            },
            "additionalProperties": false
        });
        let with = |extra: Value| {
            let mut v = base.clone();
            if let (Some(obj), Some(extra)) = (v.as_object_mut(), extra.as_object()) {
                for (k, val) in extra {
                    obj.insert(k.clone(), val.clone());
                }
            }
            v
        };
        json!([
            {"name": "scan_licenses", "description": "Detect license files, Cargo declarations and SPDX headers.", "inputSchema": base},
            {"name": "analyze_dependencies", "description": "Analyze the Cargo dependency graph (offline, read-only).", "inputSchema": with(json!({"all_features": {"type": "boolean"}}))},
            {"name": "check_policy", "description": "Run the full contract policy check.", "inputSchema": base},
            {"name": "explain_finding", "description": "Explain a stable diagnostic id.", "inputSchema": json!({"type": "object", "properties": {"id": {"type": "string"}}, "required": ["id"], "additionalProperties": false})},
            {"name": "get_provenance", "description": "Validate the provenance ledger and coverage.", "inputSchema": base},
            {"name": "compare_sources", "description": "Compare project sources against a reference tree inside the project.", "inputSchema": with(json!({"reference": {"type": "string"}, "cross_language": {"type": "boolean"}}))},
            {"name": "validate_contract", "description": "Validate the license contract.", "inputSchema": base},
            {"name": "get_analysis_scope", "description": "Return the analysis scope (included, excluded, skipped, unsupported).", "inputSchema": base},
            {"name": "get_evidence", "description": "Return HEAD, contract/input digests and tool versions for a check.", "inputSchema": base},
            {"name": "generate_report", "description": "Run the full check and return the report.", "inputSchema": base}
        ])
    }
}

fn policy_value(outcome: &AnalysisOutcome) -> Value {
    json!({
        "report": outcome.report,
        "compatibility": outcome.compatibility,
        "contract_diff": outcome.contract_diff,
    })
}

fn validate_git_ref(reference: &str) -> Result<(), String> {
    if reference.is_empty()
        || reference.starts_with('-')
        || !reference
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '.' | '_' | '-'))
    {
        return Err(format!("invalid git ref: '{reference}'"));
    }
    Ok(())
}

fn error_response(id: Value, code: i64, message: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {"code": code, "message": message}
    })
}

fn handle(server: &Server, request: RpcRequest) -> Option<Value> {
    let id = request.id.clone();
    let respond = |result: Value| {
        id.as_ref()
            .map(|id| json!({"jsonrpc": "2.0", "id": id, "result": result}))
    };
    match request.method.as_str() {
        "initialize" => respond(json!({
            "protocolVersion": PROTOCOL_VERSION,
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "license-analyzer", "version": env!("CARGO_PKG_VERSION")}
        })),
        "notifications/initialized" | "notifications/cancelled" => None,
        "ping" => respond(json!({})),
        "tools/list" => respond(json!({"tools": server.tools()})),
        "tools/call" => {
            let name = request
                .params
                .get("name")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let arguments = request
                .params
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| json!({}));
            if name.is_empty() {
                return id.map(|id| error_response(id, -32602, "missing tool name"));
            }
            match server.tool_result(name, &arguments) {
                Ok(value) => respond(json!({
                    "content": [{"type": "text", "text": serde_json::to_string_pretty(&value).unwrap_or_default()}],
                    "isError": false
                })),
                Err(message) => respond(json!({
                    "content": [{"type": "text", "text": message}],
                    "isError": true
                })),
            }
        }
        other => id.map(|id| error_response(id, -32601, &format!("method not found: {other}"))),
    }
}

/// Run the MCP server until stdin closes.
pub fn serve(root: SafeRoot, contract: String) -> Result<(), McpError> {
    let server = Server { root, contract };
    let stdin = std::io::stdin();
    let mut stdout = std::io::stdout();
    for line in stdin.lock().lines() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        let response = match serde_json::from_str::<RpcRequest>(&line) {
            Ok(request) => handle(&server, request),
            Err(err) => Some(error_response(
                Value::Null,
                -32700,
                &format!("parse error: {err}"),
            )),
        };
        if let Some(response) = response {
            serde_json::to_writer(&mut stdout, &response)?;
            stdout.write_all(b"\n")?;
            stdout.flush()?;
        }
    }
    Ok(())
}
