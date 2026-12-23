use license_contract::{contract_to_toml, default_contract};
use license_core::fsutil::SafeRoot;
use license_core::provenance::{empty_ledger, ledger_to_toml};

#[derive(Debug, thiserror::Error)]
pub enum InitError {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("path error: {0}")]
    Path(String),
    #[error("{0} already exists; use --force to overwrite")]
    Exists(String),
}

pub const DEFAULT_CONTRACT_PATH: &str = "license.contract.toml";
pub const DEFAULT_PROVENANCE_PATH: &str = "provenance.toml";

/// Create a minimal contract and provenance ledger. Never overwrites an
/// existing file unless `force` is true.
pub fn init_project(root: &std::path::Path, force: bool) -> Result<Vec<String>, InitError> {
    let root = SafeRoot::new(root).map_err(|e| InitError::Path(e.to_string()))?;
    let targets = [
        (DEFAULT_CONTRACT_PATH, contract_to_toml(&default_contract())),
        (DEFAULT_PROVENANCE_PATH, ledger_to_toml(&empty_ledger())),
    ];
    // Check every target before writing anything: no partial initialization.
    let mut resolved = Vec::new();
    for (rel, contents) in targets {
        let path = root
            .resolve_for_write(rel)
            .map_err(|e| InitError::Path(e.to_string()))?;
        if path.exists() && !force {
            return Err(InitError::Exists(rel.to_string()));
        }
        resolved.push((rel, path, contents));
    }
    let mut written = Vec::new();
    for (rel, path, contents) in resolved {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(&path, contents)?;
        written.push(rel.to_string());
    }
    Ok(written)
}
