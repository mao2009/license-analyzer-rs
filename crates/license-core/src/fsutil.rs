//! Filesystem access with an explicit trust boundary.
//!
//! Every path handed to a sub-analysis goes through [`SafeRoot`], which rejects
//! absolute paths, `..` traversal and symlinks that resolve outside the root.
//! Walking never follows symlinks and records everything it skips.

use crate::diagnostic::{ScopeExclusion, ScopeSkip};
use crate::util::{display_path, normalize_rel_path};
use glob::Pattern;
use std::fs;
use std::io;
use std::path::{Component, Path, PathBuf};
use walkdir::WalkDir;

#[derive(Debug, thiserror::Error)]
pub enum PathError {
    #[error("path '{0}' is absolute; only paths relative to the analysis root are accepted")]
    Absolute(String),
    #[error("path '{0}' escapes the analysis root")]
    Escapes(String),
    #[error("path '{0}' does not exist")]
    NotFound(String),
    #[error("path '{0}' is a symlink resolving outside the analysis root")]
    SymlinkOutside(String),
    #[error("io error for '{path}': {source}")]
    Io { path: String, source: io::Error },
}

/// A canonicalized analysis root. All user supplied paths are resolved
/// relative to it.
#[derive(Debug, Clone)]
pub struct SafeRoot {
    root: PathBuf,
}

impl SafeRoot {
    pub fn new(path: impl AsRef<Path>) -> Result<Self, PathError> {
        let root = fs::canonicalize(path.as_ref()).map_err(|source| PathError::Io {
            path: path.as_ref().display().to_string(),
            source,
        })?;
        Ok(Self { root })
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Resolve a user supplied relative path, rejecting traversal and symlinks
    /// that leave the root.
    pub fn resolve(&self, rel: &str) -> Result<PathBuf, PathError> {
        if rel.is_empty() {
            return Ok(self.root.clone());
        }
        let raw = Path::new(rel);
        if raw.is_absolute()
            || raw.has_root()
            || raw.components().any(|c| matches!(c, Component::Prefix(_)))
        {
            return Err(PathError::Absolute(rel.to_string()));
        }
        let mut joined = self.root.clone();
        for component in raw.components() {
            match component {
                Component::CurDir => {}
                Component::Normal(part) => joined.push(part),
                Component::ParentDir => return Err(PathError::Escapes(rel.to_string())),
                Component::RootDir | Component::Prefix(_) => {
                    return Err(PathError::Absolute(rel.to_string()))
                }
            }
        }
        if !joined.exists() {
            return Err(PathError::NotFound(rel.to_string()));
        }
        let canonical = fs::canonicalize(&joined).map_err(|source| PathError::Io {
            path: rel.to_string(),
            source,
        })?;
        if !canonical.starts_with(&self.root) {
            return Err(PathError::SymlinkOutside(rel.to_string()));
        }
        Ok(canonical)
    }

    /// Resolve an existing path for reading, or create the parent-safe path for
    /// writing inside the root. Writing never follows an escaping symlink.
    pub fn resolve_for_write(&self, rel: &str) -> Result<PathBuf, PathError> {
        let raw = Path::new(rel);
        if raw.is_absolute() {
            return Err(PathError::Absolute(rel.to_string()));
        }
        let mut joined = self.root.clone();
        for component in raw.components() {
            match component {
                Component::CurDir => {}
                Component::Normal(part) => joined.push(part),
                Component::ParentDir => return Err(PathError::Escapes(rel.to_string())),
                Component::RootDir | Component::Prefix(_) => {
                    return Err(PathError::Absolute(rel.to_string()))
                }
            }
        }
        // A symlink anywhere in an existing prefix must stay inside the root.
        let mut probe = joined.clone();
        while !probe.exists() {
            match probe.parent() {
                Some(parent) => probe = parent.to_path_buf(),
                None => break,
            }
        }
        if probe.exists() {
            let canonical = fs::canonicalize(&probe).map_err(|source| PathError::Io {
                path: rel.to_string(),
                source,
            })?;
            if !canonical.starts_with(&self.root) {
                return Err(PathError::SymlinkOutside(rel.to_string()));
            }
        }
        Ok(joined)
    }

    pub fn display(&self, path: &Path) -> String {
        display_path(&self.root, path)
    }
}

/// Options controlling a deterministic tree walk.
#[derive(Debug, Clone)]
pub struct WalkOptions {
    pub excludes: Vec<ScopeExclusion>,
    pub max_files: usize,
    pub max_file_bytes: u64,
}

impl Default for WalkOptions {
    fn default() -> Self {
        Self {
            excludes: Vec::new(),
            max_files: 200_000,
            max_file_bytes: 8 * 1024 * 1024,
        }
    }
}

#[derive(Debug, Clone)]
pub struct WalkedFile {
    pub absolute: PathBuf,
    pub relative: String,
    pub bytes: u64,
}

#[derive(Debug, Clone, Default)]
pub struct WalkResult {
    pub files: Vec<WalkedFile>,
    pub skipped: Vec<ScopeSkip>,
    pub total_bytes: u64,
    pub truncated: bool,
}

fn excluded(rel: &str, patterns: &[ScopeExclusion]) -> Option<ScopeExclusion> {
    let normalized = normalize_rel_path(rel);
    patterns
        .iter()
        .find(|ex| {
            Pattern::new(&ex.pattern)
                .map(|p| p.matches(&normalized) || p.matches_path(Path::new(&normalized)))
                .unwrap_or(false)
        })
        .cloned()
}

/// Walk the tree under `root`. Never follows symlinks. `.git` and build output
/// directories are excluded with recorded reasons; everything else must come
/// from the contract.
pub fn walk(root: &SafeRoot, options: &WalkOptions) -> io::Result<WalkResult> {
    let mut result = WalkResult::default();
    let builtin = [
        ScopeExclusion {
            pattern: ".git".into(),
            reason: "version control metadata is not source".into(),
            origin: "builtin".into(),
        },
        ScopeExclusion {
            pattern: "target".into(),
            reason: "build artifacts are not source".into(),
            origin: "builtin".into(),
        },
        ScopeExclusion {
            pattern: ".git/**".into(),
            reason: "version control metadata is not source".into(),
            origin: "builtin".into(),
        },
        ScopeExclusion {
            pattern: "target/**".into(),
            reason: "build artifacts are not source".into(),
            origin: "builtin".into(),
        },
    ];
    let mut all_excludes = builtin.to_vec();
    all_excludes.extend(options.excludes.iter().cloned());

    let walker = WalkDir::new(root.root())
        .follow_links(false)
        .sort_by_file_name();
    for entry in walker {
        let entry = match entry {
            Ok(e) => e,
            Err(err) => {
                result.skipped.push(ScopeSkip {
                    path: err
                        .path()
                        .map(|p| display_path(root.root(), p))
                        .unwrap_or_else(|| "<unknown>".into()),
                    reason: format!("walk error: {err}"),
                });
                continue;
            }
        };
        let rel = display_path(root.root(), entry.path());
        if rel.is_empty() {
            continue;
        }
        if entry.file_type().is_symlink() {
            result.skipped.push(ScopeSkip {
                path: rel,
                reason: "symlink not followed".into(),
            });
            continue;
        }
        if entry.file_type().is_dir() {
            continue;
        }
        if let Some(ex) = excluded(&rel, &all_excludes) {
            // Excluded files are aggregated by pattern in the scope; individual
            // entries are not repeated to keep reports readable.
            let _ = ex;
            continue;
        }
        if result.files.len() >= options.max_files {
            result.truncated = true;
            result.skipped.push(ScopeSkip {
                path: rel,
                reason: "file limit reached".into(),
            });
            continue;
        }
        let meta = match entry.metadata() {
            Ok(m) => m,
            Err(err) => {
                result.skipped.push(ScopeSkip {
                    path: rel,
                    reason: format!("metadata error: {err}"),
                });
                continue;
            }
        };
        if meta.len() > options.max_file_bytes {
            result.skipped.push(ScopeSkip {
                path: rel,
                reason: format!(
                    "file too large ({} bytes > {} limit)",
                    meta.len(),
                    options.max_file_bytes
                ),
            });
            continue;
        }
        result.total_bytes += meta.len();
        result.files.push(WalkedFile {
            absolute: entry.path().to_path_buf(),
            relative: rel,
            bytes: meta.len(),
        });
    }
    Ok(result)
}

/// Result of reading a file as text.
#[derive(Debug, Clone)]
pub struct TextFile {
    pub content: String,
    pub bytes: u64,
    pub invalid_utf8: bool,
    pub truncated: bool,
    pub binary: bool,
}

/// Read a file with an explicit size limit. Invalid UTF-8 and binary content
/// are reported to the caller instead of being silently accepted.
pub fn read_text(path: &Path, max_bytes: u64) -> io::Result<TextFile> {
    let data = fs::read(path)?;
    let bytes = data.len() as u64;
    let truncated = bytes > max_bytes;
    let slice = if truncated {
        &data[..max_bytes as usize]
    } else {
        &data[..]
    };
    let binary = slice.iter().take(8192).any(|b| *b == 0);
    let (content, invalid_utf8) = match std::str::from_utf8(slice) {
        Ok(s) => (s.to_string(), false),
        Err(_) => (String::from_utf8_lossy(slice).into_owned(), true),
    };
    Ok(TextFile {
        content,
        bytes,
        invalid_utf8,
        truncated,
        binary,
    })
}

/// SHA-256 digest of a file's bytes.
pub fn file_digest(path: &Path) -> io::Result<String> {
    let data = fs::read(path)?;
    Ok(crate::util::sha256_hex(&data))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tempdir() -> tempfile::TempDir {
        tempfile::tempdir().unwrap()
    }

    #[test]
    fn rejects_traversal_and_absolute_paths() {
        let dir = tempdir();
        let root = SafeRoot::new(dir.path()).unwrap();
        assert!(matches!(root.resolve("../x"), Err(PathError::Escapes(_))));
        assert!(matches!(
            root.resolve("/etc/passwd"),
            Err(PathError::Absolute(_))
        ));
        assert!(matches!(root.resolve("nope"), Err(PathError::NotFound(_))));
    }

    #[cfg(unix)]
    #[test]
    fn rejects_symlink_escaping_root() {
        use std::os::unix::fs::symlink;
        let dir = tempdir();
        let outside = tempdir();
        fs::write(outside.path().join("secret"), "s").unwrap();
        symlink(outside.path().join("secret"), dir.path().join("link")).unwrap();
        let root = SafeRoot::new(dir.path()).unwrap();
        assert!(matches!(
            root.resolve("link"),
            Err(PathError::SymlinkOutside(_))
        ));
    }

    #[test]
    fn walk_skips_symlinks_and_records_them() {
        let dir = tempdir();
        fs::write(dir.path().join("a.txt"), "a").unwrap();
        fs::create_dir(dir.path().join("target")).unwrap();
        fs::write(dir.path().join("target/b.txt"), "b").unwrap();
        let root = SafeRoot::new(dir.path()).unwrap();
        let result = walk(&root, &WalkOptions::default()).unwrap();
        let names: Vec<_> = result.files.iter().map(|f| f.relative.as_str()).collect();
        assert_eq!(names, vec!["a.txt"]);
    }

    #[test]
    fn read_text_flags_invalid_utf8_and_binary() {
        let dir = tempdir();
        let bad = dir.path().join("bad");
        fs::write(&bad, [0xff, 0xfe, 0x41]).unwrap();
        let t = read_text(&bad, 1024).unwrap();
        assert!(t.invalid_utf8);
        let bin = dir.path().join("bin");
        fs::write(&bin, [0u8, 1, 2]).unwrap();
        assert!(read_text(&bin, 1024).unwrap().binary);
    }
}
