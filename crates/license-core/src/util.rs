use sha2::{Digest, Sha256};
use std::path::Path;

/// Hex encoded SHA-256 digest.
pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    format!("{:x}", hasher.finalize())
}

/// Digest of an ordered list of byte slices, with length prefixes so that
/// concatenation is unambiguous.
pub fn sha256_parts(parts: &[&[u8]]) -> String {
    let mut hasher = Sha256::new();
    for part in parts {
        hasher.update((part.len() as u64).to_le_bytes());
        hasher.update(part);
    }
    format!("{:x}", hasher.finalize())
}

/// Display a path relative to a root using forward slashes on every platform.
pub fn display_path(root: &Path, path: &Path) -> String {
    let rel = path.strip_prefix(root).unwrap_or(path);
    rel.components()
        .map(|c| c.as_os_str().to_string_lossy().into_owned())
        .collect::<Vec<_>>()
        .join("/")
}

/// Normalize a path for matching: forward slashes, no leading `./`.
pub fn normalize_rel_path(path: &str) -> String {
    let replaced = path.replace('\\', "/");
    replaced
        .split('/')
        .filter(|part| !part.is_empty() && *part != ".")
        .collect::<Vec<_>>()
        .join("/")
}

/// Validate a git ref before passing it to `git`. It must not look like an
/// option and may only use characters valid in refs.
pub fn validate_git_ref(reference: &str) -> Result<(), String> {
    if reference.is_empty()
        || reference.starts_with('-')
        || reference.contains("..")
        || !reference
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '.' | '_' | '-'))
    {
        return Err(format!("invalid git ref: '{reference}'"));
    }
    Ok(())
}

/// Validate a git object id (short or full SHA-1/SHA-256).
pub fn validate_head_sha(value: &str) -> Result<(), String> {
    if !(7..=64).contains(&value.len()) || !value.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(format!(
            "invalid HEAD '{value}': expected 7-64 hex characters"
        ));
    }
    Ok(())
}

/// Validate a full git object id (40 or 64 hex characters). Short SHAs are
/// rejected where an approval must be unambiguous.
pub fn validate_full_head_sha(value: &str) -> Result<(), String> {
    if (value.len() == 40 || value.len() == 64) && value.chars().all(|c| c.is_ascii_hexdigit()) {
        Ok(())
    } else {
        Err(format!(
            "invalid full HEAD '{value}': expected 40 or 64 hex characters"
        ))
    }
}

/// Deterministic, locale independent lowercase.
pub fn ascii_lower(s: &str) -> String {
    s.chars()
        .map(|c| {
            if c.is_ascii() {
                c.to_ascii_lowercase()
            } else {
                c
            }
        })
        .collect()
}

/// Collapse every run of whitespace into a single space and trim.
pub fn collapse_whitespace(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// First line number (1-based) containing `needle`, if any.
pub fn line_of(haystack: &str, needle: &str) -> Option<u32> {
    let mut offset = 0usize;
    for (idx, line) in haystack.split_inclusive('\n').enumerate() {
        if line.contains(needle) {
            return Some(idx as u32 + 1);
        }
        offset += line.len();
        let _ = offset;
    }
    None
}

/// Quote a value for stable diagnostic text without allowing newlines to break
/// the human readable layout.
pub fn quote_short(s: &str, max: usize) -> String {
    let flat = collapse_whitespace(s);
    if flat.chars().count() <= max {
        format!("\"{flat}\"")
    } else {
        let truncated: String = flat.chars().take(max).collect();
        format!("\"{truncated}...\"")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn digest_is_stable() {
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn part_digest_avoids_concatenation_ambiguity() {
        assert_ne!(sha256_parts(&[b"ab", b"c"]), sha256_parts(&[b"a", b"bc"]));
    }

    #[test]
    fn path_normalization() {
        assert_eq!(normalize_rel_path("./a\\b/./c"), "a/b/c");
    }
}
