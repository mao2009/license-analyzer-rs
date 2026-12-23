//! Deterministic code similarity analysis.
//!
//! Similarity is a triage signal, not proof. A low score does not prove that no
//! copying happened (reformatting, translation or semantics can hide it), and a
//! high score does not prove infringement. The report records exactly which
//! files, token ranges and options produced a match.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum IdentifierMode {
    /// Map identifiers to their first-appearance index (rename-tolerant).
    Rename,
    /// Erase all identifiers to `ID` (language-crossing comparison).
    Erase,
    /// Keep identifiers as written.
    Keep,
}

#[derive(Debug, Clone)]
pub struct SimilarityOptions {
    pub kgram: usize,
    pub min_match_tokens: usize,
    pub ignore_comments: bool,
    pub identifier_mode: IdentifierMode,
    pub max_tokens_per_file: usize,
}

impl Default for SimilarityOptions {
    fn default() -> Self {
        Self {
            kgram: 7,
            min_match_tokens: 20,
            ignore_comments: true,
            identifier_mode: IdentifierMode::Rename,
            max_tokens_per_file: 2_000_000,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MatchRegion {
    pub source_start_token: usize,
    pub source_end_token: usize,
    pub source_start_line: u32,
    pub source_end_line: u32,
    pub reference_start_token: usize,
    pub reference_end_token: usize,
    pub reference_start_line: u32,
    pub reference_end_line: u32,
    pub tokens: usize,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FileComparison {
    pub source: String,
    pub reference: String,
    pub source_tokens: usize,
    pub reference_tokens: usize,
    /// Jaccard similarity of k-gram sets (0.0..=1.0).
    pub similarity: f64,
    /// Intersection divided by the smaller k-gram set; useful for partial copies.
    pub containment: f64,
    /// Similarity of the literal (number/string) token stream.
    pub literal_similarity: f64,
    pub exact_token_match: bool,
    pub matched_regions: Vec<MatchRegion>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SimilarityReport {
    pub options: SimilarityOptionsView,
    pub sources: Vec<String>,
    pub references: Vec<String>,
    pub comparisons: Vec<FileComparison>,
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SimilarityOptionsView {
    pub kgram: usize,
    pub min_match_tokens: usize,
    pub ignore_comments: bool,
    pub identifier_mode: IdentifierMode,
    pub max_tokens_per_file: usize,
}

impl From<&SimilarityOptions> for SimilarityOptionsView {
    fn from(o: &SimilarityOptions) -> Self {
        Self {
            kgram: o.kgram,
            min_match_tokens: o.min_match_tokens,
            ignore_comments: o.ignore_comments,
            identifier_mode: o.identifier_mode,
            max_tokens_per_file: o.max_tokens_per_file,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Language {
    C,
    Rust,
    PythonLike,
    Generic,
}

fn language_for(path: &str) -> Language {
    let ext = path.rsplit('.').next().unwrap_or("").to_ascii_lowercase();
    match ext.as_str() {
        "c" | "h" | "cc" | "cpp" | "cxx" | "hpp" | "hh" | "inc" => Language::C,
        "rs" => Language::Rust,
        "py" | "sh" | "bash" | "zsh" | "rb" | "pl" | "pm" | "toml" | "yaml" | "yml" => {
            Language::PythonLike
        }
        _ => Language::Generic,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct RawToken {
    text: String,
    kind: TokenKind,
    line: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TokenKind {
    Ident,
    Number,
    Str,
    Punct,
}

fn tokenize(text: &str, language: Language, ignore_comments: bool) -> Vec<RawToken> {
    let chars: Vec<char> = text.chars().collect();
    let mut tokens = Vec::new();
    let mut i = 0usize;
    let mut line = 1u32;
    let hash_comments = matches!(language, Language::PythonLike);
    while i < chars.len() {
        let c = chars[i];
        if c == '\n' {
            line = line.saturating_add(1);
            i += 1;
            continue;
        }
        if c.is_whitespace() {
            i += 1;
            continue;
        }
        // Block comments.
        if c == '/' && i + 1 < chars.len() && chars[i + 1] == '*' {
            let mut j = i + 2;
            while j + 1 < chars.len() && !(chars[j] == '*' && chars[j + 1] == '/') {
                if chars[j] == '\n' {
                    line = line.saturating_add(1);
                }
                j += 1;
            }
            i = (j + 2).min(chars.len());
            if !ignore_comments {
                tokens.push(RawToken {
                    text: "COMMENT".into(),
                    kind: TokenKind::Punct,
                    line,
                });
            }
            continue;
        }
        // Line comments.
        let is_line_comment =
            (c == '/' && i + 1 < chars.len() && chars[i + 1] == '/') || (c == '#' && hash_comments);
        if is_line_comment {
            let mut j = i;
            while j < chars.len() && chars[j] != '\n' {
                j += 1;
            }
            i = j;
            if !ignore_comments {
                tokens.push(RawToken {
                    text: "COMMENT".into(),
                    kind: TokenKind::Punct,
                    line,
                });
            }
            continue;
        }
        if c == '"' || (c == '\'' && looks_like_char_literal(&chars, i)) {
            let quote = c;
            let mut j = i + 1;
            let mut value = String::new();
            while j < chars.len() {
                if chars[j] == '\\' && j + 1 < chars.len() {
                    value.push(chars[j]);
                    value.push(chars[j + 1]);
                    j += 2;
                    continue;
                }
                if chars[j] == quote {
                    break;
                }
                if chars[j] == '\n' {
                    line = line.saturating_add(1);
                }
                value.push(chars[j]);
                j += 1;
            }
            tokens.push(RawToken {
                text: value,
                kind: TokenKind::Str,
                line,
            });
            i = (j + 1).min(chars.len());
            continue;
        }
        if c.is_ascii_digit() {
            let mut j = i;
            while j < chars.len()
                && (chars[j].is_ascii_hexdigit()
                    || matches!(chars[j], 'x' | 'X' | 'b' | 'o' | '_' | '.'))
            {
                j += 1;
            }
            tokens.push(RawToken {
                text: chars[i..j].iter().collect(),
                kind: TokenKind::Number,
                line,
            });
            i = j;
            continue;
        }
        if c.is_alphabetic() || c == '_' {
            let mut j = i;
            while j < chars.len() && (chars[j].is_alphanumeric() || chars[j] == '_') {
                j += 1;
            }
            tokens.push(RawToken {
                text: chars[i..j].iter().collect(),
                kind: TokenKind::Ident,
                line,
            });
            i = j;
            continue;
        }
        tokens.push(RawToken {
            text: c.to_string(),
            kind: TokenKind::Punct,
            line,
        });
        i += 1;
    }
    tokens
}

fn looks_like_char_literal(chars: &[char], i: usize) -> bool {
    // 'a' or '\n' are char literals; 'a (lifetime) is not.
    let mut j = i + 1;
    let mut count = 0;
    while j < chars.len() && count < 4 {
        if chars[j] == '\\' {
            j += 2;
            count += 2;
            continue;
        }
        if chars[j] == '\'' {
            return count > 0;
        }
        if chars[j] == '\n' {
            return false;
        }
        j += 1;
        count += 1;
    }
    false
}

#[derive(Debug, Clone)]
struct Tokenized {
    normalized: Vec<String>,
    lines: Vec<u32>,
    literals: Vec<String>,
    truncated: bool,
}

fn tokenize_normalized(path: &str, text: &str, options: &SimilarityOptions) -> Tokenized {
    let raw = tokenize(text, language_for(path), options.ignore_comments);
    let truncated = raw.len() > options.max_tokens_per_file;
    let raw = if truncated {
        &raw[..options.max_tokens_per_file]
    } else {
        &raw[..]
    };
    let mut ident_map: HashMap<&str, usize> = HashMap::new();
    let mut normalized = Vec::with_capacity(raw.len());
    let mut lines = Vec::with_capacity(raw.len());
    let mut literals = Vec::new();
    for token in raw {
        lines.push(token.line);
        match token.kind {
            TokenKind::Ident => {
                let mapped = match options.identifier_mode {
                    IdentifierMode::Erase => "ID".to_string(),
                    IdentifierMode::Keep => token.text.clone(),
                    IdentifierMode::Rename => {
                        let next = ident_map.len();
                        let index = *ident_map.entry(token.text.as_str()).or_insert(next);
                        format!("I{index}")
                    }
                };
                normalized.push(mapped);
            }
            TokenKind::Number => {
                literals.push(format!("N:{}", token.text));
                normalized.push("NUM".to_string());
            }
            TokenKind::Str => {
                literals.push(format!("S:{}", token.text));
                normalized.push("STR".to_string());
            }
            TokenKind::Punct => normalized.push(token.text.clone()),
        }
    }
    Tokenized {
        normalized,
        lines,
        literals,
        truncated,
    }
}

fn fnv1a(data: &[u8]) -> u64 {
    let mut hash = 0xcbf29ce484222325u64;
    for byte in data {
        hash ^= *byte as u64;
        hash = hash.wrapping_mul(0x100000001b3);
    }
    hash
}

fn window_hashes(tokens: &[String], k: usize) -> Vec<u64> {
    if tokens.len() < k || k == 0 {
        return Vec::new();
    }
    tokens
        .windows(k)
        .map(|window| {
            let mut bytes = Vec::new();
            for token in window {
                bytes.extend_from_slice(token.as_bytes());
                bytes.push(0);
            }
            fnv1a(&bytes)
        })
        .collect()
}

fn jaccard(a: &[u64], b: &[u64]) -> f64 {
    use std::collections::HashSet;
    let sa: HashSet<u64> = a.iter().copied().collect();
    let sb: HashSet<u64> = b.iter().copied().collect();
    if sa.is_empty() && sb.is_empty() {
        return 0.0;
    }
    let inter = sa.intersection(&sb).count() as f64;
    let union = sa.union(&sb).count() as f64;
    if union == 0.0 {
        0.0
    } else {
        inter / union
    }
}

fn containment(a: &[u64], b: &[u64]) -> f64 {
    use std::collections::HashSet;
    let sa: HashSet<u64> = a.iter().copied().collect();
    let sb: HashSet<u64> = b.iter().copied().collect();
    if sa.is_empty() || sb.is_empty() {
        return 0.0;
    }
    let inter = sa.intersection(&sb).count() as f64;
    let min = sa.len().min(sb.len()) as f64;
    inter / min
}

fn matched_regions(
    source: &Tokenized,
    reference: &Tokenized,
    k: usize,
    min_tokens: usize,
) -> Vec<MatchRegion> {
    let mut index: HashMap<u64, Vec<usize>> = HashMap::new();
    for (pos, hash) in window_hashes(&reference.normalized, k)
        .into_iter()
        .enumerate()
    {
        index.entry(hash).or_default().push(pos);
    }
    let mut regions = Vec::new();
    let mut i = 0usize;
    let source_windows = window_hashes(&source.normalized, k);
    let mut consumed_until = 0usize;
    while i < source_windows.len() {
        if i < consumed_until {
            i += 1;
            continue;
        }
        let hash = source_windows[i];
        let Some(positions) = index.get(&hash) else {
            i += 1;
            continue;
        };
        let mut best: Option<(usize, usize)> = None; // (ref_start, length)
        for &ref_start in positions {
            let mut length = k;
            while i + length < source.normalized.len()
                && ref_start + length < reference.normalized.len()
                && source.normalized[i + length] == reference.normalized[ref_start + length]
            {
                length += 1;
            }
            if best.map(|(_, l)| length > l).unwrap_or(true) {
                best = Some((ref_start, length));
            }
        }
        if let Some((ref_start, length)) = best {
            if length >= min_tokens {
                let source_end = i + length;
                regions.push(MatchRegion {
                    source_start_token: i,
                    source_end_token: source_end,
                    source_start_line: source.lines.get(i).copied().unwrap_or(1),
                    source_end_line: source
                        .lines
                        .get(source_end.saturating_sub(1))
                        .copied()
                        .unwrap_or(1),
                    reference_start_token: ref_start,
                    reference_end_token: ref_start + length,
                    reference_start_line: reference.lines.get(ref_start).copied().unwrap_or(1),
                    reference_end_line: reference
                        .lines
                        .get(ref_start + length - 1)
                        .copied()
                        .unwrap_or(1),
                    tokens: length,
                });
                consumed_until = source_end;
                i = source_end;
                continue;
            }
        }
        i += 1;
    }
    regions
}

/// Compare in-memory source and reference files. Paths are used for language
/// detection and reporting only.
pub fn compare_sources(
    sources: &[(String, String)],
    references: &[(String, String)],
    options: &SimilarityOptions,
) -> SimilarityReport {
    let mut notes = Vec::new();
    let k = options.kgram.max(1);
    let tokenized_sources: Vec<(&str, Tokenized)> = sources
        .iter()
        .map(|(p, t)| (p.as_str(), tokenize_normalized(p, t, options)))
        .collect();
    let tokenized_refs: Vec<(&str, Tokenized)> = references
        .iter()
        .map(|(p, t)| (p.as_str(), tokenize_normalized(p, t, options)))
        .collect();

    if tokenized_sources.iter().any(|(_, t)| t.truncated)
        || tokenized_refs.iter().any(|(_, t)| t.truncated)
    {
        notes.push(format!(
            "some files exceeded the token limit ({}) and were compared on a prefix only",
            options.max_tokens_per_file
        ));
    }

    let mut comparisons = Vec::new();
    for (spath, source) in &tokenized_sources {
        let sh = window_hashes(&source.normalized, k);
        for (rpath, reference) in &tokenized_refs {
            if sh.is_empty() || reference.normalized.len() < k {
                continue;
            }
            let rh = window_hashes(&reference.normalized, k);
            let similarity = jaccard(&sh, &rh);
            let contain = containment(&sh, &rh);
            let literal_similarity = jaccard(
                &window_hashes(&source.literals, options.kgram.clamp(1, 4)),
                &window_hashes(&reference.literals, options.kgram.clamp(1, 4)),
            );
            let exact = source.normalized == reference.normalized;
            let regions = matched_regions(source, reference, k, options.min_match_tokens);
            if similarity > 0.0 || contain > 0.0 || exact {
                comparisons.push(FileComparison {
                    source: spath.to_string(),
                    reference: rpath.to_string(),
                    source_tokens: source.normalized.len(),
                    reference_tokens: reference.normalized.len(),
                    similarity: round4(similarity),
                    containment: round4(contain),
                    literal_similarity: round4(literal_similarity),
                    exact_token_match: exact,
                    matched_regions: regions,
                });
            }
        }
    }
    comparisons.sort_by(|a, b| {
        b.containment
            .partial_cmp(&a.containment)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| {
                b.similarity
                    .partial_cmp(&a.similarity)
                    .unwrap_or(std::cmp::Ordering::Equal)
            })
            .then_with(|| (&a.source, &a.reference).cmp(&(&b.source, &b.reference)))
    });

    notes.push(
        "Similarity is a triage signal. Low similarity does not prove absence of copying; \
         high similarity does not prove infringement."
            .to_string(),
    );
    notes.push(format!(
        "Comparison is token-based (k={k}); comments {}; identifier mode {}.",
        if options.ignore_comments {
            "ignored"
        } else {
            "kept"
        },
        match options.identifier_mode {
            IdentifierMode::Rename => "rename-normalized",
            IdentifierMode::Erase => "erased",
            IdentifierMode::Keep => "kept",
        }
    ));

    SimilarityReport {
        options: SimilarityOptionsView::from(options),
        sources: sources.iter().map(|(p, _)| p.clone()).collect(),
        references: references.iter().map(|(p, _)| p.clone()).collect(),
        comparisons,
        notes,
    }
}

fn round4(v: f64) -> f64 {
    (v * 10_000.0).round() / 10_000.0
}

#[cfg(test)]
mod tests {
    use super::*;

    const C_SOURCE: &str = r#"
/* lookup table */
static const int table[4] = {1, 2, 3, 4};
int add(int a, int b) {
    // simple addition
    return a + b;
}
"#;

    #[test]
    fn exact_copy_is_detected() {
        let report = compare_sources(
            &[("a.c".into(), C_SOURCE.into())],
            &[("b.c".into(), C_SOURCE.into())],
            &SimilarityOptions::default(),
        );
        let c = &report.comparisons[0];
        assert!(c.exact_token_match);
        assert_eq!(c.similarity, 1.0);
        assert_eq!(c.containment, 1.0);
    }

    #[test]
    fn renamed_copy_still_matches() {
        let renamed = C_SOURCE.replace("add", "sum").replace("table", "values");
        let report = compare_sources(
            &[("a.c".into(), C_SOURCE.into())],
            &[("b.c".into(), renamed)],
            &SimilarityOptions::default(),
        );
        assert!(report.comparisons[0].similarity > 0.9);
    }

    #[test]
    fn comment_changes_do_not_matter_by_default() {
        let changed = C_SOURCE.replace("// simple addition", "// completely different comment");
        let report = compare_sources(
            &[("a.c".into(), C_SOURCE.into())],
            &[("b.c".into(), changed)],
            &SimilarityOptions::default(),
        );
        assert!(report.comparisons[0].similarity > 0.9);
    }

    #[test]
    fn independent_code_scores_low() {
        let other = r#"
fn parse_config(path: &str) -> Result<Config, Error> {
    let text = read_to_string(path)?;
    let config = toml::from_str(&text)?;
    Ok(config)
}
"#;
        let report = compare_sources(
            &[("a.c".into(), C_SOURCE.into())],
            &[("b.rs".into(), other.into())],
            &SimilarityOptions::default(),
        );
        assert!(report.comparisons.iter().all(|c| c.similarity < 0.5));
    }

    #[test]
    fn partial_copy_has_containment_but_not_full_similarity() {
        let partial = format!(
            "{C_SOURCE}\n{}\n",
            "int unrelated(int x) { return x * 42; }"
        );
        let report = compare_sources(
            &[("a.c".into(), C_SOURCE.into())],
            &[("b.c".into(), partial)],
            &SimilarityOptions::default(),
        );
        let c = &report.comparisons[0];
        assert!(c.containment > 0.9);
        assert!(c.similarity < 1.0);
    }

    #[test]
    fn cross_language_translation_with_erased_identifiers_is_visible() {
        let c = "int add(int a, int b) { return a + b; }";
        let rust = "fn add(a: i32, b: i32) -> i32 { a + b }";
        let mut options = SimilarityOptions {
            kgram: 4,
            min_match_tokens: 4,
            identifier_mode: IdentifierMode::Erase,
            ..SimilarityOptions::default()
        };
        options.ignore_comments = true;
        let report = compare_sources(
            &[("a.c".into(), c.into())],
            &[("b.rs".into(), rust.into())],
            &options,
        );
        // Structural tokens overlap even though declarations differ.
        assert!(!report.comparisons.is_empty());
    }

    #[test]
    fn literals_are_fingerprinted() {
        let report = compare_sources(
            &[("a.c".into(), "static int t[] = {1,2,3,4};".into())],
            &[("b.c".into(), "static int t[] = {1,2,3,4};".into())],
            &SimilarityOptions::default(),
        );
        assert_eq!(report.comparisons[0].literal_similarity, 1.0);
    }

    #[test]
    fn deterministic_output_ordering() {
        let a = compare_sources(
            &[("a.c".into(), C_SOURCE.into())],
            &[
                ("b.c".into(), C_SOURCE.into()),
                ("c.c".into(), C_SOURCE.into()),
            ],
            &SimilarityOptions::default(),
        );
        let b = compare_sources(
            &[("a.c".into(), C_SOURCE.into())],
            &[
                ("c.c".into(), C_SOURCE.into()),
                ("b.c".into(), C_SOURCE.into()),
            ],
            &SimilarityOptions::default(),
        );
        assert_eq!(a.comparisons, b.comparisons);
    }
}
