//! Deterministic license evidence detection.
//!
//! Detection is deliberately conservative: a text is only reported with a
//! confidence level, never as a legal conclusion. Modified standard texts and
//! custom terms are surfaced as candidates for human review.

use crate::util::{ascii_lower, collapse_whitespace, line_of};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Confidence {
    Low,
    Medium,
    High,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TextMatch {
    pub id: String,
    pub confidence: Confidence,
    /// Human readable signature names that matched.
    pub signatures: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustomTerm {
    /// `COMMERCIAL_USE`, `REDISTRIBUTION`, `FIELD_OF_USE`, `AI_USE`,
    /// `ADDITIONAL_CONDITION`.
    pub category: String,
    pub phrase: String,
    pub line: Option<u32>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TextAnalysis {
    pub matches: Vec<TextMatch>,
    pub custom_terms: Vec<CustomTerm>,
    pub is_empty: bool,
    pub normalized_chars: usize,
    /// True when a standard license signature is present together with
    /// phrases that suggest the standard text was modified or extended.
    pub modified_standard_text: bool,
    /// Textual markers suggesting the text is a variant of a standard license.
    pub variant_markers: Vec<String>,
    pub notes: Vec<String>,
}

impl TextAnalysis {
    pub fn ids(&self) -> Vec<String> {
        self.matches.iter().map(|m| m.id.clone()).collect()
    }

    pub fn best_confidence(&self) -> Option<Confidence> {
        self.matches.iter().map(|m| m.confidence).max()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeaderDeclaration {
    /// The expression exactly as written after the colon.
    pub expression: String,
    pub line: u32,
    pub raw: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CargoLicenseDeclaration {
    pub license: Option<String>,
    pub license_file: Option<String>,
    /// `package` or `workspace.package`.
    pub source: String,
    pub manifest: String,
    /// True for `license.workspace = true` style inheritance.
    #[serde(default)]
    pub inherited: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum LicenseFileKind {
    License,
    Copying,
    Notice,
    Unlicense,
    Copyright,
}

/// Classify a file name as a license/notice carrier.
///
/// The classification is name based and deliberately conservative: a text
/// document is a carrier, a program or a build/configuration input is not.
/// Structured documents (`LICENSE.json`, `NOTICE.yaml`, ...) are carriers
/// because their license information is parsed separately by
/// [`structured_license_expressions`]; ordinary metadata such as
/// `package.json` is not a carrier because its name is not a license name.
pub fn license_file_kind(file_name: &str) -> Option<LicenseFileKind> {
    // Only the base name matters: a directory called `licenses/` must not turn
    // every file below it into a carrier.
    let base = file_name.rsplit(['/', '\\']).next().unwrap_or(file_name);
    let lower = base.to_ascii_lowercase();
    let upper = base.to_ascii_uppercase();
    let (stem, extension) = match lower.rsplit_once('.') {
        Some((stem, extension)) => (stem, Some(extension)),
        None => (lower.as_str(), None),
    };

    // Programs and build inputs merely mention the word "license":
    // `license-analyze.sh`, `license_check.py`, `LICENSE.rs`.
    const CODE_EXTENSIONS: &[&str] = &[
        "sh", "bash", "zsh", "fish", "py", "rs", "c", "h", "cc", "cpp", "hpp", "js", "ts", "go",
        "java", "rb", "pl", "ps1", "bat", "cmd", "lua", "php", "cs", "swift", "kt", "scala", "r",
        "jl", "m", "mm", "ini", "cfg", "conf", "lock",
    ];
    if extension
        .map(|ext| CODE_EXTENSIONS.contains(&ext))
        .unwrap_or(false)
    {
        return None;
    }
    // License-adjacent documents are not license grants.
    if [
        "contract", "notes", "audit", "policy", "template", "header", "report",
    ]
    .iter()
    .any(|word| lower.contains(word))
    {
        return None;
    }

    // A carrier name starts with a carrier token and the token is either the
    // whole stem or followed by a separator (`LICENSE-MIT`, `COPYING.LESSER`).
    // This rejects `licensed.txt` and `licensor.json`.
    const TOKENS: &[&str] = &[
        "unlicense",
        "license",
        "licence",
        "copying",
        "notice",
        "copyright",
    ];
    let token = TOKENS.iter().find(|token| stem.starts_with(**token))?;
    let rest = &stem[token.len()..];
    if !(rest.is_empty() || rest.starts_with(['-', '_', '.'])) {
        return None;
    }

    if upper.starts_with("UNLICENSE") {
        Some(LicenseFileKind::Unlicense)
    } else if upper.starts_with("LICENSE") || upper.starts_with("LICENCE") {
        Some(LicenseFileKind::License)
    } else if upper.starts_with("COPYING") {
        Some(LicenseFileKind::Copying)
    } else if upper.starts_with("NOTICE") {
        Some(LicenseFileKind::Notice)
    } else if upper.starts_with("COPYRIGHT") {
        Some(LicenseFileKind::Copyright)
    } else {
        None
    }
}

/// Structured metadata document whose license information is machine readable.
pub fn is_structured_carrier(file_name: &str) -> bool {
    let lower = file_name.to_ascii_lowercase();
    ["json", "yaml", "yml", "toml", "xml", "spdx"]
        .iter()
        .any(|ext| lower.ends_with(&format!(".{ext}")))
}

/// Extract declared license identifiers from a structured metadata document.
///
/// This is evidence extraction, not a compatibility judgement: expressions are
/// returned verbatim and are validated by the caller.
pub fn structured_license_expressions(text: &str, file_name: &str) -> Vec<String> {
    let lower = file_name.to_ascii_lowercase();
    let mut found = Vec::new();
    if lower.ends_with(".json") {
        if let Ok(value) = serde_json::from_str::<serde_json::Value>(text) {
            collect_json(&value, &mut found);
        }
    } else if lower.ends_with(".toml") {
        if let Ok(value) = text.parse::<toml::Value>() {
            collect_toml(&value, &mut found);
        }
    } else {
        collect_yaml_like(text, &mut found);
    }
    found.retain(|value| {
        let value = value.trim();
        !value.is_empty() && value != "NONE" && value != "NOASSERTION" && value.len() <= 200
    });
    found.sort();
    found.dedup();
    found
}

const LICENSE_KEYS: &[&str] = &[
    "license",
    "licenseexpression",
    "license-expression",
    "licenseconcluded",
    "licensedeclared",
    "spdxlicense",
    "licenseid",
    "expression",
];

fn push_expression(value: &str, out: &mut Vec<String>) {
    let value = value.trim().trim_matches(['"', '\'']);
    if !value.is_empty() {
        out.push(value.to_string());
    }
}

fn collect_json(value: &serde_json::Value, out: &mut Vec<String>) {
    match value {
        serde_json::Value::Object(map) => {
            for (key, child) in map {
                let key = key.to_ascii_lowercase();
                if LICENSE_KEYS.contains(&key.as_str()) {
                    match child {
                        serde_json::Value::String(s) => push_expression(s, out),
                        serde_json::Value::Object(map) => {
                            let mut found = false;
                            for id_key in ["id", "name", "expression", "licenseid", "type", "text"]
                            {
                                if let Some(serde_json::Value::String(s)) = map.get(id_key) {
                                    push_expression(s, out);
                                    found = true;
                                }
                            }
                            if !found {
                                collect_json(child, out);
                            }
                        }
                        serde_json::Value::Array(items) => {
                            for item in items {
                                if let serde_json::Value::String(s) = item {
                                    push_expression(s, out);
                                } else {
                                    collect_json(item, out);
                                }
                            }
                        }
                        other => collect_json(other, out),
                    }
                } else {
                    collect_json(child, out);
                }
            }
        }
        serde_json::Value::Array(items) => {
            for item in items {
                collect_json(item, out);
            }
        }
        _ => {}
    }
}

fn collect_toml(value: &toml::Value, out: &mut Vec<String>) {
    match value {
        toml::Value::Table(table) => {
            for (key, child) in table {
                let key = key.to_ascii_lowercase();
                if LICENSE_KEYS.contains(&key.as_str()) {
                    match child {
                        toml::Value::String(s) => push_expression(s, out),
                        toml::Value::Table(table) => {
                            let mut found = false;
                            for id_key in ["id", "name", "expression", "licenseid", "type", "text"]
                            {
                                if let Some(toml::Value::String(s)) = table.get(id_key) {
                                    push_expression(s, out);
                                    found = true;
                                }
                            }
                            if !found {
                                collect_toml(child, out);
                            }
                        }
                        toml::Value::Array(items) => {
                            for item in items {
                                if let toml::Value::String(s) = item {
                                    push_expression(s, out);
                                } else {
                                    collect_toml(item, out);
                                }
                            }
                        }
                        other => collect_toml(other, out),
                    }
                } else {
                    collect_toml(child, out);
                }
            }
        }
        toml::Value::Array(items) => {
            for item in items {
                collect_toml(item, out);
            }
        }
        _ => {}
    }
}

fn collect_yaml_like(text: &str, out: &mut Vec<String>) {
    for line in text.lines() {
        let trimmed = line.trim().trim_start_matches('-').trim();
        if trimmed.starts_with('#') {
            continue;
        }
        let Some((key, value)) = trimmed.split_once(':') else {
            continue;
        };
        if !LICENSE_KEYS.contains(&key.trim().to_ascii_lowercase().as_str()) {
            continue;
        }
        let value = value.trim().trim_matches(['"', '\'']);
        push_expression(value, out);
    }
}

struct Profile {
    id: &'static str,
    /// Minimum normalized length for a high-confidence full-text match.
    min_chars: usize,
    required: &'static [&'static str],
    /// At least one of these distinguishes the variant (e.g. BSD-3 vs BSD-2).
    any: &'static [&'static str],
    /// If any of these appear, the text is not a clean standard license.
    modified_markers: &'static [&'static str],
}

const PROFILES: &[Profile] = &[
    Profile {
        id: "MIT",
        min_chars: 700,
        required: &[
            "permission is hereby granted free of charge",
            "the software is provided as is",
        ],
        any: &[],
        modified_markers: &[
            "shall not be used for commercial",
            "commercial use is prohibited",
            "may not be redistributed",
            "redistribution is prohibited",
            "provided that you",
        ],
    },
    Profile {
        id: "Apache-2.0",
        min_chars: 4000,
        required: &[
            "apache license version 2 0",
            "terms and conditions for use reproduction and distribution",
        ],
        any: &[],
        modified_markers: &[
            "additional restrictions",
            "shall not be used for commercial",
            "commercial use is prohibited",
        ],
    },
    Profile {
        id: "BSD-3-Clause",
        min_chars: 800,
        required: &["redistribution and use in source and binary forms"],
        any: &["neither the name"],
        modified_markers: &[
            "shall not be used for commercial",
            "commercial use is prohibited",
            "may not be redistributed",
        ],
    },
    Profile {
        id: "BSD-2-Clause",
        min_chars: 700,
        required: &["redistribution and use in source and binary forms"],
        any: &[],
        modified_markers: &[
            "shall not be used for commercial",
            "commercial use is prohibited",
            "may not be redistributed",
        ],
    },
    Profile {
        id: "ISC",
        min_chars: 400,
        required: &[
            "permission to use copy modify and or distribute this software for any purpose with or without fee",
        ],
        any: &[],
        modified_markers: &[
            "shall not be used for commercial",
            "commercial use is prohibited",
        ],
    },
    Profile {
        id: "Zlib",
        min_chars: 400,
        required: &[
            "this software is provided as is without any express or implied warranty",
            "altered source versions must be plainly marked",
        ],
        any: &[],
        modified_markers: &[],
    },
    Profile {
        id: "MPL-2.0",
        min_chars: 6000,
        required: &["mozilla public license version 2 0"],
        any: &[],
        modified_markers: &["additional restrictions"],
    },
    Profile {
        id: "AGPL-3.0-only",
        min_chars: 8000,
        required: &["gnu affero general public license version 3"],
        any: &[],
        modified_markers: &[],
    },
    Profile {
        id: "LGPL-3.0-only",
        min_chars: 5000,
        required: &["gnu lesser general public license version 3"],
        any: &[],
        modified_markers: &[],
    },
    Profile {
        id: "LGPL-2.1-only",
        min_chars: 5000,
        required: &["gnu lesser general public license version 2 1"],
        any: &[],
        modified_markers: &[],
    },
    Profile {
        id: "GPL-3.0-only",
        min_chars: 8000,
        required: &["gnu general public license version 3"],
        any: &[],
        modified_markers: &[],
    },
    Profile {
        id: "GPL-2.0-only",
        min_chars: 7000,
        required: &["gnu general public license version 2"],
        any: &[],
        modified_markers: &[],
    },
    Profile {
        id: "Unlicense",
        min_chars: 400,
        required: &[
            "this is free and unencumbered software released into the public domain",
        ],
        any: &[],
        modified_markers: &[],
    },
    Profile {
        id: "CC0-1.0",
        min_chars: 4000,
        required: &["cc0 1 0 universal"],
        any: &[],
        modified_markers: &[],
    },
];

const CUSTOM_TERM_RULES: &[(&str, &[&str])] = &[
    (
        "COMMERCIAL_USE",
        &[
            "non-commercial",
            "noncommercial",
            "not for commercial",
            "commercial use is prohibited",
            "may not be used for commercial",
            "shall not be used for commercial",
            "no commercial use",
        ],
    ),
    (
        "REDISTRIBUTION",
        &[
            "may not be redistributed",
            "redistribution is prohibited",
            "no redistribution",
            "shall not redistribute",
        ],
    ),
    (
        "FIELD_OF_USE",
        &["field of use", "only for use in", "solely for"],
    ),
    (
        "AI_USE",
        &[
            "artificial intelligence",
            "machine learning",
            "ai training",
            "used to train",
            "train any model",
        ],
    ),
    (
        "ADDITIONAL_CONDITION",
        &[
            "additional condition",
            "on the condition that",
            "provided that you",
            "you must also",
            "as an additional term",
        ],
    ),
];

/// Analyze a license text. This is a heuristic classifier over normalized
/// text; it does not understand legal meaning.
pub fn classify_license_text(text: &str) -> TextAnalysis {
    let normalized = normalize_license_text(text);
    let mut analysis = TextAnalysis {
        normalized_chars: normalized.len(),
        is_empty: normalized.is_empty(),
        ..TextAnalysis::default()
    };
    if normalized.is_empty() {
        return analysis;
    }

    for profile in PROFILES {
        let required_hits: Vec<&str> = profile
            .required
            .iter()
            .copied()
            .filter(|p| normalized.contains(p))
            .collect();
        if required_hits.len() != profile.required.len() {
            continue;
        }
        if !profile.any.is_empty() && !profile.any.iter().any(|p| normalized.contains(p)) {
            continue;
        }
        // BSD-2-Clause must not claim a BSD-3 text.
        if profile.id == "BSD-2-Clause" && normalized.contains("neither the name") {
            continue;
        }
        let modified = profile
            .modified_markers
            .iter()
            .any(|m| normalized.contains(m));
        let short = normalized.len() < profile.min_chars;
        let signatures: Vec<String> = required_hits.iter().map(|s| s.to_string()).collect();
        analysis.matches.push(TextMatch {
            id: profile.id.to_string(),
            confidence: if modified || short {
                Confidence::Medium
            } else {
                Confidence::High
            },
            signatures,
        });
        if short {
            analysis.notes.push(format!(
                "{} signature matched but the text is shorter than a complete license; treated as a notice",
                profile.id
            ));
        }
        if modified {
            analysis.modified_standard_text = true;
            analysis.notes.push(format!(
                "text matches the {} signature but contains additional restrictive wording",
                profile.id
            ));
        }
    }

    for (category, phrases) in CUSTOM_TERM_RULES {
        for phrase in *phrases {
            if normalized.contains(phrase) {
                let line = find_phrase_line(text, phrase);
                analysis.custom_terms.push(CustomTerm {
                    category: category.to_string(),
                    phrase: phrase.to_string(),
                    line,
                });
            }
        }
    }

    // Variant markers are evidence that a base signature is not the exact
    // standard license (e.g. BSD-4 has an advertising clause, AGPL is not GPL).
    // Downgrade matches that the marker does not itself explain.
    let markers = variant_markers(&normalized);
    for (marker, _) in &markers {
        analysis.variant_markers.push((*marker).to_string());
    }
    if !markers.is_empty() {
        for m in &mut analysis.matches {
            let explained = markers.iter().all(|(marker, _)| match *marker {
                "affero" => m.id.starts_with("AGPL"),
                "lesser" => m.id.starts_with("LGPL"),
                _ => false,
            });
            if !explained {
                m.confidence = Confidence::Low;
            }
        }
        analysis.notes.push(format!(
            "variant markers found ({}); affected matches are low-confidence candidates, not determinations",
            markers
                .iter()
                .map(|(m, _)| *m)
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }

    if analysis.matches.is_empty() {
        analysis.notes.push(
            "no known SPDX license signature matched; the license text is unknown or heavily modified"
                .to_string(),
        );
    }
    analysis
}

fn variant_markers(normalized: &str) -> Vec<(&'static str, &'static str)> {
    const MARKERS: &[(&str, &str)] = &[
        ("advertising", "advertising materials"),
        ("affero", "affero"),
        ("lesser", "lesser general public"),
        ("eclipse", "eclipse public license"),
        ("zope", "zope public license"),
        ("openssl", "openssl"),
        ("sleepycat", "sleepycat"),
        ("academic-free", "academic free license"),
        ("exception", "exception"),
        ("additional-restriction", "additional restriction"),
        ("additional-term", "additional term"),
        ("modified", "modified version"),
        ("amended", "as amended"),
        ("noncommercial", "noncommercial"),
        ("noncommercial", "non-commercial"),
        ("research-only", "research only"),
    ];
    MARKERS
        .iter()
        .filter(|(_, phrase)| normalized.contains(phrase))
        .map(|(marker, phrase)| (*marker, *phrase))
        .collect()
}

fn normalize_license_text(text: &str) -> String {
    let mut replaced = String::with_capacity(text.len());
    for ch in text.chars() {
        match ch {
            '“' | '”' | '„' | '「' | '」' => replaced.push('"'),
            '‘' | '’' => replaced.push('\''),
            '–' | '—' => replaced.push('-'),
            _ => replaced.push(ch),
        }
    }
    let lower = ascii_lower(&replaced);
    let mut out = String::with_capacity(lower.len());
    for ch in lower.chars() {
        if ch.is_alphanumeric() {
            out.push(ch);
        } else if !out.ends_with(' ') {
            // Whitespace and punctuation both collapse to a single space.
            out.push(' ');
        }
    }
    collapse_whitespace(&out)
}

fn find_phrase_line(text: &str, phrase: &str) -> Option<u32> {
    for (idx, line) in text.lines().enumerate() {
        let normalized = normalize_license_text(line);
        if normalized.contains(phrase) {
            return Some(idx as u32 + 1);
        }
    }
    None
}

/// Strip a leading comment prefix from a line, if present.
fn strip_comment_prefix(line: &str) -> (&str, bool) {
    let trimmed = line.trim_start();
    for prefix in ["//", "/*", "*", "#", "--", "<!--", ";"] {
        if let Some(rest) = trimmed.strip_prefix(prefix) {
            return (rest.trim_start(), true);
        }
    }
    (trimmed, false)
}

/// Extract `SPDX-License-Identifier:` / `SPDX-License-Expression:` headers.
///
/// The marker must be the first token of the (comment) line body. Prose that
/// merely mentions the marker is ignored, and trailing inline comments are
/// stripped. The expression itself is not validated here: the caller reports
/// an invalid expression as `LIC011`.
pub fn find_spdx_headers(text: &str) -> Vec<HeaderDeclaration> {
    let mut out = Vec::new();
    for (idx, line) in text.lines().enumerate() {
        let (body, _in_comment) = strip_comment_prefix(line);
        let lower = ascii_lower(body);
        let marker = ["spdx-license-identifier:", "spdx-license-expression:"]
            .iter()
            .find(|marker| lower.starts_with(*marker));
        let Some(marker) = marker else {
            continue;
        };
        let raw_after = &body[marker.len()..];
        let mut expression = raw_after.trim().to_string();
        for terminator in ["//", "*/", "-->"] {
            if let Some(pos) = expression.find(terminator) {
                expression.truncate(pos);
            }
        }
        let expression = expression.trim().trim_end_matches(';').trim().to_string();
        if !expression.is_empty() {
            out.push(HeaderDeclaration {
                expression,
                line: idx as u32 + 1,
                raw: line.trim().to_string(),
            });
        }
    }
    out
}

/// SPDX headers in source code: the marker must be in a comment line and be
/// the first token of the comment body.
pub fn find_spdx_headers_in_source(text: &str) -> Vec<HeaderDeclaration> {
    find_spdx_headers(text)
        .into_iter()
        .filter(|h| {
            let (_, in_comment) = strip_comment_prefix(&h.raw);
            in_comment
        })
        .collect()
}

/// Extract license declarations from a Cargo manifest value.
pub fn cargo_license_declarations(
    manifest: &str,
    value: &toml::Value,
) -> Vec<CargoLicenseDeclaration> {
    let mut out = Vec::new();
    let mut read = |table: Option<&toml::Value>, source: &str| {
        if let Some(table) = table {
            let license_value = table.get("license");
            let inherited = license_value
                .and_then(|v| v.get("workspace"))
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let license = license_value
                .and_then(|v| v.as_str())
                .map(|s| s.to_string());
            let license_file = table
                .get("license-file")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string());
            if license.is_some() || license_file.is_some() {
                out.push(CargoLicenseDeclaration {
                    license,
                    license_file,
                    source: source.to_string(),
                    manifest: manifest.to_string(),
                    inherited,
                });
            }
        }
    };
    read(value.get("package"), "package");
    read(
        value.get("workspace").and_then(|w| w.get("package")),
        "workspace.package",
    );
    out
}

/// Lines of a text that look like a copyright notice.
pub fn copyright_lines(text: &str) -> Vec<(u32, String)> {
    let mut out = Vec::new();
    for (idx, line) in text.lines().enumerate() {
        let lower = ascii_lower(line);
        if lower.contains("copyright") || lower.contains("(c)") || lower.contains("©") {
            let trimmed = line.trim();
            if !trimmed.is_empty() && trimmed.len() < 400 {
                out.push((idx as u32 + 1, trimmed.to_string()));
            }
        }
    }
    out
}

/// Detect a well-known rare marker used to distinguish a full standard text
/// from a short header. Returns the identifier when the marker is unique.
pub fn distinctive_marker(text: &str) -> Option<&'static str> {
    let normalized = normalize_license_text(text);
    if normalized.contains("apache license version 2 0") {
        Some("Apache-2.0")
    } else if normalized.contains("mozilla public license version 2 0") {
        Some("MPL-2.0")
    } else if normalized.contains("gnu affero general public license version 3") {
        Some("AGPL-3.0-only")
    } else if normalized.contains("gnu lesser general public license version 3") {
        Some("LGPL-3.0-only")
    } else if normalized.contains("gnu lesser general public license version 2 1") {
        Some("LGPL-2.1-only")
    } else if normalized.contains("gnu general public license version 3") {
        Some("GPL-3.0-only")
    } else if normalized.contains("gnu general public license version 2") {
        Some("GPL-2.0-only")
    } else {
        None
    }
}

/// Whether a text contains a standard-license header sentence but is not the
/// full text (useful to avoid claiming a LICENSE file is a complete license).
pub fn looks_like_short_notice(text: &str) -> bool {
    let normalized = normalize_license_text(text);
    normalized.len() < 400
        && (normalized.contains("licensed under")
            || normalized.contains("spdx license identifier")
            || normalized.contains("all rights reserved"))
}

/// Convenience for source headers: find the first SPDX expression in a text.
pub fn first_spdx_header(text: &str) -> Option<HeaderDeclaration> {
    let headers = find_spdx_headers(text);
    headers.into_iter().next()
}

/// Number of lines in a text, saturating.
pub fn line_count(text: &str) -> u32 {
    text.lines().count().min(u32::MAX as usize) as u32
}

/// Helper used by diagnostics: locate an SPDX id in the original text.
pub fn line_of_id(text: &str, id: &str) -> Option<u32> {
    line_of(text, id)
}

/// Source file extensions considered text-bearing source for header scanning.
pub fn is_source_extension(ext: &str) -> bool {
    matches!(
        ext.to_ascii_lowercase().as_str(),
        "rs" | "c"
            | "h"
            | "cc"
            | "cpp"
            | "cxx"
            | "hpp"
            | "hh"
            | "js"
            | "mjs"
            | "cjs"
            | "ts"
            | "tsx"
            | "jsx"
            | "py"
            | "go"
            | "java"
            | "kt"
            | "kts"
            | "swift"
            | "sh"
            | "bash"
            | "zsh"
            | "rb"
            | "php"
            | "cs"
            | "fs"
            | "lua"
            | "pl"
            | "pm"
            | "asm"
            | "s"
            | "inc"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    const MIT_TEXT: &str = "MIT License\n\nCopyright (c) 2026 Example\n\nPermission is hereby granted, free of charge, to any person obtaining a copy of this software...\n\nTHE SOFTWARE IS PROVIDED \"AS IS\", WITHOUT WARRANTY OF ANY KIND.";

    const BSD3_TEXT: &str = "Redistribution and use in source and binary forms, with or without modification, are permitted provided that the following conditions are met:\n\nNeither the name of the copyright holder nor the names of its contributors may be used to endorse or promote products derived from this software.";

    const APACHE_TEXT: &str = "Apache License\nVersion 2.0, January 2004\n\nTERMS AND CONDITIONS FOR USE, REPRODUCTION, AND DISTRIBUTION";

    #[test]
    fn identifies_mit() {
        let a = classify_license_text(MIT_TEXT);
        assert!(a.ids().contains(&"MIT".to_string()));
        assert_eq!(a.best_confidence(), Some(Confidence::Medium)); // short test text is a notice, not a full license
    }

    #[test]
    fn distinguishes_bsd_variants() {
        assert!(classify_license_text(BSD3_TEXT)
            .ids()
            .contains(&"BSD-3-Clause".to_string()));
        assert!(!classify_license_text(BSD3_TEXT)
            .ids()
            .contains(&"BSD-2-Clause".to_string()));
    }

    #[test]
    fn identifies_apache_and_gnu_variants() {
        assert!(classify_license_text(APACHE_TEXT)
            .ids()
            .contains(&"Apache-2.0".to_string()));
        let gpl3 = "GNU AFFERO GENERAL PUBLIC LICENSE Version 3";
        assert_eq!(classify_license_text(gpl3).ids(), vec!["AGPL-3.0-only"]);
        let lgpl3 = "GNU LESSER GENERAL PUBLIC LICENSE Version 3";
        assert_eq!(classify_license_text(lgpl3).ids(), vec!["LGPL-3.0-only"]);
    }

    #[test]
    fn flags_custom_commercial_terms() {
        let text =
            format!("{MIT_TEXT}\n\nThis software shall not be used for commercial purposes.");
        let a = classify_license_text(&text);
        assert!(!a.custom_terms.is_empty());
        assert!(a
            .custom_terms
            .iter()
            .any(|t| t.category == "COMMERCIAL_USE"));
        assert!(a.modified_standard_text);
    }

    #[test]
    fn unknown_text_is_not_identified() {
        let a = classify_license_text("All rights reserved. Do whatever you want.");
        assert!(a.matches.is_empty());
        assert!(!a.is_empty);
    }

    #[test]
    fn empty_text() {
        assert!(classify_license_text("   \n\t").is_empty);
    }

    #[test]
    fn file_name_classification() {
        assert_eq!(license_file_kind("LICENSE"), Some(LicenseFileKind::License));
        assert_eq!(
            license_file_kind("license-mit.txt"),
            Some(LicenseFileKind::License)
        );
        assert_eq!(license_file_kind("COPYING"), Some(LicenseFileKind::Copying));
        assert_eq!(license_file_kind("NOTICE"), Some(LicenseFileKind::Notice));
        assert_eq!(license_file_kind("README.md"), None);
        assert_eq!(license_file_kind("license.contract.toml"), None);
        assert_eq!(license_file_kind("LICENSE-NOTES.md"), None);
        assert_eq!(license_file_kind("docs/license-audit.md"), None);
        // A program whose name mentions "license" is not a license carrier.
        assert_eq!(license_file_kind("scripts/license-analyze.sh"), None);
        assert_eq!(license_file_kind("license_check.py"), None);
        assert_eq!(license_file_kind("LICENSE.rs"), None);
        // A directory named like a license does not make every file a carrier.
        assert_eq!(license_file_kind("licenses/README.txt"), None);
        // Ordinary words that merely start with a token are not carriers.
        assert_eq!(license_file_kind("licensed.txt"), None);
        assert_eq!(license_file_kind("licensor.md"), None);
        // Structured license documents are carriers: their content is parsed.
        assert_eq!(
            license_file_kind("LICENSE.json"),
            Some(LicenseFileKind::License)
        );
        assert_eq!(
            license_file_kind("LICENSE.spdx.json"),
            Some(LicenseFileKind::License)
        );
        assert_eq!(
            license_file_kind("NOTICE.yaml"),
            Some(LicenseFileKind::Notice)
        );
        // ... but package metadata and the project's own contract are not.
        assert_eq!(license_file_kind("package.json"), None);
        assert_eq!(license_file_kind("provenance.toml"), None);
    }

    #[test]
    fn structured_license_information_is_extracted() {
        let json = r#"{
            "name": "demo",
            "license": "MIT OR Apache-2.0",
            "dependencies": { "left-pad": { "license": { "id": "ISC" } } }
        }"#;
        let found = structured_license_expressions(json, "package.json");
        assert_eq!(found, vec!["ISC", "MIT OR Apache-2.0"]);

        let spdx = r#"{
            "spdxVersion": "SPDX-2.3",
            "licenseConcluded": "GPL-2.0-only",
            "hasExtractedLicensingInfos": [{ "licenseId": "LicenseRef-Custom" }]
        }"#;
        let found = structured_license_expressions(spdx, "LICENSE.spdx.json");
        assert_eq!(found, vec!["GPL-2.0-only", "LicenseRef-Custom"]);

        let toml = "[package]\nname = \"x\"\nlicense = \"MIT\"\n";
        assert_eq!(
            structured_license_expressions(toml, "Cargo.toml"),
            vec!["MIT"]
        );

        let spdx_tag_value =
            "SPDXVersion: SPDX-2.3\nLicenseID: LicenseRef-Custom\nLicenseConcluded: MIT\n";
        assert_eq!(
            structured_license_expressions(spdx_tag_value, "LICENSE.spdx"),
            vec!["LicenseRef-Custom", "MIT"]
        );

        let yaml = "name: x\nlicense: BSD-3-Clause\n";
        assert_eq!(
            structured_license_expressions(yaml, "pkg.yaml"),
            vec!["BSD-3-Clause"]
        );

        // A structured file without any license information yields nothing;
        // the caller decides whether that is suspicious.
        assert!(structured_license_expressions("{\"name\":\"x\"}", "x.json").is_empty());
        // NOASSERTION is not a license.
        assert!(structured_license_expressions("license: NOASSERTION\n", "x.yaml").is_empty());
    }

    #[test]
    fn spdx_headers() {
        let h = find_spdx_headers_in_source("// SPDX-License-Identifier: MIT OR Apache-2.0\n");
        assert_eq!(h.len(), 1);
        assert_eq!(h[0].expression, "MIT OR Apache-2.0");
        assert_eq!(h[0].line, 1);
        let h = find_spdx_headers_in_source("/* SPDX-License-Identifier: GPL-3.0-only */");
        assert_eq!(h[0].expression, "GPL-3.0-only");
    }

    #[test]
    fn header_marker_must_lead_the_comment() {
        assert!(
            find_spdx_headers_in_source("// See SPDX-License-Identifier: MIT for details")
                .is_empty()
        );
        let h =
            find_spdx_headers_in_source("// SPDX-License-Identifier: GPL-3.0-only // see COPYING");
        assert_eq!(h.len(), 1);
        assert_eq!(h[0].expression, "GPL-3.0-only");
        // A malformed but marker-leading header is returned so the caller can
        // report LIC011 instead of silently ignoring it.
        let h = find_spdx_headers_in_source("// SPDX-License-Identifier: MIT (see LICENSE)");
        assert_eq!(h.len(), 1);
        assert!(crate::spdx_expr::ParsedExpression::parse(&h[0].expression).is_err());
    }

    #[test]
    fn prose_mentioning_the_marker_is_not_a_header() {
        let text = "/// `SPDX-License-Identifier:` / `SPDX-License-Expression:` headers\nlet x = \"SPDX-License-Identifier: MIT\\n\";";
        assert!(find_spdx_headers_in_source(text).is_empty());
    }

    #[test]
    fn cargo_declarations() {
        let v: toml::Value = toml::from_str(
            "[package]\nname='x'\nlicense='MIT OR Apache-2.0'\nlicense-file='LICENSE'\n",
        )
        .unwrap();
        let d = cargo_license_declarations("Cargo.toml", &v);
        assert_eq!(d.len(), 1);
        assert_eq!(d[0].license.as_deref(), Some("MIT OR Apache-2.0"));
        assert_eq!(d[0].license_file.as_deref(), Some("LICENSE"));
    }

    #[test]
    fn official_spdx_corpus_for_supported_licenses() {
        let supported = [
            "MIT",
            "Apache-2.0",
            "BSD-2-Clause",
            "BSD-3-Clause",
            "ISC",
            "Zlib",
            "MPL-2.0",
            "GPL-2.0-only",
            "GPL-3.0-only",
            "LGPL-2.1-only",
            "LGPL-3.0-only",
            "AGPL-3.0-only",
            "Unlicense",
            "CC0-1.0",
        ];
        let mut checked = 0;
        for id in supported {
            let text = spdx::text::LICENSE_TEXTS
                .iter()
                .find(|(name, _)| *name == id)
                .map(|(_, text)| *text)
                .unwrap_or_else(|| panic!("SPDX corpus has no text for {id}"));
            let analysis = classify_license_text(text);
            assert!(
                analysis.ids().contains(&id.to_string()),
                "official text for {id} was not detected; got {:?}",
                analysis.ids()
            );
            checked += 1;
        }
        assert_eq!(checked, 14);
    }

    #[test]
    fn official_spdx_corpus_cross_match_bound() {
        let supported = [
            "MIT",
            "Apache-2.0",
            "BSD-2-Clause",
            "BSD-3-Clause",
            "ISC",
            "Zlib",
            "MPL-2.0",
            "GPL-2.0-only",
            "GPL-3.0-only",
            "LGPL-2.1-only",
            "LGPL-3.0-only",
            "AGPL-3.0-only",
            "Unlicense",
            "CC0-1.0",
        ];
        let base = |id: &str| {
            id.trim_end_matches("-only")
                .trim_end_matches("-or-later")
                .to_string()
        };
        let supported_bases: Vec<String> = supported.iter().map(|s| base(s)).collect();
        let mut false_positives = Vec::new();
        for (name, text) in spdx::text::LICENSE_TEXTS {
            if supported_bases.iter().any(|b| base(name) == *b) {
                continue;
            }
            let analysis = classify_license_text(text);
            let hits: Vec<String> = analysis
                .matches
                .iter()
                .filter(|m| m.confidence != Confidence::Low)
                .map(|m| m.id.clone())
                .filter(|id| supported.contains(&id.as_str()))
                .collect();
            if !hits.is_empty() {
                false_positives.push(format!("{name}: {hits:?}"));
            }
        }
        // Signature matching is a candidate generator, not a determination.
        // Known high-risk understatements must be downgraded by variant markers.
        for risky in [
            "BSD-4-Clause",
            "OpenSSL",
            "AGPL-1.0",
            "MPL-2.0-no-copyleft-exception",
        ] {
            assert!(
                !false_positives
                    .iter()
                    .any(|f| f.starts_with(&format!("{risky}:"))),
                "high-risk variant {risky} was reported as a supported base license"
            );
        }
        // Recorded bound: 97 of 747 non-supported official texts collide at
        // medium or higher confidence. This is a regression guard, not an
        // accuracy claim.
        assert!(
            false_positives.len() <= 120,
            "cross-match count grew to {}: {:?}",
            false_positives.len(),
            false_positives
        );
    }

    #[test]
    fn copyright_detection() {
        let lines = copyright_lines("Copyright 2020 A\n// (c) B\nno\n");
        assert_eq!(lines.len(), 2);
    }
}
