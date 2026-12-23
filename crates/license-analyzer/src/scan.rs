use license_contract::Contract;
use license_core::detect::{
    cargo_license_declarations, classify_license_text, copyright_lines, find_spdx_headers,
    find_spdx_headers_in_source, is_source_extension, is_structured_carrier, license_file_kind,
    structured_license_expressions, CargoLicenseDeclaration, Confidence, CustomTerm,
    LicenseFileKind, TextMatch,
};
use license_core::diagnostic::{
    Diagnostic, Disposition, Location, Scope, ScopeExclusion, ScopeLimits, Severity,
    UnsupportedArea,
};
use license_core::fsutil::{read_text, walk, SafeRoot, WalkOptions};
use license_core::spdx_expr::{parse_lenient, ParsedExpression};
use license_core::util::normalize_rel_path;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::path::Path;

#[derive(Debug, Clone)]
pub struct ScanOptions {
    pub max_file_bytes: u64,
    pub header_scan_bytes: u64,
    pub max_files: usize,
}

impl Default for ScanOptions {
    fn default() -> Self {
        Self {
            max_file_bytes: 8 * 1024 * 1024,
            header_scan_bytes: 16 * 1024,
            max_files: 200_000,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LicenseFileEvidence {
    pub path: String,
    pub kind: String,
    pub detected: Vec<TextMatch>,
    pub header_expressions: Vec<String>,
    pub custom_terms: Vec<CustomTerm>,
    pub modified_standard_text: bool,
    pub copyright: Vec<String>,
    pub bytes: u64,
    pub invalid_utf8: bool,
    pub truncated: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceHeaderEvidence {
    pub path: String,
    pub expression: String,
    pub line: u32,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ScanResult {
    pub scope: Scope,
    pub input_digest: Option<String>,
    pub license_files: Vec<LicenseFileEvidence>,
    pub cargo_declarations: Vec<CargoLicenseDeclaration>,
    pub source_headers: Vec<SourceHeaderEvidence>,
    pub source_files: usize,
    pub source_paths: Vec<String>,
    pub source_files_without_header: usize,
    pub binary_assets: Vec<String>,
    pub unknown_license_files: Vec<String>,
    pub notice_present: bool,
    pub declared_project_license: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unsupported_note: Option<String>,
    pub diagnostics: Vec<Diagnostic>,
}

impl ScanResult {
    pub fn detected_license_ids(&self) -> BTreeSet<String> {
        self.license_files
            .iter()
            .flat_map(|f| f.detected.iter().map(|m| m.id.clone()))
            .collect()
    }

    /// Record that project-license declaration analysis does not apply when no
    /// Cargo manifest exists (e.g. C/asm projects).
    pub fn scope_unsupported_note(&mut self) {
        self.unsupported_note = Some(
            "no Cargo manifest: project license declaration analysis is not applicable".to_string(),
        );
    }

    pub fn best_confidence(&self) -> Option<Confidence> {
        self.license_files
            .iter()
            .flat_map(|f| f.detected.iter().map(|m| m.confidence))
            .max()
    }
}

fn include_match(rel: &str, include: &[String]) -> bool {
    if include.is_empty() {
        return true;
    }
    let rel = normalize_rel_path(rel);
    include.iter().any(|pattern| {
        glob::Pattern::new(pattern)
            .map(|p| p.matches(&rel) || p.matches_path(Path::new(&rel)))
            .unwrap_or(false)
    })
}

fn kind_name(kind: LicenseFileKind) -> &'static str {
    match kind {
        LicenseFileKind::License => "LICENSE",
        LicenseFileKind::Copying => "COPYING",
        LicenseFileKind::Notice => "NOTICE",
        LicenseFileKind::Unlicense => "UNLICENSE",
        LicenseFileKind::Copyright => "COPYRIGHT",
    }
}

/// Join a manifest-relative reference to the manifest directory, resolving
/// `.` and `..` lexically. A reference that escapes the analysis root is
/// discarded (it cannot name a file inside the scanned tree).
fn join_manifest_relative(base: &str, value: &str) -> Option<String> {
    let mut parts: Vec<&str> = base
        .split('/')
        .filter(|part| !part.is_empty() && *part != ".")
        .collect();
    let normalized = value.replace('\\', "/");
    for part in normalized.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop()?;
            }
            other => parts.push(other),
        }
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts.join("/"))
    }
}

/// `license-file` paths explicitly declared by Cargo manifests in the tree.
///
/// The path is resolved relative to the manifest that declares it. Workspace
/// inheritance is not expanded here: the root manifest's own declaration is
/// collected at the root, which is where the inherited file lives.
fn collect_declared_license_files(
    files: &[license_core::fsutil::WalkedFile],
    max_file_bytes: u64,
) -> BTreeSet<String> {
    let mut declared = BTreeSet::new();
    for file in files {
        if Path::new(&file.relative)
            .file_name()
            .and_then(|n| n.to_str())
            != Some("Cargo.toml")
        {
            continue;
        }
        let Ok(text) = read_text(&file.absolute, max_file_bytes) else {
            continue;
        };
        let Ok(manifest) = text.content.parse::<toml::Value>() else {
            continue;
        };
        let base = Path::new(&file.relative)
            .parent()
            .map(|p| p.to_string_lossy().to_string())
            .unwrap_or_default();
        let mut record = |value: Option<&toml::Value>| {
            if let Some(value) = value.and_then(|v| v.as_str()) {
                if let Some(joined) = join_manifest_relative(&base, value) {
                    declared.insert(joined);
                }
            }
        };
        record(manifest.get("package").and_then(|p| p.get("license-file")));
        record(
            manifest
                .get("workspace")
                .and_then(|w| w.get("package"))
                .and_then(|p| p.get("license-file")),
        );
    }
    declared
}

fn is_binary_asset(rel: &str) -> bool {
    let ext = rel.rsplit('.').next().unwrap_or("").to_ascii_lowercase();
    matches!(
        ext.as_str(),
        "png"
            | "jpg"
            | "jpeg"
            | "gif"
            | "webp"
            | "bmp"
            | "ico"
            | "pdf"
            | "zip"
            | "gz"
            | "xz"
            | "zst"
            | "7z"
            | "woff"
            | "woff2"
            | "ttf"
            | "otf"
            | "rom"
            | "bin"
            | "mp3"
            | "wav"
            | "ogg"
            | "mp4"
            | "so"
            | "dylib"
            | "dll"
            | "exe"
            | "a"
            | "rlib"
    )
}

/// Paths that are never source, regardless of the contract.
const BUILTIN_EXCLUDES: &[(&str, &str)] = &[
    ("target/**", "build artifacts are not source"),
    (
        "**/target/**",
        "nested build artifacts (e.g. fuzz/target) are not source",
    ),
    ("**/__pycache__/**", "interpreter caches are not source"),
    ("**/*.pyc", "interpreter caches are not source"),
    (".git/**", "version control metadata is not source"),
];

/// Scan license evidence in the project tree. Read-only and deterministic.
pub fn scan_project(root: &SafeRoot, contract: &Contract, options: &ScanOptions) -> ScanResult {
    let mut result = ScanResult::default();
    let mut hasher = Sha256::new();
    let mut excludes: Vec<ScopeExclusion> = contract
        .scope
        .exclude
        .iter()
        .map(|e| ScopeExclusion {
            pattern: e.pattern.clone(),
            reason: e.reason.clone(),
            origin: "contract".into(),
        })
        .collect();
    // Build output and interpreter caches are not source and must not be
    // walked: a nested `fuzz/target` is otherwise analyzed as project files.
    for (pattern, reason) in BUILTIN_EXCLUDES {
        excludes.push(ScopeExclusion {
            pattern: (*pattern).into(),
            reason: (*reason).into(),
            origin: "builtin".into(),
        });
    }
    let walk_options = WalkOptions {
        excludes: excludes.clone(),
        max_files: options.max_files,
        max_file_bytes: options.max_file_bytes,
    };
    let walked = match walk(root, &walk_options) {
        Ok(w) => w,
        Err(err) => {
            result.diagnostics.push(
                Diagnostic::new(
                    "LIC001",
                    Severity::Critical,
                    "Analysis tree could not be walked",
                    err.to_string(),
                )
                .disposition(Disposition::MergeBlocker)
                .rationale("An unreadable tree cannot be treated as clean."),
            );
            return result;
        }
    };

    let mut analyzed_files = 0usize;
    let mut analyzed_bytes = 0u64;
    let mut saw_cargo_manifest = false;
    if walked.truncated {
        result.diagnostics.push(
            Diagnostic::new(
                "LIC001",
                Severity::Major,
                "File limit reached",
                format!("analysis stopped after {} files", options.max_files),
            )
            .disposition(Disposition::MergeBlocker)
            .rationale("The analyzed set is incomplete."),
        );
    }
    let walk_errors: Vec<&license_core::diagnostic::ScopeSkip> = walked
        .skipped
        .iter()
        .filter(|s| s.reason.starts_with("walk error") || s.reason.starts_with("metadata error"))
        .collect();
    if !walk_errors.is_empty() {
        result.diagnostics.push(
            Diagnostic::new(
                "LIC001",
                Severity::Major,
                "Part of the tree could not be analyzed",
                format!(
                    "{} entries could not be walked (e.g. {})",
                    walk_errors.len(),
                    walk_errors
                        .iter()
                        .take(3)
                        .map(|s| format!("{}: {}", s.path, s.reason))
                        .collect::<Vec<_>>()
                        .join("; ")
                ),
            )
            .disposition(Disposition::MergeBlocker)
            .detected(format!("{} unreadable entries", walk_errors.len()))
            .rationale(
                "An unreadable subtree can hide license evidence. It is not an empty or clean scope.",
            )
            .suggestion("fix permissions or exclude the subtree explicitly with a reason"),
        );
    }
    let too_large: Vec<&license_core::diagnostic::ScopeSkip> = walked
        .skipped
        .iter()
        .filter(|s| s.reason.starts_with("file too large"))
        .collect();
    if !too_large.is_empty() {
        result.diagnostics.push(
            Diagnostic::new(
                "LIC001",
                Severity::Medium,
                "Files exceeded the size limit",
                format!(
                    "{} files were skipped by the explicit size limit (e.g. {})",
                    too_large.len(),
                    too_large
                        .iter()
                        .take(3)
                        .map(|s| s.path.clone())
                        .collect::<Vec<_>>()
                        .join(", ")
                ),
            )
            .disposition(Disposition::FollowUp)
            .detected(format!("{} oversized files", too_large.len()))
            .rationale(
                "Size limits are recorded in the scope; the skipped files were not analyzed.",
            ),
        );
    }
    if !contract.scope.include.is_empty() {
        excludes.push(ScopeExclusion {
            pattern: contract.scope.include.join(", "),
            reason: "files not matched by scope.include were not analyzed".into(),
            origin: "contract".into(),
        });
    }

    // An explicit `license-file` declaration is authoritative even when the
    // file name is not a conventional license name. It is collected before the
    // main loop so the carrier classification of each file is deterministic.
    let declared_license_files =
        collect_declared_license_files(&walked.files, options.max_file_bytes);

    for file in &walked.files {
        if !include_match(&file.relative, &contract.scope.include) {
            continue;
        }
        let path = &file.absolute;
        let rel = &file.relative;
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_default();

        if is_binary_asset(rel) {
            result.binary_assets.push(rel.clone());
            continue;
        }

        let carrier = license_file_kind(&name).or_else(|| {
            declared_license_files
                .contains(rel)
                .then_some(LicenseFileKind::License)
        });
        if let Some(kind) = carrier {
            match read_text(path, options.max_file_bytes) {
                Ok(text) => {
                    analyzed_files += 1;
                    analyzed_bytes += text.bytes;
                    hasher.update(rel.as_bytes());
                    hasher.update(text.content.as_bytes());
                    if text.invalid_utf8 {
                        result.diagnostics.push(
                            Diagnostic::new(
                                "LIC001",
                                Severity::Medium,
                                "License file is not valid UTF-8",
                                format!(
                                    "{rel} contains invalid UTF-8; analysis used a lossy decode"
                                ),
                            )
                            .at(Location::file(rel))
                            .disposition(Disposition::FollowUp)
                            .detected("invalid UTF-8")
                            .rationale(
                                "Text matching on a lossy decode may miss or misread terms.",
                            ),
                        );
                    }
                    let analysis = classify_license_text(&text.content);
                    let headers = find_spdx_headers(&text.content);
                    let copyright = copyright_lines(&text.content);
                    // Structured metadata (JSON/YAML/TOML/XML) carries license
                    // identifiers as data, not as license prose. Parse them so
                    // that a valid SPDX/license field is not reported as an
                    // unknown license text.
                    let structured = is_structured_carrier(&name);
                    let structured_expressions = if structured {
                        structured_license_expressions(&text.content, &name)
                    } else {
                        Vec::new()
                    };
                    let mut header_expressions: Vec<String> = headers
                        .iter()
                        .map(|h| h.expression.clone())
                        .chain(structured_expressions.iter().cloned())
                        .collect();
                    header_expressions.sort();
                    header_expressions.dedup();
                    let evidence = LicenseFileEvidence {
                        path: rel.clone(),
                        kind: kind_name(kind).to_string(),
                        detected: analysis.matches.clone(),
                        header_expressions,
                        custom_terms: analysis.custom_terms.clone(),
                        modified_standard_text: analysis.modified_standard_text,
                        copyright: copyright.into_iter().map(|(_, l)| l).collect(),
                        bytes: text.bytes,
                        invalid_utf8: text.invalid_utf8,
                        truncated: text.truncated,
                    };
                    if kind == LicenseFileKind::Notice {
                        result.notice_present = true;
                    }
                    if text.content.trim().is_empty() {
                        result.diagnostics.push(
                            Diagnostic::new(
                                "LIC010",
                                Severity::Major,
                                "License file is empty",
                                format!("{rel} is empty"),
                            )
                            .at(Location::file(rel))
                            .disposition(Disposition::MergeBlocker)
                            .detected("empty file")
                            .rationale("An empty license file provides no license terms."),
                        );
                    }
                    let requires_identification = matches!(
                        kind,
                        LicenseFileKind::License
                            | LicenseFileKind::Copying
                            | LicenseFileKind::Unlicense
                    );
                    let has_identification =
                        !analysis.matches.is_empty() || !structured_expressions.is_empty();
                    if requires_identification
                        && structured_expressions.is_empty()
                        && !analysis.matches.is_empty()
                        && analysis
                            .matches
                            .iter()
                            .all(|m| m.confidence == Confidence::Low)
                    {
                        result.unknown_license_files.push(rel.clone());
                        result.diagnostics.push(
                            Diagnostic::new(
                                "LIC010",
                                Severity::Major,
                                "Unconfirmed license text",
                                format!(
                                    "{rel} matched only low-confidence variants ({})",
                                    analysis.ids().join(", ")
                                ),
                            )
                            .at(Location::file(rel))
                            .disposition(Disposition::MergeBlocker)
                            .detected(analysis.ids().join(", "))
                            .rationale(
                                "Variant markers or missing text make this a candidate, not a determination. It is not treated as the matched license.",
                            )
                            .unverified("actual license terms")
                            .suggestion("review the text manually and record the result as a LicenseRef if needed"),
                        );
                    } else if requires_identification && !has_identification {
                        result.unknown_license_files.push(rel.clone());
                        result.diagnostics.push(
                            Diagnostic::new(
                                "LIC010",
                                Severity::Major,
                                "Unknown license text",
                                if structured {
                                    format!(
                                        "{rel} is a structured license document but declares no recognizable license"
                                    )
                                } else {
                                    format!("{rel} did not match any known SPDX license signature")
                                },
                            )
                            .at(Location::file(rel))
                            .disposition(Disposition::MergeBlocker)
                            .detected(format!("{} bytes, no signature match", text.bytes))
                            .rationale(
                                "An unidentified license cannot be assumed permissive. It is not a pass.",
                            )
                            .unverified("license terms and obligations")
                            .suggestion("add the text to a LicenseRef and obtain owner/legal review"),
                        );
                    }
                    // Custom-term and modified-text heuristics only apply to
                    // license prose. On structured metadata they would flag
                    // ordinary field names and URLs.
                    for term in analysis.custom_terms.iter().filter(|_| !structured) {
                        let high_risk = matches!(
                            term.category.as_str(),
                            "COMMERCIAL_USE" | "REDISTRIBUTION" | "AI_USE" | "FIELD_OF_USE"
                        );
                        result.diagnostics.push(
                            Diagnostic::new(
                                "LIC013",
                                if high_risk { Severity::Major } else { Severity::Medium },
                                "Custom license terms detected",
                                format!(
                                    "{rel}:{} {} candidate '{}'",
                                    term.line.unwrap_or(0),
                                    term.category,
                                    term.phrase
                                ),
                            )
                            .at(Location::at(
                                rel,
                                term.line.unwrap_or(1),
                            ))
                            .disposition(if high_risk {
                                Disposition::MergeBlocker
                            } else {
                                Disposition::FollowUp
                            })
                            .detected(format!("{}: {}", term.category, term.phrase))
                            .rationale(
                                "A phrase-based heuristic found wording outside a standard license. \
                                 The meaning is not fully understood by this tool.",
                            )
                            .unverified("legal effect of the custom terms")
                            .suggestion("obtain owner/legal review before distribution"),
                        );
                    }
                    if analysis.modified_standard_text && !structured {
                        result.diagnostics.push(
                            Diagnostic::new(
                                "LIC013",
                                Severity::Medium,
                                "Standard license text appears modified",
                                format!("{rel} matches a standard signature but contains extra restrictive wording"),
                            )
                            .at(Location::file(rel))
                            .disposition(Disposition::FollowUp)
                            .detected("modified standard text")
                            .rationale("A modified standard text may not carry the standard license's permissions."),
                        );
                    }
                    if analysis.matches.len() > 1 {
                        result.diagnostics.push(
                            Diagnostic::new(
                                "LIC010",
                                Severity::Info,
                                "Multiple license signatures in one file",
                                format!(
                                    "{rel}: {}",
                                    analysis.ids().join(", ")
                                ),
                            )
                            .at(Location::file(rel))
                            .disposition(Disposition::Optional)
                            .detected(analysis.ids().join(", "))
                            .rationale("Multiple texts are analyzed as separate license evidence, not as an SPDX expression."),
                        );
                    }
                    result.license_files.push(evidence);
                }
                Err(err) => result.diagnostics.push(
                    Diagnostic::new(
                        "LIC001",
                        Severity::Major,
                        "License file could not be read",
                        format!("{rel}: {err}"),
                    )
                    .at(Location::file(rel))
                    .disposition(Disposition::MergeBlocker)
                    .rationale("An unreadable license file is not an absent obligation."),
                ),
            }
            continue;
        }

        if name.eq_ignore_ascii_case("Cargo.toml") {
            saw_cargo_manifest = true;
            match read_text(path, options.max_file_bytes) {
                Ok(text) => {
                    analyzed_files += 1;
                    analyzed_bytes += text.bytes;
                    hasher.update(rel.as_bytes());
                    hasher.update(text.content.as_bytes());
                    if text.invalid_utf8 {
                        result.diagnostics.push(
                            Diagnostic::new(
                                "LIC011",
                                Severity::Major,
                                "Cargo manifest is not valid UTF-8",
                                format!("{rel} contains invalid UTF-8"),
                            )
                            .at(Location::file(rel))
                            .disposition(Disposition::MergeBlocker),
                        );
                    }
                    match toml::from_str::<toml::Value>(&text.content) {
                        Ok(value) => {
                            result
                                .cargo_declarations
                                .extend(cargo_license_declarations(rel, &value));
                        }
                        Err(err) => result.diagnostics.push(
                            Diagnostic::new(
                                "LIC011",
                                Severity::Major,
                                "Cargo manifest could not be parsed",
                                format!("{rel}: {err}"),
                            )
                            .at(Location::file(rel))
                            .disposition(Disposition::MergeBlocker)
                            .rationale(
                                "License declarations in an unparsable manifest are unknown.",
                            ),
                        ),
                    }
                }
                Err(err) => result.diagnostics.push(
                    Diagnostic::new(
                        "LIC001",
                        Severity::Major,
                        "Cargo manifest could not be read",
                        format!("{rel}: {err}"),
                    )
                    .at(Location::file(rel))
                    .disposition(Disposition::MergeBlocker),
                ),
            }
            continue;
        }

        let ext = rel.rsplit('.').next().unwrap_or("");
        if is_source_extension(ext) {
            result.source_files += 1;
            result.source_paths.push(rel.clone());
            match read_text(path, options.header_scan_bytes.min(options.max_file_bytes)) {
                Ok(text) => {
                    analyzed_files += 1;
                    analyzed_bytes += text.bytes.min(options.header_scan_bytes);
                    hasher.update(rel.as_bytes());
                    hasher.update(text.content.as_bytes());
                    if text.invalid_utf8 {
                        result.diagnostics.push(
                            Diagnostic::new(
                                "LIC001",
                                Severity::Medium,
                                "Source file is not valid UTF-8",
                                format!("{rel}: header scan used a lossy decode"),
                            )
                            .at(Location::file(rel))
                            .disposition(Disposition::FollowUp)
                            .detected("invalid UTF-8")
                            .rationale("License headers may be misread."),
                        );
                    }
                    let headers = find_spdx_headers_in_source(&text.content);
                    if headers.is_empty() {
                        result.source_files_without_header += 1;
                    }
                    for header in headers {
                        result.source_headers.push(SourceHeaderEvidence {
                            path: rel.clone(),
                            expression: header.expression,
                            line: header.line,
                        });
                    }
                }
                Err(err) => {
                    result.diagnostics.push(
                        Diagnostic::new(
                            "LIC001",
                            Severity::Major,
                            "Source file could not be read",
                            format!("{rel}: {err}"),
                        )
                        .at(Location::file(rel))
                        .disposition(Disposition::MergeBlocker)
                        .rationale("An unreadable source file can hide license headers and code provenance."),
                    );
                }
            }
        }
    }

    // Resolve workspace inheritance for license declarations.
    let workspace_decl = result
        .cargo_declarations
        .iter()
        .find(|d| d.source == "workspace.package")
        .cloned();
    for decl in &mut result.cargo_declarations {
        if decl.inherited {
            if let Some(ws) = &workspace_decl {
                if decl.license.is_none() {
                    decl.license = ws.license.clone();
                }
                if decl.license_file.is_none() {
                    decl.license_file = ws.license_file.clone();
                }
                decl.source = format!("{} (inherited from workspace.package)", decl.source);
            } else {
                result.diagnostics.push(
                    Diagnostic::new(
                        "LIC011",
                        Severity::Major,
                        "Inherited license has no workspace declaration",
                        format!("{} declares license.workspace = true but workspace.package has no license", decl.manifest),
                    )
                    .at(Location::file(&decl.manifest))
                    .disposition(Disposition::MergeBlocker),
                );
            }
        }
    }

    // Project-level declaration (root manifest package first).
    result.declared_project_license = result
        .cargo_declarations
        .iter()
        .find(|d| d.manifest == "Cargo.toml" && d.source == "package")
        .or_else(|| {
            result
                .cargo_declarations
                .iter()
                .find(|d| d.manifest == "Cargo.toml" && d.source.starts_with("workspace.package"))
        })
        .and_then(|d| d.license.clone());

    // LicenseRef declarations are not silently accepted.
    for decl in &result.cargo_declarations {
        if let Some(license) = &decl.license {
            if license.contains("LicenseRef-") && !contract.policy.allow_license_ref {
                result.diagnostics.push(
                    Diagnostic::new(
                        "LIC014",
                        Severity::Medium,
                        "LicenseRef used without allowance",
                        format!("{} declares {license}", decl.manifest),
                    )
                    .at(Location::file(&decl.manifest))
                    .disposition(Disposition::FollowUp)
                    .detected(license.clone())
                    .rationale("A LicenseRef needs an attached license text and explicit policy allowance."),
                );
            }
            match parse_lenient(license) {
                Ok(parsed) => {
                    if let Some(note) = parsed.note {
                        result.diagnostics.push(
                            Diagnostic::new(
                                "LIC011",
                                Severity::Info,
                                "Non-SPDX legacy license declaration",
                                format!("{}: {note}", decl.manifest),
                            )
                            .at(Location::file(&decl.manifest))
                            .disposition(Disposition::FollowUp)
                            .detected(license.clone())
                            .rationale(
                                "Cargo permits arbitrary strings. The legacy slash form is                                  interpreted as OR and the original is retained; this is not \
                                 an SPDX-valid declaration.",
                            ),
                        );
                    }
                }
                Err(err) => result.diagnostics.push(
                    Diagnostic::new(
                        "LIC011",
                        Severity::Major,
                        "Invalid SPDX license declaration",
                        format!("{}: {err}", decl.manifest),
                    )
                    .at(Location::file(&decl.manifest))
                    .disposition(Disposition::MergeBlocker)
                    .detected(license.clone())
                    .rationale("An unparsable declaration cannot be matched against policy."),
                ),
            }
        }
        if let Some(license_file) = &decl.license_file {
            let base = Path::new(&decl.manifest).parent().unwrap_or(Path::new(""));
            let rel = normalize_rel_path(&format!("{}/{}", base.display(), license_file));
            if root.resolve(&rel).is_err() {
                result.diagnostics.push(
                    Diagnostic::new(
                        "LIC012",
                        Severity::Major,
                        "Declared license-file does not exist",
                        format!("{} declares license-file = {license_file}", decl.manifest),
                    )
                    .at(Location::file(&decl.manifest))
                    .disposition(Disposition::MergeBlocker)
                    .detected(rel)
                    .rationale("The project points at a license text that is not present."),
                );
            }
        }
    }

    // Contract target license vs project declaration.
    if let Some(declared) = &result.declared_project_license {
        match (
            ParsedExpression::parse(&contract.project_license),
            parse_lenient(declared).map(|p| p.expression),
        ) {
            (Ok(target), Ok(actual)) => {
                let target_ids = target.license_ids();
                let actual_ids = actual.license_ids();
                if target_ids.is_disjoint(&actual_ids) {
                    result.diagnostics.push(
                        Diagnostic::new(
                            "LIC012",
                            Severity::Major,
                            "Project license declaration contradicts the contract",
                            format!(
                                "contract targets '{}' but Cargo declares '{}'",
                                contract.project_license, declared
                            ),
                        )
                        .at(Location::file("Cargo.toml"))
                        .disposition(Disposition::MergeBlocker)
                        .detected(declared.clone())
                        .rationale("The declared project license and the policy target have no license in common."),
                    );
                } else if contract.project_license != *declared {
                    result.diagnostics.push(
                        Diagnostic::new(
                            "LIC012",
                            Severity::Minor,
                            "Project license declaration differs from the contract",
                            format!(
                                "contract targets '{}', Cargo declares '{}'",
                                contract.project_license, declared
                            ),
                        )
                        .at(Location::file("Cargo.toml"))
                        .disposition(Disposition::FollowUp)
                        .detected(declared.clone())
                        .rationale("The expressions overlap but are not identical."),
                    );
                }
            }
            _ => result.diagnostics.push(
                Diagnostic::new(
                    "LIC011",
                    Severity::Major,
                    "Project license could not be compared",
                    "The contract or Cargo declaration is not a valid SPDX expression.",
                )
                .at(Location::file("Cargo.toml"))
                .disposition(Disposition::MergeBlocker),
            ),
        }
    } else if saw_cargo_manifest {
        result.diagnostics.push(
            Diagnostic::new(
                "LIC012",
                Severity::Minor,
                "No project license declaration found",
                "No package.license or workspace.package.license was found in the root manifest.",
            )
            .at(Location::file("Cargo.toml"))
            .disposition(Disposition::FollowUp)
            .rationale("The project's own license state is unverified."),
        );
    } else {
        result.scope_unsupported_note();
    }

    // Declared expressions vs detected license texts. Low-confidence matches
    // are candidates only and never satisfy a declaration.
    let detected = result.detected_license_ids();
    let detected_confirmed: BTreeSet<String> = result
        .license_files
        .iter()
        .flat_map(|f| {
            f.detected
                .iter()
                .filter(|m| m.confidence != Confidence::Low)
                .map(|m| m.id.clone())
        })
        .collect();
    let root_declared = result.declared_project_license.clone();
    for decl in &result.cargo_declarations {
        let Some(license) = &decl.license else {
            continue;
        };
        let Ok(expr) = parse_lenient(license).map(|p| p.expression) else {
            continue;
        };
        let manifest_dir = Path::new(&decl.manifest)
            .parent()
            .map(|p| p.to_string_lossy().replace('\\', "/"))
            .unwrap_or_default();
        let local: BTreeSet<String> = result
            .license_files
            .iter()
            .filter(|f| {
                manifest_dir.is_empty()
                    || f.path == manifest_dir
                    || f.path.starts_with(&format!("{manifest_dir}/"))
            })
            .flat_map(|f| f.detected.iter().map(|m| m.id.clone()))
            .collect();
        // A package that repeats the workspace-level declaration may inherit
        // the workspace license text.
        let local_confirmed: BTreeSet<String> = result
            .license_files
            .iter()
            .filter(|f| {
                manifest_dir.is_empty()
                    || f.path == manifest_dir
                    || f.path.starts_with(&format!("{manifest_dir}/"))
            })
            .flat_map(|f| {
                f.detected
                    .iter()
                    .filter(|m| m.confidence != Confidence::Low)
                    .map(|m| m.id.clone())
            })
            .collect();
        let inherited = local.is_empty() && root_declared.as_deref() == Some(license.as_str());
        let applicable_all: &BTreeSet<String> = if inherited { &detected } else { &local };
        let applicable: &BTreeSet<String> = if inherited {
            &detected_confirmed
        } else {
            &local_confirmed
        };
        if applicable_all.is_empty() {
            let is_root = decl.manifest == "Cargo.toml";
            result.diagnostics.push(
                Diagnostic::new(
                    "LIC012",
                    if is_root {
                        Severity::Major
                    } else {
                        Severity::Medium
                    },
                    "License declared but no license text found",
                    format!(
                        "{} declares {license} but no license file was identified in its directory",
                        decl.manifest
                    ),
                )
                .at(Location::file(&decl.manifest))
                .disposition(if is_root {
                    Disposition::MergeBlocker
                } else {
                    Disposition::FollowUp
                })
                .detected(license.clone())
                .rationale(
                    "A declaration alone is not the license text required for distribution.",
                ),
            );
            continue;
        }
        if applicable.is_empty() {
            result.diagnostics.push(
                Diagnostic::new(
                    "LIC012",
                    Severity::Medium,
                    "Only low-confidence license candidates found",
                    format!(
                        "{} declares '{}' but the only matching texts are low-confidence variants [{}]",
                        decl.manifest,
                        license,
                        applicable_all.iter().cloned().collect::<Vec<_>>().join(", ")
                    ),
                )
                .at(Location::file(&decl.manifest))
                .disposition(Disposition::FollowUp)
                .detected(license.clone())
                .rationale("A candidate match is not a determination and does not satisfy the declaration."),
            );
            continue;
        }
        let satisfied = expr.evaluate(|term| term.is_license_ref || applicable.contains(&term.id));
        if !satisfied {
            let is_root = decl.manifest == "Cargo.toml";
            result.diagnostics.push(
                Diagnostic::new(
                    "LIC012",
                    if is_root {
                        Severity::Major
                    } else {
                        Severity::Medium
                    },
                    "Declared license does not match the license text",
                    format!(
                        "{} declares '{}' but identified texts are [{}]",
                        decl.manifest,
                        license,
                        applicable.iter().cloned().collect::<Vec<_>>().join(", ")
                    ),
                )
                .at(Location::file(&decl.manifest))
                .disposition(if is_root {
                    Disposition::MergeBlocker
                } else {
                    Disposition::FollowUp
                })
                .detected(license.clone())
                .rationale("The SPDX expression is not satisfied by the detected license texts."),
            );
        }
    }
    if !detected.is_empty() && saw_cargo_manifest {
        for id in &detected {
            let declared = result.cargo_declarations.iter().any(|d| {
                d.license
                    .as_deref()
                    .and_then(|l| ParsedExpression::parse(l).ok())
                    .map(|p| p.license_ids().contains(id))
                    .unwrap_or(false)
            });
            if !declared {
                result.diagnostics.push(
                    Diagnostic::new(
                        "LIC012",
                        Severity::Info,
                        "License text is not declared in any manifest",
                        format!("detected {id} but no Cargo declaration mentions it"),
                    )
                    .disposition(Disposition::Optional)
                    .detected(id.clone())
                    .rationale("The declaration and the shipped text disagree."),
                );
            }
        }
    }

    if contract.policy.require_notice && !result.notice_present {
        result.diagnostics.push(
            Diagnostic::new(
                "LIC015",
                Severity::Major,
                "Required NOTICE file is missing",
                "The contract requires a NOTICE file but none was found.",
            )
            .disposition(Disposition::MergeBlocker)
            .detected("NOTICE not found")
            .rationale("Required notices cannot be shipped if they do not exist."),
        );
    }

    if result.source_files_without_header > 0 {
        result.diagnostics.push(
            Diagnostic::new(
                "LIC016",
                Severity::Info,
                "Source files without an SPDX header",
                format!(
                    "{} of {} source files have no SPDX-License-Identifier header",
                    result.source_files_without_header, result.source_files
                ),
            )
            .disposition(Disposition::Optional)
            .detected(format!("{} files", result.source_files_without_header))
            .rationale(
                "Per-file headers are optional under the project license but reduce provenance clarity.",
            ),
        );
    }

    if !result.binary_assets.is_empty() {
        result.diagnostics.push(
            Diagnostic::new(
                "LIC081",
                Severity::Medium,
                "Binary assets need provenance and license review",
                format!(
                    "{} binary/generated assets found (e.g. {})",
                    result.binary_assets.len(),
                    result.binary_assets
                        .iter()
                        .take(5)
                        .cloned()
                        .collect::<Vec<_>>()
                        .join(", ")
                ),
            )
            .disposition(Disposition::FollowUp)
            .detected(format!("{} assets", result.binary_assets.len()))
            .rationale("License headers cannot be read from binary assets; their provenance must be recorded.")
            .unverified("embedded license text inside binary assets"),
        );
    }

    let excluded = excludes;
    let mut unsupported = Vec::new();
    if !result.binary_assets.is_empty() {
        unsupported.push(UnsupportedArea {
            area: "binary assets".into(),
            reason: "license text inside binary files is not recovered".into(),
        });
    }
    if let Some(note) = &result.unsupported_note {
        unsupported.push(UnsupportedArea {
            area: "project license declaration".into(),
            reason: note.clone(),
        });
    }
    unsupported.push(UnsupportedArea {
        area: "source file bodies".into(),
        reason: "only the header window is scanned for license headers; full-file license inference is out of scope".into(),
    });
    result.scope = Scope {
        root: ".".into(),
        included: contract.scope.include.clone(),
        excluded,
        analyzed_files,
        analyzed_bytes,
        skipped: walked.skipped.clone(),
        unsupported,
        limits: ScopeLimits {
            max_file_bytes: options.max_file_bytes,
            max_files: options.max_files,
        },
    };
    result.input_digest = Some(format!("sha256:{:x}", hasher.finalize()));
    result
}
