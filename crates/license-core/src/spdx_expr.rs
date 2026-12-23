//! SPDX license expression handling.
//!
//! Parsing and identifier validation are delegated to the `spdx` crate (the
//! official license list is data, not something this project should
//! reimplement). This module adds a stable, serializable view of the parsed
//! expression and a small evaluation API used by the policy engine.

use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpdxParseError {
    pub input: String,
    pub reason: String,
    pub span: (usize, usize),
}

impl fmt::Display for SpdxParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "invalid SPDX license expression {:?}: {} (at bytes {}..{})",
            self.input, self.reason, self.span.0, self.span.1
        )
    }
}

impl std::error::Error for SpdxParseError {}

/// One license requirement inside an expression.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LicenseTerm {
    /// SPDX identifier, or `LicenseRef-...` / `DocumentRef-...:LicenseRef-...`.
    pub id: String,
    /// `true` when the term used the `+` or `-or-later` form.
    pub or_later: bool,
    /// Exception after `WITH`, if any.
    pub exception: Option<String>,
    /// `true` for non-list references (`LicenseRef` / `DocumentRef`).
    pub is_license_ref: bool,
}

impl LicenseTerm {
    pub fn display(&self) -> String {
        let id = if self.or_later && !self.id.ends_with('+') && !self.id.ends_with("-or-later") {
            format!("{}+", self.id)
        } else {
            self.id.clone()
        };
        match &self.exception {
            Some(ex) => format!("{id} WITH {ex}"),
            None => id,
        }
    }
}

/// Postfix structural node of a parsed expression.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExprNodeView {
    /// Index into [`ParsedExpression::terms`].
    Term(usize),
    And,
    Or,
}

/// Parsed SPDX expression with structural facts retained.
#[derive(Debug, Clone)]
pub struct ParsedExpression {
    original: String,
    terms: Vec<LicenseTerm>,
    operators: Vec<&'static str>,
    nodes: Vec<ExprNodeView>,
}

impl ParsedExpression {
    pub fn parse(input: &str) -> Result<Self, SpdxParseError> {
        let trimmed = input.trim();
        let expression = spdx::Expression::parse(trimmed).map_err(|e| SpdxParseError {
            input: e.original.clone(),
            reason: e.reason.to_string(),
            span: (e.span.start, e.span.end),
        })?;
        let mut terms = Vec::new();
        let mut operators = Vec::new();
        let mut nodes = Vec::new();
        for node in expression.iter() {
            match node {
                spdx::expression::ExprNode::Op(op) => {
                    let op_name = match op {
                        spdx::expression::Operator::And => "AND",
                        spdx::expression::Operator::Or => "OR",
                    };
                    operators.push(op_name);
                    nodes.push(if op_name == "AND" {
                        ExprNodeView::And
                    } else {
                        ExprNodeView::Or
                    });
                }
                spdx::expression::ExprNode::Req(req) => {
                    let index = terms.len();
                    let (id, or_later, is_ref) = match &req.req.license {
                        spdx::LicenseItem::Spdx { id, or_later } => {
                            (id.name.to_string(), *or_later, false)
                        }
                        spdx::LicenseItem::Other(r) => (r.to_string(), false, true),
                    };
                    let exception = req.req.addition.as_ref().map(|a| a.to_string());
                    terms.push(LicenseTerm {
                        id,
                        or_later,
                        exception,
                        is_license_ref: is_ref,
                    });
                    nodes.push(ExprNodeView::Term(index));
                }
            }
        }
        Ok(Self {
            original: trimmed.to_string(),
            terms,
            operators,
            nodes,
        })
    }

    pub fn original(&self) -> &str {
        &self.original
    }

    pub fn terms(&self) -> &[LicenseTerm] {
        &self.terms
    }

    pub fn license_ids(&self) -> BTreeSet<String> {
        self.terms.iter().map(|t| t.id.clone()).collect()
    }

    pub fn has_and(&self) -> bool {
        self.operators.contains(&"AND")
    }

    pub fn has_or(&self) -> bool {
        self.operators.contains(&"OR")
    }

    pub fn has_with(&self) -> bool {
        self.terms.iter().any(|t| t.exception.is_some())
    }

    pub fn has_license_ref(&self) -> bool {
        self.terms.iter().any(|t| t.is_license_ref)
    }

    /// Postfix structure of the expression. Both policy and compatibility
    /// evaluation walk this same structure.
    pub fn nodes(&self) -> &[ExprNodeView] {
        &self.nodes
    }

    /// Evaluate the expression (AND/OR semantics, WITH is carried on the term).
    pub fn evaluate<F>(&self, mut allowed: F) -> bool
    where
        F: FnMut(&LicenseTerm) -> bool,
    {
        let mut stack: Vec<bool> = Vec::new();
        for node in &self.nodes {
            match node {
                ExprNodeView::Term(index) => stack.push(allowed(&self.terms[*index])),
                ExprNodeView::And | ExprNodeView::Or => {
                    let right = stack.pop().unwrap_or(false);
                    let left = stack.pop().unwrap_or(false);
                    stack.push(if *node == ExprNodeView::And {
                        left && right
                    } else {
                        left || right
                    });
                }
            }
        }
        stack.pop().unwrap_or(false)
    }
}

/// Result of parsing a license string that may use a legacy Cargo notation.
#[derive(Debug, Clone)]
pub struct LenientParse {
    pub expression: ParsedExpression,
    pub original: String,
    /// Set when the input was not valid SPDX and was normalized.
    pub normalized: Option<String>,
    pub note: Option<String>,
}

/// Parse an SPDX expression, with one explicitly reported legacy fallback:
/// Cargo manifests historically use `MIT/Apache-2.0` to mean `MIT OR
/// Apache-2.0`. Only slash-separated tokens that each parse as an SPDX
/// identifier are normalized. The original string is always retained and the
/// caller must surface the normalization.
pub fn parse_lenient(input: &str) -> Result<LenientParse, SpdxParseError> {
    let original = input.trim().to_string();
    match ParsedExpression::parse(&original) {
        Ok(expression) => Ok(LenientParse {
            expression,
            original,
            normalized: None,
            note: None,
        }),
        Err(strict_err) => {
            let looks_legacy = !original.is_empty()
                && original.contains('/')
                && !original.chars().any(|c| c.is_whitespace())
                && original.split('/').all(|part| {
                    !part.is_empty()
                        && (is_known_license_id(part) || part.starts_with("LicenseRef-"))
                });
            if !looks_legacy {
                return Err(strict_err);
            }
            let normalized = original.replace('/', " OR ");
            let expression = ParsedExpression::parse(&normalized)?;
            let note = format!(
                "'{original}' is not valid SPDX; interpreted as '{normalized}' using the legacy Cargo slash convention"
            );
            Ok(LenientParse {
                expression,
                original,
                normalized: Some(normalized),
                note: Some(note),
            })
        }
    }
}

/// Version of the bundled SPDX license list.
pub fn spdx_license_list_version() -> &'static str {
    spdx::license_version()
}

/// Validate an SPDX identifier without a full expression.
pub fn is_known_license_id(id: &str) -> bool {
    spdx::license_id(id).is_some()
}

/// Canonical name of a known license id, if recognized.
pub fn canonical_license_name(id: &str) -> Option<String> {
    spdx::license_id(id).map(|l| l.name.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_or_with() {
        let e = ParsedExpression::parse("MIT OR Apache-2.0 WITH LLVM-exception").unwrap();
        assert!(e.has_or());
        assert!(e.has_with());
        assert_eq!(e.terms().len(), 2);
        assert_eq!(e.license_ids().len(), 2);
    }

    #[test]
    fn parses_parentheses_and_license_ref() {
        let e = ParsedExpression::parse("(MIT AND BSD-3-Clause) OR LicenseRef-Acme").unwrap();
        assert!(e.has_and());
        assert!(e.has_or());
        assert!(e.has_license_ref());
        assert!(e.license_ids().contains("LicenseRef-Acme"));
    }

    #[test]
    fn rejects_invalid_expression() {
        assert!(ParsedExpression::parse("MIT OR").is_err());
        assert!(ParsedExpression::parse("Definitely-Not-A-License").is_err());
        assert!(ParsedExpression::parse("").is_err());
    }

    #[test]
    fn evaluates_or_and() {
        let e = ParsedExpression::parse("MIT AND GPL-3.0-only").unwrap();
        assert!(!e.evaluate(|t| t.id == "MIT"));
        assert!(e.evaluate(|t| t.id == "MIT" || t.id == "GPL-3.0-only"));
        let e = ParsedExpression::parse("MIT OR GPL-3.0-only").unwrap();
        assert!(e.evaluate(|t| t.id == "MIT"));
    }

    #[test]
    fn legacy_slash_notation_is_explicit() {
        let p = parse_lenient("MIT/Apache-2.0").unwrap();
        assert_eq!(p.normalized.as_deref(), Some("MIT OR Apache-2.0"));
        assert!(p.note.is_some());
        assert!(parse_lenient("MIT OR").is_err());
        assert!(parse_lenient("Foo/Bar").is_err());
        assert!(parse_lenient("MIT").unwrap().normalized.is_none());
    }

    #[test]
    fn or_later_is_preserved_in_display() {
        let e = ParsedExpression::parse("GPL-2.0-or-later").unwrap();
        let term = &e.terms()[0];
        assert!(term.display().contains("-or-later"));
    }

    #[test]
    fn known_ids() {
        assert!(is_known_license_id("MIT"));
        assert!(!is_known_license_id("NOPE"));
        assert_eq!(canonical_license_name("MIT"), Some("MIT".to_string()));
    }
}
