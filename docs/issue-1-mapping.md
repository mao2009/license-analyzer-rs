# Issue #1 mapping (RePlay3DO audit feedback)

Issue #1 stays **OPEN**: not all acceptance criteria are met. Statuses used:
`IMPLEMENTED` (code exists), `VERIFIED` (tested/observed), `PARTIAL`, `NOT_IMPLEMENTED`,
`DEFERRED`, `BLOCKED`.

## P0: basic analysis and additional terms

| Item | Status | Evidence / gap |
| --- | --- | --- |
| SPDX notation vs source text, custom/additional term detection (commercial, knowledge/RE, acknowledgment, precedence) | PARTIAL | SPDX expression parsing, declaration/text contradiction, phrase-based custom-term candidates. Full semantic matching of every custom clause is not implemented. |
| Accurate AND/OR/WITH evaluation, record selected license | PARTIAL | Structural postfix evaluation with selected branch (`ExpressionAssessment.selected_term_indices`). WITH exceptions are explicitly marked unevaluated, not interpreted. |
| Compatibility vs redistribution obligations separated | IMPLEMENTED | `CompatibilityStatus` + `Obligation` lists + conditions. |
| License text, copyright, NOTICE missing; record version rationale | PARTIAL | Empty/unknown text, NOTICE requirement, copyright lines, lockfile versions. No per-dependency "why this version" rationale document. |
| Dependency totals, classification consistency, duplicates | VERIFIED | Cargo metadata report, duplicate-name diagnostics, lockfile consistency. |

## P1: provenance, history, distribution

| Item | Status | Evidence / gap |
| --- | --- | --- |
| Own vs third-party separation; feature/OS/build/dev/native distinction | PARTIAL | dev/build/optional/target/git/path recorded. Native (`links`) dependencies are not specially audited. |
| Provenance ledger (file, symbol, line, introduced SHA, source SHA, evidence, classification, unknown) | PARTIAL | File/region, origin repository/commit/file/range, license, usage, obligations, evidence, verification, approval. No symbol-level or "introduced SHA" fields. |
| Git history and deleted-code audit separated from HEAD verdict | DEFERRED | Not implemented in v0.1.0. HEAD analysis is separate from history by design. |
| Distribution audit (test ROM vs bundled ROM, static/dynamic link, third-party notices) | PARTIAL | `package-audit` uses real `cargo package --list`, checks license/NOTICE, excluded-but-shipped files, binary assets. ROM classification and link-mode inference are not implemented. |
| Audit coverage (inventory, automated comparison, manual confirmation, unconfirmed, out of scope) | PARTIAL | Scope records included/excluded/skipped/unsupported; manual confirmation is only via provenance verification states. |
| Legal consultation report (locations, additional terms, residual risk, questions) | DEFERRED | JSON report and docs exist; a dedicated legal-question report is not implemented. |

## P2: similarity and AI development

| Item | Status | Evidence / gap |
| --- | --- | --- |
| Cross-language similarity C/C++/C#/Rust (tokens, AST, control flow) | PARTIAL | Token-based C-to-Rust comparison with identifier erasure and literal fingerprints. No C#, AST or control-flow engine; external adapters are not integrated. |
| Distinctive constants, fixed responses, tables, special cases | PARTIAL | Literal/table fingerprint. Fixed responses and special cases are not modeled. |
| Distinguish hardware facts, common patterns, reference knowledge, suspicious similarity | NOT_IMPLEMENTED | Similarity findings carry uncertainty text only. |
| AI development logs/reference history; missing is UNKNOWN, not independence | PARTIAL | `ai_generated` provenance is explicitly unverified and never treated as independent. No log ingestion. |

## Acceptance criteria

| Criterion | Status |
| --- | --- |
| Machine-readable + human reports from CLI/MCP | VERIFIED (CLI JSON/human, MCP JSON content) |
| Do not silently treat custom terms as e.g. LGPL; output location and uncertainty | IMPLEMENTED (heuristic candidates with location, uncertainty and no legal determination) |
| Dependency compatibility PASS is not project MIT eligibility PASS | PARTIAL: project license declaration and compatibility are separate, but there is no single explicit "MIT eligibility" verdict object |
| Separate technical detection, copyright/contract concerns, legal effect | PARTIAL: technical statuses vs `LEGAL_REVIEW_REQUIRED`; no contract-specific verdict |
| Low similarity is not proof of independence; no source upload by default | VERIFIED (documented, offline by default) |
| Synthetic regression fixtures for additional terms, AND/OR, missing text, external/bundled assets, unknown provenance, aggregate mismatch | PARTIAL: fixtures exist for several cases; external/bundled asset and aggregate-mismatch fixtures are missing |

## Why the remaining items are deferred

The v0.1.0 acceptance criteria prioritize a correct, fail-closed core over a complete
legal or semantic engine. Symbol-level provenance, Git history, AST-based similarity,
C# support and legal report generation are substantial separate features and are not
needed to make the current verdicts safe. They are tracked here rather than claimed as
done.
