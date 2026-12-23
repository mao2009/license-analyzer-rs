# Diagnostic reference

Diagnostics are stable and machine readable. Each has an id, severity, disposition,
location, what was detected, the rationale, conditions, unverified items, suggested
remediation and evidence.

Severity: `INFO`, `MINOR`, `MEDIUM`, `MAJOR`, `CRITICAL`.
Disposition: `MERGE_BLOCKER`, `FOLLOW_UP`, `OPTIONAL`.

A contract `[severity]` override changes the reported severity and therefore the
exit gate (which counts CRITICAL/MAJOR), but it never changes disposition, so a
MERGE_BLOCKER remains a blocker. Adding or lowering an override is itself treated as
contract weakening and requires trusted owner approval.

## Catalog

| ID | Title | Meaning |
| --- | --- | --- |
| LIC000 | Internal/root error | The analysis root or tool state is unusable. |
| LIC001 | Input could not be read | A file or tree was unreadable, invalid UTF-8, or over a limit. The affected scope is incomplete. |
| LIC010 | Unknown or empty license text | A license carrier did not match a known SPDX signature or was empty. It is not assumed permissive. |
| LIC011 | Invalid SPDX or manifest | A declared license expression or Cargo manifest could not be parsed. Non-SPDX legacy `A/B` notation is normalized to `A OR B` and reported as INFO, retaining the original. |
| LIC012 | Declaration/text mismatch | A declared license contradicts the detected license text (or no text exists). |
| LIC013 | Custom or modified terms | A heuristic found wording outside a standard license, or a modified standard text. The legal meaning is unverified. |
| LIC014 | LicenseRef | A non-SPDX-list reference must carry its own text and be reviewed. |
| LIC015 | Required NOTICE missing | The contract requires a NOTICE file but none exists. |
| LIC016 | Header coverage information | Some source files have no SPDX header. Informational. |
| LIC020 | Dependency resolution failed | `cargo metadata` failed; the graph is unknown, not empty. |
| LIC021 | Lockfile problem | `Cargo.lock` is missing, empty, invalid or inconsistent. |
| LIC022 | Package missing from lockfile | The resolve graph and `Cargo.lock` disagree. |
| LIC023 | Duplicate crate names | Multiple versions of one crate are resolved; identity must include the version. Informational. |
| LIC024 | Dependency license unknown | A package declares neither `license` nor `license-file`. |
| LIC030 | Denied license | A dependency or file uses a license the contract denies. |
| LIC031 | Conditional license / obligations | A license is allowed only under conditions that were not verified, or technical obligations were collected. |
| LIC032 | License not covered by policy | Fail-closed: no allow/deny/conditional rule matched. |
| LIC033 | Compatibility conflict or legal review | The technical compatibility matrix found a potential conflict or requires legal review. |
| LIC034 | Exception applied | An owner-approved exception suppressed a policy finding. It does not make the license compatible. |
| LIC040 | Provenance entry invalid | Malformed, untraceable, duplicated or missing-path provenance entry. |
| LIC041 | Provenance unverified or incomplete | A provenance claim lacks evidence, approval, a required kind, or file coverage. |
| LIC050 | Code similarity | Token-based similarity exceeded the threshold. Triage only, not proof of copying. |
| LIC060 | Contract missing or invalid | The contract could not be loaded, parsed or validated, or the trusted base is unavailable. |
| LIC061 | Contract weakening | The candidate contract weakened the trusted base without a valid owner approval. |
| LIC062 | Approval problem | An approval is missing, unverified, incomplete, automated, or bound to another HEAD/repository/digest. Candidate-declared approvals are always unverified. |
| LIC063 | Stale evidence | Evidence was produced for another HEAD or an earlier tool/contract version. |
| LIC064 | Contract change information | A non-blocking contract change was recorded. |
| LIC070 | Scope or coverage problem | The analyzed scope is empty, too small, excluded, or a required analysis did not run. |
| LIC080 | Distribution package problem | A license or NOTICE file is missing from the distribution, a shipped file is excluded from analysis, or an internal dependency cannot be published. |
| LIC081 | Binary asset | A binary/generated asset needs provenance and license review. |

## Report status

| Status | Meaning |
| --- | --- |
| `COMPLETE` | All requested analyses ran and produced their results. Findings may still exist. |
| `ANALYSIS_INCOMPLETE` | At least one requested analysis failed, was unavailable, or could not cover the scope. |
| `FAILED` | The run could not produce a usable analysis. |

`COMPLETE` means only that the requested analyses ran and produced results. It is
**not** a policy verdict and **not** a release verdict. Four states are kept separate:

| State | Where it appears |
| --- | --- |
| Analysis completion | `status` (`COMPLETE` / `ANALYSIS_INCOMPLETE` / `FAILED`) |
| Contract compliance | `LIC030`, `LIC032`, `LIC033`, `LIC061` and the summary merge-blocker count |
| Provenance verification | `LIC040`, `LIC041`, `LIC062`, `LIC063` per ledger entry |
| Release readiness | `package-audit`, CI, owner approval; never implied by `status` |

A report can be `COMPLETE` with `UNVERIFIED` provenance (a medium follow-up), or
`ANALYSIS_INCOMPLETE` with no policy violations. Consumers must not treat `COMPLETE`
as a pass.
Exit code 1 covers blocking findings; exit code 2 covers configuration errors and
(with `--strict`) incomplete analysis.

## Explain

```sh
license-analyzer explain LIC030
```

Every diagnostic also carries `identity` (logical finding identity: rule,
file/subject, detected value) and `fingerprint` (exact content, encoding
version 2). A baseline or approval is bound to the fingerprint; see
[cli.md](cli.md#schema-and-fingerprint-versions).
