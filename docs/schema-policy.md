# Schema, fingerprint and migration policy

Three version numbers describe different things and must not be conflated:

| Version | Field | Meaning | Current |
| --- | --- | --- | --- |
| Report schema | `schema_version` | Shape of the common JSON report (`schemas/report.schema.json`). | `1` |
| Fingerprint encoding | `analysis.fingerprint_version` / baseline metadata | How `diagnostic.identity` and `diagnostic.fingerprint` are encoded. | `2` |
| Baseline schema | `schema` in a baseline document | Shape of an approval/baseline record (consumer side, e.g. RePlay3DO). | `3` (RePlay3DO) |

## Compatibility policy

- **Report schema `1` stays `1` while the project is unreleased.** The round-20
  additions (`analysis.fingerprint_version`, diagnostic `identity`, required
  `fingerprint`) are additive for `serde` deserialization
  (`#[serde(default)]`), but they are required by the published schema. An old
  report is therefore not a valid schema-1 report of the new shape. Consumers
  must pin the exact tool commit and binary SHA-256; a consumer that needs the
  old shape uses the old pinned binary. The next incompatible change bumps the
  version.
- Unknown fields in contract and provenance documents are rejected
  (`deny_unknown_fields`). Unknown enum values in a report are a hard error for
  the gate, never a non-blocking finding.
- Duplicate JSON object keys are rejected by the gate (`object_pairs_hook`).
  `serde_json` in the Rust library keeps the last value; library JSON inputs are
  not trust boundaries, and the gate re-validates every report it consumes.
- A missing required field, a wrong type, a negative counter, a summary that
  disagrees with the diagnostics, or an unknown severity/disposition is a
  format error (exit 2).

## Fingerprint version policy

- Version 2 is domain-separated and length-prefixed. It is the only version
  accepted for approvals.
- Version 1 (separator based) is kept as `legacy_fingerprint_v1()` for
  compatibility investigation only. Its field boundaries are ambiguous, so it
  can never match an approval.

## Migration policy

- A baseline or approval record written for another schema or fingerprint
  version is migration *input* only. It is upgraded by re-recording the current
  findings; **approvals are never carried over automatically**. An Owner must
  approve the new record explicitly.
- Legacy baselines without run metadata are rejected in gate mode. They can be
  read in `diff` mode with a warning, and `baseline` mode rewrites them.

## Supported and rejected versions

| Input | Result |
| --- | --- |
| Report schema `1`, fingerprint version `2` | accepted by the round-20 gate |
| Report with fingerprint version `1` or missing | rejected |
| Baseline schema `3` with matching metadata | used for approvals |
| Baseline schema `1`/`2` | migration input; gate rejects (no metadata) |
| Unknown schema or enum value | rejected (exit 2) |
