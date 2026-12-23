# Provenance specification

`provenance.toml` records where code, data and assets came from. An entry is a
**claim** by the project. Validation checks that the claim is structurally complete and
internally consistent; it cannot prove that the claim is true.

```toml
schema_version = "1"

[[entries]]
id = "PROV-001"
path = "src/crc.c"
region = "crc16 function"
kind = "external_oss"
license = "MIT"
usage = "ported to Rust"
obligations = ["ATTRIBUTION", "LICENSE_TEXT"]
evidence = ["https://example.com/repo/blob/abc123/src/crc.c", "diff reviewed"]
verification = "VERIFIED"

[entries.origin]
url = "https://example.com/repo"
repository = "https://example.com/repo"
commit = "abc123"
file = "src/crc.c"
range = "lines 10-40"

[entries.approval]
approver = "owner-name"
role = "owner"
reference = "issue#7"
conditions = ["keep the copyright notice"]
```

## Kinds

| Kind | Meaning | Origin required |
| --- | --- | --- |
| `own` | Written for this project. | no |
| `external_oss` | Copied/adapted from external open source. | yes |
| `spec_reference` | Implemented from a specification, not code. | no (recommended) |
| `translation` | Translated/ported between languages. | yes |
| `ai_generated` | Produced with an AI system. | no |
| `generated_tool` | Produced by a code generator. | yes |
| `table_constant` | Reused table/constants. | yes |
| `binary_asset` | ROM, font, image, binary blob. | yes |
| `unknown` | Origin unknown. | no |

## Verification states

| State | Meaning |
| --- | --- |
| `VERIFIED` | Requires non-empty `evidence`; an approval is recommended and its absence is reported. |
| `UNVERIFIED` | Recorded but not checked. Reported as a follow-up. |
| `STALE` | Evidence was produced for another HEAD or source version. Blocking. |
| `REJECTED` | The claim was rejected. Blocking: it must not be relied upon. |

## Validation rules

- `schema_version` must be `"1"`; unknown fields are rejected.
- `id` must be non-empty and unique.
- `path` must be relative and inside the analysis root.
- Referenced paths must exist (when validating against a project).
- Kinds that require an origin must have one with `url` or `repository`.
- A missing `commit` is reported as a minor follow-up (the origin may change).
- `license` must be a valid SPDX expression or `LicenseRef-...`.
- `VERIFIED` without evidence is a major finding.
- Duplicate ids and missing origins are merge blockers.
- `ai_generated` is reported as informational with an explicit note that AI
  generation is not evidence of independent implementation or compatibility.
- Origins must match `policy.allowed_origins` when configured.
- When provenance coverage is required, every analyzed source file must match an
  entry path (glob patterns are supported) and every required kind must appear.

## What the ledger does not guarantee

- It does not verify that the recorded origin is the real origin.
- It does not detect copied code that is absent from the ledger.
- It does not replace similarity analysis or legal review.
- An approved entry is an owner decision recorded for audit, not a legal opinion.
