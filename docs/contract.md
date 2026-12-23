# Contract specification

`license.contract.toml` is the owner-managed single source of truth. The canonical
format is TOML. The data model is documented by `schemas/contract.schema.json`.

Unknown fields, unknown `schema_version` values, invalid globs, invalid SPDX
expressions and contradictions are **errors**. They are never ignored.

## Example

```toml
schema_version = "1"
name = "example"
project_license = "MIT"

[policy]
allowed = ["MIT", "Apache-2.0", "BSD-3-Clause"]
denied = ["GPL-3.0-only", "AGPL-3.0-only"]
require_notice = false
require_provenance = ["external_oss"]
allowed_origins = ["https://github.com/example"]
allow_license_ref = false

[[policy.conditional]]
license = "MPL-2.0"
conditions = ["covered files' source is made available"]
obligations = ["SOURCE_FILES", "ATTRIBUTION"]

[scope]
include = []
exclude = [{ pattern = "target/**", reason = "build artifacts" }]

[[exceptions]]
id = "EX-1"
license = "GPL-2.0-only"
package = "vendored-tool"
reason = "build tool only, not distributed"
[exceptions.approval]
approver = "owner-name"
role = "owner"
reference = "issue#12"

[evidence]
require_head = true
require_contract_digest = true
require_tool_versions = true
reject_stale_head = true

[coverage]
min_files = 10
require_dependency_analysis = true
require_provenance = true
require_similarity = false
max_unknown_license_files = 0

[analysis]
dependencies = true
similarity = false
similarity_references = []
similarity_threshold_percent = 60
header_scan_bytes = 16384

[severity]
LIC050 = "MINOR"

[[approvals]]
id = "AP-1"
subject = "license:GPL-3.0-only"
repository = "https://github.com/example/repo"
target_head = "0123456789abcdef0123456789abcdef01234567"
contract_digest = "sha256:..."
approver = "owner-name"
role = "owner"
conditions = ["until next major release"]
```

## Fields

### Top level

| Field | Required | Meaning |
| --- | --- | --- |
| `schema_version` | yes | Must be `"1"`. |
| `name` | no | Project name for reports. |
| `project_license` | yes | SPDX expression the project distributes under. |
| `policy` | no | License allow/deny rules. |
| `scope` | no | Include/exclude patterns. Exclusions require a reason. |
| `exceptions` | no | Narrow, approved policy exceptions. |
| `evidence` | no | Evidence requirements. |
| `coverage` | no | Minimum analyzed scope. |
| `analysis` | no | Which analyses run. |
| `severity` | no | Per-diagnostic severity override (never changes disposition). |
| `approvals` | no | Owner approvals for deliberate contract changes. |

### Policy

- `allowed`: acceptable licenses (SPDX expressions).
- `denied`: licenses that must not be used.
- `conditional`: allowed only when listed conditions are met; each entry requires
  at least one condition and one obligation.
- `require_notice`: require a NOTICE file.
- `require_provenance`: provenance kinds that must appear in the ledger.
- `allowed_origins`: prefixes of permitted origin URLs.
- `allow_license_ref`: whether `LicenseRef-` identifiers are acceptable.

The same license may not be allowed, denied and conditional at the same time.

### Exceptions

Every exception requires an owner or legal approval. An exception suppresses a
policy finding; it does **not** make the license compatible, and it does not
silence compatibility diagnostics. Automated approvers (names such as `ai`,
`agent`, `assistant`, `bot`, `automation`) are rejected.

### Approvals for contract changes

Approvals are bound to:

- `repository`
- `target_head` (git SHA, 7-64 hex)
- `contract_digest` (the policy digest, see below)
- `subject` (e.g. `license:GPL-3.0-only`, `scope:exclude:vendor/**`, or `*`)
- `approver` and `role` (`owner` or `legal`)
- optional `conditions`

An approval whose HEAD does not match the candidate HEAD, or whose digest does not
match the candidate contract, is rejected. The candidate HEAD must extend the approved
`target_head` prefix (a short caller-supplied HEAD cannot satisfy a longer target), and
the approval repository is compared with the repository's `origin` remote URL. Without
a known origin, approvals cannot be verified. An AI cannot approve its own change.

## Digest

`contract_digest` is SHA-256 over the canonical JSON serialization of the contract
**with the `approvals` array removed**, prefixed with `sha256:`. Approvals are
excluded so that adding an approval cannot invalidate the digest it approves.
`contract_full_digest` (internal) includes approvals for evidence purposes.

## Weakening detection

The candidate contract is compared against the contract at a trusted base ref.
The following are treated as weakening (blocking unless validly approved):

- changing `project_license`
- adding an allowed license or removing a denied license
- adding a conditional license or removing its conditions/obligations
- removing the NOTICE requirement or provenance requirements
- expanding allowed origins
- allowing `LicenseRef`
- adding scope exclusions or changing scope includes
- adding or changing exceptions
- disabling evidence, coverage or analysis requirements
- raising the similarity threshold (less sensitive)
- adding, lowering or removing a diagnostic severity override

Strengthening changes (adding denials, removing exclusions, ...) are recorded but
are not blocking.

## Validation commands

```sh
license-analyzer --path . validate-contract
license-analyzer --path . --base origin/main check-contract-change
license-analyzer --path . --base origin/main check
```

`--allow-initial-contract` is the only way to accept a base ref with no contract.
It is intended for the first contract commit and is recorded in the report.
