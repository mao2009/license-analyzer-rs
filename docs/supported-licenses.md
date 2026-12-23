# Supported licenses

## Text identification

The classifier uses normalized-text signatures for these SPDX ids. It reports a
confidence level and never claims a legal conclusion.

| License | Notes |
| --- | --- |
| MIT | Expat-style text. |
| Apache-2.0 | Full text signature; a short notice is reported at medium confidence. |
| BSD-2-Clause | Source/binary redistribution text without the endorsement clause. |
| BSD-3-Clause | Includes the "neither the name" endorsement clause. |
| ISC | Permission-to-use text. |
| Zlib | Zlib warranty and altered-source clause. |
| MPL-2.0 | Mozilla Public License 2.0. |
| GPL-2.0-only | GNU GPL v2. |
| GPL-3.0-only | GNU GPL v3. |
| LGPL-2.1-only | GNU LGPL v2.1. |
| LGPL-3.0-only | GNU LGPL v3. |
| AGPL-3.0-only | GNU AGPL v3. |
| Unlicense | Public-domain dedication. |
| CC0-1.0 | Creative Commons CC0 1.0. |

Confidence meanings: `HIGH` means the signature matched, the text is at least the
minimum length expected for that license, and no variant marker was found. It does
**not** mean byte-exact equality with the official text. `MEDIUM` means a short notice
or a modified standard text. `LOW` means a variant marker downgraded the match; it is a
candidate only and never satisfies a declaration.

Short notices (e.g. one GPL header line) are deliberately reported at medium
confidence and are not treated as the complete license text. Unknown text is
reported as unknown, never guessed.

### Corpus verification (using the SPDX license list bundled by the `spdx` crate)

- All 14 supported licenses' official SPDX texts: **14 / 14 detected**.
- Cross-match measurement against the other 747 official texts: **97 texts** are
  reported as one of the supported ids at medium or higher confidence. Many are
  variants of the same family (e.g. `BSD-2-Clause-Patent` reported as
  `BSD-2-Clause`), but some are more restrictive variants. This is why the tool
  treats text identification as a **candidate generator**, not a determination.
- Variant markers (advertising clause, Affero, Lesser, Eclipse, OpenSSL,
  additional restrictions, ...) downgrade affected matches to low confidence.
  Known high-risk variants (`BSD-4-Clause`, `OpenSSL`, `AGPL-1.0`,
  `MPL-2.0-no-copyleft-exception`) are regression-tested to not be reported as a
  supported base license at medium+ confidence.
- A low-confidence match does not satisfy a Cargo declaration as if it were a
  confirmed identification.

Precision and recall on arbitrary real-world texts are **not** claimed.

SPDX expressions are parsed by the `spdx` crate against the bundled SPDX license
list (version shown in report tool evidence). `AND`, `OR`, `WITH`, parentheses,
`+`/`-or-later`, `LicenseRef-` and `DocumentRef-` are supported. Non-SPDX legacy
Cargo notation `A/B` is normalized to `A OR B` and explicitly reported.

## Compatibility matrix

The matrix covers 14 licenses (the same candidates listed in the project brief):

MIT, Apache-2.0, BSD-2-Clause, BSD-3-Clause, ISC, Zlib, MPL-2.0, GPL-2.0,
GPL-3.0, LGPL-2.1, LGPL-3.0, AGPL-3.0, Unlicense, CC0-1.0.

Versions use SPDX ids with `-only`/`-or-later` normalized to a family. Use modes:
source reuse, static link, dynamic link, separate process, binary distribution,
source distribution.

Possible statuses:

- `POLICY_SATISFIED`
- `CONDITIONALLY_COMPATIBLE`
- `OBLIGATION_REQUIRED`
- `POTENTIAL_CONFLICT`
- `PROVENANCE_UNKNOWN`
- `LEGAL_REVIEW_REQUIRED`
- `UNSUPPORTED`
- `ANALYSIS_INCOMPLETE`

Each result carries obligations, conditions and a rationale. Copyleft results
always carry a legal-review condition. A license allowed by the contract can
still produce a compatibility conflict: policy permission and technical
compatibility are different questions.

## Important caveats

- The matrix is a technical heuristic, not legal advice.
- Linking mode, modification, distribution form, NOTICE handling and the actual
  dependency code all change the analysis.
- Dual licensing (`OR`) is evaluated by choosing the most favorable branch; the
  project may choose any branch, but the obligations of the chosen branch apply.
- `WITH` exceptions are parsed but their legal effect is not evaluated.
- `LicenseRef` terms are never assumed compatible.
