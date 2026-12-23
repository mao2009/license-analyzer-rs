# Security policy

## Supported versions

| Version | Supported |
| --- | --- |
| 0.1.x | yes |

## Reporting a vulnerability

Do not open a public issue for a security problem. Report it privately to the
maintainer (`mao2009` on GitHub) with:

- affected version/commit,
- reproduction steps or a minimal fixture,
- impact (path traversal, code execution, denial of service, data disclosure...),
- whether untrusted input is required.

You will get an acknowledgment and a coordinated disclosure timeline.

## Security-relevant design

- No shell execution. External commands (`cargo metadata`, `git show`/`rev-parse`)
  are invoked with argument arrays.
- Paths are resolved under a trusted root; absolute paths, `..` and escaping
  symlinks are rejected.
- MCP is read-only and exposes no tool that can modify the contract, approvals,
  licenses or the provenance ledger.
- Offline by default (`cargo metadata --offline --locked`).
- Inputs have size and file-count limits; invalid UTF-8 and binary content are
  reported, not silently accepted.
- Fail-closed: unreadable, unsupported or empty analyses are not passes.

## Known non-guarantees

- The tool cannot prevent a privileged local agent from editing files directly.
- License classification and compatibility assessment are heuristics, not legal
  advice.
- Binary assets are not inspected for embedded licenses.

See [docs/threat-model.md](docs/threat-model.md).
