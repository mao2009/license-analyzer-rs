# Quick start example

This directory contains a minimal contract and provenance ledger. It is not a Cargo
project by itself; point the tool at a project and copy these files there:

```sh
cp examples/quickstart/license.contract.toml /path/to/project/
cp examples/quickstart/provenance.toml /path/to/project/
license-analyzer --path /path/to/project validate-contract
license-analyzer --path /path/to/project check
```

The contract targets MIT and allows common permissive licenses. Adjust it before use:
a contract that does not match your project produces findings, not a pass.
