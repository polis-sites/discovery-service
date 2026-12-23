# Contract files

The discovery service and polis's own code (the CLI and the webapp, in
[polis-sites/polis](https://github.com/polis-sites/polis)) must agree on some exact bytes and words. Each side
pins the same files, and a check fails when the two copies differ.

| File here | polis's copy | What it pins |
|---|---|---|
| `contract/pql-golden.jsonl` | `docs/general/reference/pql-golden.jsonl` | how every PQL sentence parses, in both parsers |
| `contract/pql-vocabulary.json` | `docs/general/reference/pql-vocabulary.json` | PQL's words |
| `contract/signed-artifacts.json` | `docs/signet/spec/test-vectors.json` | a signed example of every type a site signs, with its exact bytes and a throwaway key |
| `core/contract-fixtures/*.json` | `docs/general/reference/contract/*.json` | signed and canonical bytes both sides produce or verify (witness, key handover, beseech flag, markers, attestation predicates, thread-blessed parity) |

**polis's copy of the files in `contract/` is canonical**: change it there first, then copy it here. A fixture under
`core/contract-fixtures/` is changed in the same pair of commits, one in each repository.

`scripts/check-contract.sh` compares the two sides. With a polis checkout beside this one (`../polis`,
or `POLIS_REPO=<dir>`), it compares against that; otherwise against the public polis repository's `main`. CI
runs it on every push.
