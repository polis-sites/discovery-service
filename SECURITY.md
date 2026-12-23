# Security Policy

## Reporting a vulnerability

**Please do not report a security problem in a public issue.**

Email **security@polis.pub**, or use **Report a vulnerability** on this repository's
[Security tab](https://github.com/polis-sites/discovery-service/security), which opens a private advisory only you
and the maintainers can see. The same contact is published at
[`https://polis.pub/.well-known/security.txt`](https://polis.pub/.well-known/security.txt) (RFC 9116).

Include what you found, how to reproduce it, and what it lets someone do. A suggested fix is welcome, not
required.

- **Acknowledgment** within 48 hours.
- **Updates** on progress within 7 days.
- **Resolution** of a critical problem aimed for within 30 days.
- **Credit** in the advisory, with your permission.

## Scope

This repository's code, and the deployment of it at `ds.polis.pub` (its `/health` names the folders it was built
from). The rest of polis (the CLI, the webapp, polis.pub's hosted service) has its own policy:
[polis's SECURITY.md](https://github.com/polis-sites/polis/blob/main/SECURITY.md).

A vulnerability in a dependency is in scope when this code reaches it. The dependencies are locked
(`server/deno.lock`) and audited weekly and before every deploy, which stops on a known vulnerability unless the operator
overrides it, on the record.

**Please do not test against `ds.polis.pub`** in a way that writes data, registers sites you do not own, or loads
it heavily. Everything here runs locally (`make test` uses an in-process Postgres), which is the place to show a
problem.

## Supported versions

Fixes are made to the deployed service and to `main` only.
