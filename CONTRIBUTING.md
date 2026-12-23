# Contributing

Thank you for looking.

**This repository does not take pull requests yet.** It is published so you can see what the discovery service
does with your data, and it is not packaged for others to run yet. A pull request opened here is closed with a note
pointing to this page; nothing is wrong with you or with it.

What helps, today:

- **An issue**, for a question about what the service does or keeps, a behaviour that looks wrong, or a claim in
  the docs the code does not back up. Say what you expected and what you saw.
- **A security problem** goes to [SECURITY.md](SECURITY.md), never an issue.
- **polis itself** (the CLI, the webapp, the protocol's docs) does take pull requests:
  [polis-sites/polis](https://github.com/polis-sites/polis) and its contributing guide.

If you want to run the code: `make test` runs the whole suite locally against an in-process Postgres, with no
setup beyond [Deno](https://deno.com).
