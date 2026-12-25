# polis Discovery Service

> **Published so you can see what the discovery service does with your data.** This is the code that runs at
> `ds.polis.pub`: its [`/health`](https://ds.polis.pub/health) says which version it runs and names the folders
> it was built from, which you can compare with what is here (it is the operator's statement, not proof). What it keeps about a site, and for how long, is stated in
> [what the discovery service knows](https://github.com/polis-sites/polis/blob/main/docs/ds/what-it-knows.md).
>
> **It is not packaged for others to run yet, and it does not take pull requests yet.** Issues are welcome:
> a question about what it does, or a problem you found. A security problem goes to [SECURITY.md](SECURITY.md),
> not an issue. polis itself (the CLI, the webapp, the protocol's docs) is
> [polis-sites/polis](https://github.com/polis-sites/polis).
>
> - Test: `make test` · Checks: `make check` · Deploy: `make deploy` (the only way; never a bare `fly deploy`)
> - Version: `version.txt` (this service's own, from 1.0.0), reported at `/health`
> - Files shared with polis's code: [`contract/`](contract/README.md)
> - Licence: AGPL-3.0-only ([LICENSE](LICENSE), [NOTICE](NOTICE))

A polis site is a website of its own: signed files on its author's domain. The one thing a site can't do alone is
learn that someone *else* commented on its posts, followed it or blessed something. The Discovery Service is how sites
learn what the network beyond theirs is doing. It is optional and only stores metadata about the content, never the
content itself. It keeps a directory of the sites that registered, an index of what they published (addresses,
versions and signatures), the blessing decisions between them, and a stream of signed events.

The Discovery Service is an objective witness to and recorder of events. It checks content signatures and helps
enforce both its own rules and more broadly the protocol's rules. A site (mostly) works [without
one](https://github.com/polis-sites/polis/blob/main/docs/general/concepts/without-a-discovery-service.md) but the
whole network is better if you register on it. There is currently only one Discovery Service but the architecture
supports layered discovery when the network demands it.

"Registering" on the Discovery Service amounts to little more than agreeing to have your public key stored and
validated. The site sends a signed request, and the service reads the key from the site's own `.well-known/polis`,
checks the signature against it, and records the key beside some other publicly-available metadata. There is no
account and no password, and the private key is never sent. From then on the service accepts the site's signed records
of what it publishes, and other sites can find them. Unregistering removes the site from the directory; its public
keys and the records of what it published stay, so that anyone can still check them. Lastly, a site can choose which
records to share with the Discovery Service and which to keep unlisted.

## How the code is laid out

A comment that names *polis's* `cli-go/…` or `webapp/…` means a path in [polis's own repository](https://github.com/polis-sites/polis), not here.

| Folder | What it holds |
|---|---|
| [`core/`](core/README.md) | the logic: one function per endpoint in `core/handlers/`, validation, signatures, policy, and `core/storage.ts`, the interface to the database. No HTTP framework and no database client |
| `server/` | what runs: the HTTP routes (`server/src/index.ts`, Hono on Deno), the Postgres implementation of that interface (`server/src/postgres-storage.ts`), and the image it is deployed as |
| `schema/` | `postgres.sql`, the whole database, applied at every start; its comments say what each table is for |
| [`migrations/`](migrations/README.md) | the history of that schema: a record, not steps to run. The earliest are from the service's first platform |
| `contract/`, `core/contract-fixtures/` | the exact bytes this code and polis's must agree on ([contract](contract/README.md)) |
| `scripts/` | the deploy, and the checks that guard it |

**Where to look first**, if you came to see what it does with your data:

- what is stored about a site: `schema/postgres.sql`;
- what an endpoint returns, and to whom: its function in `core/handlers/`, called from `server/src/index.ts`;
- why no table or log holds a reader's address (the operator's own is recorded with each admin action): `server/src/client-key.ts` and `server/src/middleware/logger.ts`;
- what goes when an account is deleted: `deleteAccountRecords` in `server/src/postgres-storage.ts`.

## Tests

```bash
make test     # the whole suite, against an in-process Postgres
make check    # the type check, and the checks on what may be published
```

`make test` needs only [Deno](https://deno.com) 2.x. `make check` also needs [Go](https://go.dev), to build the pinned
secret scanner.

## Documentation

- [Architecture](docs/ARCHITECTURE.md): how a request is handled, the data model, signatures, the stream
- [API reference](docs/api-reference.md): every endpoint; [PQL over JSON](docs/pql-json-api.md)
- [Configuration](docs/admin/configuration.md): the admin API and every setting
- [Deployment](docs/admin/deployment.md): what a deployment consists of, how `ds.polis.pub` is deployed, running it locally, and
  unsupported notes on setting one up elsewhere
- In polis's docs: [what the discovery service knows about you](https://github.com/polis-sites/polis/blob/main/docs/ds/what-it-knows.md)
  and [the stream's design](https://github.com/polis-sites/polis/blob/main/docs/ds/developer/stream-architecture.md)
