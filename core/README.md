# Discovery Service Core

The discovery service's logic, apart from the platform it runs on: no database client and no HTTP framework.

## Modules

| File | Purpose |
|------|---------|
| `handlers/` | one function per API endpoint |
| `types.ts` | the types they share |
| `storage.ts` | `StorageAdapter`, the interface to the database |
| `validation.ts` | input validation, Ed25519 verification, signed reads, operator keys |
| `outbound.ts`, `capped_fetch.ts`, `ip.ts` | every request the service makes to a site: which addresses it may reach, how much it reads |
| `policy.ts`, `listing.ts` | the operator's rules, and which sites the directory lists |
| `stream.ts`, `wake.ts` | event construction, and telling a site to look at the stream |
| `witness.ts`, `response_signing.ts`, `ds_key_history.ts` | what the service itself signs, and the history of its own key |
| `pql.ts` | the PQL parser |
| `config.ts` | the settings' defaults and validation |
| `mod.ts` | re-exports |

## How a handler works

A handler takes the storage and the request's input, and returns a result or `{ error, status }`. It never imports a
database client, reads an environment variable or builds an HTTP response. The one thing it reaches for itself is a
site's published key, always through `outbound.ts`.

```typescript
export async function unregisterSite(
  storage: StorageAdapter,
  body: Record<string, unknown>,
  rateLimits: DomainRateLimits,
): Promise<UnregisterSiteResult | SiteErrorResult>
```

The server's routes (`server/src/index.ts`) parse the request, apply the per-client limits, call the handler, and turn its
result into a response.

## Running the tests

From the repository's root, `make test` runs these and the server's, with every dependency held to `server/deno.lock`.
`core/`'s own tests use a stand-in for the storage; the server's run the real SQL against an in-process Postgres (PGlite),
which is why the task allows a loopback socket and writing files.

To run `core/` alone:

```bash
cd server && deno test --frozen --allow-read --allow-net --allow-env --allow-write ../core/
```
