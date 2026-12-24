# Discovery Service Deployment Guide

*For* [Operators](https://github.com/polis-sites/polis/blob/main/docs/README.md#running-polis) — *Kind* [Reference](https://github.com/polis-sites/polis/blob/main/docs/README.md#kinds-of-page) — *Component* [Discovery service](https://github.com/polis-sites/polis/blob/main/docs/ds/README.md)

What a polis Discovery Service deployment consists of, how `ds.polis.pub` is deployed, how to run one locally, and
what setting one up elsewhere takes.

⚠️ **This code is published to be read. It is not packaged for others to run yet**: nothing here is a supported way to run
your own, and the deploy script and `server/fly.toml` name polis.pub's own app. A site works without a discovery service:
[what works without one](https://github.com/polis-sites/polis/blob/main/docs/general/concepts/without-a-discovery-service.md).
Anyone may also implement the [DS API](../api-reference.md).

---

## Prerequisites

- **PostgreSQL 14+** — any provider works
- **Deno 2.x** — the server runtime (bundled in the Docker image)
- **An Ed25519 keypair** — the DS signs service attestations with this key (see [Generate a DS Keypair](#generate-a-ds-keypair))

---

## Required Settings

It needs four to start, and stops with an error naming the first one missing: `DATABASE_URL`, `DS_PRIVATE_KEY`,
`DS_PUBLIC_URL` and `DS_CLIENT_HASH_SECRET`. Set `OPERATOR_API_KEYS` for the admin API, and `DISCOVERY_SERVICE_PUBLIC_KEY`
so others can check what the service signs. Each is described in
[Configuration](configuration.md#the-services-own-settings).

---

## How ds.polis.pub Is Deployed

It runs on [Fly.io](https://fly.io), as the image `server/Dockerfile` describes. `make deploy` (`scripts/deploy.sh`) is the
only way it is deployed. From a clean checkout of one commit, it refuses to go on unless:

1. the [contract files](../../contract/README.md) agree with polis's;
2. no dependency has a known vulnerability;
3. the tests pass;
4. the image it built has no serious vulnerability with a fix available. That image, and no other, is what is deployed.

⛔ A deploy straight from Fly's own command line skips all of that, so it is never used.

The image is stamped with the version and the git tree hash of each folder it was built from, which
[`/health`](https://ds.polis.pub/health) reports. To check one against this repository:

```bash
git rev-parse v<version>:core
```

---

## Running It Locally

With a PostgreSQL database and Deno 2.x, to look at how it behaves:

```bash
export DATABASE_URL="postgres://user:pass@localhost:5432/polis_ds"
export DS_PRIVATE_KEY="$(openssl rand -base64 32)"
export DS_PUBLIC_URL="http://localhost:8080"
export DS_CLIENT_HASH_SECRET="$(openssl rand -hex 32)"
cd server && deno task start
```

It creates its tables when it starts. Sites it can register must be reachable by a public domain name.

---

## Setting One Up Elsewhere

⚠️ Notes, not a supported guide. It is one process and one database:

1. **A Postgres database**, from any provider. The service creates its tables when it starts.
2. **A key for the service**: [below](#generate-a-ds-keypair).
3. **The process**: `deno task start` in `server/` on any host with Deno, or the image:

   ```bash
   docker build -f server/Dockerfile -t polis-ds .
   docker run -d -p 8000:8080 \
     -e DATABASE_URL="postgres://user:pass@host:5432/polis_ds" \
     -e DS_PRIVATE_KEY="<base64-encoded 32-byte seed>" \
     -e DS_PUBLIC_URL="https://ds.example.com" \
     -e DS_CLIENT_HASH_SECRET="$(openssl rand -hex 32)" \
     -e OPERATOR_API_KEYS="$(openssl rand -hex 32)" \
     polis-ds
   ```

   Keep a copy of the values it makes: a new `DS_CLIENT_HASH_SECRET` starts every rate limit again.
4. **HTTPS in front**, at the address `DS_PUBLIC_URL` names: the service itself speaks plain HTTP.

On Fly, `scripts/deploy.sh` and `server/fly.toml` name polis.pub's own app: adapt them, don't run them.

---

## Verify Your Deployment

After deploying, run these checks:

```bash
DS_URL="https://your-ds.example.com"

# Health check (liveness only — does not touch the database)
curl "$DS_URL/health"
# → {"status":"ok","service":"polis-ds","version":"…","source":"…"}   (version "unstamped" and source null in an unstamped build)
# With the operator key (-H "Authorization: Bearer $OPERATOR_API_KEY") it adds uptime, counts and database latency

# Readiness (reads one of the service's tables; 503 with "not_ready" if it can't)
curl "$DS_URL/ready"
# → {"status":"ready"}

# Public key endpoint (public_key is "" unless DISCOVERY_SERVICE_PUBLIC_KEY is set)
curl "$DS_URL/v1/sites/public-key"
# → {"public_key":"<DISCOVERY_SERVICE_PUBLIC_KEY>","key_id":"ds-primary"}

# Stream health (on a fresh database)
curl "$DS_URL/v1/stream/health"
# → {"status":"ok","latest_cursor":"0","oldest_cursor":"0","event_count":0}

# Admin endpoint (requires OPERATOR_API_KEY)
curl -H "Authorization: Bearer $OPERATOR_API_KEY" "$DS_URL/v1/admin/policies"
# → {"policies":[ ...the eight rules the schema seeds on a fresh install... ],"cursor":"<position>:<id> of the last rule","has_more":false}
```

If any check returns an error, check the server logs (`fly logs` on Fly.io, `docker logs` for Docker).

---

## Generate a DS Keypair

The service signs with an Ed25519 key: `DS_PRIVATE_KEY` is its 32-byte seed, base64-encoded, and
`DISCOVERY_SERVICE_PUBLIC_KEY` the matching public key in OpenSSH's form. From a key made with `ssh-keygen`:

```bash
ssh-keygen -t ed25519 -N "" -C polis-ds -f ds_key
cat ds_key.pub            # DISCOVERY_SERVICE_PUBLIC_KEY
grep -v '^-' ds_key | base64 -d | tail -c +162 | head -c 32 | base64    # DS_PRIVATE_KEY
```

A key that signs is an identity: keep it out of files and shell history, in the platform's secret store.

---

## Schema Migrations

The DS applies `schema/postgres.sql` at every startup, and running it again changes nothing, so a fresh database needs no
manual step. `migrations/` is the record of how the schema got there.
