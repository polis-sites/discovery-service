# Discovery Service Configuration

*For* [Operators](https://github.com/polis-sites/polis/blob/main/docs/README.md#running-polis) — *Kind* [Reference](https://github.com/polis-sites/polis/blob/main/docs/README.md#kinds-of-page) — *Component* [Discovery service](https://github.com/polis-sites/polis/blob/main/docs/ds/README.md)

What an operator of a Discovery Service can tune, and why: the admin API and its operator-policy model, and the
settings a deployment can change.

**Target audience:** Operators of a Discovery Service. The one that runs is `ds.polis.pub`; the code is
[not packaged for others to run yet](../../README.md).

---

## Admin API

All admin endpoints are mounted under `/v1/admin/` and require an operator API
key as a Bearer token. Set via `OPERATOR_API_KEYS` (comma-separated for key
rotation) or legacy `OPERATOR_API_KEY` env var. Admin requests are rate-limited
to 30 per client IP.

### Operator Policies

Content blocking decisions are driven by the `ds_operator_policies` table.
Rules use the Layer 3 vocabulary of the
[policy grammar](https://github.com/polis-sites/polis/blob/main/docs/general/reference/policy-grammar.md) (`allow`/`deny`),
are evaluated in position order (first match wins: a rule naming a domain
goes first by default, any other rule last, and `"position": "first"|"last"` or
`"before": <id>` on a POST or PATCH sets it), and gate every write that adds
something: registering a site or content, deciding a blessing, rotating a key,
announcing a branch, publishing an event. A write a `deny` rule matches, by its
domain or its type, is refused with `403` and the rule, before the site's key is
fetched. No matching rule means allow. Changes made through this API take effect
at once on the machine that takes them, and within 30 seconds on any other.

A fresh install seeds eight rules: four `allow` rules (posts, comments, follows and sites from all), three `bless`
rules, and `allow pub.polis.listing from all` last. The three `bless` rules are never evaluated: the service decides no
blessing for anyone, which is the post author's own site's job. They are kept so a fresh install matches existing
ones.

```bash
# List operator policies (paginated: ?limit= default 200, max 1000;
# pass the returned "cursor" back while "has_more" is true)
curl -H "Authorization: Bearer $KEY" "$DS_URL/v1/admin/policies"

# Add a policy rule
curl -X POST -H "Authorization: Bearer $KEY" \
  -H "Content-Type: application/json" \
  -d '{"policy":"deny all from all at spam.example.com","reason":"spam"}' \
  "$DS_URL/v1/admin/policies"

# Remove a policy by ID
curl -X DELETE -H "Authorization: Bearer $KEY" \
  "$DS_URL/v1/admin/policies/42"

# Move a rule ahead of every other (or "before": <id>)
curl -X PATCH -H "Authorization: Bearer $KEY" \
  -H "Content-Type: application/json" \
  -d '{"position":"first"}' \
  "$DS_URL/v1/admin/policies/42"

# Disable a policy without removing it
curl -X PATCH -H "Authorization: Bearer $KEY" \
  -H "Content-Type: application/json" \
  -d '{"active":false}' \
  "$DS_URL/v1/admin/policies/42"
```

### Convenience: Domain Blocking

```bash
# Block a domain (adds "deny all from all at <domain>", first in the order)
curl -X POST -H "Authorization: Bearer $KEY" \
  -H "Content-Type: application/json" \
  -d '{"domain":"spam.example.com","reason":"spam"}' \
  "$DS_URL/v1/admin/block/domain"

# Block it together with every name under it (adds "deny all from all at *.<domain>")
curl -X POST -H "Authorization: Bearer $KEY" \
  -H "Content-Type: application/json" \
  -d '{"domain":"spam.example.com","subdomains":true,"reason":"a flood from fresh subdomains"}' \
  "$DS_URL/v1/admin/block/domain"

# Unblock a domain (removes every "deny all from all at <domain>" rule, case-insensitive;
# with "subdomains":true, the "*." rules instead)
curl -X DELETE -H "Authorization: Bearer $KEY" \
  -H "Content-Type: application/json" \
  -d '{"domain":"spam.example.com"}' \
  "$DS_URL/v1/admin/block/domain"
```

**What a block covers.** Every write from the domain that adds something is
refused with `403` and a message naming the rule: registering the site or its
content, blessing decisions, key rotations, branch announcements and stream
events. It also leaves the site directory (next section).

**What it leaves alone:**

- **The domain can still leave.** `POST /v1/sites/unregister`, `/v1/content/unregister` and `/v1/content/unpublish`
  work. The removal takes effect here, but its stream event is not recorded, so followers are not told of it.
- **What it wrote before the block stays**, and stays readable. Remove it with a stream purge or
  `POST /v1/admin/sites/delete`.
- **Reads** are open to everyone, so to it too.

**One name, or everything under it.** A block names exactly one domain: `spam.example.com` says nothing of
`a.spam.example.com`. Someone with wildcard DNS has as many fresh names, each with its own limits, as they like, and
`"subdomains": true` covers them all. ⛔ It is refused (`400`) when it would cover this service's own address
(`DS_PUBLIC_URL`), because the sites an operator hosts are often its neighbours: `ds.polis.pub` can't block
`*.polis.pub` or `*.pub`. ⚠️ That is the only protection. A host you don't run, where many unrelated people have names,
is yours to think about before you block all of it.

### Pausing writes

For a flood no block or limit holds: many domains, from many addresses. It refuses **every** public write and keeps reads
up, with no restart.

```bash
# Pause (a reason is required; it is for you, and is not shown to anyone refused)
curl -X POST -H "Authorization: Bearer $KEY" -H "Content-Type: application/json" \
  -d '{"reason":"flood of new registrations"}' "$DS_URL/v1/admin/writes/pause"

# Is it on, since when, and why
curl -H "Authorization: Bearer $KEY" "$DS_URL/v1/admin/writes"

# Resume (the reason is optional)
curl -X POST -H "Authorization: Bearer $KEY" -H "Content-Type: application/json" \
  -d '{"reason":"over"}' "$DS_URL/v1/admin/writes/resume"
```

- A paused write answers `503`, `Retry-After: 300` and `WRITES_PAUSED`, before its body is read: no signature check, no
  outbound fetch, no rate-limit row. That includes unregistering and unpublishing.
- Reads, the health checks and the admin API are unaffected.
- The state is a row in the database, so it holds across machines, restarts and deploys **until you resume**. Other
  machines follow within about two seconds.
- ⚠️ **Nothing is queued.** A site whose write was refused has to send it again.
- ⚠️ If the database can't be read, each machine keeps the last state it saw.
- Each change is logged and kept in `admin_audit_log` (`writes_pause`, `writes_resume`). A machine that starts while
  writes are paused logs `writes_paused_at_start`.

### Listing: which sites the service promotes

Blocking stops ingestion. Listing is separate and lighter: it decides only
whether the service puts a site forward, in the site directory
(`GET /v1/sites/list`) and in the all-of-polis reads (`listing=listed` on
`GET /v1/content` and `GET /v1/stream`, and `/pql/` with the all-polis
scope). An unlisted site keeps its registration, its events and its content.
**Every site is listed by default:** the seeded rules end with the catch-all
`allow pub.polis.listing from all` (a DS that predates it gains it once, at its
next boot). You unlist (mute) a site with a per-site deny. ⚠️ If you remove the
catch-all, a site no rule names is unlisted and the directory lists only the
sites you allow by name. The rules are `pub.polis.listing` rows (see the
[policy grammar](https://github.com/polis-sites/polis/blob/main/docs/general/reference/policy-grammar.md), Layer 3).

```bash
# Unlist (mute) a site: a rule naming a domain is placed first, ahead of the catch-all
curl -X POST -H "Authorization: Bearer $KEY" \
  -H "Content-Type: application/json" \
  -d '{"policy":"deny pub.polis.listing from all at spam.example.com","reason":"seo"}' \
  "$DS_URL/v1/admin/policies"

# List it again: remove (or disable) that row, by its id from GET /v1/admin/policies
curl -X DELETE -H "Authorization: Bearer $KEY" "$DS_URL/v1/admin/policies/57"

# Every registered site, listed or not
curl "$DS_URL/v1/sites/list?listing=all&limit=100"
```

⛔ Don't add a catch-all `deny pub.polis.listing from all`: without the
catch-all allow, unlisted is already what no match means. A
`deny pub.polis.listing from all at <domain>` wins over the catch-all allow
because a rule naming a domain is placed first.

### Stream Purge

```bash
# Purge events (not a policy action — cleans event data).
# At least one filter is required: "actor", "type", or "before" (a timestamp).
curl -X POST -H "Authorization: Bearer $KEY" \
  -H "Content-Type: application/json" \
  -d '{"actor":"spam.example.com"}' \
  "$DS_URL/v1/admin/stream/purge"
```

### Key Rotation

To rotate operator API keys without downtime:

1. Set `OPERATOR_API_KEYS=oldkey,newkey` in env
2. Deploy — both keys now work
3. Update clients to use `newkey`
4. Set `OPERATOR_API_KEYS=newkey` (remove old)
5. Deploy — old key is rejected

Every admin action is logged to stdout and, best-effort, to the
`admin_audit_log` table. Each entry records which key authenticated the request
as `operator_key_index` in its params: the key's position in
`OPERATOR_API_KEYS`, counting from 0, never the key itself. Before step 4, check
that recent entries no longer show the old key's index.

---

## Tuning Reference

Everything below is optional. The defaults work for most deployments.

### Overview

Every operational constant — rate limits, quotas, size limits, timeouts, query caps — can be overridden by an environment variable at deploy time.

**Design principles:**

- **Environment variables only.** There are no config files.
- **All optional.** Unset vars use the default. You only need to set what you want to change.
- **All integers.** Every value in this section is a positive integer, except `DS_WAKE_ENABLED`.
- **Fail fast.** Invalid values (non-integers, zero, negative) crash the server at startup with a clear error message.
- **Rate limit windows are fixed at 3600 seconds (1 hour).**

**Naming convention:** `DS_<CATEGORY>_<NAME>`, where category is one of `RATE`, `QUOTA`, `LIMIT`, `TIMEOUT`, or `QUERY`.

### All Configurable Settings

Every tuning setting at a glance:

| Env Var | Default | Description |
|---------|---------|-------------|
| `DS_RATE_DOMAIN_SITES_REGISTER` | 5 | Per-domain site registrations per hour |
| `DS_RATE_DOMAIN_SITES_UNREGISTER` | 5 | Per-domain site unregistrations per hour |
| `DS_RATE_DOMAIN_CONTENT_REGISTER` | 50 | Per-domain content registrations per hour |
| `DS_RATE_DOMAIN_CONTENT_UNREGISTER` | 20 | Per-domain content unregistrations per hour (tags) |
| `DS_RATE_DOMAIN_CONTENT_UNPUBLISH` | 20 | Per-domain post/comment unpublishes per hour |
| `DS_RATE_DOMAIN_RELATIONSHIP_UPDATE` | 50 | Per-domain relationship updates per hour |
| `DS_RATE_DOMAIN_STREAM_PUBLISH` | 100 | Per-domain stream publishes per hour |
| `DS_QUOTA_DOMAIN_CONTENT_ROWS` | 2000 | Per-domain NEW content records per rolling window |
| `DS_QUOTA_DOMAIN_CONTENT_WINDOW_DAYS` | 30 | Length of that window, in days |
| `DS_RATE_IP_WRITE_PREAUTH` | 120 | Per-IP write requests per hour (pre-auth) |
| `DS_RATE_IP_SITES_CHECK` | 300 | Per-IP site check queries per hour |
| `DS_RATE_IP_SITES_LIST` | 300 | Per-IP `/v1/sites/list` queries per hour |
| `DS_RATE_IP_CONTENT_CHECK` | 300 | Per-IP content check queries per hour |
| `DS_RATE_IP_CONTENT_QUERY` | 600 | Per-IP content queries per hour |
| `DS_RATE_IP_RELATIONSHIP_QUERY` | 600 | Per-IP relationship queries per hour |
| `DS_RATE_IP_STREAM` | 1200 | Per-IP stream queries per hour |
| `DS_RATE_IP_STREAM_HEALTH` | 300 | Per-IP stream health checks per hour |
| `DS_RATE_IP_SITES_KEY_HISTORY` | 300 | Per-IP `/v1/sites/keys/history` queries per hour |
| `DS_LIMIT_URL_MAX_LENGTH` | 2048 | Maximum URL length in characters |
| `DS_LIMIT_SIGNATURE_MAX_LENGTH` | 2048 | Maximum signature length in characters |
| `DS_LIMIT_METADATA_MAX_BYTES` | 4096 | Maximum metadata JSON size in bytes |
| `DS_LIMIT_STREAM_PAYLOAD_MAX_BYTES` | 8192 | Maximum stream event payload in bytes |
| `DS_LIMIT_POST_BODY_MAX_BYTES` | 65536 | Maximum POST request body in bytes |
| `DS_TIMEOUT_WELLKNOWN_FETCH_MS` | 15000 | Timeout for .well-known/polis fetches (ms) |
| `DS_TIMEOUT_GET_AUTH_MAX_AGE_MS` | 300000 | Max age for signed GET timestamps (ms) |
| `DS_QUERY_CONTENT_MAX_LIMIT` | 100 | Max `limit` for content/relationship queries |
| `DS_QUERY_STREAM_MAX_LIMIT` | 1000 | Max `limit` for stream queries |
| `DS_QUERY_MAX_OFFSET` | 10000 | Max pagination offset for queries |
| `DS_WAKE_ENABLED` | `true` | Outbound wake callbacks to domains after relevant events |
| `RATE_LIMIT_RETENTION_HOURS` | 2 | How long rate-limit rows are kept after their window starts: the one-hour window plus a one-hour margin (cleaned every 15 minutes). At least `2`, or the DS refuses to start. ⚠️ No `DS_` prefix |
| `EVENT_ARCHIVE_AFTER_DAYS` | 90 | Stream events older than this are archived (at boot, then daily). ⚠️ No `DS_` prefix |

### Domain Rate Limits

These limits are per-domain per hour. They restrict how many operations a single registered domain can perform. The domain is extracted from the request payload (the acting domain, not the IP).

| Env Var | Default | Endpoint |
|---------|---------|----------|
| `DS_RATE_DOMAIN_SITES_REGISTER` | 5 | `POST /v1/sites` |
| `DS_RATE_DOMAIN_SITES_UNREGISTER` | 5 | `POST /v1/sites/unregister` |
| `DS_RATE_DOMAIN_CONTENT_REGISTER` | 50 | `POST /v1/content` |
| `DS_RATE_DOMAIN_CONTENT_UNREGISTER` | 20 | `POST /v1/content/unregister` (tags only) |
| `DS_RATE_DOMAIN_CONTENT_UNPUBLISH` | 20 | `POST /v1/content/unpublish` (posts/comments) |
| `DS_RATE_DOMAIN_RELATIONSHIP_UPDATE` | 50 | `POST /v1/relationships` |
| `DS_RATE_DOMAIN_STREAM_PUBLISH` | 100 | `POST /v1/stream` |

**When to tune:** If you expect high-volume publishers, increase `DS_RATE_DOMAIN_CONTENT_REGISTER`. If you're running a small private instance and want tighter limits to prevent abuse, lower the values.

### Domain Quotas

A rate limit bounds how fast a domain writes; a quota bounds how much it can add. Content records are never pruned, so without a quota one domain could hold ~438,000 permanent records a year inside the hourly limit.

| Env Var | Default | Bounds |
|---------|---------|--------|
| `DS_QUOTA_DOMAIN_CONTENT_ROWS` | 2000 | NEW content records one domain may create in the window (`POST /v1/content`). Updates to an existing record do not count |
| `DS_QUOTA_DOMAIN_CONTENT_WINDOW_DAYS` | 30 | Window length in days |

Over quota is a `429 QUOTA_EXCEEDED` with a retry-after, and logs `source: "rate_limit"`, `action: "content_quota_exceeded"`. **Nothing stored is deleted.** The default is about three times the busiest site measured on `ds.polis.pub` in September 2026. ⚠️ **Re-measure before lowering it** — a quota below what an honest site needs is an outage, and that site will find it before an attacker does.

### IP Rate Limits

These limits are per-IP per hour. They apply before any payload parsing or authentication, protecting the server from brute-force or scraping. The client address is `Fly-Client-IP` (set by Fly's proxy, which a client cannot spoof), then the rightmost `X-Forwarded-For` entry, then `X-Real-IP` (`getClientIP` in `core/validation.ts`). ⛔ **A caller's address is never stored or logged** (the operator's own is, with each admin action): the counter is keyed, and a refusal
logged, under a keyed hash that changes every day (`server/src/client-key.ts`).

| Env Var | Default | Endpoints |
|---------|---------|-----------|
| `DS_RATE_IP_WRITE_PREAUTH` | 120 | The endpoints that write |
| `DS_RATE_IP_SITES_CHECK` | 300 | `GET /v1/sites/check` |
| `DS_RATE_IP_SITES_LIST` | 300 | `GET /v1/sites/list` |
| `DS_RATE_IP_CONTENT_CHECK` | 300 | `GET /v1/content/check` |
| `DS_RATE_IP_CONTENT_QUERY` | 600 | `GET /v1/content`, `POST /v1/content/comments/counts`, `POST /v1/content/comments/latest`, `GET /v1/projections` |
| `DS_RATE_IP_RELATIONSHIP_QUERY` | 600 | `GET /v1/relationships`, `GET /v1/relationships/followed` |
| `DS_RATE_IP_STREAM` | 1200 | `GET /v1/stream`, `POST /v1/stream/batch`, `GET /v1/stream/unified`, `GET /pql/<sentence>` |
| `DS_RATE_IP_STREAM_HEALTH` | 300 | `GET /v1/stream/health` |
| `DS_RATE_IP_SITES_KEY_HISTORY` | 300 | `GET /v1/sites/keys/history` |

**When to tune:** The stream endpoint has a higher default (1200/hr = 20/min) because clients poll it frequently for new events. If you're behind an additional rate limiter (e.g. Cloudflare), you may want to raise these.

### Size Limits

These limits cap the size of various payloads to prevent oversized requests.

| Env Var | Default | What it limits |
|---------|---------|----------------|
| `DS_LIMIT_URL_MAX_LENGTH` | 2048 | URLs in registration payloads |
| `DS_LIMIT_SIGNATURE_MAX_LENGTH` | 2048 | OpenSSH signature strings |
| `DS_LIMIT_METADATA_MAX_BYTES` | 4096 | JSON metadata on content records |
| `DS_LIMIT_STREAM_PAYLOAD_MAX_BYTES` | 8192 | Event payload in stream publish |
| `DS_LIMIT_POST_BODY_MAX_BYTES` | 65536 | Raw POST body, counted while it is read |

**When to tune:** If you need to support longer metadata (e.g. rich post metadata), increase `DS_LIMIT_METADATA_MAX_BYTES`. The `DS_LIMIT_POST_BODY_MAX_BYTES` is a global cap checked before JSON parsing — it should always be larger than any individual field limit.

### Timeouts

These control network timeout behavior for outbound requests.

| Env Var | Default | What it controls |
|---------|---------|------------------|
| `DS_TIMEOUT_WELLKNOWN_FETCH_MS` | 15000 | Fetch timeout for `.well-known/polis` during signature verification |
| `DS_TIMEOUT_GET_AUTH_MAX_AGE_MS` | 300000 | Maximum age (in ms) for timestamps in signed GET requests. Default is 5 minutes. |

**When to tune:** If sites you serve have high-latency origins, increase `DS_TIMEOUT_WELLKNOWN_FETCH_MS`. The auth max age controls replay window — shorter is more secure but less tolerant of clock skew.

### Query Limits

These cap pagination parameters to prevent expensive queries.

| Env Var | Default | What it caps |
|---------|---------|--------------|
| `DS_QUERY_CONTENT_MAX_LIMIT` | 100 | Max `limit` param on `/v1/content` and `/v1/relationships` queries |
| `DS_QUERY_STREAM_MAX_LIMIT` | 1000 | Max `limit` param on `/v1/stream` |
| `DS_QUERY_MAX_OFFSET` | 10000 | Max `offset` param on all query endpoints |

**When to tune:** The stream has a higher limit because clients often need to catch up on many events. If you have very large datasets and need deeper pagination, increase `DS_QUERY_MAX_OFFSET`.

### Validation and Failure Behavior

All config values are validated at startup:

- Every value must be a **positive integer** (> 0).
- Non-integer strings (e.g. `DS_RATE_IP_STREAM=abc`) cause an immediate crash with:
  ```
  Invalid environment variable DS_RATE_IP_STREAM: expected an integer, got "abc"
  ```
- Zero or negative values cause a crash with:
  ```
  Invalid config: ipRateLimits.stream must be a positive integer, got 0
  ```
- Empty or unset env vars are ignored (defaults apply).

This fail-fast behavior ensures you never run a production instance with silently broken configuration.

### Wake Callbacks

| Env Var | Default | Description |
|---------|---------|-------------|
| `DS_WAKE_ENABLED` | `true` | Set to `false` to disable all outbound wake callbacks. Requires DS restart. |

When enabled, the DS fires `GET https://{domain}/v1/wake` after emitting events that affect a domain (e.g., a new blessing request for a post author, a blessing decision for a commenter). This is a fire-and-forget notification with a 3-second timeout — it carries no data and simply tells the domain to check its stream. Domains that do not implement the endpoint (self-hosted sites, firewalled servers) receive a 404 or timeout, which the DS silently ignores. Rate-limited to one wake per domain per 30 seconds.

### Where this lives in the code

`core/config.ts` holds the defaults and the validation and reads no environment variable; `server/src/env-config.ts` reads
the ones above, and `server/src/index.ts` the ones below. A test fails when the code reads a setting this page does not name.

---

## The Service's Own Settings

What the service is, as opposed to how it is tuned. How to make the values is in [Deployment](deployment.md).

| Env Var | Required | Description |
|---------|----------|-------------|
| `DATABASE_URL` | yes | The Postgres connection string |
| `DS_PRIVATE_KEY` | yes | The service's Ed25519 private key: the raw 32-byte seed, base64-encoded (44 characters), not a PEM file |
| `DS_PUBLIC_URL` | yes | The address it is served at. It is inside what the service signs |
| `DS_CLIENT_HASH_SECRET` | yes | At least 32 bytes, the same on every machine. Keys the hash that stands in for a client's address in the rate limits. Losing it resets the hourly counts and nothing else |
| `OPERATOR_API_KEYS` | no | The operator keys, comma-separated (see [Key Rotation](#key-rotation)). Without one, the admin API refuses everyone. `OPERATOR_API_KEY` is the older, single-key form |
| `DISCOVERY_SERVICE_PUBLIC_KEY` | no | The public half of `DS_PRIVATE_KEY`, as `ssh-ed25519 …`. Without it the service publishes no key, so nobody can check what it signs |
| `DISCOVERY_SERVICE_KEY_ID` | no | The name of that key in what the service signs (default `ds-primary`) |
| `PORT` | no | The port to listen on (default `8080`) |
| `DS_VERSION` | no | The version named in the header of `/policies/rules.jsonl` (default `1.0.0`) |
| `DS_BUILD_VERSION`, `DS_SOURCE_TREES` | no | What `/health` says is running. Stamped into the image by `scripts/deploy.sh`; not for setting by hand |
