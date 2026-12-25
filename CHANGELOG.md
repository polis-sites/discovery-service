# Changelog

All notable changes to the Polis discovery service will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

## [1.2.0] - 2026-12-25

### Added

- **The operator can pause writes and keep reads up**, with no restart: `POST /v1/admin/writes/pause` (with a reason)
  and `/resume`, and `GET /v1/admin/writes` for the state. A paused write answers `503`, `Retry-After` and
  `WRITES_PAUSED` before its body is read. The state is in the database, so it holds across machines and restarts
  (migration 027).
- **A block can cover a domain's subdomains.** `"subdomains": true` on `/v1/admin/block/domain`, or
  `deny … at *.<domain>` in a rule, covers the domain and every name under it. A rule without it still means exactly one
  name. One that would cover the service's own address is refused.

### Changed

- **An operator's `deny` rule refuses every write it matches, not only stream events.** A blocked domain could still
  register its site and content, decide blessings and rotate its key, with only the resulting events dropped. Each is now
  refused with `403` and the rule, before the site's key is fetched. Unregistering and unpublishing still work. ⚠️ This
  applies to rules already in place, those naming a type (`deny pub.polis.comment from all`) included.
- **`POST /v1/stream` answers `503`, not `403`, when the operator's rules can't be read.**

### Fixed

- **`GET /ready` notices a database it can't use.** It ran `SELECT 1`, which succeeds on a connection set to the wrong
  schema while every real query fails. It now reads one of the service's own tables, gives up after 2.5 seconds, and logs
  each failure as `database_check_failed`.

## [1.1.0] - 2026-12-22

### Added

- **Ready to be read in public.** A licence (AGPL-3.0-only, as polis) and NOTICE; SECURITY.md (security@polis.pub
  or a private advisory); CONTRIBUTING.md (issues welcome, pull requests not taken yet, and a workflow that closes
  one politely); the README says what this repository is for. `make check` and CI refuse any reference to
  material a reader cannot open.

### Security

- **A branch's handover can't be used to take over the site it came from.** A site branched to a new domain publishes a
  handover signed over the same bytes as a key rotation of the original, so for five minutes anyone could send it to
  `POST /v1/sites/keys/rotate` and make the branch's key the original's. A rotation to a key any other site holds or has
  held is now refused (`409`). ⚠️ A handover sent before the branch registers here isn't caught by this.
- **A site has one current key.** A rotation sent twice at the same moment succeeded twice, and after the next one the
  retired key could still act for the site. The same rotation sent again now gets the first one's answer and changes
  nothing, a different one is refused, the database refuses a second open key, and any already there is closed at boot
  (migration 026).
- **An unregister signed before the site's current registration is refused** (`409`), so a copy of the last one can't
  remove a site that came back.
- **A denial can't be lost to a comment registered again at the same moment.**
- **Input:** a rotation's `new_key` must be an Ed25519 public key; every signature is held to
  `DS_LIMIT_SIGNATURE_MAX_LENGTH`; a site's own key may be 512 characters with its comment; an address
  must write its host as the name it resolves to (`https://host`, no user name, nothing percent-encoded, plain ASCII); and a body that is no object, a NUL, half a surrogate pair, a `version` past 32 bits, a
  malformed directory cursor and a year 0 answer `400` or are ignored, where they answered `500`. A domain in a log line
  is logged only when it is one, and what a caller puts in a log line is bounded.
- **An email is never given out as a post's author.** A site may sign its registrations with the email its own
  `.well-known/polis` publishes, and `GET /v1/content` returned it as `author`. Everyone but that site now gets the
  site's domain, and the registration's log line no longer carries an author.
- **A replayed registration can no longer undo what its author did later.** A content registration signed no request
  time, and `GET /v1/stream` published its signature, so anyone could send one again and bring back a post its author
  had unpublished, or put an older version over a newer one. A site registration could be replayed the same way after
  the site unregistered, with a name, description and email of the sender's choosing. Now:
  - content and site registrations may carry a signed `timestamp` (and content its `action`), checked to ±5 minutes.
    The older forms are still accepted, except where accepting one would undo a later act: they can't revive
    something removed, put back a replaced version, or re-register a site that was registered here before (`409`);
  - each content row keeps the signed time of the last request accepted for it (`last_signed_at`, migration 023), and
    a register, unregister or unpublish signed earlier is refused (`409`);
  - a post registration is refused when its signed `metadata.last_updated_at` is more than five minutes away;
  - the exact registration that made the current row, sent again, succeeds and changes nothing;
  - no stream answer carries a registration's signature (ten event types; the API reference lists them);
  - a site's name and email are read only from its `.well-known/polis`, no description is stored, and
    `registration_payload` keeps the signed fields alone;
  - `/v1/sites` and `/v1/sites/unregister` each refuse a request signed for the other's action;
  - `content_register` and `site_register` log lines carry `signed_form` (`timed` or `untimed`).
  The countersignature on a site registration covers the same bytes as before.
- **A signed request takes effect once, in the order it was signed.** A copy of an event already on the stream is
  refused (`409`) and not counted against its site; an event with no signed time can be published once. A blessing
  decision, a follow or an unfollow signed before the last one accepted is refused (`409`), so a copy of a grant can't
  undo a later deny (migration 024). A decision or a tag removal sent again unchanged succeeds and does nothing. A
  follow is judged by the latest event alone, so repeated announcements no longer outlive an unfollow.
- **A site is a plain domain name.** Every endpoint that takes one refuses anything else, such as
  `alice.com@attacker.com`, which was fetched from `attacker.com` and could be listed as though it were alice's.
- **Requests to sites can't be pointed at the service's own network.** A name that resolves to any private, loopback,
  link-local or metadata address is refused, the connection goes to the address that was checked, and each redirect
  (three at most, none for a wake) is held to the same rules. A failed fetch tells the caller only that the key could
  not be read; the reason is logged.
- **A request body is refused as soon as it passes the size limit**, with or without `Content-Length`. It used to be
  read whole first.
- **Smaller:** an IPv6 client is counted by its /64; a wrong operator key is audited (`operator_key_refused`, without the
  key or the address) and, past 100 wrong keys in an hour, a client that guessed wrong is refused unread; a batch
  query's `limit`, `types`, `actors` and domains, and `created_after`, answer `400` when malformed; `X-Request-Id` and
  `X-Polis-Domain` are logged only when well formed; a site's stored name is at most 200 characters, and
  one that holds a NUL or half a surrogate pair is left out; its email must look like one; `stream_publish` log lines
  carry `timestamped`.

### Fixed

- **A domain that came back under a new key can announce that it is a branch.** It was compared with the first key the
  domain ever had here.
- **A site that has published content can unregister.** `POST /v1/sites/unregister` answered `500` for any site with
  content records and removed nothing, because they refer to the site's key history, which was deleted with the
  registration. The key history now stays when a site leaves (migration 025), so what it published can still be
  checked. A site that comes back under the same key continues that history; under a new key, the old entry is closed.
- **Anyone could spend a site's rate limits.** The per-domain limits on key rotation, site registration and
  unregistration, content unregistration and unpublishing, branch announcements and blessing decisions were
  counted before the request's signature was checked, so a handful of unsigned requests an hour kept a site from
  rotating a compromised key or taking a post down. They are now counted after the signature verifies, as content
  registration and stream publishing already were; unsigned requests are bounded by the per-client limit alone. A
  site registration that changes nothing is no longer counted, because its signature is public and can be sent
  again by anyone.
- **Rate limits counted a client's calls in two places.** The start of each hourly window was computed with a
  cast that rounds to the nearest second, so a call in the second half of a second counted one second earlier
  than one in the first half, and a client's (or a site's) calls in an hour were split between two counters.
  It could make up to about twice its limit before being refused (12 calls against a limit of 6: 11 allowed),
  and a refusal's `retry_after` could be a second out. The window now starts on the hour exactly
  (`rate_limit_window_start`), and `retry_after` is rounded up. It is applied at boot, so it takes effect at
  the deploy; a counter already split that hour stops growing.

### Changed

- **One deployment page.** `docs/DEPLOY.md` is folded into `docs/admin/deployment.md`.
- **The post generator and old queue of discover.polis.pub are gone** (`core/discover.ts`, migration 012). Nothing used
  them: that site is published by polis's own scripts.

## [1.0.0] - 2026-12-22

The discovery service moves to its own repository and takes its own version number:
`/health` reports this file's version (`version.txt`) instead of polis's release number. Nothing it does
changes. Everything below, under this heading, is what it had become by then.

### Changed

- **Its own repository.** Tests, the deploy (`make deploy`, the same gate as before: deno audit, the tests, an
  image scan before the same image is deployed), CI and a secrets scan live here. The PQL goldens and the
  cross-language fixtures are pinned copies of polis's, checked by `scripts/check-contract.sh`.
- `/health`'s `source` tree hashes are now of this repository's `core/`, `schema/` and `server/`.
- The retired Supabase adapters are gone.

### Added

- **The DS publishes a signed history of its own keys.** `.well-known/polis`
  carries `public_key_history` (current + history, oldest first), each entry
  after genesis signed by the key before it under SSHSIG namespace
  `pub.polis.ds.key-handover`. Genesis is written at the first boot for the
  running key; a rotation starts with `POST /v1/admin/ds-keys/handover`, which
  the running DS signs and stages, and the boot on the new key publishes it.
  Fetching a key by id is unchanged.

- **Listing: the operator decides which sites the service promotes.** A new
  Layer 3 type, `pub.polis.listing`, read from `ds_operator_policies` in the
  usual first-match-wins order: `allow pub.polis.listing from all at <domain>`
  lists a site. ⚠️ A site no rule names is **unlisted**. `GET /v1/sites/list`
  now shows only listed sites unless asked `listing=all`; `GET /v1/content`
  and `GET /v1/stream` take `listing=listed` for all-of-polis views (the
  default, `all`, is unchanged, so every site's sync reads as before); `GET
  /pql/` with the all-polis scope shows only listed sites. Nothing is removed:
  registration, ingestion, delivery and every site's own reads are untouched.
  ⚠️ Until the operator adds allow rows, the directory is empty.

- **`GET /v1/projections?all=1`**: every live projection claim, newest first
  (at most 1000), so an instance can cache which sites have a display website
  without asking per site.

- **A moved post registers as that post.** A post registration whose signed
  metadata names a `previous_url` held by the same actor on the same site is
  that post moved by its author: the event is `pub.polis.post.republished` with
  `previous_url`, and the answer says `updated`. Any other claim is ignored. The
  old row is kept.

- **`GET /v1/projections`** — the live projection claims this service has
  witnessed: `?source=<domain>` lists the websites a site has authorised to
  display its content, and `?display=<https origin>` the sites that claim to be
  displayed at one website. A claim is a site's `pub.polis.attestation.projection`
  record, registered like any attestation; it drops out once its issuer
  registers a withdrawal of it. Public, readable from any origin. The service
  never fetches the website's own confirmation file: proving a display needs
  both halves, and checking the second is a verifier's job. Two partial indexes
  back the lookups.

- **Per-domain content quota** — `POST /v1/content` now refuses a
  NEW content record once its domain has created 2,000 in the last 30 days
  (`DS_QUOTA_DOMAIN_CONTENT_ROWS`, `DS_QUOTA_DOMAIN_CONTENT_WINDOW_DAYS`). The
  hourly rate limit bounded how fast a domain writes; nothing bounded how much,
  and content rows are never pruned. Re-registering content the DS already holds
  is not counted. Refusal is `429` + `QUOTA_EXCEEDED` + `Retry-After` +
  `retry_after_seconds`, and logs `rate_limit` / `content_quota_exceeded` for the
  operator. Nothing stored is deleted. Sized from the measured fleet: the busiest
  site peaked at 671 new records in 30 days.
- **`POST /v1/content` 429s now carry `code` and `retry_after_seconds`** — the
  per-domain rate-limit refusal previously put the retry time only in the message.

- **`GET /v1/sites/keys/history` endpoint** — Serves the key history the DS has
  witnessed for one domain, oldest first: `public_key`, `valid_from`,
  `valid_until`, `transition_sig`, and the DS's own `created_at` stamp.
  Read-only, unauthenticated and signed like `/v1/sites/check`. It is the
  falsification side of the published key history: a site publishes its own chain in
  `.well-known/polis`, and this is what lets anyone check that the published
  chain matches the one the DS saw. An unwitnessed domain returns an empty
  `keys` array rather than 404. Backed by `storage.getKeyHistory`, which was
  implemented and reachable by nothing until now.
- **`sitesKeyHistory` rate limit** — Per-IP 300/hr (parity with `sitesCheck`),
  overridable via `DS_RATE_IP_SITES_KEY_HISTORY`.
- **`POST /v1/content/unpublish` endpoint** — Clean-break retraction for posts and comments.
  Sets content status to `unpublished`. For posts, cascades blessing changes: blessed→orphaned,
  pending→denied. For comments, resets own blessing to `pending`. New event types:
  `pub.polis.post.unpublished`, `pub.polis.comment.unpublished`. New blessing status: `orphaned`.
  See `docs/ds/developer/unpublish-lifecycle.md` for full state transition rules.
- **`contentUnpublish` rate limit** — Per-domain 20/hr for the unpublish endpoint.
- **Migration 015** — Partial indexes for `unpublished` and `orphaned` statuses.

### Security

- **Guesses at the operator key are limited.** The admin routes' per-IP limit
  (30 an hour) ran after the key check, so a wrong key was refused before the
  limiter saw it and guesses were unlimited; it now runs first. A `/health`
  request presenting a key, right or wrong, is limited the same way; a keyless
  `/health` is not.

- **`GET /health` gives outsiders only `{status, service}`.** The diagnostics
  (uptime, counts, latest cursor, database latency) now need the operator API
  key (`Authorization: Bearer <key>`). The old test for an internal caller was
  a header Fly's proxy adds to every outside request, so everyone got them.

- **Reads of a tenant's published files are size-capped** — the DS fetches a
  registered domain's `.well-known/polis` and following file, and used to read
  the whole body whatever its size, so a hostile site could pin DS memory with a
  huge one. Every such read now goes through `fetchCappedJSON`
  (`core/capped_fetch.ts`): a `Content-Length` over the cap is refused before the
  body is read, and a body with no or a false length is cancelled once it passes
  the cap. Caps are 256 KiB for `.well-known/polis` and 1 MiB for the following
  file; the largest measured in the fleet on 2026-09-27 were 1,792 and 3,330
  bytes. An oversized response fails the request as an unreachable site does,
  and is logged as `security` / `outbound_response_too_large` with the domain.

- **Key rotation now enforces timestamp freshness** —
  `POST /v1/sites/keys/rotate` rejects a `timestamp` outside ±5 minutes, checked
  before the transition signature is verified. Closes a capture-and-replay race
  and, more importantly, stops a BACKDATED rotation being witnessed: that
  timestamp becomes the `valid_from` a site publishes and signs its key chain
  over, so the DS can only be a trustworthy witness against backdating while it
  refuses to record a rotation stamped with a time that is not now.

### Changed

- **Content requests accept a user agent's marker.** `POST /v1/content` (a
  post, or a comment and its blessing request), `/v1/content/unpublish` and
  `/v1/content/unregister` accept `agent` and `grant`, together or not at all,
  inside the signed bytes after the existing fields; an unmarked request signs
  exactly what it did. The cited grant is checked against the acting site's
  registrations and answered as `grant_state`, recorded on the events with the
  marker, and never a reason to refuse. An agent's name may now carry capitals,
  digits, spaces, `.`, `_` and `-` (as a connection's name does), on these and
  on `POST /v1/relationships`.

- **`GET /pql/:sentence` says why a sentence does not parse.** A malformed
  sentence is still answered `400` with code `PQL_PARSE_ERROR`, and the error
  now carries the parser's reason, in the same words a site uses (`invalid PQL
  sentence: invalid modifier at "frm"`), quoting only the caller's own words;
  `posts and comments` is pointed at `activity`.
- **Site search matches at the start of a word, and never the hosting
  suffix.** `GET /v1/sites/list?search=` keeps a site when every word begins a
  word of its author name or its handle (the domain without its shared suffix),
  or begins its domain. `go` no longer finds `Hugo`, and `polis` or `pub` no
  longer returns every `*.polis.pub` site; a site whose handle is the whole
  search comes first.

- **BREAKING: `/v1/content/unregister` restricted to tags only** — Posts and comments now
  return `400` with a message directing to `/v1/content/unpublish`. Tag unregister behavior
  is unchanged.

### Changed

- **BREAKING: RESTful API redesign** — All endpoints moved under `/v1/` prefix with
  resource-oriented paths. Old `ds-*` flat routes are removed with no backwards
  compatibility shim. Endpoint mapping:
  - Sites: `ds-sites-register` → `POST /v1/sites`, `ds-sites-unregister` → `POST /v1/sites/unregister`,
    `ds-sites-check` → `GET /v1/sites/check`, `ds-sites-public-key` → `GET /v1/sites/public-key`,
    `ds-key-rotate` → `POST /v1/sites/keys/rotate`
  - Content: `ds-content-register` → `POST /v1/content`, `ds-content-unregister` → `POST /v1/content/unregister`,
    `ds-content-check` → `GET /v1/content/check`, `ds-content-query` → `GET /v1/content`
  - Relationships: `ds-relationship-update` → `POST /v1/relationships`, `ds-relationship-query` → `GET /v1/relationships`
  - Stream: `ds-stream` → `GET /v1/stream`, `ds-stream-publish` → `POST /v1/stream`,
    `ds-stream-health` → `GET /v1/stream/health`
  - Admin: `/admin/*` → `/v1/admin/*`, `blocks-domains` → `blocks/domains`,
    `blocks-types` → `blocks/types`, `stream-mode` → `stream/mode`, `stream-purge` → `stream/purge`
  - Infrastructure probes (`/health`, `/ready`) unchanged

## [0.53.0]

### Security

- **[M6] IP-based pre-auth rate limiting on write endpoints**: All 7 write endpoints
  (`ds-sites-register`, `ds-sites-unregister`, `ds-content-register`,
  `ds-content-unregister`, `ds-relationship-update`, `ds-stream-publish`,
  `ds-migrations`) now enforce a cheap IP rate limit (120 req/hr) **before** any
  outbound HTTP fetch or signature verification. This prevents attackers from
  forcing expensive crypto operations with garbage requests. The existing
  per-domain rate limit remains in place after authentication. Applies to both
  Supabase Edge Functions and Fly.io/Hono server.
- **[M7] IP-based rate limiting on read endpoints**: All 6 read endpoints now
  enforce per-IP rate limits: `ds-sites-check` (300/hr), `ds-content-check`
  (300/hr), `ds-content-query` (600/hr), `ds-relationship-query` (600/hr),
  `ds-stream` (1200/hr), `ds-stream-health` (300/hr). `ds-migrations` GET
  handler: 300/hr. Applies to both Supabase and Fly.io deployments.
- **[M8] SSRF protection**: New `validateDomainSafety()` check on all write
  endpoints rejects domains that would cause the DS to make outbound requests
  to internal infrastructure. Blocked: IPv4/IPv6 address literals, `localhost`,
  reserved TLDs (`.local`, `.internal`, `.localhost`, `.test`, `.example`,
  `.invalid`), and cloud metadata endpoints (`169.254.169.254`,
  `metadata.google.internal`). Returns 400 `INVALID_DOMAIN`. Implemented in
  both `_shared/validation.ts` (Supabase) and `core/validation.ts` (Fly.io),
  with checks in all core handlers before outbound fetches.
- **[M9] Fetch timeout**: `fetchWellKnownPolis()` now uses
  `AbortSignal.timeout(10000)` (10s) in both `_shared/validation.ts` and
  `core/validation.ts`. Prevents a slow/hanging target server from tying up
  a request handler indefinitely.
- **[M10] Query offset cap**: `ds-content-query` and `ds-relationship-query`
  reject `offset` values greater than 10,000 (400 `INVALID_PAYLOAD`). Prevents
  unbounded sequential scans. Enforced in both Supabase edge functions and
  Hono server routes.
- **[M11] Payload size limit**: All POST handlers now enforce a 64KB body size
  limit. Supabase uses `req.text()` + size check + `JSON.parse()`. Fly.io uses
  `safeParseBody()` helper that applies the same pattern.
- **pg_cron cleanup schedule**: `cleanup_rate_limits()` is now scheduled hourly
  via `cron.schedule()` to garbage-collect expired rate limit rows.

### Added

- **`getClientIP(req)` helper** (both `_shared/validation.ts` and
  `core/validation.ts`): Extracts client IP from `x-forwarded-for` or
  `x-real-ip` headers, with `'unknown'` fallback.
- **`checkIPRateLimit()` helper** (Supabase `_shared/validation.ts`): Wrapper
  around `checkRateLimit()` using `ip:<address>` as the domain key. Reuses
  existing `admin_rate_limits` table with no schema changes.
- **`checkIPLimit()` helper** (Fly.io `server/src/index.ts`): Equivalent
  per-IP rate limit check for the Hono server, uses `storage.checkRateLimit()`
  with `ip:<address>` key.
- **`safeParseBody()` helper** (Fly.io `server/src/index.ts`): Safely parses
  POST request bodies with 64KB size limit and JSON validation. Replaces
  bare `c.req.json()` calls across all POST routes.
- **`validateDomainSafety(domain)` helper** (both `_shared/validation.ts` and
  `core/validation.ts`): Returns `{ safe, reason? }` for SSRF protection.

## [0.52.0]

### Added

- **discover.polis.pub auto-publishing**: New `ds-discover-publish` edge function
  that picks a random quip from `ds_discover_queue` table, generates a properly
  signed polis post, commits it to the discover.polis.pub GitHub repo via Git
  Trees API, and registers it with the discovery service. Triggered hourly by
  pg_cron.
- **`ds_discover_queue` table**: Stores pre-generated quips (1-2 sentence posts)
  for automated publishing. Fields: body, title, status (pending/published/skipped),
  category. Managed via direct SQL.
- **Shared helpers**: `_shared/discover.ts` (post generation: canonicalize, hash,
  frontmatter, slugify) and `_shared/github.ts` (Git Trees API wrapper for atomic
  multi-file commits).
- **Test coverage**: Deno tests for discover and github helper modules.

## [0.51.0]

### Added

- **Registration events on the event stream**: `ds-sites-register` now emits
  `polis.site.registered` (new sites) and `polis.site.reregistered` (key-change
  re-registrations) to `ds_events`. Fire-and-forget with `.catch()` — stream
  failures never block registration. Both types are core events (cannot be
  blocked by operators). No event on no-op same-key re-registrations.
- **`version` and `metadata` on comment event payloads**: Comment
  published/republished events now include `version` and `metadata` fields,
  matching the existing post event payload shape. Enables the stream-driven
  feed to extract title and published date from comment events.
- **`source_domain` on comment/blessing event payloads**: All comment and
  blessing stream events emitted by `ds-content-register` and
  `ds-relationship-update` now include `source_domain` (the commenter's domain).
  Enables clients to filter for "events about my comments" separately from
  "events about my posts."
- **`source` query parameter on `ds-stream`**: Filter stream events by
  `payload.source_domain` (e.g., `?source=mydomain.com`). Same pattern as the
  existing `?target=` filter.

### Changed

- **`ds-sites-register` supports re-registration**: When a domain is already
  registered but the public key in `.well-known/polis` has changed (e.g. after
  keypair regeneration via `polis init`), the endpoint now updates the stored
  `public_key`, `owner_signature`, and `service_attestation` instead of returning
  the stale registration. The signature is verified against the *current* live
  public key, proving domain ownership — same trust model as `ds-sites-unregister`.
  Returns 200 with `"Site re-registered with new key"` message. No client changes
  needed.

### Fixed

- **`target_domain` in blessing grant/deny events**: `ds-relationship-update`
  now correctly sets `target_domain` to the post owner's domain (was incorrectly
  set to the commenter's domain). The commenter's domain is now available as
  `source_domain`.
- **Auto-blessed `target_domain` in `ds-content-register`**: Auto-granted
  blessing events now set `target_domain` to the post owner (was incorrectly
  set to the commenter's domain).

## [0.50.0]

### Breaking Changes

- **Unified content model**: Separate `posts_metadata` and `comment_metadata` tables
  replaced by `ds_content_metadata` (type-keyed) and `ds_relationship_metadata`.
  Schema version bumped to 0.8.0.
- **Table namespacing**: All tables renamed with prefixes — `ds_` for user data
  (`ds_registered_sites`, `ds_content_metadata`, `ds_relationship_metadata`,
  `ds_events`, `ds_domain_migrations`), `admin_` for operator data
  (`admin_blocked_domains`, `admin_blocked_types`, `admin_stream_config`,
  `admin_rate_limits`).
- **Edge function namespacing**: All edge functions renamed with `ds-` or `admin-`
  prefix to match table naming convention. User-facing functions: `ds-content-register`,
  `ds-content-unregister`, `ds-content-check`, `ds-content-query`,
  `ds-relationship-update`, `ds-relationship-query`, `ds-sites-register`,
  `ds-sites-unregister`, `ds-sites-check`, `ds-sites-public-key`, `ds-stream`,
  `ds-stream-publish`, `ds-stream-health`, `ds-migrations`. Operator functions:
  `admin-blocks`, `admin-blocks-domains`, `admin-blocks-types`, `admin-stream-mode`,
  `admin-stream-purge`.
- **Endpoints removed**: `posts-register`, `posts-unregister`, `posts-check`, `posts`
  (query), `comments-blessing-beseech`, `comments-blessing-grant`,
  `comments-blessing-deny`, `comments-blessing-requests`, `comments` (query),
  `polis-version`.
- **Endpoints added**: `ds-content-register`, `ds-content-unregister`, `ds-content-check`,
  `ds-content-query`, `ds-relationship-update`, `ds-relationship-query`.
- **Signing format**: New unified canonical JSON format —
  `{"type":"polis.post","url":"...","version":"...","author":"...","metadata":{...}}`
  replaces type-specific formats.
- **`polis_versions` table removed** from database (version checking will be handled
  differently in the future).
- **Status terminology**: Blessing status `blessed` → `granted` in relationship records.

### Added

- **Discovery Stream**: Ordered event log for social signals across the network. Events carry Ed25519 signatures and are independently verifiable by any client.
  - `events` table with monotonically increasing cursor IDs, type/actor indexes, and RLS policies
  - `ds-stream-publish` edge function: clients publish signed events (follow/unfollow, third-party types). Validates registration, Ed25519 signatures, namespace restrictions (`polis.*` restricted to server-side emission), rate limiting (100/hr/actor), and payload size (< 8KB)
  - `ds-stream` edge function: sequential event consumption with `since` cursor, `type` and `actor` comma-separated filters, configurable `limit` (max 1000)
  - `ds-stream-health` edge function: returns event count, oldest/latest cursor
- **Operator controls**: Moderation mechanisms for discovery service operators
  - `blocked_domains` table: block domains from stream (`scope: stream`) or full service (`scope: full`)
  - `blocked_types` table: block specific event types (core `polis.*` types cannot be blocked)
  - `stream_config` table: blocklist/allowlist mode switching
  - `admin-blocks-domains` edge function: POST/DELETE to block/unblock domains
  - `admin-blocks-types` edge function: POST/DELETE to block/unblock event types
  - `admin-stream-mode` edge function: POST to set blocklist or allowlist mode
  - `admin-stream-purge` edge function: POST to hard-delete events by actor, type, or time range
  - `admin-blocks` edge function: GET to list all current blocks and stream mode
  - All operator endpoints require `Authorization: Bearer <operator-key>` authentication
- **Side-effect event emission**: Service mutation edge functions now emit stream events after successful operations (fire-and-forget, non-fatal)
  - `ds-content-register`: emits `polis.post.published` (new posts), `polis.post.updated` (updates), or `polis.blessing.requested`/`polis.blessing.granted` (comments)
  - `ds-relationship-update`: emits `polis.blessing.granted` or `polis.blessing.denied`
- **Shared stream helpers** (`_shared/stream.ts`): `emitEvent()` for fire-and-forget emission, `isBlocked()` for checking domain/type blocks against operator controls
- **Pluggable validator registry**: `ContentTypeValidator` and `RelationshipTypeValidator`
  interfaces in `_shared/validation.ts`. New content types only require implementing a
  validator — zero edge function changes needed.
- **Migration 009**: `009_unified_content.sql` — creates new unified tables, renames
  existing tables to namespaced names, migrates data, drops old tables.

### Changed

- **Error response standardization**: All edge functions now include a `code` field in error responses (e.g., `INVALID_PAYLOAD`, `NOT_REGISTERED`, `RATE_LIMIT_EXCEEDED`)
- **Field naming standardization**: `owner_signature` renamed to `signature` across `sites-register`, `sites-unregister` for consistency
- **`schema.sql` rewritten to v0.8.0**: Full canonical schema with unified content/relationship tables, namespaced table names, and database reset section
- **All existing edge functions**: Updated table name references to use `ds_`/`admin_` prefixed names

### Security

- **[M4] Timestamp freshness on blessing grant/deny**: `ds-relationship-update` rejects requests with timestamps older than 1 hour or future-dated beyond 1 hour. This prevents replay attacks with old signed blessing actions.
- **[M5] LIKE injection escaping in blessing requests**: `ds-relationship-query` escapes SQL wildcard characters (`%`, `_`) in domain names before using them in `LIKE` queries. This prevents a domain containing `%` or `_` from matching unintended records.
