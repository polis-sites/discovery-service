# Discovery Service Architecture

## System Overview

The discovery service (DS) is how independent polis sites learn about each other. Each site owns its content and serves it from its own domain. Through the DS:

1. **Sites register**, and the DS records the public key each publishes
2. **Content is indexed**: the address, version and signature of each post, comment, tag and attestation, not its text
3. **Blessing decisions are recorded**: a comment's request, and the post author's signed answer
4. **Events are streamed**: what happened, in order, follows included

```
  alice.com          Discovery Service           bob.com
  (polis site)       (coordinator)               (polis site)
      |                    |                         |
      |-- register site -->|                         |
      |-- publish post --->|                         |
      |                    |<-- register site -------|
      |                    |<-- follow alice --------|
      |                    |<-- subscribe stream ----|
      |                    |--- new post event ----->|
      |                    |                         |
      |<-- comment on post from bob -----------------|
      |-- bless comment -->|                         |
      |                    |--- blessing event ----->|
```

Sites work without a DS. What it adds is hearing about people you did not already know.

## Two layers: `core/` and `server/`

```
core/                    the logic, with no HTTP framework and no database client
  handlers/              one function per endpoint
  storage.ts             StorageAdapter: every database operation, as an interface
  validation.ts          input validation, signature verification
  policy.ts              the operator's rules
  stream.ts              event construction
server/src/              what runs
  index.ts               the routes (Hono on Deno), limits, startup
  postgres-storage.ts    StorageAdapter on Postgres (postgres.js)
  admin-routes.ts        the operator's API
  write-pause.ts         the operator's switch that refuses every public write
  middleware/            request log, CORS, security headers
schema/postgres.sql      the database, applied at every start
```

A handler can be tested with a stand-in for the storage and no HTTP server, and one file holds all the SQL. `StorageAdapter`
has one implementation, Postgres.

## Request Lifecycle

```
HTTP Request
    |
    v
Adapter (Hono route)
    |-- refuse a write while the operator has writes paused
    |-- parse request (headers, query params, body)
    |-- instantiate StorageAdapter
    |-- call core handler function
    |
    v
Core Handler (pure function)
    |-- validate input (types, formats, required fields)
    |-- refuse a domain the operator's rules deny (not when it is leaving)
    |-- verify Ed25519 signature (fetch public key from .well-known/polis)
    |-- check authorization (registered site? correct domain?)
    |-- call StorageAdapter methods
    |-- apply business rules (content validation, quotas)
    |-- return result or error
    |
    v
Adapter
    |-- map result to HTTP response (status code, JSON body)
    |-- set CORS headers
    |
    v
HTTP Response
```

## Data Model

### Tables

| Table | Purpose |
|-------|---------|
| `ds_registered_sites` | the registered sites: domain, signed registration, countersignature, the name and email their `.well-known/polis` publishes |
| `ds_key_history` | every public key a site has held here, with the signed handover between them. It outlives the registration |
| `ds_content_metadata` | posts, comments, tags and attestations: address, version, signature, metadata, status |
| `ds_relationship_metadata` | blessings: requested, granted, denied, orphaned |
| `ds_events`, `ds_events_archive` | the event stream, and what has aged out of it |
| `ds_operator_policies` | the operator's rules, evaluated in order |
| `ds_write_pause` | one row while the operator has writes paused, none otherwise |
| `ds_schema_steps` | which one-time data steps have run |
| `admin_audit_log` | what the operator did |
| `admin_ds_keys`, `admin_ds_key_history` | the DS's own public keys, and its signed handovers |
| `admin_rate_limits` | the hourly counters, keyed by domain or by a daily hash of the client |

The view `ds_sites_with_activity` is what the directory reads. It leaves the email out.

### Key relationships

- A site registers before it can publish anything. One that has left can still unpublish what it published, and decide
  the blessings asked on it
- A content row names its author's domain, and refers to the key in `ds_key_history` that signed it
- A blessing row's source is the comment and its target the post; only the post's author decides it
- A domain has one open key in `ds_key_history`; the database refuses a second
- Writes add an event to `ds_events`

## Auth Model

### Site identity: Ed25519 signatures

Every polis site has an Ed25519 key and publishes its public half at `https://<domain>/.well-known/polis`. Every write is
signed over the exact canonical JSON of what it asks for, with the time it was signed. The DS checks the signature against
the site's key. An act it has already taken changes nothing when it is sent again. The exceptions
are narrow: an old registration signed without a time can be sent again once the operator has deleted the site's records,
or if a rule of theirs keeps its events out of the stream; and an unregister can, if the site registered again in the same instant.

### Signed reads

Most reads are public. A pending or denied blessing is shown only to the sites it concerns, which sign their request with
three headers: `X-Polis-Domain`, `X-Polis-Timestamp` (at most five minutes old) and `X-Polis-Signature`, over the domain and
the time.

### Operator key

The endpoints under `/v1/admin/` take `Authorization: Bearer <key>`, matched against `OPERATOR_API_KEYS`.

### What a request passes through

1. **Per-client limit**, before anything is parsed. The client is counted under a daily keyed hash, never its address
   (`server/src/client-key.ts`)
2. **Body limit**: 64 KB, counted while it is read, and JSON only
3. **Input validation**: fields, formats, sizes
4. **Outbound safety**, before a site's key is fetched: public domain names and public addresses only (`core/outbound.ts`)
5. **The fetch** of `.well-known/polis`, with a time limit and a size limit
6. **Signature verification**
7. **Per-domain limit and quota**, only once the signature verifies, so nobody can spend another site's allowance

## Stream System

The event stream provides cursor-based pagination over network events.

### Event types

| Type | Emitted when |
|------|-------------|
| `pub.polis.site.registered`, `.reregistered` | a site registers |
| `pub.polis.site.key_rotated` | a site changes its key |
| `pub.polis.site.branched` | a site is made as a copy of another |
| `pub.polis.post.published`, `.republished`, `.unpublished` | a post is registered, updated or taken back |
| `pub.polis.comment.published`, `.republished`, `.unpublished` | the same, for a comment |
| `pub.polis.comment.blessing.requested`, `.granted`, `.denied` | a comment asks to be blessed; the post's author answers |
| `pub.polis.follow.announced`, `.removed` | a site follows or unfollows another |
| `pub.polis.tag.applied`, `.removed` | a page is tagged or untagged |
| `pub.polis.attestation.issued`, `.withdrawn` | a signed statement is registered or withdrawn |
| `pub.polis.actor.registered`, `.reregistered`, `.withdrawn` | an operator changes its published list of system actors |

`core/stream.ts` holds this list, split by what each event's signature covers, and a test fails when the service can emit a
type that is not in it.

### Cursor Pagination

Clients poll `GET /v1/stream?since=<cursor>` to receive new events. The response includes:
- `events` -- array of events since the cursor
- `cursor` -- new cursor position for the next poll
- `has_more` -- whether more events are available

Clients can filter by `type`, `actor`, `target`, `source`, and `involved` query parameters. Cursors are opaque strings (currently sequential IDs).

### Query Modes

The stream supports three query modes for different efficiency/flexibility tradeoffs:

| Endpoint | Filters | DB Queries | Use Case |
|----------|---------|------------|----------|
| `GET /v1/stream` | AND-combined | 1 per request | Targeted queries (single filter dimension) |
| `POST /v1/stream/batch` | Multiple filter sets | N, one after another | Multiple independent queries in one round-trip |
| `GET /v1/stream/unified` | OR-combined | 1 | Maximum efficiency (involved domain + followed actors) |

The `involved` parameter (available on both `/v1/stream` and `/v1/stream/unified`) matches events where the domain appears as either `target_domain` or `actor`, using a SQL OR with `BitmapOr` across existing indexes.

## Content Validation

Each content type (`pub.polis.post`, `pub.polis.comment`, …) has a validator in `core/validation.ts` that checks:
- Required metadata fields are present
- URL format is valid (HTTPS)
- Content version hash format is correct
- Type-specific rules (e.g., comments must have `in_reply_to`)

New content types can be added by registering a validator function.

## Blessing Requests and Decisions

The DS enforces, but never acts for a user. When a comment is registered, the DS records its blessing request as `pending`, emits `pub.polis.comment.blessing.requested`, and wakes the post author's domain. It does not read the post author's rules and does not decide.

The decision is made by the post author's own software — by hand, or by a user agent (Rosie, polis's own) under the author's grant, which evaluates the author's rules (`self`, `following`, `thread-blessed`, …) on the author's own instance — and arrives as a signed `POST /v1/relationships`. The DS verifies the signature against the post author's key, records the agent marker and a `grant_state` for the cited grant (never rejecting on it), countersigns the decision with a `relationship-update` witness, and emits `granted` / `denied`.

**History.** The DS used to auto-bless on trust signals (self-comment, followed author, thread trust) and sign the decision with its own key as a `ds_attestation` on the relationship and the `blessing.granted` event. Those records remain and still verify against the DS public key; nothing produces a new one.
