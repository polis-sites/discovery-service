# Migrations: a record, not steps to run

A new database needs none of these. The service applies [`schema/postgres.sql`](../schema/postgres.sql), the whole
database, every time it starts, and an existing database is brought up to date the same way.

These files say how the schema got there, and why. Some no longer match it:

- **The earliest are from the service's first platform**, and their tables have since been renamed or dropped. For
  example, 001 moves three block tables into `ds_operator_policies` and drops them, and 014 updates tables called
  `events`, `content` and `relationships`, which are now `ds_events`, `ds_content_metadata` and
  `ds_relationship_metadata`.
- **011 and 013** are for a posting queue this service no longer has. **There is no 012**: it held only that queue's
  posts.
- **`fix-backslash-urls.sql`** was a one-time repair of addresses that an early Windows client sent with backslashes.
  It has no number because it changes rows, not the schema. The service now corrects such an address when it arrives.
