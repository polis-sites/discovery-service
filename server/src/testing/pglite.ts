/**
 * A real Postgres for storage tests, in-process and without a server install.
 *
 * PGlite is Postgres compiled to WASM; pglite-socket speaks the wire protocol
 * on a loopback port, so PostgresStorage runs unchanged through the same
 * postgres.js driver production uses, against the real schema/postgres.sql.
 * What these tests exercise is the SQL itself, which the core handler tests
 * (mock storage) cannot see.
 *
 * Needs --allow-net (loopback), --allow-read, --allow-env and --allow-write
 * (PGlite's WASM runtime touches its temp dir even for an in-memory database).
 */

import { PGlite } from 'npm:@electric-sql/pglite@0.5.8';
import { PGLiteSocketServer } from 'npm:@electric-sql/pglite-socket@0.2.11';
import { PostgresStorage } from '../postgres-storage.ts';

const SCHEMA_PATH = new URL('../../../schema/postgres.sql', import.meta.url).pathname;

export interface TestDatabase {
  storage: PostgresStorage;
  /** Run raw SQL (fixture setup, schema sabotage). */
  exec(sql: string): Promise<void>;
  /** Read rows with raw SQL (assertions on what was written). */
  query<T = Record<string, unknown>>(sql: string): Promise<T[]>;
  /** Run the schema again, as every boot does. */
  migrate(): Promise<void>;
  /** Empty every table the tests write to. */
  reset(): Promise<void>;
  close(): Promise<void>;
}

export async function openTestDatabase(): Promise<TestDatabase> {
  const db = await PGlite.create();
  const server = new PGLiteSocketServer({ db, port: 0, host: '127.0.0.1' });
  await server.start();
  // Port 0 asks the OS for a free one; read back what it gave.
  const listener = (server as unknown as { server: { address(): { port: number } } }).server;
  const port = listener.address().port;
  const storage = new PostgresStorage(`postgres://postgres:postgres@127.0.0.1:${port}/postgres`, {
    max: 1, // PGlite executes one query at a time anyway
    onnotice: () => {}, // the idempotent schema raises "already exists, skipping" notices
  });
  await storage.migrate(SCHEMA_PATH);
  return {
    storage,
    exec: async (sql) => {
      await db.exec(sql);
    },
    query: async <T = Record<string, unknown>>(sql: string) => (await db.query<T>(sql)).rows,
    migrate: () => storage.migrate(SCHEMA_PATH),
    reset: async () => {
      await db.exec('TRUNCATE ds_relationship_metadata, ds_events RESTART IDENTITY CASCADE');
    },
    close: async () => {
      await storage.close();
      await server.stop();
      await db.close();
    },
  };
}
