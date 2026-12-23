/**
 * Capped reads of tenant-controlled URLs.
 *
 * A registered domain controls what its `.well-known/polis` and following
 * file return. These tests pin that an oversized body is refused (declared
 * via Content-Length, or streamed without one or with a false one), that a
 * normal file still reads, and that callers fail an oversized response the
 * way they fail an unreachable site, with the refusal logged by domain.
 */

import { assert, assertEquals, assertRejects } from 'https://deno.land/std@0.224.0/assert/mod.ts';
import { setOutboundStub } from './outbound.ts';
import {
  fetchCappedJSON,
  readCappedBody,
  ResponseTooLargeError,
  WELL_KNOWN_MAX_BYTES,
  FOLLOWING_MAX_BYTES,
} from './capped_fetch.ts';
import {
  clearWellKnownCache,
  fetchWellKnownPolis,
  getLogCallback,
  setLogCallback,
} from './validation.ts';

const CAP = 1024;

/** A body stream that records how many chunks were pulled from it. */
function countingStream(chunk: Uint8Array, chunks: number) {
  const state = { pulled: 0, cancelled: false };
  const stream = new ReadableStream<Uint8Array>({
    pull(controller) {
      if (state.pulled >= chunks) {
        controller.close();
        return;
      }
      state.pulled++;
      controller.enqueue(chunk);
    },
    cancel() {
      state.cancelled = true;
    },
  });
  return { stream, state };
}

const SITE = 'https://site.polis.pub';

/** Serve `handler` on an ephemeral local port for the duration of `fn`. */
async function withServer(
  handler: (req: Request) => Response,
  fn: (base: string) => Promise<void>,
): Promise<void> {
  const ac = new AbortController();
  const server = Deno.serve(
    { hostname: '127.0.0.1', port: 0, signal: ac.signal, onListen: () => {} },
    handler,
  );
  // The site's name is answered by the local server; what the DS will and will
  // not connect to is outbound_test.ts.
  setOutboundStub((url) => fetch(url.replace(SITE, `http://127.0.0.1:${server.addr.port}`)));
  try {
    await fn(SITE);
  } finally {
    setOutboundStub(null);
    ac.abort();
    await server.finished;
  }
}

/** A chunked (no Content-Length) body of `total` bytes of `x`. */
function chunkedBody(total: number, chunkSize = 8192): ReadableStream<Uint8Array> {
  let sent = 0;
  return new ReadableStream<Uint8Array>({
    pull(controller) {
      if (sent >= total) {
        controller.close();
        return;
      }
      const n = Math.min(chunkSize, total - sent);
      controller.enqueue(new Uint8Array(n).fill(0x78));
      sent += n;
    },
  });
}

// ── readCappedBody ───────────────────────────────────────────────────

Deno.test('capped read refuses an oversized Content-Length before reading the body', async () => {
  const { stream, state } = countingStream(new Uint8Array(16), 1000);
  const res = new Response(stream, { headers: { 'content-length': String(CAP + 1) } });
  const err = await assertRejects(
    () => readCappedBody(res, 'https://big.example/.well-known/polis', CAP),
    ResponseTooLargeError,
  );
  assertEquals(err.via, 'content-length');
  assertEquals(err.observedBytes, CAP + 1);
  assertEquals(state.pulled, 0, 'no body chunk may be read once Content-Length is over the cap');
});

Deno.test('capped read aborts a body with no Content-Length once it passes the cap', async () => {
  const { stream, state } = countingStream(new Uint8Array(100), 1_000_000);
  const res = new Response(stream);
  assertEquals(res.headers.get('content-length'), null);
  const err = await assertRejects(
    () => readCappedBody(res, 'https://big.example/following.json', CAP),
    ResponseTooLargeError,
  );
  assertEquals(err.via, 'stream');
  assert(state.cancelled, 'the stream must be cancelled');
  assert(state.pulled <= Math.ceil(CAP / 100) + 1, `read ${state.pulled} chunks; must stop just past the cap`);
});

Deno.test('capped read aborts a body whose Content-Length understates it', async () => {
  const { stream, state } = countingStream(new Uint8Array(100), 1_000_000);
  const res = new Response(stream, { headers: { 'content-length': '10' } });
  const err = await assertRejects(
    () => readCappedBody(res, 'https://liar.example/.well-known/polis', CAP),
    ResponseTooLargeError,
  );
  assertEquals(err.via, 'stream');
  assert(state.cancelled);
});

Deno.test('capped read returns a body exactly at the cap', async () => {
  const res = new Response(new Uint8Array(CAP).fill(0x61));
  const bytes = await readCappedBody(res, 'https://ok.example/x', CAP);
  assertEquals(bytes.byteLength, CAP);
});

// ── fetchCappedJSON over a real socket ───────────────────────────────

Deno.test('fetchCappedJSON refuses an oversized body sent with Content-Length', async () => {
  const body = new Uint8Array(WELL_KNOWN_MAX_BYTES + 1).fill(0x20);
  await withServer(() => new Response(body), async (base) => {
    const err = await assertRejects(
      () => fetchCappedJSON(`${base}/.well-known/polis`, { maxBytes: WELL_KNOWN_MAX_BYTES, timeoutMs: 5000 }),
      ResponseTooLargeError,
    );
    assertEquals(err.via, 'content-length');
  });
});

Deno.test('fetchCappedJSON aborts an oversized chunked body with no Content-Length', async () => {
  await withServer(() => new Response(chunkedBody(FOLLOWING_MAX_BYTES * 4)), async (base) => {
    const err = await assertRejects(
      () => fetchCappedJSON(`${base}/following.json`, { maxBytes: FOLLOWING_MAX_BYTES, timeoutMs: 5000 }),
      ResponseTooLargeError,
    );
    assertEquals(err.via, 'stream');
  });
});

Deno.test('fetchCappedJSON reads a normal-size file', async () => {
  const doc = { public_key: 'ssh-ed25519 AAAA', following: [{ url: 'https://a.example' }] };
  await withServer(() => Response.json(doc), async (base) => {
    const res = await fetchCappedJSON(`${base}/.well-known/polis`, { maxBytes: WELL_KNOWN_MAX_BYTES, timeoutMs: 5000 });
    assert(res.ok);
    assertEquals(res.data, doc);
  });
});

Deno.test('fetchCappedJSON returns a non-2xx status without reading its body', async () => {
  await withServer(() => new Response('nope', { status: 404, statusText: 'Not Found' }), async (base) => {
    const res = await fetchCappedJSON(`${base}/.well-known/polis`, { maxBytes: CAP, timeoutMs: 5000 });
    assertEquals(res.ok, false);
    assertEquals(res.status, 404);
  });
});

// ── callers: fail like an unreachable site, and log the domain ───────

Deno.test('fetchWellKnownPolis fails an oversized response like an unreachable site and logs the domain', async () => {
  const logs: Array<{ source: string; action: string; params: Record<string, unknown>; status: string }> = [];
  const prev = getLogCallback();
  setLogCallback((source, action, params, status) => logs.push({ source, action, params, status }));
  clearWellKnownCache();
  try {
    await withServer(() => new Response(chunkedBody(WELL_KNOWN_MAX_BYTES * 2)), async (base) => {
      // A thrown error is the unreachable-site path: every handler that calls
      // fetchWellKnownPolis catches it and answers 400, never 500.
      await assertRejects(() => fetchWellKnownPolis(`${base}/.well-known/polis`), ResponseTooLargeError);
    });
    const refusal = logs.find((l) => l.action === 'outbound_response_too_large');
    assert(refusal, 'the refusal must be logged');
    assertEquals(refusal.source, 'security');
    assertEquals(refusal.params.domain, 'site.polis.pub');
    assertEquals(refusal.params.max_bytes, WELL_KNOWN_MAX_BYTES);
  } finally {
    if (prev) setLogCallback(prev);
    else setLogCallback(() => {});
    clearWellKnownCache();
  }
});

Deno.test('fetchWellKnownPolis still reads a normal-size .well-known/polis', async () => {
  clearWellKnownCache();
  const doc = { public_key: 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIexample', email: 'a@b.example' };
  try {
    await withServer(() => Response.json(doc), async (base) => {
      const wkp = await fetchWellKnownPolis(`${base}/.well-known/polis`);
      assertEquals(wkp.publicKey, doc.public_key);
      assertEquals(wkp.email, doc.email);
    });
  } finally {
    clearWellKnownCache();
  }
});

// ── structural: no uncapped body read of a tenant URL in core ────────

Deno.test('no core module reads a fetched body outside the capped helper', async () => {
  const dir = new URL('./', import.meta.url);
  const offenders: string[] = [];
  const walk = async (u: URL) => {
    for await (const e of Deno.readDir(u)) {
      const child = new URL(e.name + (e.isDirectory ? '/' : ''), u);
      if (e.isDirectory) {
        await walk(child);
        continue;
      }
      if (!e.name.endsWith('.ts') || e.name.endsWith('_test.ts') || e.name.endsWith('.test.ts')) continue;
      if (e.name === 'capped_fetch.ts') continue;
      const src = await Deno.readTextFile(child);
      // wake.ts pings a tenant and never reads the response body (it cancels it).
      if (e.name === 'wake.ts') {
        if (/response\.(json|text|arrayBuffer|blob)\b/.test(src)) offenders.push(`${e.name}: reads a body`);
        continue;
      }
      if (/\bfetch\(/.test(src.replace(/\/\*[\s\S]*?\*\/|\/\/.*/g, ''))) offenders.push(`${child.pathname}: calls fetch( directly`);
      if (e.name !== 'outbound.ts' && /\bfetchFromSite\(|node:https?/.test(src)) {
        offenders.push(`${child.pathname}: makes its own request`);
      }
    }
  };
  await walk(dir);
  assertEquals(offenders, [], 'tenant bodies must be read through fetchCappedJSON');
});
