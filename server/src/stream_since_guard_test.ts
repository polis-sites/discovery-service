/**
 * Every `since` the server hands to the stream storage goes through
 * parseStreamSince first. The endpoints once passed c.req.query('since')
 * straight through, and storage parseInt()s it into SQL. This reads the
 * source so a new endpoint cannot quietly reintroduce a raw `since`.
 */

import { assert } from 'https://deno.land/std@0.224.0/assert/mod.ts';

Deno.test('index.ts never passes a raw request since to storage', async () => {
  const src = await Deno.readTextFile(new URL('./index.ts', import.meta.url));
  const raw = src.split('\n').filter((line) =>
    /\bsince:\s*(c\.req\.query\(|q\.since|body\.)/.test(line)
  );
  assert(raw.length === 0, `raw since passed to storage:\n${raw.join('\n')}`);
  assert(src.includes('parseStreamSince('), 'index.ts no longer validates since');
});

// before (the newest-first cursor) is a cursor too, and goes to storage the
// same way: validated, never raw.
Deno.test('index.ts never passes a raw request before to storage', async () => {
  const src = await Deno.readTextFile(new URL('./index.ts', import.meta.url));
  const raw = src.split('\n').filter((line) => /\bbefore:\s*(c\.req\.query\(|q\.before|body\.)/.test(line));
  assert(raw.length === 0, `raw before passed to storage:\n${raw.join('\n')}`);
  assert(/const before = parseStreamSince\(c\.req\.query\('before'\)\)/.test(src), 'index.ts no longer validates before');
});
