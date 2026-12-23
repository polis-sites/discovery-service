/**
 * Every setting the service reads is on the configuration page, and the page
 * names none it does not read.
 */
import { assert, assertEquals } from 'https://deno.land/std@0.224.0/assert/mod.ts';
import { DEFAULT_CONFIG } from '../../core/config.ts';
import { loadConfigFromEnv } from './env-config.ts';

const root = new URL('../../', import.meta.url);
const read = (path: string) => Deno.readTextFileSync(new URL(path, root));

/** Setting names read anywhere in core/ and server/src/, tests excepted. */
function settingsRead(): Set<string> {
  const names = new Set<string>();
  const walk = (dir: string) => {
    for (const entry of Deno.readDirSync(new URL(dir, root))) {
      const path = `${dir}${entry.name}`;
      if (entry.isDirectory && entry.name !== 'testing') walk(`${path}/`);
      if (!entry.isFile || !path.endsWith('.ts') || /[._]test\.ts$/.test(path)) continue;
      // Deno.env.get('X'), env-config's int('X'), and a name held in a *_ENV constant.
      for (const m of read(path).matchAll(/(?:\benv\.get\(|\bint\(|_ENV = )'([A-Z][A-Z0-9_]+)'/g)) names.add(m[1]);
    }
  };
  walk('core/');
  walk('server/src/');
  return names;
}

Deno.test('every setting the code reads is on the configuration page, and no other', () => {
  const page = read('docs/admin/configuration.md');
  const code = settingsRead();
  assert(code.size > 35, `only ${code.size} settings found: the scan is broken`);
  assert(code.has('DS_CLIENT_HASH_SECRET') && code.has('DATABASE_URL') && code.has('DS_RATE_IP_STREAM'));
  assertEquals([...code].filter((n) => !page.includes(`\`${n}\``)), [], 'read by the code, missing from the page');

  const rows = [...page.matchAll(/^\| (`[^|]+`) \|/gm)].flatMap((m) => [...m[1].matchAll(/`([A-Z][A-Z0-9_]+)`/g)].map((x) => x[1]));
  assertEquals([...new Set(rows)].filter((n) => !code.has(n)), [], 'on the page, read by nothing');
});

Deno.test('the defaults on the configuration page are the defaults in the code', () => {
  const page = read('docs/admin/configuration.md');
  const flat = (c: object): Record<string, number> =>
    Object.fromEntries(Object.entries(c).flatMap(([k, v]) => typeof v === 'object' ? Object.entries(flat(v)).map(([j, n]) => [`${k}.${j}`, n]) : [[k, v]]));
  const defaults = flat(DEFAULT_CONFIG);
  let checked = 0;
  for (const [, name, shown] of page.matchAll(/^\| `([A-Z][A-Z0-9_]+)` \| (\d+) \|/gm)) {
    // Which setting a name drives is found by setting it and seeing what moves.
    const moved = flat(loadConfigFromEnv((n) => (n === name ? '4242' : undefined)));
    const key = Object.keys(defaults).find((k) => moved[k] !== defaults[k]);
    assert(key, `${name} changes nothing`);
    assertEquals(Number(shown), defaults[key], name);
    checked++;
  }
  assert(checked > 30, `only ${checked} defaults checked`);
});
