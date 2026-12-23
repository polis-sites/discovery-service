/**
 * Env-var config loader. The environment is injected, so no --allow-env.
 *
 *   deno test --no-lock --allow-read server/src/env-config_test.ts
 */

import { assertEquals, assertThrows } from 'https://deno.land/std@0.224.0/assert/mod.ts';

import { DEFAULT_CONFIG } from '../../core/config.ts';
import { loadConfigFromEnv } from './env-config.ts';

const env = (vars: Record<string, string>) => (name: string) => vars[name];

Deno.test('loadConfigFromEnv - DS_RATE_DOMAIN_CONTENT_UNPUBLISH changes the unpublish limit', () => {
  assertEquals(loadConfigFromEnv(env({})).domainRateLimits.contentUnpublish, DEFAULT_CONFIG.domainRateLimits.contentUnpublish);
  const config = loadConfigFromEnv(env({ DS_RATE_DOMAIN_CONTENT_UNPUBLISH: '7' }));
  assertEquals(config.domainRateLimits.contentUnpublish, 7);
  // It must not leak into the neighbouring limit it was confused with.
  assertEquals(config.domainRateLimits.contentUnregister, DEFAULT_CONFIG.domainRateLimits.contentUnregister);
});

Deno.test('loadConfigFromEnv - content quota env vars change the quota', () => {
  const config = loadConfigFromEnv(env({
    DS_QUOTA_DOMAIN_CONTENT_ROWS: '500',
    DS_QUOTA_DOMAIN_CONTENT_WINDOW_DAYS: '7',
  }));
  assertEquals(config.domainQuotas, { contentRows: 500, contentWindowDays: 7 });
});

Deno.test('loadConfigFromEnv - a non-integer value fails fast', () => {
  assertThrows(() => loadConfigFromEnv(env({ DS_RATE_DOMAIN_CONTENT_UNPUBLISH: 'lots' })), Error, 'DS_RATE_DOMAIN_CONTENT_UNPUBLISH');
});
