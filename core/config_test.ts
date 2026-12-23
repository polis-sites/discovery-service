/**
 * Polis Discovery Service - Config Tests
 *
 * Tests for buildConfig, validateConfig, and DEFAULT_CONFIG.
 */

import {
  assertEquals,
  assertThrows,
} from 'https://deno.land/std@0.224.0/assert/mod.ts';

import {
  DEFAULT_CONFIG,
  buildConfig,
  validateConfig,
  type DSConfigOverrides,
} from './config.ts';

// ============================================================================
// buildConfig() TESTS
// ============================================================================

Deno.test('buildConfig - empty overrides returns defaults', () => {
  const config = buildConfig({});
  assertEquals(config.domainRateLimits.sitesRegister, 5);
  assertEquals(config.domainRateLimits.contentRegister, 50);
  assertEquals(config.ipRateLimits.writePreauth, 120);
  assertEquals(config.ipRateLimits.stream, 1200);
  assertEquals(config.sizeLimits.urlMaxLength, 2048);
  assertEquals(config.sizeLimits.postBodyMaxBytes, 65536);
  assertEquals(config.timeouts.wellknownFetchMs, 15000);
  assertEquals(config.timeouts.getAuthMaxAgeMs, 300000);
  assertEquals(config.queryLimits.contentMaxLimit, 100);
  assertEquals(config.queryLimits.maxOffset, 10000);
});

Deno.test('buildConfig - partial overrides merge correctly', () => {
  const config = buildConfig({
    domainRateLimits: { contentRegister: 10 },
    ipRateLimits: { stream: 500 },
    sizeLimits: { postBodyMaxBytes: 32768 },
  });

  // Overridden values
  assertEquals(config.domainRateLimits.contentRegister, 10);
  assertEquals(config.ipRateLimits.stream, 500);
  assertEquals(config.sizeLimits.postBodyMaxBytes, 32768);

  // Non-overridden values remain default
  assertEquals(config.domainRateLimits.sitesRegister, 5);
  assertEquals(config.ipRateLimits.writePreauth, 120);
  assertEquals(config.sizeLimits.urlMaxLength, 2048);
  assertEquals(config.timeouts.wellknownFetchMs, 15000);
  assertEquals(config.queryLimits.maxOffset, 10000);
});

Deno.test('buildConfig - undefined values do not overwrite defaults', () => {
  const config = buildConfig({
    domainRateLimits: {
      sitesRegister: undefined,
      contentRegister: 25,
    },
  });

  assertEquals(config.domainRateLimits.sitesRegister, 5); // default preserved
  assertEquals(config.domainRateLimits.contentRegister, 25); // overridden
});

Deno.test('buildConfig - all categories can be overridden', () => {
  const overrides: DSConfigOverrides = {
    domainRateLimits: { sitesRegister: 1 },
    ipRateLimits: { writePreauth: 1 },
    sizeLimits: { urlMaxLength: 1024 },
    timeouts: { wellknownFetchMs: 5000 },
    queryLimits: { maxOffset: 5000 },
  };
  const config = buildConfig(overrides);

  assertEquals(config.domainRateLimits.sitesRegister, 1);
  assertEquals(config.ipRateLimits.writePreauth, 1);
  assertEquals(config.sizeLimits.urlMaxLength, 1024);
  assertEquals(config.timeouts.wellknownFetchMs, 5000);
  assertEquals(config.queryLimits.maxOffset, 5000);
});

// ============================================================================
// validateConfig() TESTS
// ============================================================================

Deno.test('validateConfig - accepts DEFAULT_CONFIG', () => {
  // Should not throw
  validateConfig(DEFAULT_CONFIG);
});

Deno.test('validateConfig - accepts valid custom config', () => {
  const config = buildConfig({
    domainRateLimits: { contentRegister: 200 },
    timeouts: { wellknownFetchMs: 30000 },
  });
  // Should not throw
  validateConfig(config);
});

Deno.test('validateConfig - throws on zero value', () => {
  const config = buildConfig({ domainRateLimits: { sitesRegister: 0 } });
  assertThrows(
    () => validateConfig(config),
    Error,
    'domainRateLimits.sitesRegister must be a positive integer, got 0',
  );
});

Deno.test('rate-limit rows are kept for their window plus a margin, never a week', () => {
  assertEquals(DEFAULT_CONFIG.rateLimitRetentionHours, 2);
  assertThrows(
    () => validateConfig(buildConfig({ rateLimitRetentionHours: 1 })),
    Error,
    'rateLimitRetentionHours must be at least 2',
  );
  validateConfig(buildConfig({ rateLimitRetentionHours: 2 }));
});

Deno.test('validateConfig - throws on negative value', () => {
  const config = buildConfig({ ipRateLimits: { stream: -1 } });
  assertThrows(
    () => validateConfig(config),
    Error,
    'ipRateLimits.stream must be a positive integer, got -1',
  );
});

Deno.test('validateConfig - throws on non-integer value', () => {
  const config = buildConfig({ sizeLimits: { urlMaxLength: 1.5 } });
  assertThrows(
    () => validateConfig(config),
    Error,
    'sizeLimits.urlMaxLength must be a positive integer, got 1.5',
  );
});

Deno.test('validateConfig - throws on NaN', () => {
  const config = buildConfig({ timeouts: { wellknownFetchMs: NaN } });
  assertThrows(
    () => validateConfig(config),
    Error,
    'timeouts.wellknownFetchMs must be a positive integer, got NaN',
  );
});
