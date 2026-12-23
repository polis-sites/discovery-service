/**
 * Polis Discovery Service - Environment Variable Config Loader
 *
 * Reads DS_* env vars and builds a validated DSConfig.
 * Only file in the server layer that touches Deno.env for config.
 */

import {
  buildConfig,
  validateConfig,
  type DSConfig,
  type DSConfigOverrides,
} from '../../core/config.ts';

/** Reads one env var. Injectable so tests need no --allow-env. */
export type EnvGetter = (name: string) => string | undefined;

/** Parse an env var as an integer, or return undefined if not set. */
function readIntEnv(getEnv: EnvGetter, name: string): number | undefined {
  const raw = getEnv(name);
  if (raw === undefined || raw === '') return undefined;
  const parsed = parseInt(raw, 10);
  if (isNaN(parsed)) {
    throw new Error(
      `Invalid environment variable ${name}: expected an integer, got "${raw}"`,
    );
  }
  return parsed;
}

/** Load config from DS_* environment variables, validate, and return frozen. */
export function loadConfigFromEnv(getEnv: EnvGetter = (name) => Deno.env.get(name)): DSConfig {
  const int = (name: string) => readIntEnv(getEnv, name);
  const overrides: DSConfigOverrides = {
    domainRateLimits: {
      sitesRegister: int('DS_RATE_DOMAIN_SITES_REGISTER'),
      sitesUnregister: int('DS_RATE_DOMAIN_SITES_UNREGISTER'),
      contentRegister: int('DS_RATE_DOMAIN_CONTENT_REGISTER'),
      contentUnregister: int('DS_RATE_DOMAIN_CONTENT_UNREGISTER'),
      // Documented in docs/ds/admin/configuration.md but not read for a
      // long time: setting it did nothing.
      contentUnpublish: int('DS_RATE_DOMAIN_CONTENT_UNPUBLISH'),
      relationshipUpdate: int('DS_RATE_DOMAIN_RELATIONSHIP_UPDATE'),
      streamPublish: int('DS_RATE_DOMAIN_STREAM_PUBLISH'),
    },
    domainQuotas: {
      contentRows: int('DS_QUOTA_DOMAIN_CONTENT_ROWS'),
      contentWindowDays: int('DS_QUOTA_DOMAIN_CONTENT_WINDOW_DAYS'),
    },
    ipRateLimits: {
      writePreauth: int('DS_RATE_IP_WRITE_PREAUTH'),
      sitesCheck: int('DS_RATE_IP_SITES_CHECK'),
      sitesList: int('DS_RATE_IP_SITES_LIST'),
      sitesKeyHistory: int('DS_RATE_IP_SITES_KEY_HISTORY'),
      contentCheck: int('DS_RATE_IP_CONTENT_CHECK'),
      contentQuery: int('DS_RATE_IP_CONTENT_QUERY'),
      relationshipQuery: int('DS_RATE_IP_RELATIONSHIP_QUERY'),
      stream: int('DS_RATE_IP_STREAM'),
      streamHealth: int('DS_RATE_IP_STREAM_HEALTH'),
    },
    sizeLimits: {
      urlMaxLength: int('DS_LIMIT_URL_MAX_LENGTH'),
      signatureMaxLength: int('DS_LIMIT_SIGNATURE_MAX_LENGTH'),
      metadataMaxBytes: int('DS_LIMIT_METADATA_MAX_BYTES'),
      streamPayloadMaxBytes: int('DS_LIMIT_STREAM_PAYLOAD_MAX_BYTES'),
      postBodyMaxBytes: int('DS_LIMIT_POST_BODY_MAX_BYTES'),
    },
    timeouts: {
      wellknownFetchMs: int('DS_TIMEOUT_WELLKNOWN_FETCH_MS'),
      getAuthMaxAgeMs: int('DS_TIMEOUT_GET_AUTH_MAX_AGE_MS'),
    },
    queryLimits: {
      contentMaxLimit: int('DS_QUERY_CONTENT_MAX_LIMIT'),
      streamMaxLimit: int('DS_QUERY_STREAM_MAX_LIMIT'),
      maxOffset: int('DS_QUERY_MAX_OFFSET'),
    },
    rateLimitRetentionHours: int('RATE_LIMIT_RETENTION_HOURS'),
    eventArchiveAfterDays: int('EVENT_ARCHIVE_AFTER_DAYS'),
  };

  const config = buildConfig(overrides);
  validateConfig(config);
  return Object.freeze(config);
}
