/**
 * Polis Discovery Service - Operator Configuration
 *
 * Defines all operator-configurable settings with sensible defaults.
 * Core stays pure: no env var reading here. Only types, defaults, and validation.
 */

// ============================================================================
// CONFIG INTERFACES
// ============================================================================

export interface DomainRateLimits {
  sitesRegister: number;
  sitesUnregister: number;
  contentRegister: number;
  contentUnregister: number;
  contentUnpublish: number;
  relationshipUpdate: number;
  streamPublish: number;
}

// A rate limit bounds how FAST a domain writes; nothing bounded
// how MUCH. contentRows is how many NEW ds_content_metadata rows one domain may
// create in any rolling contentWindowDays. Re-registering a URL the DS already
// holds creates no row and is not counted. Over quota is a 429 with a
// retry-after, never a silent drop, and nothing stored is deleted to make room.
// Sized from the fleet as measured:
// the busiest honest site peaked at 671 new rows in 30 days.
export interface DomainQuotas {
  contentRows: number;
  contentWindowDays: number;
}

export interface IPRateLimits {
  writePreauth: number;
  sitesCheck: number;
  // Rate-limit bucket for GET /v1/sites/list.
  // Sized at parity with sitesCheck (300 req/IP/hour by default).
  // The endpoint is read-only and returns ≤100 rows per call, but
  // unbounded scraping of the directory deserves the same shape
  // of throttle.
  sitesList: number;
  // Rate-limit bucket for GET /v1/sites/keys/history.
  // Sized at parity with sitesCheck. The endpoint is read-only, public and
  // returns a handful of rows (0 of 32 tenants have ever rotated), but a
  // domain-parameterised read deserves the same throttle shape as the other
  // domain-parameterised read.
  sitesKeyHistory: number;
  contentCheck: number;
  contentQuery: number;
  relationshipQuery: number;
  stream: number;
  streamHealth: number;
}

export interface SizeLimits {
  urlMaxLength: number;
  signatureMaxLength: number;
  metadataMaxBytes: number;
  streamPayloadMaxBytes: number;
  postBodyMaxBytes: number;
}

export interface Timeouts {
  wellknownFetchMs: number;
  getAuthMaxAgeMs: number;
}

export interface QueryLimits {
  contentMaxLimit: number;
  streamMaxLimit: number;
  maxOffset: number;
}

export interface DSConfig {
  domainRateLimits: DomainRateLimits;
  domainQuotas: DomainQuotas;
  ipRateLimits: IPRateLimits;
  sizeLimits: SizeLimits;
  timeouts: Timeouts;
  queryLimits: QueryLimits;
  /**
   * How long a rate-limit row is kept after its window STARTS, in hours. Every
   * window is one hour, so the default of 2 keeps a row for its window plus a
   * one-hour margin (cleanup runs every 15 minutes, so at most 15 minutes
   * more), and never longer: a per-client row is a record of who called what.
   * ⛔ At least RATE_LIMIT_MIN_RETENTION_HOURS: a shorter one would delete a
   * row inside its live window and reset that caller's count.
   */
  rateLimitRetentionHours: number;
  eventArchiveAfterDays: number;
}

/** Every rate-limit window, in hours (the handlers all pass 3600 seconds). */
export const RATE_LIMIT_WINDOW_HOURS = 1;

/** The shortest retention accepted: the window plus a one-hour margin. */
export const RATE_LIMIT_MIN_RETENTION_HOURS = RATE_LIMIT_WINDOW_HOURS + 1;

// ============================================================================
// DEFAULTS
// ============================================================================

export const DEFAULT_CONFIG: DSConfig = {
  domainRateLimits: {
    sitesRegister: 5,
    sitesUnregister: 5,
    contentRegister: 50,
    contentUnregister: 20,
    contentUnpublish: 20,
    relationshipUpdate: 50,
    streamPublish: 100,
  },
  domainQuotas: {
    contentRows: 2000,
    contentWindowDays: 30,
  },
  ipRateLimits: {
    writePreauth: 120,
    sitesCheck: 300,
    sitesList: 300,
    sitesKeyHistory: 300,
    contentCheck: 300,
    contentQuery: 600,
    relationshipQuery: 600,
    stream: 1200,
    streamHealth: 300,
  },
  sizeLimits: {
    urlMaxLength: 2048,
    signatureMaxLength: 2048,
    metadataMaxBytes: 4096,
    streamPayloadMaxBytes: 8192,
    postBodyMaxBytes: 65536,
  },
  timeouts: {
    wellknownFetchMs: 15000,
    getAuthMaxAgeMs: 300000,
  },
  queryLimits: {
    contentMaxLimit: 100,
    streamMaxLimit: 1000,
    maxOffset: 10000,
  },
  rateLimitRetentionHours: RATE_LIMIT_MIN_RETENTION_HOURS,
  eventArchiveAfterDays: 90,
};

// ============================================================================
// BUILD CONFIG (deep merge with defaults)
// ============================================================================

export interface DSConfigOverrides {
  domainRateLimits?: Partial<DomainRateLimits>;
  domainQuotas?: Partial<DomainQuotas>;
  ipRateLimits?: Partial<IPRateLimits>;
  sizeLimits?: Partial<SizeLimits>;
  timeouts?: Partial<Timeouts>;
  queryLimits?: Partial<QueryLimits>;
  rateLimitRetentionHours?: number;
  eventArchiveAfterDays?: number;
}

/** Deep-merge overrides into defaults. Undefined values fall through to defaults. */
export function buildConfig(overrides: DSConfigOverrides): DSConfig {
  return {
    domainRateLimits: {
      ...DEFAULT_CONFIG.domainRateLimits,
      ...filterDefined(overrides.domainRateLimits),
    },
    domainQuotas: {
      ...DEFAULT_CONFIG.domainQuotas,
      ...filterDefined(overrides.domainQuotas),
    },
    ipRateLimits: {
      ...DEFAULT_CONFIG.ipRateLimits,
      ...filterDefined(overrides.ipRateLimits),
    },
    sizeLimits: {
      ...DEFAULT_CONFIG.sizeLimits,
      ...filterDefined(overrides.sizeLimits),
    },
    timeouts: {
      ...DEFAULT_CONFIG.timeouts,
      ...filterDefined(overrides.timeouts),
    },
    queryLimits: {
      ...DEFAULT_CONFIG.queryLimits,
      ...filterDefined(overrides.queryLimits),
    },
    rateLimitRetentionHours: overrides.rateLimitRetentionHours ?? DEFAULT_CONFIG.rateLimitRetentionHours,
    eventArchiveAfterDays: overrides.eventArchiveAfterDays ?? DEFAULT_CONFIG.eventArchiveAfterDays,
  };
}

/** Strip undefined keys so spread doesn't overwrite defaults with undefined. */
function filterDefined<T extends Record<string, unknown>>(
  obj: T | undefined,
): Partial<T> {
  if (!obj) return {};
  const result: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(obj)) {
    if (value !== undefined) {
      result[key] = value;
    }
  }
  return result as Partial<T>;
}

// ============================================================================
// VALIDATE CONFIG
// ============================================================================

/** Validates all config values are positive integers. Throws on invalid values. */
export function validateConfig(config: DSConfig): void {
  const checks: Array<[string, number]> = [
    // Domain rate limits
    ['domainRateLimits.sitesRegister', config.domainRateLimits.sitesRegister],
    ['domainRateLimits.sitesUnregister', config.domainRateLimits.sitesUnregister],
    ['domainRateLimits.contentRegister', config.domainRateLimits.contentRegister],
    ['domainRateLimits.contentUnregister', config.domainRateLimits.contentUnregister],
    ['domainRateLimits.contentUnpublish', config.domainRateLimits.contentUnpublish],
    ['domainRateLimits.relationshipUpdate', config.domainRateLimits.relationshipUpdate],
    ['domainRateLimits.streamPublish', config.domainRateLimits.streamPublish],
    // Domain quotas
    ['domainQuotas.contentRows', config.domainQuotas.contentRows],
    ['domainQuotas.contentWindowDays', config.domainQuotas.contentWindowDays],
    // IP rate limits
    ['ipRateLimits.writePreauth', config.ipRateLimits.writePreauth],
    ['ipRateLimits.sitesCheck', config.ipRateLimits.sitesCheck],
    ['ipRateLimits.sitesList', config.ipRateLimits.sitesList],
    ['ipRateLimits.sitesKeyHistory', config.ipRateLimits.sitesKeyHistory],
    ['ipRateLimits.contentCheck', config.ipRateLimits.contentCheck],
    ['ipRateLimits.contentQuery', config.ipRateLimits.contentQuery],
    ['ipRateLimits.relationshipQuery', config.ipRateLimits.relationshipQuery],
    ['ipRateLimits.stream', config.ipRateLimits.stream],
    ['ipRateLimits.streamHealth', config.ipRateLimits.streamHealth],
    // Size limits
    ['sizeLimits.urlMaxLength', config.sizeLimits.urlMaxLength],
    ['sizeLimits.signatureMaxLength', config.sizeLimits.signatureMaxLength],
    ['sizeLimits.metadataMaxBytes', config.sizeLimits.metadataMaxBytes],
    ['sizeLimits.streamPayloadMaxBytes', config.sizeLimits.streamPayloadMaxBytes],
    ['sizeLimits.postBodyMaxBytes', config.sizeLimits.postBodyMaxBytes],
    // Timeouts
    ['timeouts.wellknownFetchMs', config.timeouts.wellknownFetchMs],
    ['timeouts.getAuthMaxAgeMs', config.timeouts.getAuthMaxAgeMs],
    // Query limits
    ['queryLimits.contentMaxLimit', config.queryLimits.contentMaxLimit],
    ['queryLimits.streamMaxLimit', config.queryLimits.streamMaxLimit],
    ['queryLimits.maxOffset', config.queryLimits.maxOffset],
    ['rateLimitRetentionHours', config.rateLimitRetentionHours],
    ['eventArchiveAfterDays', config.eventArchiveAfterDays],
  ];

  for (const [name, value] of checks) {
    if (!Number.isInteger(value) || value <= 0) {
      throw new Error(
        `Invalid config: ${name} must be a positive integer, got ${value}`,
      );
    }
  }
  if (config.rateLimitRetentionHours < RATE_LIMIT_MIN_RETENTION_HOURS) {
    throw new Error(
      `Invalid config: rateLimitRetentionHours must be at least ${RATE_LIMIT_MIN_RETENTION_HOURS} (the ${RATE_LIMIT_WINDOW_HOURS}-hour window plus a margin), got ${config.rateLimitRetentionHours}`,
    );
  }
}
