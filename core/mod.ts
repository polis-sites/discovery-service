/**
 * Polis Discovery Service - Core Module
 *
 * Re-exports all core types, interfaces, and handlers.
 * Import from this module for a single entry point.
 */

// Config
export type {
  DSConfig,
  DSConfigOverrides,
  DomainRateLimits,
  IPRateLimits,
  SizeLimits,
  Timeouts,
  QueryLimits,
} from './config.ts';

export {
  DEFAULT_CONFIG,
  buildConfig,
  validateConfig,
} from './config.ts';

// Types
export type {
  ContentRegisterPayload,
  ContentUnregisterPayload,
  ContentRecord,
  ContentCheckResponse,
  ContentQueryResponse,
  ContentRegisterSuccessResponse,
  RelationshipUpdatePayload,
  RelationshipRecord,
  RelationshipQueryResponse,
  ErrorResponse,
  SuccessResponse,
  ValidationResult,
  SiteRegisterPayload,
  SiteUnregisterPayload,
  RegisteredSiteRow,
  SiteCheckResponse,
  SiteRegisterSuccessResponse,
  SitePublicKeyResponse,
  SiteUnregisterSuccessResponse,
  RateLimitResult,
  StreamEvent,
  StreamPublishPayload,
  StreamQueryResponse,
  StreamHealthResponse,
  AuthContext,
  ContentQueryFilters,
  RelationshipQueryFilters,
  StreamQueryFilters,
} from './types.ts';

// Storage adapter interface
export type {
  StorageAdapter,
  NewSiteInput,
  NewContentInput,
  NewRelationshipInput,
  NewEventInput,
} from './storage.ts';

// Validation (pure functions)
export {
  setValidationConfig,
  normalizeUrlToMd,
  normalizeUrl,
  isValidHttpsUrl,
  isValidVersionHash,
  isValidEmail,
  isValidTimestamp,
  extractDomain,
  normalizeWww,
  fetchWellKnownPolis,
  fetchPublicKey,
  evictWellKnownCache,
  clearWellKnownCache,
  isAuthorFollowed,
  verifyEd25519Signature,
  createServiceAttestation,
  buildSiteCanonicalJSON,
  buildContentCanonicalJSON,
  buildContentUnregisterCanonicalJSON,
  buildRelationshipCanonicalJSON,
  buildStreamCanonicalJSON,
  buildQueryAuthCanonicalJSON,
  authenticateGetRequest,
  validateOperatorAuth,
  validateContentRegisterPayload,
  validateContentUnregisterPayload,
  validateRelationshipUpdatePayload,
  validateStreamPublishPayload,
  registerContentValidator,
  registerRelationshipValidator,
  getContentValidator,
  getRelationshipValidator,
} from './validation.ts';

export type {
  WellKnownPolis,
  GetAuthResult,
  ContentTypeValidator,
  RelationshipTypeValidator,
} from './validation.ts';

// Stream helpers
export { isBlocked, emitEvent, invalidateDSPolicies, setDSPolicies, setDefaultLogger } from './stream.ts';

// Response signing
export { buildCanonicalJSON, signResponse } from './response_signing.ts';

// Handlers
export {
  registerSite,
  unregisterSite,
  checkSite,
} from './handlers/sites.ts';

export {
  registerContent,
  unregisterContent,
  checkContent,
  queryContent,
} from './handlers/content.ts';

export {
  updateRelationship,
  queryRelationships,
} from './handlers/relationships.ts';

export {
  queryStream,
  publishToStream,
  getStreamHealth,
} from './handlers/stream.ts';

export {
  getOperatorPolicies,
  addOperatorPolicy,
  removeOperatorPolicy,
  updateOperatorPolicy,
  blockDomain,
  unblockDomain,
  purgeEvents,
} from './handlers/admin.ts';

export type { OperatorPolicy } from './handlers/admin.ts';
