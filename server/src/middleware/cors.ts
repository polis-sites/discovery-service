/**
 * CORS middleware for the Hono DS server.
 */

import { Context, Next } from 'jsr:@hono/hono@4.13.8';

const ALLOWED_METHODS = 'GET, POST, DELETE, OPTIONS';
const ALLOWED_HEADERS = 'Content-Type, Authorization, X-Polis-Domain, X-Polis-Signature, X-Polis-Timestamp';

export async function corsMiddleware(c: Context, next: Next) {
  // No CORS headers on admin endpoints
  const path = new URL(c.req.url).pathname;
  if (path.startsWith('/v1/admin')) {
    await next();
    return;
  }

  // Handle preflight
  if (c.req.method === 'OPTIONS') {
    return new Response(null, {
      status: 204,
      headers: {
        'Access-Control-Allow-Origin': '*',
        'Access-Control-Allow-Methods': ALLOWED_METHODS,
        'Access-Control-Allow-Headers': ALLOWED_HEADERS,
        'Access-Control-Max-Age': '86400',
      },
    });
  }

  await next();

  // Add CORS headers to response
  c.header('Access-Control-Allow-Origin', '*');
  c.header('Access-Control-Allow-Methods', ALLOWED_METHODS);
  c.header('Access-Control-Allow-Headers', ALLOWED_HEADERS);
}
