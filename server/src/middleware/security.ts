/**
 * Security headers middleware for the Hono DS server.
 */

import { Context, Next } from 'jsr:@hono/hono@4.13.8';

export async function securityHeadersMiddleware(c: Context, next: Next) {
  await next();
  c.header('X-Content-Type-Options', 'nosniff');
  c.header('X-Frame-Options', 'DENY');
  c.header('Strict-Transport-Security', 'max-age=63072000; includeSubDomains');
  c.header('Content-Security-Policy', "default-src 'none'");
  c.header('Referrer-Policy', 'no-referrer');
}
