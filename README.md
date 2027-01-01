# zero-trust-api-gateway

[![CI](https://github.com/mueezahmed455/zero-trust-api-gateway/actions/workflows/ci.yml/badge.svg)](https://github.com/mueezahmed455/zero-trust-api-gateway/actions/workflows/ci.yml)

Zero-dependency Node.js v24 native TypeScript implementation of a zero-trust API request verification pipeline using only `node:crypto`, `node:test`, and `node:assert/strict`.

## Scope

**Included:**
- Request verification pipeline (`src/gateway.ts`): allow-listed service identity check (analog of upstream-extracted mTLS CN/SAN), short-lived JWT verification, nonce replay guard, per-tenant rate limiting, security headers, and HMAC-SHA256 signed audit records.
- Strict HS256 JWT sign & verify (`src/jwt.ts`): rejects `alg: none` and algorithm confusion, enforces `iss`, `aud`, `sub`, `exp`, `nbf`, canonical base64url, and constant-time comparison via `timingSafeEqual`.
- Sliding-TTL nonce replay guard (`src/replay.ts`): rejects reused nonces per tenant and timestamps outside the allowed skew window.
- Per-tenant token-bucket rate limiter (`src/limiter.ts`): burst capacity, refill rate/sec, and exact `retryAfterMs`.
- Security response header builder (`src/headers.ts`): HSTS, `X-Content-Type-Options: nosniff`, `Referrer-Policy`, strict CSP, `X-Frame-Options: DENY`, and explicit allow-list CORS (forbids `*` with credentials).
- Deterministic demo (`src/demo.ts`) and test suite (`tests/gateway.test.ts`).

**Not included (future adapters):**
- Live Fastify/HTTP server wiring
- TLS / mTLS terminator (must extract and inject `x-service-id` at the trusted edge — never accept it directly from untrusted clients)
- Redis-backed distributed replay cache and token bucket
- Postgres / immutable sink for signed audit logs
- Asymmetric JWKS / KMS key rotation

## Run

Requires Node.js >= 24. No `npm install` needed.

```sh
node --test
node src/demo.ts
```
