import assert from "node:assert/strict";
import { verifyAuditRecord, ZeroTrustGateway } from "./gateway.ts";
import { signHs256 } from "./jwt.ts";

const jwtSecret = "demo-jwt-secret-replace-with-kms";
const auditSecret = "demo-audit-secret-replace-with-kms";
const nowMs = 1_700_000_000_000;
const nowSec = Math.floor(nowMs / 1000);

const gateway = new ZeroTrustGateway({
  jwtSecret,
  auditSecret,
  issuer: "https://auth.example.internal",
  audience: "orders-api",
  allowedServices: ["billing-svc"],
  allowedOrigins: ["https://app.example.com"],
  allowCredentials: true,
  maxTokenTtlSec: 300,
  replayWindowMs: 60_000,
  rateLimitRefillPerSec: 1,
  rateLimitCapacity: 2,
});

const validToken = signHs256(
  {
    iss: "https://auth.example.internal",
    aud: "orders-api",
    sub: "user-42",
    tenant: "acme",
    iat: nowSec,
    exp: nowSec + 120,
    jti: "tok-1",
  },
  jwtSecret,
);

const algNoneToken = [
  Buffer.from(JSON.stringify({ alg: "none", typ: "JWT" })).toString("base64url"),
  Buffer.from(
    JSON.stringify({
      iss: "https://auth.example.internal",
      aud: "orders-api",
      sub: "user-42",
      tenant: "acme",
      exp: nowSec + 120,
    }),
  ).toString("base64url"),
  "sig",
].join(".");

const cases = [
  {
    name: "valid request",
    res: gateway.handle(
      {
        method: "POST",
        path: "/v1/orders",
        headers: {
          "x-service-id": "billing-svc",
          authorization: `Bearer ${validToken}`,
          "x-request-nonce": "nonce-1",
          "x-request-timestamp": String(nowMs),
          origin: "https://app.example.com",
        },
      },
      nowMs,
    ),
    expectStatus: 200,
    expectReason: "ok",
  },
  {
    name: "replayed nonce",
    res: gateway.handle(
      {
        method: "POST",
        path: "/v1/orders",
        headers: {
          "x-service-id": "billing-svc",
          authorization: `Bearer ${validToken}`,
          "x-request-nonce": "nonce-1",
          "x-request-timestamp": String(nowMs),
        },
      },
      nowMs + 1000,
    ),
    expectStatus: 401,
    expectReason: "replayed",
  },
  {
    name: "alg:none rejected",
    res: gateway.handle(
      {
        method: "POST",
        path: "/v1/orders",
        headers: {
          "x-service-id": "billing-svc",
          authorization: `Bearer ${algNoneToken}`,
          "x-request-nonce": "nonce-2",
          "x-request-timestamp": String(nowMs),
        },
      },
      nowMs + 1000,
    ),
    expectStatus: 401,
    expectReason: "alg_not_allowed",
  },
  {
    name: "second valid request (consumes burst)",
    res: gateway.handle(
      {
        method: "GET",
        path: "/v1/orders/1",
        headers: {
          "x-service-id": "billing-svc",
          authorization: `Bearer ${validToken}`,
          "x-request-nonce": "nonce-3",
          "x-request-timestamp": String(nowMs),
          origin: "https://evil.example",
        },
      },
      nowMs + 100,
    ),
    expectStatus: 200,
    expectReason: "ok",
  },
  {
    name: "rate limited",
    res: gateway.handle(
      {
        method: "GET",
        path: "/v1/orders/1",
        headers: {
          "x-service-id": "billing-svc",
          authorization: `Bearer ${validToken}`,
          "x-request-nonce": "nonce-4",
          "x-request-timestamp": String(nowMs),
        },
      },
      nowMs + 100,
    ),
    expectStatus: 429,
    expectReason: "rate_limited",
  },
  {
    name: "disallowed service identity",
    res: gateway.handle(
      {
        method: "GET",
        path: "/v1/orders/1",
        headers: {
          "x-service-id": "untrusted-svc",
          authorization: `Bearer ${validToken}`,
          "x-request-nonce": "nonce-5",
          "x-request-timestamp": String(nowMs),
        },
      },
      nowMs + 100,
    ),
    expectStatus: 403,
    expectReason: "service_not_allowed",
  },
];

for (const c of cases) {
  assert.equal(c.res.status, c.expectStatus, `${c.name} status`);
  assert.equal(c.res.reason, c.expectReason, `${c.name} reason`);
  assert.equal(verifyAuditRecord(c.res.audit, auditSecret), true, `${c.name} audit MAC`);
  const cors = c.res.headers["access-control-allow-origin"] ?? "(omitted)";
  console.log(`${c.name}: status=${c.res.status} reason=${c.res.reason} cors=${cors} auditValid=true`);
}
