import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { verifyAuditRecord, ZeroTrustGateway } from "../src/gateway.ts";
import { buildSecurityHeaders } from "../src/headers.ts";
import { JwtError, signHs256, verifyHs256 } from "../src/jwt.ts";
import { TokenBucketLimiter } from "../src/limiter.ts";
import { ReplayGuard } from "../src/replay.ts";

const JWT_SECRET = "test-jwt-secret-key-0123456789";
const AUDIT_SECRET = "test-audit-secret-key-0123456789";
const ISS = "https://auth.example.internal";
const AUD = "orders-api";
const BASE_MS = 1_700_000_000_000;
const BASE_SEC = Math.floor(BASE_MS / 1000);

function makeClaims(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    iss: ISS,
    aud: AUD,
    sub: "user-1",
    tenant: "tenant-a",
    iat: BASE_SEC,
    exp: BASE_SEC + 120,
    jti: "jti-1",
    ...overrides,
  };
}

function forgeToken(header: Record<string, unknown>, payload: Record<string, unknown>, sig = "AAAA"): string {
  const h = Buffer.from(JSON.stringify(header)).toString("base64url");
  const p = Buffer.from(JSON.stringify(payload)).toString("base64url");
  return `${h}.${p}.${sig}`;
}

describe("jwt HS256", () => {
  it("verifies a valid HS256 token", () => {
    const token = signHs256(makeClaims(), JWT_SECRET);
    const claims = verifyHs256(token, { secret: JWT_SECRET, issuer: ISS, audience: AUD, nowSec: BASE_SEC });
    assert.equal(claims.sub, "user-1");
    assert.equal(claims.tenant, "tenant-a");
  });

  it("rejects alg:none and algorithm confusion", () => {
    const algNone = forgeToken({ alg: "none", typ: "JWT" }, makeClaims(), "x");
    assert.throws(
      () => verifyHs256(algNone, { secret: JWT_SECRET, issuer: ISS, audience: AUD, nowSec: BASE_SEC }),
      (err: unknown) => err instanceof JwtError && err.code === "alg_not_allowed",
    );

    const algRs256 = forgeToken({ alg: "RS256", typ: "JWT" }, makeClaims(), "x");
    assert.throws(
      () => verifyHs256(algRs256, { secret: JWT_SECRET, issuer: ISS, audience: AUD, nowSec: BASE_SEC }),
      (err: unknown) => err instanceof JwtError && err.code === "alg_not_allowed",
    );

    const algHs512 = forgeToken({ alg: "HS512", typ: "JWT" }, makeClaims(), "x");
    assert.throws(
      () => verifyHs256(algHs512, { secret: JWT_SECRET, issuer: ISS, audience: AUD, nowSec: BASE_SEC }),
      (err: unknown) => err instanceof JwtError && err.code === "alg_not_allowed",
    );
  });

  it("rejects wrong issuer and wrong audience", () => {
    const badIss = signHs256(makeClaims({ iss: "https://other.example" }), JWT_SECRET);
    assert.throws(
      () => verifyHs256(badIss, { secret: JWT_SECRET, issuer: ISS, audience: AUD, nowSec: BASE_SEC }),
      (err: unknown) => err instanceof JwtError && err.code === "invalid_issuer",
    );

    const badAud = signHs256(makeClaims({ aud: "other-api" }), JWT_SECRET);
    assert.throws(
      () => verifyHs256(badAud, { secret: JWT_SECRET, issuer: ISS, audience: AUD, nowSec: BASE_SEC }),
      (err: unknown) => err instanceof JwtError && err.code === "invalid_audience",
    );

    const arrayAud = signHs256(makeClaims({ aud: ["other-api", AUD] }), JWT_SECRET);
    const verified = verifyHs256(arrayAud, { secret: JWT_SECRET, issuer: ISS, audience: AUD, nowSec: BASE_SEC });
    assert.deepEqual(verified.aud, ["other-api", AUD]);
  });

  it("enforces exp and nbf with clock skew", () => {
    const expired = signHs256(makeClaims({ exp: BASE_SEC - 31 }), JWT_SECRET);
    assert.throws(
      () => verifyHs256(expired, { secret: JWT_SECRET, issuer: ISS, audience: AUD, nowSec: BASE_SEC, clockSkewSec: 30 }),
      (err: unknown) => err instanceof JwtError && err.code === "token_expired",
    );

    const withinSkew = signHs256(makeClaims({ exp: BASE_SEC - 10 }), JWT_SECRET);
    verifyHs256(withinSkew, { secret: JWT_SECRET, issuer: ISS, audience: AUD, nowSec: BASE_SEC, clockSkewSec: 30 });

    const futureNbf = signHs256(makeClaims({ nbf: BASE_SEC + 31 }), JWT_SECRET);
    assert.throws(
      () => verifyHs256(futureNbf, { secret: JWT_SECRET, issuer: ISS, audience: AUD, nowSec: BASE_SEC, clockSkewSec: 30 }),
      (err: unknown) => err instanceof JwtError && err.code === "token_not_active",
    );
  });

  it("rejects tampered signature and tampered payload", () => {
    const token = signHs256(makeClaims(), JWT_SECRET);
    const [h, p, s] = token.split(".");
    const flippedSig = `${s[0] === "A" ? "B" : "A"}${s.slice(1)}`;
    assert.throws(
      () => verifyHs256(`${h}.${p}.${flippedSig}`, { secret: JWT_SECRET, issuer: ISS, audience: AUD, nowSec: BASE_SEC }),
      (err: unknown) => err instanceof JwtError && err.code === "invalid_signature",
    );

    const adminPayload = Buffer.from(JSON.stringify(makeClaims({ sub: "admin" }))).toString("base64url");
    assert.throws(
      () => verifyHs256(`${h}.${adminPayload}.${s}`, { secret: JWT_SECRET, issuer: ISS, audience: AUD, nowSec: BASE_SEC }),
      (err: unknown) => err instanceof JwtError && err.code === "invalid_signature",
    );
  });
});

describe("ReplayGuard", () => {
  it("accepts fresh nonces, rejects replays per tenant, and scopes by tenant", () => {
    const guard = new ReplayGuard({ maxSkewMs: 60_000 });
    assert.deepEqual(guard.checkAndMark("t1", "n1", BASE_MS, BASE_MS), { ok: true });
    assert.deepEqual(guard.checkAndMark("t1", "n1", BASE_MS, BASE_MS + 1000), { ok: false, reason: "replayed" });
    assert.deepEqual(guard.checkAndMark("t2", "n1", BASE_MS, BASE_MS + 1000), { ok: true });
  });

  it("rejects stale and future timestamps and expires entries after skew window", () => {
    const guard = new ReplayGuard({ maxSkewMs: 60_000 });
    assert.deepEqual(guard.checkAndMark("t1", "stale", BASE_MS - 60_001, BASE_MS), {
      ok: false,
      reason: "stale_timestamp",
    });
    assert.deepEqual(guard.checkAndMark("t1", "future", BASE_MS + 60_001, BASE_MS), {
      ok: false,
      reason: "future_timestamp",
    });

    assert.deepEqual(guard.checkAndMark("t1", "exp", BASE_MS, BASE_MS), { ok: true });
    const later = BASE_MS + 60_001;
    assert.equal(guard.prune(later), 1);
    assert.deepEqual(guard.checkAndMark("t1", "exp", later, later), { ok: true });
  });
});

describe("TokenBucketLimiter", () => {
  it("allows burst, throttles with exact retryAfterMs, and refills over time", () => {
    const limiter = new TokenBucketLimiter({ refillPerSec: 2, capacity: 3 });

    assert.equal(limiter.take("t1", 1, BASE_MS).allowed, true);
    assert.equal(limiter.take("t1", 1, BASE_MS).allowed, true);
    assert.equal(limiter.take("t1", 1, BASE_MS).allowed, true);

    const throttled = limiter.take("t1", 1, BASE_MS);
    assert.equal(throttled.allowed, false);
    assert.equal(throttled.retryAfterMs, 500);

    // Other tenant has an independent bucket.
    assert.equal(limiter.take("t2", 1, BASE_MS).allowed, true);

    // After 250ms, only 0.5 tokens refilled -> 250ms still needed.
    const partial = limiter.take("t1", 1, BASE_MS + 250);
    assert.equal(partial.allowed, false);
    assert.equal(partial.retryAfterMs, 250);

    // After 500ms total, 1 full token is available.
    const refilled = limiter.take("t1", 1, BASE_MS + 500);
    assert.equal(refilled.allowed, true);
    assert.equal(refilled.retryAfterMs, 0);
  });
});

describe("buildSecurityHeaders", () => {
  it("sets strict headers and explicit allow-list CORS", () => {
    const allowed = buildSecurityHeaders({
      allowedOrigins: ["https://app.example.com"],
      requestOrigin: "https://app.example.com",
      allowCredentials: true,
    });
    assert.match(allowed["strict-transport-security"], /max-age=\d+.*includeSubDomains/);
    assert.equal(allowed["x-content-type-options"], "nosniff");
    assert.equal(allowed["referrer-policy"], "no-referrer");
    assert.match(allowed["content-security-policy"], /default-src 'none'/);
    assert.equal(allowed["access-control-allow-origin"], "https://app.example.com");
    assert.equal(allowed["access-control-allow-credentials"], "true");
    assert.equal(allowed.vary, "Origin");

    const denied = buildSecurityHeaders({
      allowedOrigins: ["https://app.example.com"],
      requestOrigin: "https://evil.example",
      allowCredentials: true,
    });
    assert.equal(denied["access-control-allow-origin"], undefined);
    assert.equal(denied["access-control-allow-credentials"], undefined);
  });

  it("forbids wildcard origin with credentials", () => {
    assert.throws(() =>
      buildSecurityHeaders({
        allowedOrigins: ["*"],
        requestOrigin: "https://app.example.com",
        allowCredentials: true,
      }),
    );
  });
});

describe("ZeroTrustGateway", () => {
  function makeGateway() {
    return new ZeroTrustGateway({
      jwtSecret: JWT_SECRET,
      auditSecret: AUDIT_SECRET,
      issuer: ISS,
      audience: AUD,
      allowedServices: ["edge-proxy"],
      allowedOrigins: ["https://app.example.com"],
      allowCredentials: true,
      maxTokenTtlSec: 300,
      replayWindowMs: 60_000,
      rateLimitRefillPerSec: 1,
      rateLimitCapacity: 2,
    });
  }

  it("allows valid request and emits verifiable HMAC audit without leaking token", () => {
    const gw = makeGateway();
    const token = signHs256(makeClaims(), JWT_SECRET);
    const res = gw.handle(
      {
        method: "post",
        path: "/v1/orders",
        headers: {
          "x-service-id": "edge-proxy",
          authorization: `Bearer ${token}`,
          "x-request-nonce": "n-1",
          "x-request-timestamp": String(BASE_MS),
          origin: "https://app.example.com",
        },
      },
      BASE_MS,
    );

    assert.equal(res.allowed, true);
    assert.equal(res.status, 200);
    assert.equal(res.audit.payload.outcome, "allow");
    assert.equal(res.audit.payload.method, "POST");
    assert.equal(res.audit.payload.tenant, "tenant-a");
    assert.equal(verifyAuditRecord(res.audit, AUDIT_SECRET), true);
    assert.equal(verifyAuditRecord(res.audit, "wrong-secret"), false);
    assert.equal(JSON.stringify(res.audit).includes(token), false);

    // Tampering any field breaks MAC verification.
    const tampered = {
      ...res.audit,
      payload: { ...res.audit.payload, tenant: "tenant-evil" },
    };
    assert.equal(verifyAuditRecord(tampered, AUDIT_SECRET), false);
  });

  it("enforces service allow-list, TTL cap, replay guard, and rate limit with retry-after", () => {
    const gw = makeGateway();
    const token = signHs256(makeClaims(), JWT_SECRET);
    const longLived = signHs256(makeClaims({ exp: BASE_SEC + 600 }), JWT_SECRET);

    const badSvc = gw.handle(
      {
        method: "GET",
        path: "/v1/orders",
        headers: {
          "x-service-id": "rogue-svc",
          authorization: `Bearer ${token}`,
          "x-request-nonce": "n-s",
          "x-request-timestamp": String(BASE_MS),
        },
      },
      BASE_MS,
    );
    assert.equal(badSvc.status, 403);
    assert.equal(badSvc.reason, "service_not_allowed");
    assert.equal(verifyAuditRecord(badSvc.audit, AUDIT_SECRET), true);

    const tooLong = gw.handle(
      {
        method: "GET",
        path: "/v1/orders",
        headers: {
          "x-service-id": "edge-proxy",
          authorization: `Bearer ${longLived}`,
          "x-request-nonce": "n-l",
          "x-request-timestamp": String(BASE_MS),
        },
      },
      BASE_MS,
    );
    assert.equal(tooLong.status, 401);
    assert.equal(tooLong.reason, "token_ttl_exceeded");

    const ok1 = gw.handle(
      {
        method: "GET",
        path: "/v1/orders",
        headers: {
          "x-service-id": "edge-proxy",
          authorization: `Bearer ${token}`,
          "x-request-nonce": "n-1",
          "x-request-timestamp": String(BASE_MS),
        },
      },
      BASE_MS,
    );
    assert.equal(ok1.status, 200);

    const replay = gw.handle(
      {
        method: "GET",
        path: "/v1/orders",
        headers: {
          "x-service-id": "edge-proxy",
          authorization: `Bearer ${token}`,
          "x-request-nonce": "n-1",
          "x-request-timestamp": String(BASE_MS),
        },
      },
      BASE_MS + 1000,
    );
    assert.equal(replay.status, 401);
    assert.equal(replay.reason, "replayed");

    const ok2 = gw.handle(
      {
        method: "GET",
        path: "/v1/orders",
        headers: {
          "x-service-id": "edge-proxy",
          authorization: `Bearer ${token}`,
          "x-request-nonce": "n-2",
          "x-request-timestamp": String(BASE_MS),
        },
      },
      BASE_MS,
    );
    assert.equal(ok2.status, 200);

    const limited = gw.handle(
      {
        method: "GET",
        path: "/v1/orders",
        headers: {
          "x-service-id": "edge-proxy",
          authorization: `Bearer ${token}`,
          "x-request-nonce": "n-3",
          "x-request-timestamp": String(BASE_MS),
        },
      },
      BASE_MS,
    );
    assert.equal(limited.status, 429);
    assert.equal(limited.reason, "rate_limited");
    assert.equal(limited.retryAfterMs, 1000);
    assert.equal(limited.headers["retry-after"], "1");
    assert.equal(verifyAuditRecord(limited.audit, AUDIT_SECRET), true);
  });
});
