import { createHmac, randomUUID, timingSafeEqual } from "node:crypto";
import { buildSecurityHeaders } from "./headers.ts";
import { JwtError, verifyHs256 } from "./jwt.ts";
import type { JwtClaims } from "./jwt.ts";
import { TokenBucketLimiter } from "./limiter.ts";
import { ReplayGuard } from "./replay.ts";

export interface GatewayConfig {
  jwtSecret: string | Buffer;
  auditSecret: string | Buffer;
  issuer: string;
  audience: string;
  allowedServices: readonly string[];
  allowedOrigins?: readonly string[];
  allowCredentials?: boolean;
  clockSkewSec?: number;
  maxTokenTtlSec?: number;
  replayWindowMs?: number;
  maxReplayEntries?: number;
  rateLimitRefillPerSec: number;
  rateLimitCapacity: number;
}

export interface GatewayRequest {
  method: string;
  path: string;
  headers: Record<string, string | undefined>;
}

export interface AuditPayload {
  id: string;
  timestampMs: number;
  outcome: "allow" | "deny";
  status: number;
  reason: string;
  method: string;
  path: string;
  serviceId: string | null;
  tenant: string | null;
  subject: string | null;
  jti: string | null;
  nonce: string | null;
}

export interface SignedAuditRecord {
  payload: AuditPayload;
  signature: string;
}

export interface GatewayResponse {
  allowed: boolean;
  status: number;
  reason: string;
  headers: Record<string, string>;
  claims?: JwtClaims;
  retryAfterMs?: number;
  audit: SignedAuditRecord;
}

function getHeader(headers: Record<string, string | undefined>, name: string): string | undefined {
  const target = name.toLowerCase();
  for (const [k, v] of Object.entries(headers)) {
    if (k.toLowerCase() === target) return v;
  }
  return undefined;
}

function canonicalAuditJson(payload: AuditPayload): string {
  return JSON.stringify({
    id: payload.id,
    timestampMs: payload.timestampMs,
    outcome: payload.outcome,
    status: payload.status,
    reason: payload.reason,
    method: payload.method,
    path: payload.path,
    serviceId: payload.serviceId,
    tenant: payload.tenant,
    subject: payload.subject,
    jti: payload.jti,
    nonce: payload.nonce,
  });
}

function computeAuditMac(payload: AuditPayload, secret: string | Buffer): string {
  return createHmac("sha256", secret).update(canonicalAuditJson(payload), "utf8").digest("hex");
}

export function verifyAuditRecord(record: SignedAuditRecord, auditSecret: string | Buffer): boolean {
  if (typeof record.signature !== "string" || !/^[0-9a-f]{64}$/.test(record.signature)) {
    return false;
  }
  const actual = Buffer.from(record.signature, "hex");
  const expected = Buffer.from(computeAuditMac(record.payload, auditSecret), "hex");
  return actual.length === expected.length && timingSafeEqual(actual, expected);
}

export class ZeroTrustGateway {
  private readonly config: GatewayConfig;
  private readonly allowedServices: Set<string>;
  private readonly replay: ReplayGuard;
  private readonly limiter: TokenBucketLimiter;

  constructor(config: GatewayConfig) {
    if (
      (typeof config.auditSecret === "string" && config.auditSecret.length === 0) ||
      (Buffer.isBuffer(config.auditSecret) && config.auditSecret.length === 0)
    ) {
      throw new Error("auditSecret must be non-empty");
    }
    if (config.allowCredentials && (config.allowedOrigins ?? []).includes("*")) {
      throw new Error("CORS wildcard origin '*' is forbidden when allowCredentials is true");
    }
    this.config = config;
    this.allowedServices = new Set(config.allowedServices);
    this.replay = new ReplayGuard({
      maxSkewMs: config.replayWindowMs,
      maxEntries: config.maxReplayEntries,
    });
    this.limiter = new TokenBucketLimiter({
      refillPerSec: config.rateLimitRefillPerSec,
      capacity: config.rateLimitCapacity,
    });
  }

  handle(req: GatewayRequest, nowMs = Date.now()): GatewayResponse {
    const headers = buildSecurityHeaders({
      allowedOrigins: this.config.allowedOrigins,
      requestOrigin: getHeader(req.headers, "origin"),
      allowCredentials: this.config.allowCredentials,
    });

    // Analog of mTLS CN/SAN extracted by an upstream TLS terminator (never trust raw client headers in prod).
    const serviceId = getHeader(req.headers, "x-service-id") ?? null;
    const nonce = getHeader(req.headers, "x-request-nonce") ?? null;

    const finalize = (
      outcome: "allow" | "deny",
      status: number,
      reason: string,
      extra: { claims?: JwtClaims; tenant?: string | null; retryAfterMs?: number } = {},
    ): GatewayResponse => {
      const payload: AuditPayload = {
        id: randomUUID(),
        timestampMs: nowMs,
        outcome,
        status,
        reason,
        method: req.method.toUpperCase(),
        path: req.path,
        serviceId,
        tenant: extra.tenant ?? null,
        subject: extra.claims?.sub ?? null,
        jti: typeof extra.claims?.jti === "string" ? extra.claims.jti : null,
        nonce,
      };
      const audit: SignedAuditRecord = {
        payload,
        signature: computeAuditMac(payload, this.config.auditSecret),
      };
      const resp: GatewayResponse = {
        allowed: outcome === "allow",
        status,
        reason,
        headers,
        audit,
      };
      if (extra.claims) resp.claims = extra.claims;
      if (extra.retryAfterMs !== undefined) resp.retryAfterMs = extra.retryAfterMs;
      return resp;
    };

    if (!serviceId || !this.allowedServices.has(serviceId)) {
      return finalize("deny", 403, "service_not_allowed");
    }

    const auth = getHeader(req.headers, "authorization");
    if (!auth || !auth.startsWith("Bearer ")) {
      return finalize("deny", 401, "missing_bearer_token");
    }
    const token = auth.slice("Bearer ".length).trim();
    if (token.length === 0) {
      return finalize("deny", 401, "missing_bearer_token");
    }

    const nowSec = Math.floor(nowMs / 1000);
    let claims: JwtClaims;
    try {
      claims = verifyHs256(token, {
        secret: this.config.jwtSecret,
        issuer: this.config.issuer,
        audience: this.config.audience,
        nowSec,
        clockSkewSec: this.config.clockSkewSec,
      });
    } catch (err) {
      const reason = err instanceof JwtError ? err.code : "invalid_token";
      return finalize("deny", 401, reason);
    }

    if (this.config.maxTokenTtlSec !== undefined) {
      const issuedAt = typeof claims.iat === "number" ? claims.iat : nowSec;
      if (claims.exp - issuedAt > this.config.maxTokenTtlSec) {
        return finalize("deny", 401, "token_ttl_exceeded", { claims });
      }
    }

    const tenant = typeof claims.tenant === "string" && claims.tenant.length > 0 ? claims.tenant : claims.sub;

    const rawTimestamp = getHeader(req.headers, "x-request-timestamp");
    const requestTsMs = rawTimestamp !== undefined ? Number(rawTimestamp) : Number.NaN;
    const replayCheck = this.replay.checkAndMark(tenant, nonce ?? "", requestTsMs, nowMs);
    if (!replayCheck.ok) {
      return finalize("deny", 401, replayCheck.reason, { claims, tenant });
    }

    const limit = this.limiter.take(tenant, 1, nowMs);
    if (!limit.allowed) {
      headers["retry-after"] = String(Math.ceil(limit.retryAfterMs / 1000));
      return finalize("deny", 429, "rate_limited", {
        claims,
        tenant,
        retryAfterMs: limit.retryAfterMs,
      });
    }

    return finalize("allow", 200, "ok", { claims, tenant });
  }
}
