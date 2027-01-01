import { createHmac, timingSafeEqual } from "node:crypto";

export interface JwtClaims {
  iss: string;
  aud: string | string[];
  sub: string;
  exp: number;
  nbf?: number;
  iat?: number;
  jti?: string;
  tenant?: string;
  [key: string]: unknown;
}

export interface VerifyJwtOptions {
  secret: string | Buffer;
  issuer: string;
  audience: string;
  nowSec?: number;
  clockSkewSec?: number;
}

export class JwtError extends Error {
  readonly code: string;

  constructor(code: string, message: string) {
    super(message);
    this.name = "JwtError";
    this.code = code;
  }
}

const BASE64URL_RE = /^[A-Za-z0-9_-]+$/;

function requireSecret(secret: string | Buffer): string | Buffer {
  if ((typeof secret === "string" && secret.length === 0) || (Buffer.isBuffer(secret) && secret.length === 0)) {
    throw new JwtError("invalid_secret", "JWT secret must be non-empty");
  }
  return secret;
}

function encodeSegment(value: unknown): string {
  return Buffer.from(JSON.stringify(value), "utf8").toString("base64url");
}

function decodeBase64Url(segment: string, label: string): Buffer {
  if (!BASE64URL_RE.test(segment)) {
    throw new JwtError("malformed_token", `Invalid base64url in JWT ${label}`);
  }
  const bytes = Buffer.from(segment, "base64url");
  // Reject non-canonical encodings that decode to the same bytes.
  if (bytes.toString("base64url") !== segment) {
    throw new JwtError("malformed_token", `Non-canonical base64url in JWT ${label}`);
  }
  return bytes;
}

function decodeJsonObject(segment: string, label: string): Record<string, unknown> {
  let parsed: unknown;
  try {
    parsed = JSON.parse(decodeBase64Url(segment, label).toString("utf8"));
  } catch (err) {
    if (err instanceof JwtError) throw err;
    throw new JwtError("malformed_token", `Invalid JSON in JWT ${label}`);
  }
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
    throw new JwtError("malformed_token", `JWT ${label} must be a JSON object`);
  }
  return parsed as Record<string, unknown>;
}

function hmacSha256(signingInput: string, secret: string | Buffer): Buffer {
  return createHmac("sha256", secret).update(signingInput, "utf8").digest();
}

export function signHs256(claims: Record<string, unknown>, secret: string | Buffer): string {
  const key = requireSecret(secret);
  const headerB64 = encodeSegment({ alg: "HS256", typ: "JWT" });
  const payloadB64 = encodeSegment(claims);
  const signingInput = `${headerB64}.${payloadB64}`;
  const sigB64 = hmacSha256(signingInput, key).toString("base64url");
  return `${signingInput}.${sigB64}`;
}

export function verifyHs256(token: string, opts: VerifyJwtOptions): JwtClaims {
  const key = requireSecret(opts.secret);
  if (typeof token !== "string") {
    throw new JwtError("malformed_token", "JWT must be a string");
  }
  const parts = token.split(".");
  if (parts.length !== 3 || parts.some((p) => p.length === 0)) {
    throw new JwtError("malformed_token", "JWT must have 3 non-empty segments");
  }
  const [headerB64, payloadB64, sigB64] = parts;

  const header = decodeJsonObject(headerB64, "header");
  if (header.alg !== "HS256") {
    throw new JwtError("alg_not_allowed", `Unsupported JWT alg: ${String(header.alg)}`);
  }
  if (header.typ !== undefined && header.typ !== "JWT") {
    throw new JwtError("invalid_typ", `Unsupported JWT typ: ${String(header.typ)}`);
  }

  const providedSig = decodeBase64Url(sigB64, "signature");
  const expectedSig = hmacSha256(`${headerB64}.${payloadB64}`, key);
  if (providedSig.length !== expectedSig.length || !timingSafeEqual(providedSig, expectedSig)) {
    throw new JwtError("invalid_signature", "JWT signature verification failed");
  }

  const payload = decodeJsonObject(payloadB64, "payload");
  const nowSec = opts.nowSec ?? Math.floor(Date.now() / 1000);
  const skew = opts.clockSkewSec ?? 30;

  if (payload.iss !== opts.issuer) {
    throw new JwtError("invalid_issuer", "JWT issuer mismatch");
  }

  const aud = payload.aud;
  const audValid =
    aud === opts.audience ||
    (Array.isArray(aud) && aud.every((v) => typeof v === "string") && aud.includes(opts.audience));
  if (!audValid) {
    throw new JwtError("invalid_audience", "JWT audience mismatch");
  }

  if (typeof payload.sub !== "string" || payload.sub.length === 0) {
    throw new JwtError("invalid_subject", "JWT sub claim must be a non-empty string");
  }

  if (typeof payload.exp !== "number" || !Number.isFinite(payload.exp)) {
    throw new JwtError("missing_exp", "JWT exp claim must be a finite number");
  }
  if (payload.exp <= nowSec - skew) {
    throw new JwtError("token_expired", "JWT has expired");
  }

  if (payload.nbf !== undefined) {
    if (typeof payload.nbf !== "number" || !Number.isFinite(payload.nbf)) {
      throw new JwtError("invalid_nbf", "JWT nbf claim must be a finite number");
    }
    if (nowSec + skew < payload.nbf) {
      throw new JwtError("token_not_active", "JWT is not active yet");
    }
  }

  if (payload.iat !== undefined && (typeof payload.iat !== "number" || !Number.isFinite(payload.iat))) {
    throw new JwtError("invalid_iat", "JWT iat claim must be a finite number");
  }

  return payload as JwtClaims;
}
