export interface SecurityHeaderOptions {
  allowedOrigins?: readonly string[];
  requestOrigin?: string;
  allowCredentials?: boolean;
  csp?: string;
  hstsMaxAgeSec?: number;
}

const DEFAULT_CSP = "default-src 'none'; frame-ancestors 'none'; base-uri 'none'";
const DEFAULT_HSTS_MAX_AGE_SEC = 63_072_000;

export function buildSecurityHeaders(opts: SecurityHeaderOptions = {}): Record<string, string> {
  const allowedOrigins = opts.allowedOrigins ?? [];
  const allowCredentials = opts.allowCredentials ?? false;

  if (allowCredentials && allowedOrigins.includes("*")) {
    throw new Error("CORS wildcard origin '*' is forbidden when allowCredentials is true");
  }

  const hstsMaxAge = opts.hstsMaxAgeSec ?? DEFAULT_HSTS_MAX_AGE_SEC;
  const headers: Record<string, string> = {
    "strict-transport-security": `max-age=${hstsMaxAge}; includeSubDomains; preload`,
    "x-content-type-options": "nosniff",
    "referrer-policy": "no-referrer",
    "content-security-policy": opts.csp ?? DEFAULT_CSP,
    "x-frame-options": "DENY",
  };

  if (allowedOrigins.length > 0) {
    headers.vary = "Origin";
    if (opts.requestOrigin && opts.requestOrigin !== "*" && allowedOrigins.includes(opts.requestOrigin)) {
      headers["access-control-allow-origin"] = opts.requestOrigin;
      if (allowCredentials) {
        headers["access-control-allow-credentials"] = "true";
      }
    }
  }

  return headers;
}
