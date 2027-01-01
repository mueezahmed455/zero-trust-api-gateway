export interface RateLimiterOptions {
  refillPerSec: number;
  capacity: number;
}

export interface RateLimitResult {
  allowed: boolean;
  remaining: number;
  retryAfterMs: number;
}

interface Bucket {
  tokens: number;
  updatedAtMs: number;
}

export class TokenBucketLimiter {
  private readonly refillPerSec: number;
  private readonly capacity: number;
  // shortcut: in-memory Map, swap for Redis Lua token bucket in multi-instance deployments
  private readonly buckets = new Map<string, Bucket>();

  constructor(opts: RateLimiterOptions) {
    if (!Number.isFinite(opts.refillPerSec) || opts.refillPerSec <= 0) {
      throw new RangeError("refillPerSec must be a positive finite number");
    }
    if (!Number.isFinite(opts.capacity) || opts.capacity <= 0) {
      throw new RangeError("capacity must be a positive finite number");
    }
    this.refillPerSec = opts.refillPerSec;
    this.capacity = opts.capacity;
  }

  take(tenant: string, cost = 1, nowMs = Date.now()): RateLimitResult {
    if (!Number.isFinite(cost) || cost <= 0) {
      throw new RangeError("cost must be a positive finite number");
    }
    if (cost > this.capacity) {
      return { allowed: false, remaining: 0, retryAfterMs: Math.ceil((cost / this.refillPerSec) * 1000) };
    }

    let bucket = this.buckets.get(tenant);
    if (!bucket) {
      bucket = { tokens: this.capacity, updatedAtMs: nowMs };
      this.buckets.set(tenant, bucket);
    } else if (nowMs > bucket.updatedAtMs) {
      const elapsedSec = (nowMs - bucket.updatedAtMs) / 1000;
      bucket.tokens = Math.min(this.capacity, bucket.tokens + elapsedSec * this.refillPerSec);
      bucket.updatedAtMs = nowMs;
    }

    if (bucket.tokens >= cost) {
      bucket.tokens -= cost;
      return { allowed: true, remaining: bucket.tokens, retryAfterMs: 0 };
    }

    const deficit = cost - bucket.tokens;
    const retryAfterMs = Math.ceil((deficit / this.refillPerSec) * 1000);
    return { allowed: false, remaining: bucket.tokens, retryAfterMs };
  }
}
