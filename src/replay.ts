export interface ReplayGuardOptions {
  maxSkewMs?: number;
  maxEntries?: number;
}

export type ReplayCheckResult =
  | { ok: true }
  | {
      ok: false;
      reason: "invalid_nonce" | "stale_timestamp" | "future_timestamp" | "replayed" | "capacity_exceeded";
    };

export class ReplayGuard {
  private readonly maxSkewMs: number;
  private readonly maxEntries: number;
  // shortcut: in-memory Map bounded by maxEntries, swap for Redis SET NX PX in multi-instance deployments
  private readonly seen = new Map<string, number>();

  constructor(opts: ReplayGuardOptions = {}) {
    this.maxSkewMs = opts.maxSkewMs ?? 300_000;
    this.maxEntries = opts.maxEntries ?? 100_000;
    if (!Number.isFinite(this.maxSkewMs) || this.maxSkewMs <= 0) {
      throw new RangeError("maxSkewMs must be a positive finite number");
    }
    if (!Number.isInteger(this.maxEntries) || this.maxEntries <= 0) {
      throw new RangeError("maxEntries must be a positive integer");
    }
  }

  checkAndMark(tenant: string, nonce: string, timestampMs: number, nowMs = Date.now()): ReplayCheckResult {
    if (typeof nonce !== "string" || nonce.length === 0 || nonce.length > 256) {
      return { ok: false, reason: "invalid_nonce" };
    }
    if (!Number.isFinite(timestampMs) || !Number.isFinite(nowMs)) {
      return { ok: false, reason: "stale_timestamp" };
    }
    if (nowMs - timestampMs > this.maxSkewMs) {
      return { ok: false, reason: "stale_timestamp" };
    }
    if (timestampMs - nowMs > this.maxSkewMs) {
      return { ok: false, reason: "future_timestamp" };
    }

    const key = JSON.stringify([tenant, nonce]);
    const existingExpiry = this.seen.get(key);
    if (existingExpiry !== undefined) {
      if (existingExpiry > nowMs) {
        return { ok: false, reason: "replayed" };
      }
      this.seen.delete(key);
    }

    if (this.seen.size >= this.maxEntries) {
      this.prune(nowMs);
      if (this.seen.size >= this.maxEntries) {
        return { ok: false, reason: "capacity_exceeded" };
      }
    }

    this.seen.set(key, timestampMs + this.maxSkewMs);
    return { ok: true };
  }

  prune(nowMs = Date.now()): number {
    let removed = 0;
    for (const [key, expiresAtMs] of this.seen) {
      if (expiresAtMs <= nowMs) {
        this.seen.delete(key);
        removed += 1;
      }
    }
    return removed;
  }

  get size(): number {
    return this.seen.size;
  }
}
