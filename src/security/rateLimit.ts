import { performance } from 'node:perf_hooks';

export class SlidingWindowRateLimiter {
  private readonly windowMs: number;
  private readonly maxHits: number;
  private readonly hits = new Map<string, number[]>();

  constructor(maxHits: number, windowMs: number) {
    this.maxHits = maxHits;
    this.windowMs = windowMs;
  }

  public allow(key: string): boolean {
    const now = performance.now();
    const cutoff = now - this.windowMs;
    const prev = this.hits.get(key);
    const active = prev ? prev.filter((ts) => ts > cutoff) : [];

    if (active.length >= this.maxHits) {
      this.hits.set(key, active);
      return false;
    }

    active.push(now);
    this.hits.set(key, active);

    // Opportunistic cleanup to keep map bounded.
    if (this.hits.size > 2000) {
      for (const [k, list] of this.hits.entries()) {
        const filtered = list.filter((ts) => ts > cutoff);
        if (filtered.length === 0) {
          this.hits.delete(k);
        } else {
          this.hits.set(k, filtered);
        }
      }
    }

    return true;
  }
}
