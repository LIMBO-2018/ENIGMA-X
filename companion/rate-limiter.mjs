/** Small in-memory fixed-window limiter for a single Companion process. */
export function createRateLimiter({ limit, windowMs, now = () => Date.now(), maxKeys = 10_000 } = {}) {
  if (!Number.isInteger(limit) || limit < 1 || !Number.isFinite(windowMs) || windowMs < 1000) {
    throw new Error('Rate limiter requires a positive integer limit and a window of at least 1000 ms.');
  }
  const entries = new Map();
  return {
    consume(key) {
      const id = String(key || 'unknown').slice(0, 256);
      const time = now();
      let entry = entries.get(id);
      if (!entry || time - entry.startedAt >= windowMs || time < entry.startedAt) {
        entry = { startedAt: time, count: 0 };
        entries.set(id, entry);
      }
      entry.count += 1;
      if (entries.size > maxKeys) {
        for (const [candidate, value] of entries) {
          if (time - value.startedAt >= windowMs || time < value.startedAt) entries.delete(candidate);
          if (entries.size <= maxKeys) break;
        }
        if (entries.size > maxKeys) entries.delete(entries.keys().next().value);
      }
      const retryAfterSeconds = Math.max(1, Math.ceil((entry.startedAt + windowMs - time) / 1000));
      return {
        allowed: entry.count <= limit,
        remaining: Math.max(0, limit - entry.count),
        retryAfterSeconds: entry.count <= limit ? 0 : retryAfterSeconds,
      };
    },
    clear() { entries.clear(); },
  };
}
