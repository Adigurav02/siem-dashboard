/**
 * ipCache.js
 * In-memory LRU-style cache for IP reputation results.
 * Prevents hammering the external API for IPs we've already looked up.
 *
 * TTL:  24 hours for clean IPs, 1 hour for malicious (re-check sooner)
 * Size: max 2 000 entries — oldest evicted when full
 */

const MAX_ENTRIES = 2000;
const TTL_CLEAN_MS     = 24 * 60 * 60 * 1000; // 24 h
const TTL_MALICIOUS_MS =  1 * 60 * 60 * 1000; //  1 h

// Map<ip, { data, expiresAt }>
const cache = new Map();

/** Store a reputation result */
export function cacheSet(ip, data) {
  // Evict oldest entry if at capacity
  if (cache.size >= MAX_ENTRIES) {
    const firstKey = cache.keys().next().value;
    cache.delete(firstKey);
  }

  const ttl = (data.riskScore ?? 0) >= 50 ? TTL_MALICIOUS_MS : TTL_CLEAN_MS;
  cache.set(ip, { data, expiresAt: Date.now() + ttl });
}

/** Retrieve a cached result, or null if missing / expired */
export function cacheGet(ip) {
  const entry = cache.get(ip);
  if (!entry) return null;
  if (Date.now() > entry.expiresAt) {
    cache.delete(ip);
    return null;
  }
  return entry.data;
}

/** Remove a specific IP from the cache */
export function cacheDelete(ip) {
  cache.delete(ip);
}

/** Cache statistics */
export function cacheStats() {
  let expired = 0;
  const now = Date.now();
  for (const entry of cache.values()) {
    if (now > entry.expiresAt) expired++;
  }
  return {
    size:    cache.size,
    expired,
    maxSize: MAX_ENTRIES,
  };
}

/** Flush the entire cache (useful for testing) */
export function cacheClear() {
  cache.clear();
}
