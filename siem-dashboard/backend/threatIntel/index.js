/**
 * threatIntel/index.js
 * Public API for the Threat Intelligence module.
 *
 * Usage:
 *   import { lookupIp, lookupBatch, getThreatIntelStats } from './threatIntel/index.js';
 *
 *   const rep = await lookupIp('203.0.113.45');
 *   // { ip, riskScore, label, country, countryCode, isp, ... }
 */

import { cacheGet, cacheSet, cacheStats, cacheClear } from './ipCache.js';
import { checkIpReputation } from './providers.js';

// ─── In-flight dedup ──────────────────────────────────────────────────────────
// Prevents N concurrent requests for the same IP from all hitting the API.
const inFlight = new Map(); // ip → Promise<reputation>

// ─── Stats ────────────────────────────────────────────────────────────────────
const stats = {
  hits:    0,   // served from cache
  misses:  0,   // fetched from API
  errors:  0,
  lastLookupAt: null,
};

// ─── Core lookup ──────────────────────────────────────────────────────────────

/**
 * Look up the reputation of a single IP address.
 * Results are cached; concurrent duplicate requests are coalesced.
 *
 * @param {string} ip
 * @returns {Promise<object>}  Reputation object (see providers.js for schema)
 */
export async function lookupIp(ip) {
  if (!ip || typeof ip !== 'string') {
    return buildUnknown(ip ?? 'unknown');
  }

  // 1. Cache hit
  const cached = cacheGet(ip);
  if (cached) {
    stats.hits++;
    return cached;
  }

  // 2. Already in-flight — reuse the same promise
  if (inFlight.has(ip)) {
    return inFlight.get(ip);
  }

  // 3. Fetch from provider
  const promise = (async () => {
    try {
      stats.misses++;
      stats.lastLookupAt = new Date().toISOString();
      const result = await checkIpReputation(ip);
      cacheSet(ip, result);
      return result;
    } catch (err) {
      stats.errors++;
      console.warn(`⚠️  Threat intel lookup failed for ${ip}: ${err.message}`);
      const fallback = buildUnknown(ip);
      cacheSet(ip, fallback); // cache the failure briefly to avoid hammering
      return fallback;
    } finally {
      inFlight.delete(ip);
    }
  })();

  inFlight.set(ip, promise);
  return promise;
}

/**
 * Look up multiple IPs concurrently (respects cache).
 * Returns a Map<ip, reputation>.
 *
 * @param {string[]} ips
 * @returns {Promise<Map<string, object>>}
 */
export async function lookupBatch(ips) {
  const unique  = [...new Set(ips.filter(Boolean))];
  const results = await Promise.all(unique.map(lookupIp));
  const map     = new Map();
  unique.forEach((ip, i) => map.set(ip, results[i]));
  return map;
}

/**
 * Return stats + cache info.
 */
export function getThreatIntelStats() {
  return {
    ...stats,
    cache:    cacheStats(),
    provider: process.env.ABUSEIPDB_API_KEY  ? 'abuseipdb'
            : process.env.VIRUSTOTAL_API_KEY ? 'virustotal'
            : 'mock',
  };
}

/**
 * Flush the cache (admin use).
 */
export function flushCache() {
  cacheClear();
}

// ─── Helpers ──────────────────────────────────────────────────────────────────

function buildUnknown(ip) {
  return {
    ip,
    riskScore:    0,
    label:        'Unknown',
    country:      'Unknown',
    countryCode:  '??',
    isp:          'Unknown',
    domain:       null,
    usageType:    null,
    abuseTypes:   [],
    totalReports: 0,
    lastReported: null,
    source:       'error',
    checkedAt:    new Date().toISOString(),
  };
}
