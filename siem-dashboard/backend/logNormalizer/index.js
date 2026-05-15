/**
 * logNormalizer/index.js
 * Public API for the log normalization pipeline.
 *
 * Usage:
 *   import { normalizeLog, normalizeBatch, getNormalizerStats } from './logNormalizer/index.js';
 *
 *   const normalized = normalizeLog(rawLog);
 *   const batch      = normalizeBatch(rawLogs);
 */

import { PARSERS } from './parsers.js';
import { validateNormalizedLog, emptyNormalizedLog } from './schema.js';

// ─── Stats ────────────────────────────────────────────────────────────────────

const stats = {
  total:      0,
  byParser:   {},
  errors:     0,
  lastRunAt:  null,
};

// ─── Core ─────────────────────────────────────────────────────────────────────

/**
 * Normalize a single raw log object into the canonical schema.
 *
 * @param {object|string} raw  Raw log in any supported format
 * @returns {object}           Normalized log conforming to the canonical schema
 */
export function normalizeLog(raw) {
  // Coerce strings to objects
  if (typeof raw === 'string') {
    try { raw = JSON.parse(raw); }
    catch { raw = { message: raw }; }
  }

  if (!raw || typeof raw !== 'object') {
    raw = { message: String(raw) };
  }

  // Try each parser in order
  for (const { name, fn } of PARSERS) {
    let result;
    try {
      result = fn(raw);
    } catch (err) {
      console.warn(`⚠️  Parser "${name}" threw: ${err.message}`);
      continue;
    }

    if (result !== null && result !== undefined) {
      // Validate and fill any missing required fields with safe defaults
      const { valid, errors } = validateNormalizedLog(result);
      if (!valid) {
        // Patch missing fields rather than rejecting
        const patched = { ...emptyNormalizedLog(), ...result };
        stats.errors++;
        if (process.env.NODE_ENV !== 'production') {
          console.debug(`🔧 Normalizer patched fields [${name}]: ${errors.join(', ')}`);
        }
        trackParser(name);
        return patched;
      }

      trackParser(name);
      return result;
    }
  }

  // Should never reach here because parseGeneric always succeeds
  stats.errors++;
  return emptyNormalizedLog();
}

/**
 * Normalize an array of raw logs.
 *
 * @param {Array}   rawLogs
 * @returns {object[]}  Array of normalized logs
 */
export function normalizeBatch(rawLogs) {
  if (!Array.isArray(rawLogs)) return [];
  stats.total    += rawLogs.length;
  stats.lastRunAt = new Date().toISOString();
  return rawLogs.map(normalizeLog);
}

/**
 * Return a copy of the normalizer statistics.
 */
export function getNormalizerStats() {
  return {
    ...stats,
    byParser: { ...stats.byParser },
    parserNames: PARSERS.map((p) => p.name),
  };
}

/**
 * Reset statistics (useful for testing).
 */
export function resetNormalizerStats() {
  stats.total     = 0;
  stats.byParser  = {};
  stats.errors    = 0;
  stats.lastRunAt = null;
}

// ─── Helpers ──────────────────────────────────────────────────────────────────

function trackParser(name) {
  stats.byParser[name] = (stats.byParser[name] ?? 0) + 1;
}

// Re-export schema utilities for convenience
export { validateNormalizedLog, emptyNormalizedLog } from './schema.js';
export { PARSERS } from './parsers.js';
