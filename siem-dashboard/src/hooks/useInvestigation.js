/**
 * useInvestigation
 * Fetches and caches all data needed for the investigation panel.
 *
 * Data fetched in parallel for a given alert:
 *   1. Related logs   — searchLogs({ ip, date_from, date_to, limit: 20 })
 *   2. Threat intel   — getThreatIntelForIp(alert.source)
 *   3. Attack timeline — getTimelineForIp(alert.source)
 *
 * Results are cached by alert.id so re-opening the same alert is instant.
 * Cache is cleared when the component unmounts.
 */

import { useState, useCallback, useRef } from 'react';
import { searchLogs, getThreatIntelForIp, getTimelineForIp } from '../services/api';
const CACHE_TTL_MS = 2 * 60 * 1000;

// ─── Helpers ──────────────────────────────────────────────────────────────────

/** Build a ±2 hour time window around the alert timestamp */
function buildTimeWindow(alert) {
  const ts = alert.timestamp
    ? new Date(alert.timestamp)
    : new Date(Date.now() - 2 * 3600 * 1000); // fallback: 2 h ago

  const from = new Date(ts.getTime() - 2 * 3600 * 1000).toISOString();
  const to   = new Date(ts.getTime() + 1 * 3600 * 1000).toISOString();
  return { from, to };
}

/** Determine if a source looks like a public IP */
function isIp(source) {
  return /^\d{1,3}(\.\d{1,3}){3}$/.test(source ?? '');
}

// ─── Hook ─────────────────────────────────────────────────────────────────────

export function useInvestigation() {
  const [state, setState] = useState({
    open:       false,
    alert:      null,
    loading:    false,
    error:      null,
    logs:       [],
    threatIntel: null,
    timeline:   [],
  });

  // In-memory cache: alertId → { logs, threatIntel, timeline }
  const cache = useRef(new Map());
  const inFlight = useRef(new Map());

  const open = useCallback(async (alert) => {
    // Immediately open the panel with the alert data (no waiting)
    setState((s) => ({
      ...s,
      open:       true,
      alert,
      loading:    true,
      error:      null,
      logs:       [],
      threatIntel: null,
      timeline:   [],
    }));

    const cacheKey = `${alert.id}:${alert.timestamp ?? 'na'}`;

    // Return cached result instantly if available and still fresh
    const cachedEntry = cache.current.get(cacheKey);
    if (cachedEntry && Date.now() - cachedEntry.cachedAt < CACHE_TTL_MS) {
      setState((s) => ({ ...s, loading: false, ...cachedEntry.data }));
      return;
    }

    // Fetch all data in parallel
    const ip = alert.source;
    const { from, to } = buildTimeWindow(alert);

    try {
      let request = inFlight.current.get(cacheKey);
      if (!request) {
        request = Promise.allSettled([
        // Related logs — filter by IP if it looks like one, otherwise by time only
          searchLogs({
            ...(isIp(ip) ? { ip } : {}),
            date_from: from,
            date_to:   to,
            limit:     20,
            sort_dir:  'asc',
          }),
        // Threat intelligence
          isIp(ip) ? getThreatIntelForIp(ip) : Promise.resolve({ success: false }),
        // Attack timeline
          isIp(ip) ? getTimelineForIp(ip)    : Promise.resolve({ success: false, data: [] }),
        ]).finally(() => inFlight.current.delete(cacheKey));
        inFlight.current.set(cacheKey, request);
      }

      const [logsRes, tiRes, tlRes] = await request;

      const logs       = logsRes.status === 'fulfilled' && logsRes.value.success
        ? (logsRes.value.data ?? [])
        : [];

      const threatIntel = tiRes.status === 'fulfilled' && tiRes.value.success
        ? tiRes.value.data
        : null;

      const timeline   = tlRes.status === 'fulfilled' && tlRes.value.success
        ? (tlRes.value.data ?? [])
        : [];

      const result = { logs, threatIntel, timeline };

      // Cache and apply
      cache.current.set(cacheKey, { data: result, cachedAt: Date.now() });
      setState((s) => (s.alert?.id === alert.id ? { ...s, loading: false, error: null, ...result } : s));
    } catch (err) {
      setState((s) => ({
        ...s,
        loading: false,
        error: err?.message ?? 'Failed to load investigation data',
      }));
    }
  }, []);

  const close = useCallback(() => {
    setState((s) => ({ ...s, open: false }));
  }, []);

  /** Invalidate cache for a specific alert (e.g. after resolving it) */
  const invalidate = useCallback((alertId) => {
    for (const key of cache.current.keys()) {
      if (key.startsWith(`${alertId}:`)) cache.current.delete(key);
    }
  }, []);

  return { state, open, close, invalidate };
}
