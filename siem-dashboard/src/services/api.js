/**
 * api.js — Centralised API service for the SIEM Dashboard.
 *
 * All network calls go through fetchAPI() which:
 *  - Attaches the correct base URL (env-aware)
 *  - Adds auth token to every request
 *  - Enforces a per-request timeout (default 15 s)
 *  - Retries transient failures with exponential back-off
 *  - Returns { success, data, error, meta } — never throws
 *  - Caches successful GET responses with a configurable TTL
 */

const API_BASE_URL    = import.meta.env.VITE_API_BASE_URL ?? 'http://localhost:3001/api';
const API_CACHE       = new Map();
const CACHE_TTL_MS    = 10_000;
const AUTH_TOKEN_KEY  = 'siem_auth_token';
const DEFAULT_TIMEOUT = 15_000; // ms
const MAX_RETRIES     = 2;

// ─── Auth token helpers ───────────────────────────────────────────────────────

function getAuthToken() {
  try { return localStorage.getItem(AUTH_TOKEN_KEY); }
  catch { return null; }
}

export function setAuthToken(token) {
  try {
    if (token) localStorage.setItem(AUTH_TOKEN_KEY, token);
    else        localStorage.removeItem(AUTH_TOKEN_KEY);
  } catch { /* storage blocked */ }
}

// ─── Cache helpers ────────────────────────────────────────────────────────────

function getCached(key) {
  if (!key) return null;
  const rec = API_CACHE.get(key);
  if (!rec) return null;
  if (rec.expiresAt < Date.now()) { API_CACHE.delete(key); return null; }
  return rec.value;
}

function setCached(key, value, ttlMs = CACHE_TTL_MS) {
  if (!key) return;
  API_CACHE.set(key, { value, expiresAt: Date.now() + ttlMs });
}

// ─── Error classification ─────────────────────────────────────────────────────

function classifyError(err, status) {
  if (err?.name === 'AbortError')   return 'Request timed out. The server took too long to respond.';
  if (err instanceof TypeError)     return 'Cannot reach the server — is the backend running?';
  if (status === 401)               return 'Session expired. Please log in again.';
  if (status === 403)               return 'You do not have permission to perform this action.';
  if (status === 404)               return 'Resource not found.';
  if (status === 429)               return 'Too many requests. Please wait a moment and try again.';
  if (status >= 500)                return 'Server error. Please try again shortly.';
  return err?.message ?? `Unexpected error (HTTP ${status ?? 'unknown'})`;
}

// ─── Core fetch wrapper ───────────────────────────────────────────────────────

async function fetchAPI(endpoint, options = {}) {
  const {
    cacheKey,
    cacheTtlMs,
    timeout  = DEFAULT_TIMEOUT,
    retries  = MAX_RETRIES,
    ...requestOptions
  } = options;

  // Return cached result immediately for GET requests
  const cached = getCached(cacheKey);
  if (cached) return cached;

  const isWrite = ['POST', 'PUT', 'PATCH', 'DELETE'].includes(
    (requestOptions.method ?? 'GET').toUpperCase()
  );

  let lastError = null;
  const attempts = isWrite ? 1 : retries + 1; // don't retry writes

  for (let attempt = 0; attempt < attempts; attempt++) {
    // Exponential back-off between retries (skip on first attempt)
    if (attempt > 0) {
      await new Promise((r) => setTimeout(r, 500 * 2 ** (attempt - 1)));
    }

    const controller = new AbortController();
    const timerId    = setTimeout(() => controller.abort(), timeout);

    try {
      const token = getAuthToken();
      const response = await fetch(`${API_BASE_URL}${endpoint}`, {
        signal: controller.signal,
        headers: {
          'Content-Type': 'application/json',
          ...(token ? { Authorization: `Bearer ${token}` } : {}),
          ...requestOptions.headers,
        },
        ...requestOptions,
      });

      clearTimeout(timerId);

      if (!response.ok) {
        const body = await response.text().catch(() => '');
        let parsed = null;
        try { parsed = JSON.parse(body); } catch { /* not JSON */ }
        const msg = parsed?.error?.message ?? parsed?.error ?? classifyError(null, response.status);
        console.warn(`[API] ${endpoint} → HTTP ${response.status}: ${msg}`);

        // 401 — clear stale token so the user gets redirected to login
        if (response.status === 401) setAuthToken(null);

        // Don't retry 4xx errors (client-side problem)
        if (response.status < 500) {
          return { success: false, error: msg, status: response.status };
        }

        lastError = msg;
        continue; // retry 5xx
      }

      const payload = await response.json();
      const normalized = {
        success: Boolean(payload?.success),
        data:    payload?.data  ?? null,
        error:   payload?.error?.message ?? payload?.error ?? null,
        meta:    payload?.meta  ?? {},
      };

      if (normalized.success) setCached(cacheKey, normalized, cacheTtlMs);
      return normalized;

    } catch (err) {
      clearTimeout(timerId);
      const msg = classifyError(err, null);
      console.warn(`[API] ${endpoint} → ${msg}`);
      lastError = msg;

      // Don't retry timeouts or non-network errors
      if (err?.name === 'AbortError') break;
    }
  }

  return { success: false, error: lastError ?? 'Request failed' };
}

// ─── Dashboard ────────────────────────────────────────────────────────────────

export async function getStats() {
  return fetchAPI('/stats', { cacheKey: 'stats' });
}

// ─── Logs ─────────────────────────────────────────────────────────────────────

export async function getLogs(params = {}) {
  const q = new URLSearchParams(params).toString();
  return fetchAPI(`/logs${q ? '?' + q : ''}`, { cacheKey: `logs:${q}` });
}

export async function searchLogs(params = {}) {
  const clean = Object.fromEntries(
    Object.entries(params).filter(([, v]) => v !== '' && v !== null && v !== undefined)
  );
  const q = new URLSearchParams(clean).toString();
  return fetchAPI(`/logs/search${q ? '?' + q : ''}`, { cacheKey: `logs:search:${q}` });
}

export async function getRecentLogs(limit = 6) {
  return fetchAPI(`/logs/recent?limit=${limit}`, { cacheKey: `logs:recent:${limit}` });
}

export async function ingestLogs(logs) {
  return fetchAPI('/logs/ingest', {
    method: 'POST',
    body: JSON.stringify(Array.isArray(logs) ? logs : [logs]),
  });
}

// ─── Alerts ───────────────────────────────────────────────────────────────────

export async function getAlerts(params = {}) {
  const q = new URLSearchParams(params).toString();
  return fetchAPI(`/alerts${q ? '?' + q : ''}`, { cacheKey: `alerts:${q}` });
}

export async function getPrioritizedAlerts(params = {}) {
  const clean = Object.fromEntries(
    Object.entries(params).filter(([, v]) => v !== '' && v !== null && v !== undefined && v !== false)
  );
  const q = new URLSearchParams(clean).toString();
  const cacheKey = Object.keys(clean).length === 0 ? 'alerts:prioritized:all' : null;
  return fetchAPI(`/alerts/prioritized${q ? '?' + q : ''}`, { cacheKey, cacheTtlMs: 5000 });
}

export async function updateAlertStatus(alertId, action, actor = null, meta = {}) {
  API_CACHE.clear();
  return fetchAPI(`/alerts/${alertId}/action`, {
    method: 'POST',
    body: JSON.stringify({
      action,
      actor:     actor?.email ?? actor ?? 'unknown',
      actorRole: actor?.role  ?? 'unknown',
      ...meta,
    }),
  });
}

// ─── Charts ───────────────────────────────────────────────────────────────────

export async function getLogsTimeline(hours = 24) {
  return fetchAPI(`/charts/logs-timeline?hours=${hours}`);
}

export async function getAlertsSeverity() {
  return fetchAPI('/charts/alerts-severity');
}

// ─── Health ───────────────────────────────────────────────────────────────────

export async function getHealth() {
  return fetchAPI('/health', { timeout: 5000, retries: 0 });
}

// ─── Threat Intelligence ──────────────────────────────────────────────────────

export async function getThreatIntelForIp(ip) {
  if (!ip || ip === 'unknown') return { success: false, error: 'No IP provided' };
  return fetchAPI(`/threat-intel/ip/${encodeURIComponent(ip)}`);
}

export async function getThreatIntelBatch(ips) {
  const valid = (ips ?? []).filter(Boolean);
  if (!valid.length) return { success: false, error: 'No IPs provided' };
  return fetchAPI('/threat-intel/batch', {
    method: 'POST',
    body: JSON.stringify({ ips: valid }),
  });
}

// ─── Analytics ────────────────────────────────────────────────────────────────

export async function getAnalytics(hours = 24) {
  const h = Number(hours) || 24;
  return fetchAPI(`/analytics?hours=${h}`, { cacheKey: `analytics:${h}`, cacheTtlMs: 10000 });
}

// ─── Detection Engine ─────────────────────────────────────────────────────────

export async function getEngineRules() {
  return fetchAPI('/engine/rules');
}

export async function getEngineCorrelationRules() {
  return fetchAPI('/engine/correlation-rules');
}

export async function getEngineStats() {
  return fetchAPI('/engine/stats');
}

export async function runEngine(logs = null) {
  return fetchAPI('/engine/run', {
    method: 'POST',
    body: JSON.stringify(logs ? { logs } : {}),
  });
}

export async function reloadEngineRules() {
  return fetchAPI('/engine/reload', { method: 'POST' });
}

export async function getEngineAlerts() {
  return fetchAPI('/engine/alerts');
}

export async function getCorrelatedAlerts() {
  return fetchAPI('/engine/correlated-alerts');
}

export async function getCorrelationRulesDetail() {
  return fetchAPI('/engine/correlation-rules-detail');
}

// ─── Incident Timeline ────────────────────────────────────────────────────────

export async function getTimelineIps() {
  return fetchAPI('/timeline/ips');
}

export async function getTimelineForIp(ip) {
  return fetchAPI(`/timeline/${encodeURIComponent(ip)}`, { cacheKey: `timeline:${ip}`, cacheTtlMs: 15000 });
}

// ─── Investigation Cases ──────────────────────────────────────────────────────

export async function createCaseForAlert(payload) {
  API_CACHE.clear();
  return fetchAPI('/cases', {
    method: 'POST',
    body: JSON.stringify(payload),
  });
}

export async function getCases(params = {}) {
  const clean = Object.fromEntries(
    Object.entries(params).filter(([, v]) => v !== '' && v !== null && v !== undefined)
  );
  const q = new URLSearchParams(clean).toString();
  return fetchAPI(`/cases${q ? '?' + q : ''}`, { cacheKey: `cases:${q}`, cacheTtlMs: 10000 });
}

export async function getCase(caseId) {
  return fetchAPI(`/cases/${encodeURIComponent(caseId)}`);
}

export async function updateCase(caseId, updates) {
  API_CACHE.clear();
  return fetchAPI(`/cases/${encodeURIComponent(caseId)}`, {
    method: 'PUT',
    body: JSON.stringify(updates),
  });
}

// ─── Response Engine ──────────────────────────────────────────────────────────

export async function getResponseRules() {
  return fetchAPI('/response/rules');
}

export async function getResponseStats() {
  return fetchAPI('/response/stats');
}

export async function getResponseActions(limit = 100) {
  return fetchAPI(`/response/actions?limit=${limit}`);
}

export async function getResponseActionsForAlert(alertId) {
  return fetchAPI(`/response/actions/alert/${alertId}`);
}

export async function getBlockedIps() {
  return fetchAPI('/response/blocked-ips');
}

export async function getFlaggedAccounts() {
  return fetchAPI('/response/flagged-accounts');
}

export async function triggerManualAction(alertId, action, alertMeta = {}) {
  return fetchAPI('/response/action', {
    method: 'POST',
    body: JSON.stringify({ alertId, action, ...alertMeta }),
  });
}

// ─── False Positive Management ────────────────────────────────────────────────

export async function markFalsePositive(alertId, meta = {}) {
  API_CACHE.clear();
  return fetchAPI(`/alerts/${alertId}/false-positive`, {
    method: 'POST',
    body: JSON.stringify(meta),
  });
}

export async function getRuleAccuracy() {
  return fetchAPI('/rules/accuracy');
}

export async function getFalsePositives() {
  return fetchAPI('/alerts/false-positives');
}

// ─── Audit Logging ────────────────────────────────────────────────────────────

export async function getAuditLogs(params = {}) {
  const clean = Object.fromEntries(
    Object.entries(params).filter(([, v]) => v !== '' && v !== null && v !== undefined)
  );
  const q = new URLSearchParams(clean).toString();
  return fetchAPI(`/audit${q ? '?' + q : ''}`);
}

export async function getAuditStats() {
  return fetchAPI('/audit/stats');
}

// ─── Auth (fire-and-forget — never throws) ────────────────────────────────────

export async function recordLogin(user) {
  const result = await fetchAPI('/auth/login', {
    method:  'POST',
    retries: 0,
    body:    JSON.stringify({ email: user.email, password: user.password }),
  });
  if (result.success && result.data?.token) {
    setAuthToken(result.data.token);
  }
  return result;
}

export async function recordLogout(user) {
  const result = await fetchAPI('/auth/logout', {
    method:  'POST',
    retries: 0,
    body:    JSON.stringify({ email: user.email }),
  });
  setAuthToken(null);
  return result;
}

export async function recordLoginFailed(email) {
  return fetchAPI('/auth/login-failed', {
    method:  'POST',
    retries: 0,
    body:    JSON.stringify({ email }),
  });
}

export async function recordAlertAction(alertId, action, actor, alertMeta = {}) {
  return updateAlertStatus(alertId, action, actor, alertMeta);
}
