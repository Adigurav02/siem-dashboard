/**
 * auditLogger.js
 * Centralised audit logging for the SIEM Dashboard.
 *
 * Every significant user action is recorded as an audit event:
 *   - Authentication  (login, logout, failed login)
 *   - Alert actions   (resolved, dismissed, escalated, investigated)
 *   - Response engine (block_ip, flag_account, isolate_host, …)
 *   - Case updates    (status change, note added, assigned)
 *   - System events   (rules reloaded, cache flushed, engine run)
 *
 * Storage strategy:
 *   1. Always written to the in-memory ring buffer (last 2 000 entries).
 *   2. If Elasticsearch is available, also indexed to `audit-YYYY.MM.dd`.
 *   3. Emitted over WebSocket as `audit_event` so the frontend updates live.
 *
 * Each audit record:
 * {
 *   id          : number          auto-increment
 *   timestamp   : ISO-8601
 *   category    : 'auth' | 'alert' | 'response' | 'case' | 'system'
 *   action      : string          e.g. "login", "alert.resolved"
 *   actor       : string          username or "system"
 *   actorRole   : string          "admin" | "analyst" | "system"
 *   target      : string | null   what was acted on (alert id, IP, …)
 *   targetType  : string | null   "alert" | "ip" | "account" | "rule" | …
 *   detail      : string          human-readable description
 *   metadata    : object          extra structured data
 *   severity    : 'info' | 'warning' | 'critical'
 *   ip          : string | null   actor's IP address (if available)
 *   outcome     : 'success' | 'failure'
 * }
 */

import { esClient } from './elasticsearch.js';

// ─── Ring buffer ──────────────────────────────────────────────────────────────

const MAX_ENTRIES = 2000;
const auditStore  = [];
let   idCounter   = 0;

// ─── Socket emitter ───────────────────────────────────────────────────────────

let _io = null;
export function setAuditEmitter(io) { _io = io; }

// ─── Category → severity defaults ────────────────────────────────────────────

const DEFAULT_SEVERITY = {
  auth:     'info',
  alert:    'warning',
  response: 'warning',
  case:     'info',
  system:   'info',
};

const HIGH_SEVERITY_ACTIONS = new Set([
  'login.failed',
  'alert.escalated',
  'response.block_ip',
  'response.isolate_host',
  'case.closed',
]);

// ─── Core write function ──────────────────────────────────────────────────────

/**
 * Record an audit event.
 *
 * @param {object} opts
 * @param {string}  opts.category    'auth' | 'alert' | 'response' | 'case' | 'system'
 * @param {string}  opts.action      dot-notation action, e.g. "alert.resolved"
 * @param {string}  opts.actor       username performing the action
 * @param {string}  [opts.actorRole] role of the actor
 * @param {string}  [opts.target]    identifier of the affected resource
 * @param {string}  [opts.targetType]
 * @param {string}  opts.detail      human-readable description
 * @param {object}  [opts.metadata]  extra structured data
 * @param {string}  [opts.severity]  override default severity
 * @param {string}  [opts.ip]        actor IP address
 * @param {string}  [opts.outcome]   'success' | 'failure'
 * @returns {object} the created audit record
 */
export function audit(opts) {
  const severity = opts.severity
    ?? (HIGH_SEVERITY_ACTIONS.has(opts.action) ? 'critical' : DEFAULT_SEVERITY[opts.category] ?? 'info');

  const record = {
    id:         ++idCounter,
    timestamp:  new Date().toISOString(),
    category:   opts.category,
    action:     opts.action,
    actor:      opts.actor      ?? 'system',
    actorRole:  opts.actorRole  ?? 'system',
    target:     opts.target     ?? null,
    targetType: opts.targetType ?? null,
    detail:     opts.detail,
    metadata:   opts.metadata   ?? {},
    severity,
    ip:         opts.ip         ?? null,
    outcome:    opts.outcome    ?? 'success',
  };

  // 1. In-memory ring buffer
  auditStore.push(record);
  if (auditStore.length > MAX_ENTRIES) auditStore.shift();

  // 2. Elasticsearch (fire-and-forget)
  writeToEs(record).catch(() => { /* ES offline — already in memory */ });

  // 3. WebSocket broadcast
  if (_io) _io.emit('audit_event', record);

  console.log(`📋 AUDIT [${record.category}] ${record.action} — ${record.actor}: ${record.detail}`);

  return record;
}

// ─── ES writer ────────────────────────────────────────────────────────────────

async function writeToEs(record) {
  const index = `audit-${record.timestamp.split('T')[0]}`;
  await esClient.index({
    index,
    document: {
      '@timestamp':  record.timestamp,
      category:      record.category,
      action:        record.action,
      actor:         record.actor,
      actor_role:    record.actorRole,
      target:        record.target,
      target_type:   record.targetType,
      detail:        record.detail,
      metadata:      record.metadata,
      severity:      record.severity,
      source_ip:     record.ip,
      outcome:       record.outcome,
    },
  });
}

// ─── Query helpers ────────────────────────────────────────────────────────────

/**
 * Query the in-memory audit store with optional filters.
 *
 * @param {object} filters
 * @param {string}  [filters.category]
 * @param {string}  [filters.actor]
 * @param {string}  [filters.action]
 * @param {string}  [filters.severity]
 * @param {string}  [filters.outcome]
 * @param {string}  [filters.date_from]  ISO-8601
 * @param {string}  [filters.date_to]    ISO-8601
 * @param {string}  [filters.q]          free-text search on detail
 * @param {number}  [filters.page]
 * @param {number}  [filters.limit]
 * @returns {{ data, total, page, limit, totalPages }}
 */
export function queryAuditLog(filters = {}) {
  const page  = Math.max(1, parseInt(filters.page)  || 1);
  const limit = Math.min(500, Math.max(1, parseInt(filters.limit) || 50));

  let results = [...auditStore].reverse(); // newest first

  if (filters.category) {
    results = results.filter((r) => r.category === filters.category);
  }
  if (filters.actor) {
    results = results.filter((r) => r.actor.toLowerCase().includes(filters.actor.toLowerCase()));
  }
  if (filters.action) {
    results = results.filter((r) => r.action.includes(filters.action));
  }
  if (filters.severity) {
    results = results.filter((r) => r.severity === filters.severity);
  }
  if (filters.outcome) {
    results = results.filter((r) => r.outcome === filters.outcome);
  }
  if (filters.date_from) {
    const from = new Date(filters.date_from).getTime();
    results = results.filter((r) => new Date(r.timestamp).getTime() >= from);
  }
  if (filters.date_to) {
    const to = new Date(filters.date_to).getTime();
    results = results.filter((r) => new Date(r.timestamp).getTime() <= to);
  }
  if (filters.q?.trim()) {
    const q = filters.q.trim().toLowerCase();
    results = results.filter((r) =>
      r.detail.toLowerCase().includes(q)  ||
      r.actor.toLowerCase().includes(q)   ||
      r.action.toLowerCase().includes(q)  ||
      (r.target ?? '').toLowerCase().includes(q)
    );
  }

  const total = results.length;
  const data  = results.slice((page - 1) * limit, page * limit);

  return { data, total, page, limit, totalPages: Math.ceil(total / limit) };
}

/**
 * Get summary statistics for the audit log.
 */
export function getAuditStats() {
  const now    = Date.now();
  const last24 = auditStore.filter((r) => now - new Date(r.timestamp).getTime() < 86400000);

  const byCategory = {};
  const byActor    = {};
  const bySeverity = {};

  for (const r of last24) {
    byCategory[r.category] = (byCategory[r.category] ?? 0) + 1;
    byActor[r.actor]       = (byActor[r.actor]       ?? 0) + 1;
    bySeverity[r.severity] = (bySeverity[r.severity] ?? 0) + 1;
  }

  return {
    total:       auditStore.length,
    last24h:     last24.length,
    byCategory,
    byActor,
    bySeverity,
    failures:    last24.filter((r) => r.outcome === 'failure').length,
    criticals:   last24.filter((r) => r.severity === 'critical').length,
  };
}

/** Clear the in-memory store (testing only) */
export function clearAuditLog() { auditStore.length = 0; }
