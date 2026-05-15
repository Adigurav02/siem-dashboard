/**
 * alertManager.js
 * Handles alert creation, deduplication, in-memory storage, and WebSocket emission.
 *
 * ── Deduplication ─────────────────────────────────────────────────────────────
 * An alert is considered a duplicate when ALL of the following match an existing
 * active alert within the dedup window:
 *   • ruleId      (same detection rule)
 *   • groupValue  (same source — usually an IP address)
 *
 * When a duplicate is detected:
 *   1. The existing alert's `count` is incremented.
 *   2. `lastSeen` is updated to now.
 *   3. The updated alert is re-emitted over WebSocket as `alert_updated`.
 *   4. No new alert object is created — noise is suppressed.
 *
 * The dedup window is configurable per rule via `dedup_window_seconds`
 * (default: 60 s).  After the window expires the next occurrence creates a
 * fresh alert.
 *
 * ── Cooldown vs Dedup ─────────────────────────────────────────────────────────
 * Cooldown  → prevents the rule engine from firing at all (coarse gate).
 * Dedup     → merges alerts that slip through within the dedup window (fine gate).
 * Both work together: cooldown stops most re-fires; dedup handles the rest.
 */

// ─── State ────────────────────────────────────────────────────────────────────

import { scoreAlert } from '../alertPriority.js';
import { lookupIp } from '../threatIntel/index.js';
import { attachMitre } from '../mitre.js';

/** Map<`${ruleId}::${groupValue}`, lastFiredMs> — cooldown tracking */
const cooldownMap = new Map();

/** Circular buffer of the most recent alerts */
const MAX_STORED = 500;
const alertStore = [];
let alertIdCounter = 1000;

/**
 * Dedup index: Map<dedupKey, { alertId, expiresAt }>
 * dedupKey = `${ruleId}::${groupValue}`
 */
const dedupIndex = new Map();

/** Default dedup window when the rule doesn't specify one */
const DEFAULT_DEDUP_WINDOW_MS = 60 * 1000; // 60 seconds

/** Socket.IO instance — injected via setEmitter() */
let _io = null;

/** Response engine — injected lazily to avoid circular imports */
let _responseEngine = null;
let _eventSeq = 0;

function emitAlertEvent(kind, alert, patch = null) {
  if (!_io) return;
  const envelope = {
    seq: ++_eventSeq,
    kind,
    alertId: alert.id,
    dedupKey: `${alert.ruleId}::${alert.source}`,
    timestamp: new Date().toISOString(),
    alert,
    patch,
  };
  _io.emit('alert_event', envelope);
}

function isIp(value) {
  return /^\d{1,3}(\.\d{1,3}){3}$/.test(String(value ?? ''));
}

function applyScoring(alert, threatRep = null) {
  const { score, breakdown } = scoreAlert(alert, threatRep);
  alert.priorityScore = score;
  alert.priorityBreakdown = breakdown;
  if (threatRep) {
    alert.threatIntel = {
      ip: threatRep.ip,
      riskScore: threatRep.riskScore ?? 0,
      label: threatRep.label,
      source: threatRep.source,
      checkedAt: threatRep.checkedAt,
    };
  }
}

async function enrichThreatIntelAndRescore(alert) {
  const ip = alert.source;
  if (!isIp(ip)) return;
  try {
    const rep = await lookupIp(ip);
    const before = alert.priorityScore;
    applyScoring(alert, rep);
    if (_io && alert.priorityScore !== before) {
      const patch = {
        id: alert.id,
        priorityScore: alert.priorityScore,
        priorityBreakdown: alert.priorityBreakdown,
        threatIntel: alert.threatIntel,
      };
      _io.emit('alert_updated', patch);
      emitAlertEvent('updated', alert, patch);
    }
  } catch {
    // best-effort; ignore
  }
}

// ─── Public API ───────────────────────────────────────────────────────────────

export function setEmitter(io) {
  _io = io;
}

export function setResponseEngine(engine) {
  _responseEngine = engine;
}

export function isOnCooldown(ruleId, groupValue, cooldownSeconds) {
  const key  = `${ruleId}::${groupValue}`;
  const last = cooldownMap.get(key);
  if (!last) return false;
  return Date.now() - last < cooldownSeconds * 1000;
}

/**
 * Create or update (deduplicate) an alert.
 *
 * If an active alert with the same ruleId + groupValue exists within the
 * dedup window, its count is incremented and it is re-emitted.
 * Otherwise a new alert is created.
 *
 * @param {object}   rule       – the rule that fired
 * @param {string}   groupValue – the grouped entity (e.g. an IP address)
 * @param {number}   count      – how many events matched in this batch
 * @param {object[]} evidence   – sample matched log entries (up to 3)
 * @returns {object} the created or updated alert
 */
export function createAlert(rule, groupValue, count, evidence = []) {
  // Record cooldown
  const cooldownKey = `${rule.id}::${groupValue}`;
  cooldownMap.set(cooldownKey, Date.now());

  const dedupWindowMs = (rule.dedup_window_seconds ?? 60) * 1000;
  const dedupKey      = `${rule.id}::${groupValue}`;
  const existing      = dedupIndex.get(dedupKey);

  // ── Deduplication check ────────────────────────────────────────────────────
  if (existing && Date.now() < existing.expiresAt) {
    const existingAlert = alertStore.find((a) => a.id === existing.alertId);

    if (existingAlert && existingAlert.status !== 'resolved') {
      // Merge: increment count, update timestamps and description
      existingAlert.count    += count;
      existingAlert.lastSeen  = new Date().toISOString();
      existingAlert.time      = 'just now';
      existingAlert.description = buildDescription(rule, groupValue, existingAlert.count);
      applyScoring(existingAlert, existingAlert.threatIntel ? { ip: existingAlert.threatIntel.ip, riskScore: existingAlert.threatIntel.riskScore } : null);

      // Extend the dedup window
      existing.expiresAt = Date.now() + dedupWindowMs;

      console.log(
        `🔁 [DEDUP] ${rule.name} — ${groupValue} (count now: ${existingAlert.count})`
      );

      // Emit update so the frontend increments the counter in real time
      if (_io) {
        const patch = {
          id:          existingAlert.id,
          count:       existingAlert.count,
          lastSeen:    existingAlert.lastSeen,
          time:        existingAlert.time,
          description: existingAlert.description,
          priorityScore: existingAlert.priorityScore,
          priorityBreakdown: existingAlert.priorityBreakdown,
        };
        _io.emit('alert_updated', patch);
        emitAlertEvent('updated', existingAlert, patch);
      }

      return existingAlert;
    }
  }

  // ── New alert ──────────────────────────────────────────────────────────────
  const alert = {
    id:          ++alertIdCounter,
    ruleId:      rule.id,
    severity:    rule.severity,
    title:       rule.name,
    source:      groupValue,
    status:      'active',
    time:        'just now',
    timestamp:   new Date().toISOString(),
    lastSeen:    new Date().toISOString(),
    description: buildDescription(rule, groupValue, count),
    tags:        rule.tags ?? [],
    evidence:    evidence.slice(0, 3).map(summariseLog),
    count,
    detection: {
      engine: rule.type === 'correlation' ? 'correlation' : 'rule',
      conditionType: rule.condition?.type ?? (rule.type === 'correlation' ? 'sequence' : 'unknown'),
      windowSeconds: rule.condition?.window_seconds ?? rule.window_seconds ?? null,
      ruleTags: rule.tags ?? [],
    },
    // Dedup metadata exposed to the frontend
    isDeduplicated: false,
    dedupWindowSeconds: rule.dedup_window_seconds ?? 60,
  };
  applyScoring(alert, null);

  // Attach MITRE ATT&CK technique data from the rule
  attachMitre(alert, rule);

  // Store in memory
  alertStore.push(alert);
  if (alertStore.length > MAX_STORED) alertStore.shift();

  // Register in dedup index
  dedupIndex.set(dedupKey, {
    alertId:   alert.id,
    expiresAt: Date.now() + dedupWindowMs,
  });

  // Trigger automated response actions (non-blocking)
  if (_responseEngine) {
    try {
      const actions = _responseEngine.processAlert(alert);
      if (actions.length > 0) {
        alert.responseActions = actions.map((a) => ({
          action:      a.action,
          target:      a.target,
          targetType:  a.targetType,
          description: a.description,
          simulated:   a.simulated,
          executedAt:  a.executedAt,
        }));
      }
    } catch (err) {
      console.error('Response engine error:', err.message);
    }
  }

  if (_io) {
    _io.emit('new_alert', alert);
    emitAlertEvent('created', alert);
    console.log(`📡 [${alert.severity.toUpperCase()}] ${alert.title} — ${groupValue} (count: ${count})`);
  }

  // Best-effort enrichment: threat intel can change the score asynchronously.
  // This uses the threatIntel module cache + in-flight dedup, so it's scalable.
  void enrichThreatIntelAndRescore(alert);

  return alert;
}

/** Return a copy of all stored alerts, newest first */
export function getStoredAlerts() {
  return [...alertStore].reverse();
}

/** Clear all stored alerts, cooldowns, and dedup index */
export function clearAlerts() {
  alertStore.length = 0;
  cooldownMap.clear();
  dedupIndex.clear();
}

/** Return deduplication statistics */
export function getDedupStats() {
  const now = Date.now();
  let activeWindows = 0;
  let expiredWindows = 0;

  for (const entry of dedupIndex.values()) {
    if (now < entry.expiresAt) activeWindows++;
    else expiredWindows++;
  }

  const dedupedAlerts = alertStore.filter((a) => a.count > 1);
  const totalSuppressed = dedupedAlerts.reduce((sum, a) => sum + (a.count - 1), 0);

  return {
    activeWindows,
    expiredWindows,
    totalDedupKeys:    dedupIndex.size,
    dedupedAlerts:     dedupedAlerts.length,
    totalSuppressed,
    noisReductionPct:  alertStore.length > 0
      ? Math.round((totalSuppressed / (alertStore.length + totalSuppressed)) * 100)
      : 0,
  };
}

// ─── Helpers ──────────────────────────────────────────────────────────────────

function buildDescription(rule, groupValue, count) {
  if (rule.description && (!rule.condition || rule.isCorrelation)) {
    return rule.description;
  }

  const { condition } = rule;
  if (!condition) return rule.description ?? rule.name;

  const countLabel = count > 1 ? ` (×${count} occurrences)` : '';

  switch (condition.type) {
    case 'threshold':
      return `${count} ${condition.field.replace(/_/g, ' ')} events from "${groupValue}" exceeded threshold of ${condition.value} within ${condition.window_seconds}s${countLabel}`;
    case 'unique_count':
      return `${count} unique ${condition.field.replace(/_/g, ' ')} values from "${groupValue}" exceeded threshold of ${condition.value} within ${condition.window_seconds}s${countLabel}`;
    case 'pattern_match':
      return `Pattern matched in ${condition.field} from "${groupValue}"${countLabel}`;
    case 'time_window':
      return `${rule.name}: activity detected outside allowed hours${countLabel}`;
    default:
      return rule.description ?? rule.name;
  }
}

function summariseLog(log) {
  return {
    timestamp: log.timestamp ?? log['@timestamp'],
    source:    log.source_ip ?? log.source ?? 'unknown',
    event:     log.event_type ?? log.eventType ?? log.message?.slice(0, 80) ?? '',
    level:     log.level,
  };
}
