/**
 * responseEngine.js
 * Automated Response Engine for the SIEM Dashboard.
 *
 * When a new alert fires, this engine evaluates all enabled response rules
 * and executes the matching actions.  All actions are SIMULATED — no real
 * network changes are made.  The simulation is clearly labelled in every
 * log message and API response.
 *
 * Actions available:
 *   block_ip            — add IP to the simulated block list
 *   rate_limit_ip       — add IP to the simulated rate-limit list
 *   flag_account        — mark the associated user account as flagged
 *   isolate_host        — mark the source host as isolated
 *   generate_critical_alert — create a follow-up critical alert
 *   notify_admin        — log a simulated admin notification
 *
 * Each executed action is stored in an in-memory action log and emitted
 * over WebSocket as a `response_action` event.
 */

import { readFileSync, watchFile } from 'fs';
import { fileURLToPath } from 'url';
import { dirname, join } from 'path';
import { sendAlertEmail } from './emailNotifier.js';
import { notifyAlert } from './webhookNotifier.js';

const __dirname   = dirname(fileURLToPath(import.meta.url));
const RULES_PATH  = join(__dirname, 'responseRules.json');

// ─── Simulated state stores ───────────────────────────────────────────────────
// These are in-memory only — nothing is persisted or applied to real systems.

export const blockedIps    = new Map();   // ip  → { blockedAt, reason, ruleId }
export const rateLimitedIps = new Map();  // ip  → { limitedAt, reason, ruleId }
export const flaggedAccounts = new Map(); // user → { flaggedAt, reason, ruleId }
export const isolatedHosts  = new Map();  // host → { isolatedAt, reason, ruleId }

// ─── Action log ───────────────────────────────────────────────────────────────

const MAX_LOG = 500;
const actionLog = [];
let actionIdCounter = 0;

function logAction(entry) {
  actionLog.push({ id: ++actionIdCounter, ...entry, executedAt: new Date().toISOString() });
  if (actionLog.length > MAX_LOG) actionLog.shift();
}

export function getActionLog() {
  return [...actionLog].reverse();
}

export function getActionLogForAlert(alertId) {
  return actionLog.filter((a) => a.alertId === alertId).reverse();
}

// ─── Cooldown tracking ────────────────────────────────────────────────────────

const cooldownMap = new Map(); // `${ruleId}::${ip}` → lastFiredMs

function isOnCooldown(ruleId, ip, cooldownSeconds) {
  const key  = `${ruleId}::${ip}`;
  const last = cooldownMap.get(key);
  if (!last) return false;
  return Date.now() - last < cooldownSeconds * 1000;
}

function recordCooldown(ruleId, ip) {
  cooldownMap.set(`${ruleId}::${ip}`, Date.now());
}

// ─── Rule loading ─────────────────────────────────────────────────────────────

let _rules = [];

export function loadResponseRules() {
  try {
    const raw  = readFileSync(RULES_PATH, 'utf8');
    _rules     = JSON.parse(raw).filter((r) => r.enabled);
    console.log(`⚡ Loaded ${_rules.length} response rules`);
    return _rules;
  } catch (err) {
    console.error('❌ Failed to load responseRules.json:', err.message);
    return [];
  }
}

export function watchResponseRules(onReload) {
  watchFile(RULES_PATH, { interval: 2000 }, () => {
    console.log('🔄 responseRules.json changed — reloading…');
    loadResponseRules();
    if (onReload) onReload(_rules);
  });
}

export function getResponseRules() { return _rules; }

// ─── Rule matching ────────────────────────────────────────────────────────────

function ruleMatches(rule, alert) {
  const { trigger } = rule;
  if (!trigger) return false;

  // Severity check
  if (trigger.severity?.length) {
    if (!trigger.severity.includes(alert.severity)) return false;
  }

  // Status check
  if (trigger.status?.length) {
    if (!trigger.status.includes(alert.status)) return false;
  }

  // Title substring check
  if (trigger.title_contains?.length) {
    const title = (alert.title ?? '').toLowerCase();
    const matches = trigger.title_contains.some((t) => title.includes(t.toLowerCase()));
    if (!matches) return false;
  }

  return true;
}

// ─── Action executors ─────────────────────────────────────────────────────────

function execBlockIp(alert, rule) {
  const ip = alert.source ?? alert.source_ip ?? 'unknown';
  if (ip === 'unknown') return null;

  blockedIps.set(ip, {
    blockedAt: new Date().toISOString(),
    reason:    `[SIMULATED] Auto-blocked by rule "${rule.name}" — alert: ${alert.title}`,
    ruleId:    rule.id,
    alertId:   alert.id,
    severity:  alert.severity,
  });

  console.log(`🚫 [SIMULATED] IP blocked: ${ip} (rule: ${rule.id})`);

  return {
    action:      'block_ip',
    target:      ip,
    targetType:  'ip',
    description: `[SIMULATED] IP ${ip} added to block list`,
    simulated:   true,
  };
}

function execRateLimitIp(alert, rule) {
  const ip = alert.source ?? alert.source_ip ?? 'unknown';
  if (ip === 'unknown') return null;

  rateLimitedIps.set(ip, {
    limitedAt: new Date().toISOString(),
    reason:    `[SIMULATED] Rate limited by rule "${rule.name}"`,
    ruleId:    rule.id,
    alertId:   alert.id,
  });

  console.log(`⏱️  [SIMULATED] IP rate-limited: ${ip} (rule: ${rule.id})`);

  return {
    action:      'rate_limit_ip',
    target:      ip,
    targetType:  'ip',
    description: `[SIMULATED] IP ${ip} rate-limited to 10 req/min`,
    simulated:   true,
  };
}

function execFlagAccount(alert, rule) {
  const user = alert.user ?? alert.source ?? 'unknown';

  flaggedAccounts.set(user, {
    flaggedAt: new Date().toISOString(),
    reason:    `[SIMULATED] Flagged by rule "${rule.name}" — alert: ${alert.title}`,
    ruleId:    rule.id,
    alertId:   alert.id,
    severity:  alert.severity,
  });

  console.log(`🚩 [SIMULATED] Account flagged: ${user} (rule: ${rule.id})`);

  return {
    action:      'flag_account',
    target:      user,
    targetType:  'account',
    description: `[SIMULATED] Account "${user}" flagged for review`,
    simulated:   true,
  };
}

function execIsolateHost(alert, rule) {
  const host = alert.source ?? 'unknown';

  isolatedHosts.set(host, {
    isolatedAt: new Date().toISOString(),
    reason:     `[SIMULATED] Isolated by rule "${rule.name}"`,
    ruleId:     rule.id,
    alertId:    alert.id,
  });

  console.log(`🔒 [SIMULATED] Host isolated: ${host} (rule: ${rule.id})`);

  return {
    action:      'isolate_host',
    target:      host,
    targetType:  'host',
    description: `[SIMULATED] Host ${host} isolated from network`,
    simulated:   true,
  };
}

function execGenerateCriticalAlert(alert, rule) {
  console.log(`🚨 [SIMULATED] Critical follow-up alert generated for: ${alert.title}`);

  return {
    action:      'generate_critical_alert',
    target:      alert.source ?? 'unknown',
    targetType:  'alert',
    description: `[SIMULATED] Critical escalation alert generated for "${alert.title}"`,
    simulated:   true,
  };
}

function execNotifyAdmin(alert, rule) {
  // Fire-and-forget — don't block the response engine
  sendAlertEmail(alert, []).catch(() => {});

  console.log(`📧 Admin notification triggered for: ${alert.title}`);

  return {
    action:      'notify_admin',
    target:      process.env.EMAIL_TO ?? process.env.EMAIL_USER ?? 'admin@siem.local',
    targetType:  'notification',
    description: `Admin notified via email about "${alert.title}"`,
    simulated:   !process.env.EMAIL_HOST, // real if EMAIL_HOST is set
  };
}

// ─── Auto-create case ─────────────────────────────────────────────────────────

// Injected by server.js to avoid circular imports
let _createCaseFn = null;
export function setCaseCreator(fn) { _createCaseFn = fn; }

function execAutoCreateCase(alert, rule) {
  if (!_createCaseFn) return null;

  // Fire-and-forget — non-blocking
  _createCaseFn({
    alertId:   alert.id,
    title:     `Auto-Investigation: ${alert.title}`,
    severity:  alert.severity,
    source:    alert.source ?? 'unknown',
    createdBy: 'soar-engine',
    notes:     `Automatically created by SOAR rule "${rule.name}" at ${new Date().toISOString()}`,
  }).catch(() => {});

  console.log(`📁 [SOAR] Auto-case created for alert #${alert.id}: ${alert.title}`);

  return {
    action:      'auto_create_case',
    target:      `Alert #${alert.id}`,
    targetType:  'case',
    description: `Investigation case automatically created for "${alert.title}"`,
    simulated:   false,
  };
}

// ─── Action dispatcher ────────────────────────────────────────────────────────

const ACTION_EXECUTORS = {
  block_ip:                execBlockIp,
  rate_limit_ip:           execRateLimitIp,
  flag_account:            execFlagAccount,
  isolate_host:            execIsolateHost,
  generate_critical_alert: execGenerateCriticalAlert,
  notify_admin:            execNotifyAdmin,
  auto_create_case:        execAutoCreateCase,
};

// ─── Socket emitter ───────────────────────────────────────────────────────────

let _io = null;
export function setResponseEmitter(io) { _io = io; }

// ─── Public: process a single alert ──────────────────────────────────────────

/**
 * Evaluate all response rules against an alert and execute matching actions.
 * Returns an array of action results.
 *
 * @param {object} alert  Normalised alert object
 * @returns {object[]}    Array of executed action records
 */
export function processAlert(alert) {
  const executed = [];

  for (const rule of _rules) {
    if (!ruleMatches(rule, alert)) continue;

    const ip = alert.source ?? alert.source_ip ?? 'unknown';
    if (isOnCooldown(rule.id, ip, rule.cooldown_seconds ?? 300)) {
      continue;
    }

    recordCooldown(rule.id, ip);

    for (const actionId of (rule.actions ?? [])) {
      const executor = ACTION_EXECUTORS[actionId];
      if (!executor) {
        console.warn(`⚠️  Unknown response action: "${actionId}"`);
        continue;
      }

      const result = executor(alert, rule);
      if (!result) continue;

      const logEntry = {
        alertId:     alert.id,
        alertTitle:  alert.title,
        ruleId:      rule.id,
        ruleName:    rule.name,
        severity:    alert.severity,
        ...result,
      };

      logAction(logEntry);
      executed.push(logEntry);

      // Emit over WebSocket so the frontend updates in real time
      if (_io) {
        _io.emit('response_action', logEntry);
      }
    }

    // If this rule includes notify_admin, send email with all actions taken
    if (rule.actions?.includes('notify_admin') && executed.length > 0) {
      sendAlertEmail(alert, executed).catch(() => {});
    }
  }

  // Send webhook notification for critical/high alerts (once per alert, not per rule)
  if (executed.length > 0 && (alert.severity === 'critical' || alert.severity === 'high')) {
    notifyAlert(alert).catch(() => {});
  }

  return executed;
}

// ─── Stats ────────────────────────────────────────────────────────────────────

export function getResponseStats() {
  return {
    totalActions:     actionLog.length,
    blockedIps:       blockedIps.size,
    rateLimitedIps:   rateLimitedIps.size,
    flaggedAccounts:  flaggedAccounts.size,
    isolatedHosts:    isolatedHosts.size,
    activeRules:      _rules.length,
    recentActions:    actionLog.slice(-5).reverse(),
  };
}

// ─── Manual action trigger ────────────────────────────────────────────────────

/**
 * Manually execute a single action against an alert (called from REST API).
 */
export function executeManualAction(actionId, alert) {
  const executor = ACTION_EXECUTORS[actionId];
  if (!executor) return { success: false, error: `Unknown action: "${actionId}"` };

  const fakeRule = { id: 'manual', name: 'Manual Action' };
  const result   = executor(alert, fakeRule);
  if (!result) return { success: false, error: 'Action produced no result' };

  const logEntry = {
    alertId:    alert.id,
    alertTitle: alert.title,
    ruleId:     'manual',
    ruleName:   'Manual Action',
    severity:   alert.severity,
    manual:     true,
    ...result,
  };

  logAction(logEntry);

  if (_io) _io.emit('response_action', logEntry);

  return { success: true, data: logEntry };
}
