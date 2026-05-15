/**
 * correlationEngine.js
 *
 * Detects patterns that span multiple event types over time.
 * Each correlation rule defines an ordered sequence of "steps".
 * A rule fires when ALL steps are satisfied within the rule's time window,
 * in the correct order (each step must occur after the previous one).
 *
 * Architecture:
 *   - A sliding event buffer stores every ingested log for `MAX_BUFFER_AGE_MS`.
 *   - On each engine run, the buffer is pruned and all enabled correlation rules
 *     are evaluated against the current buffer contents.
 *   - Grouping (e.g. by source_ip or user) is applied before step evaluation,
 *     so each group is checked independently.
 *
 * Rule format (correlationRules.json):
 * {
 *   "id": "credential_stuffing",
 *   "name": "...",
 *   "severity": "critical",
 *   "type": "correlation",
 *   "window_seconds": 300,
 *   "cooldown_seconds": 600,
 *   "group_by": "source_ip",
 *   "steps": [
 *     {
 *       "id": "step_1",
 *       "label": "...",
 *       "filters": [...],
 *       "condition": { "type": "threshold", "operator": ">", "value": 3 }
 *     },
 *     {
 *       "id": "step_2",
 *       "label": "...",
 *       "filters": [...],
 *       "condition": { "type": "threshold|unique_count", "field": "...", "operator": ">=", "value": 1 },
 *       "must_follow": "step_1"   ← step_2 events must occur AFTER step_1 events
 *     }
 *   ]
 * }
 */

import { readFileSync, watchFile } from 'fs';
import { fileURLToPath } from 'url';
import { dirname, join } from 'path';
import { applyFilters, compare, getField } from './common.js';

const __dirname   = dirname(fileURLToPath(import.meta.url));
const CORR_PATH   = join(__dirname, 'correlationRules.json');

// ─── Event buffer ─────────────────────────────────────────────────────────────
// Keeps all ingested events for up to MAX_BUFFER_AGE_MS (30 minutes).
// This allows correlation across multiple runEngine() calls.

const MAX_BUFFER_AGE_MS = 30 * 60 * 1000; // 30 minutes
const eventBuffer = [];   // { ...log, _ingestedAt: Date }

export function ingestLogs(logs) {
  const now = new Date();
  for (const log of logs) {
    eventBuffer.push({ ...log, _ingestedAt: now });
  }
  pruneBuffer();
}

function pruneBuffer() {
  const cutoff = Date.now() - MAX_BUFFER_AGE_MS;
  let i = 0;
  while (i < eventBuffer.length && eventBuffer[i]._ingestedAt.getTime() < cutoff) i++;
  if (i > 0) eventBuffer.splice(0, i);
}

export function getBufferSize() { return eventBuffer.length; }
export function clearBuffer()   { eventBuffer.length = 0; }

// ─── Rule loading ─────────────────────────────────────────────────────────────

let _corrRules = [];

export function loadCorrelationRules() {
  try {
    const raw    = readFileSync(CORR_PATH, 'utf8');
    const parsed = JSON.parse(raw);
    _corrRules   = parsed.filter((r) => validateCorrRule(r));
    const enabled = _corrRules.filter((r) => r.enabled).length;
    console.log(`🔗 Loaded ${_corrRules.length} correlation rules (${enabled} enabled)`);
    return _corrRules;
  } catch (err) {
    console.error('❌ Failed to load correlationRules.json:', err.message);
    return [];
  }
}

export function watchCorrelationRules(onReload) {
  watchFile(CORR_PATH, { interval: 2000 }, () => {
    console.log('🔄 correlationRules.json changed — reloading…');
    loadCorrelationRules();
    if (onReload) onReload(_corrRules);
  });
}

export function getCorrelationRules()    { return _corrRules; }
export function getEnabledCorrRules()    { return _corrRules.filter((r) => r.enabled); }

function validateCorrRule(rule) {
  if (!rule.id || !rule.name || !rule.severity) {
    console.warn(`⚠️  Skipping invalid correlation rule: ${JSON.stringify(rule).slice(0, 60)}`);
    return false;
  }
  if (!Array.isArray(rule.steps) || rule.steps.length < 2) {
    console.warn(`⚠️  Correlation rule "${rule.id}" needs at least 2 steps`);
    return false;
  }
  return true;
}

function toMs(log) {
  const ts = log.timestamp ?? log['@timestamp'] ?? log._ingestedAt;
  return ts ? new Date(ts).getTime() : Date.now();
}

/** Evaluate a step's condition against a filtered log list */
function evalStepCondition(logs, condition) {
  if (!condition) return logs.length > 0;
  const { type, field, operator, value } = condition;

  if (type === 'threshold') {
    return compare(logs.length, operator, value);
  }

  if (type === 'unique_count') {
    const distinct = new Set(logs.map((l) => getField(l, field)));
    return compare(distinct.size, operator, value);
  }

  // Default: at least one log present
  return logs.length > 0;
}

// ─── Core correlation evaluator ───────────────────────────────────────────────

/**
 * Evaluate a single correlation rule against the event buffer.
 *
 * Returns an array of hits:
 *   { groupValue, steps: [{ id, label, matchedLogs }], firstEventAt, lastEventAt }
 */
export function evaluateCorrelationRule(rule) {
  const windowMs = (rule.window_seconds ?? 300) * 1000;
  const cutoff   = Date.now() - windowMs;

  // Only consider events within the rule's time window
  const windowLogs = eventBuffer.filter((l) => l._ingestedAt.getTime() >= cutoff);
  if (windowLogs.length === 0) return [];

  // Group logs by the rule's group_by field
  const groups = new Map();
  for (const log of windowLogs) {
    const key = rule.group_by ? String(getField(log, rule.group_by) ?? 'unknown') : 'all';
    if (!groups.has(key)) groups.set(key, []);
    groups.get(key).push(log);
  }

  const hits = [];

  for (const [groupValue, groupLogs] of groups) {
    const stepResults = evaluateSteps(rule.steps, groupLogs);
    if (stepResults !== null) {
      const allMatched = stepResults.flatMap((s) => s.matchedLogs);
      hits.push({
        groupValue,
        steps:        stepResults,
        firstEventAt: new Date(Math.min(...allMatched.map(toMs))).toISOString(),
        lastEventAt:  new Date(Math.max(...allMatched.map(toMs))).toISOString(),
        matchedLogs:  allMatched,
      });
    }
  }

  return hits;
}

/**
 * Evaluate all steps for a single group.
 * Returns null if any step fails; otherwise returns the step result array.
 *
 * Ordering guarantee: if step B has `must_follow: "step_A"`, then every
 * event matching step B must have a timestamp AFTER at least one event
 * matching step A.
 */
function evaluateSteps(steps, logs) {
  // Map of stepId → { matchedLogs, latestMs }
  const completed = new Map();

  for (const step of steps) {
    // 1. Filter logs for this step
    let candidates = applyFilters(logs, step.filters);

    // 2. If this step must follow another, only keep events that occur
    //    AFTER the latest event of the preceding step
    if (step.must_follow) {
      const prev = completed.get(step.must_follow);
      if (!prev) return null; // preceding step not satisfied
      const prevLatestMs = prev.latestMs;
      candidates = candidates.filter((l) => toMs(l) > prevLatestMs);
    }

    // 3. Evaluate the step's condition
    if (!evalStepCondition(candidates, step.condition)) return null;

    // 4. Record this step as completed
    const latestMs = candidates.length > 0 ? Math.max(...candidates.map(toMs)) : 0;
    completed.set(step.id, {
      id:          step.id,
      label:       step.label,
      matchedLogs: candidates,
      latestMs,
    });
  }

  // All steps passed
  return [...completed.values()];
}

// ─── Public run function ──────────────────────────────────────────────────────

/**
 * Run all enabled correlation rules against the current event buffer.
 * Returns an array of { rule, hits } for rules that fired.
 */
export function runCorrelationEngine() {
  const rules  = getEnabledCorrRules();
  const fired  = [];

  for (const rule of rules) {
    const hits = evaluateCorrelationRule(rule);
    if (hits.length > 0) {
      fired.push({ rule, hits });
    }
  }

  return fired;
}

export function getBufferedLogs({ windowSeconds } = {}) {
  pruneBuffer();
  if (!windowSeconds || Number(windowSeconds) <= 0) {
    return [...eventBuffer];
  }
  const cutoff = Date.now() - Number(windowSeconds) * 1000;
  return eventBuffer.filter((log) => toMs(log) >= cutoff);
}
