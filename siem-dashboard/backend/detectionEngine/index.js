/**
 * detectionEngine/index.js
 * Public API for the modular Detection Engine.
 *
 * Combines two sub-engines:
 *   1. Rule engine   — single-event threshold / pattern rules (rules.json)
 *   2. Correlation   — multi-step sequence rules (correlationRules.json)
 *
 * Usage:
 *   import { initEngine, runEngine, getEngineStats } from './detectionEngine/index.js';
 *
 *   initEngine(io);
 *   const results = runEngine(logs);
 *   const stats   = getEngineStats();
 */

import { loadRules, getRules, getAllRules, getRuleById, watchRules } from './ruleLoader.js';
import { evaluateRule } from './conditionParser.js';
import {
  setEmitter,
  isOnCooldown,
  createAlert,
  getStoredAlerts,
  clearAlerts,
  getDedupStats,
} from './alertManager.js';
import {
  loadCorrelationRules,
  watchCorrelationRules,
  getCorrelationRules,
  ingestLogs,
  runCorrelationEngine,
  getBufferedLogs,
  getBufferSize,
  clearBuffer,
} from './correlationEngine.js';
import { runUBAEngine, getUBAProfiles, getUBAStats } from '../ubaEngine.js';

// ─── Engine state ─────────────────────────────────────────────────────────────

let _initialised       = false;
let _runCount          = 0;
let _totalAlerts       = 0;
let _totalCorrAlerts   = 0;
let _lastRunAt         = null;
let _lastRunMs         = 0;

// ─── Init ─────────────────────────────────────────────────────────────────────

export function initEngine(io) {
  if (_initialised) return;

  setEmitter(io);

  // Load both rule sets
  loadRules();
  loadCorrelationRules();

  // Watch both files for hot-reload
  watchRules((rules) => {
    console.log(`🔄 Rule engine reloaded — ${rules.filter((r) => r.enabled).length} active rules`);
  });
  watchCorrelationRules((rules) => {
    console.log(`🔄 Correlation engine reloaded — ${rules.filter((r) => r.enabled).length} active rules`);
  });

  _initialised = true;
  console.log('🛡️  Detection engine initialised (rule + correlation)');
}

// ─── Core run ─────────────────────────────────────────────────────────────────

/**
 * Evaluate all rules against the provided log batch.
 * Logs are also ingested into the correlation buffer for sequence detection.
 *
 * @param {object[]} logs
 * @returns {{ rulesEvaluated, correlationRulesEvaluated, alertsFired, correlationAlertsFired, results, correlationResults }}
 */
export function runEngine(logs) {
  if (!_initialised) throw new Error('Detection engine not initialised — call initEngine() first');
  if (!Array.isArray(logs) || logs.length === 0) {
    return {
      rulesEvaluated: 0, correlationRulesEvaluated: 0,
      alertsFired: 0,    correlationAlertsFired: 0,
      results: [],       correlationResults: [],
    };
  }

  const t0 = Date.now();

  // ── 1. Ingest logs into the correlation buffer ──────────────────────────────
  ingestLogs(logs);

  // ── 2. Single-event rule engine ─────────────────────────────────────────────
  const rules       = getRules();
  const results     = [];
  let   fired       = 0;

  for (const rule of rules) {
    const windowSeconds = rule?.condition?.window_seconds ?? 300;
    const ruleScopeLogs = getBufferedLogs({ windowSeconds });
    const hits = evaluateRule(rule, ruleScopeLogs);

    for (const hit of hits) {
      const { groupValue, count, matchedLogs } = hit;

      if (isOnCooldown(rule.id, groupValue, rule.cooldown_seconds ?? 300)) {
        results.push({ ruleId: rule.id, ruleName: rule.name, groupValue, status: 'cooldown' });
        continue;
      }

      const alert = createAlert(rule, groupValue, count, matchedLogs);
      results.push({ ruleId: rule.id, ruleName: rule.name, groupValue, status: 'fired', alertId: alert.id });
      fired++;
    }

    if (hits.length === 0) {
      results.push({ ruleId: rule.id, ruleName: rule.name, status: 'no_match' });
    }
  }

  // ── 3. Correlation engine ───────────────────────────────────────────────────
  const corrFired   = runCorrelationEngine();
  const corrResults = [];
  let   corrAlerts  = 0;

  for (const { rule, hits } of corrFired) {
    for (const hit of hits) {
      const { groupValue, steps, matchedLogs, firstEventAt, lastEventAt } = hit;

      if (isOnCooldown(rule.id, groupValue, rule.cooldown_seconds ?? 600)) {
        corrResults.push({
          ruleId: rule.id, ruleName: rule.name, groupValue,
          status: 'cooldown', type: 'correlation',
        });
        continue;
      }

      // Build a richer description for correlation alerts
      const stepSummary = steps.map((s) => `${s.label} (${s.matchedLogs.length} events)`).join(' → ');
      const corrRule = {
        ...rule,
        // Override description with the step chain for the alert
        description: `Correlated sequence detected for "${groupValue}": ${stepSummary}`,
        // Attach step details for the frontend
        correlationSteps: steps.map((s) => ({
          id:    s.id,
          label: s.label,
          count: s.matchedLogs.length,
        })),
      };

      const alert = createAlert(corrRule, groupValue, matchedLogs.length, matchedLogs);

      // Annotate the stored alert with correlation metadata
      Object.assign(alert, {
        isCorrelation:    true,
        correlationSteps: corrRule.correlationSteps,
        firstEventAt,
        lastEventAt,
        stepSummary,
      });

      corrResults.push({
        ruleId: rule.id, ruleName: rule.name, groupValue,
        status: 'fired', alertId: alert.id, type: 'correlation',
        steps:  corrRule.correlationSteps,
      });
      corrAlerts++;
    }
  }

  // ── 4. UBA engine ──────────────────────────────────────────────────────────
  const ubaAlerts = runUBAEngine(logs);
  const ubaFired  = ubaAlerts.length;

  // ── 5. Update stats ─────────────────────────────────────────────────────────
  _runCount++;
  _totalAlerts     += fired;
  _totalCorrAlerts += corrAlerts;
  _lastRunAt        = new Date().toISOString();
  _lastRunMs        = Date.now() - t0;

  const totalFired = fired + corrAlerts + ubaFired;
  if (totalFired > 0) {
    console.log(
      `🛡️  Engine run #${_runCount}: ${fired} rule + ${corrAlerts} correlation + ${ubaFired} UBA alert(s) in ${_lastRunMs}ms`
    );
  }

  return {
    rulesEvaluated:            rules.length,
    correlationRulesEvaluated: getCorrelationRules().filter((r) => r.enabled).length,
    alertsFired:               fired,
    correlationAlertsFired:    corrAlerts,
    ubaAlertsFired:            ubaFired,
    results,
    correlationResults: corrResults,
    ubaResults: ubaAlerts.map((a) => ({ alertId: a.id, user: a.source, anomalyType: a.anomalyType, score: a.anomalyScore })),
  };
}

// ─── Stats ────────────────────────────────────────────────────────────────────

export function getEngineStats() {
  const rules     = getAllRules();
  const corrRules = getCorrelationRules();
  return {
    initialised:              _initialised,
    // Rule engine
    totalRules:               rules.length,
    enabledRules:             rules.filter((r) => r.enabled).length,
    disabledRules:            rules.filter((r) => !r.enabled).length,
    // Correlation engine
    totalCorrelationRules:    corrRules.length,
    enabledCorrelationRules:  corrRules.filter((r) => r.enabled).length,
    eventBufferSize:          getBufferSize(),
    // Run stats
    runCount:                 _runCount,
    totalAlerts:              _totalAlerts,
    totalCorrelationAlerts:   _totalCorrAlerts,
    lastRunAt:                _lastRunAt,
    lastRunMs:                _lastRunMs,
  };
}

// ─── Re-exports ───────────────────────────────────────────────────────────────

export {
  getAllRules,
  getRuleById,
  getStoredAlerts,
  clearAlerts,
  getDedupStats,
  loadRules,
  getCorrelationRules,
  clearBuffer,
};
