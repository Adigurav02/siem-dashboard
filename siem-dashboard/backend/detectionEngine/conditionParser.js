/**
 * conditionParser.js
 * Evaluates a rule's condition object against a batch of log entries.
 * No eval(), no Function() — all logic is explicit and safe.
 *
 * Supported condition types:
 *   threshold    – count of matching events exceeds a value within a time window
 *   unique_count – count of distinct field values exceeds a value within a window
 *   pattern_match– a field value matches a regex pattern
 *   time_window  – the current hour is inside/outside a range
 *
 * Supported filter operators:
 *   eq, neq, in, not_in, matches, >, <, >=, <=
 */

import { evaluateRuleWithFilters } from './evaluators.js';

// ─── Public API ───────────────────────────────────────────────────────────────

/**
 * Evaluate a rule against a batch of log entries.
 *
 * @param {object}   rule  – a validated rule object from rules.json
 * @param {object[]} logs  – array of normalised log objects
 * @returns {Array<{ groupValue: string, count: number, matchedLogs: object[] }>}
 *          Empty array means the rule did not fire.
 */
export function evaluateRule(rule, logs) {
  return evaluateRuleWithFilters(rule, logs);
}
