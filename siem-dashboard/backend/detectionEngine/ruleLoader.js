/**
 * ruleLoader.js
 * Loads, validates, and hot-reloads rules from rules.json.
 * No rules are hardcoded here — everything comes from the JSON file.
 */

import { readFileSync, watchFile } from 'fs';
import { fileURLToPath } from 'url';
import { dirname, join } from 'path';

const __dirname = dirname(fileURLToPath(import.meta.url));
const RULES_PATH = join(__dirname, 'rules.json');

// ─── Validation ───────────────────────────────────────────────────────────────

const VALID_OPERATORS   = ['>', '<', '>=', '<=', '==', '!=', 'eq', 'neq', 'in', 'not_in', 'matches', 'outside'];
const VALID_COND_TYPES  = ['threshold', 'unique_count', 'pattern_match', 'time_window'];
const VALID_SEVERITIES  = ['critical', 'high', 'medium', 'low', 'info'];

function validateRule(rule, index) {
  const errors = [];
  const ctx = `Rule[${index}] "${rule.id ?? '?'}"`;

  if (!rule.id       || typeof rule.id       !== 'string') errors.push(`${ctx}: missing/invalid "id"`);
  if (!rule.name     || typeof rule.name     !== 'string') errors.push(`${ctx}: missing/invalid "name"`);
  if (!rule.severity || !VALID_SEVERITIES.includes(rule.severity)) errors.push(`${ctx}: invalid severity "${rule.severity}"`);
  if (typeof rule.enabled !== 'boolean') errors.push(`${ctx}: "enabled" must be boolean`);

  const c = rule.condition;
  if (!c || typeof c !== 'object') {
    errors.push(`${ctx}: missing "condition" object`);
  } else {
    if (!VALID_COND_TYPES.includes(c.type))     errors.push(`${ctx}: unknown condition type "${c.type}"`);
    if (!c.field || typeof c.field !== 'string') errors.push(`${ctx}: condition missing "field"`);
    if (!VALID_OPERATORS.includes(c.operator))   errors.push(`${ctx}: unknown operator "${c.operator}"`);
    // pattern_match uses "pattern" instead of "value"
    if (c.type !== 'pattern_match' && c.value === undefined) errors.push(`${ctx}: condition missing "value"`);
  }

  if (!Array.isArray(rule.filters)) errors.push(`${ctx}: "filters" must be an array`);

  return errors;
}

// ─── Loader ───────────────────────────────────────────────────────────────────

function parseRules(raw) {
  let parsed;
  try {
    parsed = JSON.parse(raw);
  } catch (e) {
    throw new Error(`rules.json is not valid JSON: ${e.message}`);
  }

  if (!Array.isArray(parsed)) throw new Error('rules.json must be a JSON array');

  const allErrors = [];
  const valid     = [];

  parsed.forEach((rule, i) => {
    const errs = validateRule(rule, i);
    if (errs.length > 0) {
      allErrors.push(...errs);
    } else {
      valid.push(rule);
    }
  });

  if (allErrors.length > 0) {
    console.warn('⚠️  Rule validation warnings:\n  ' + allErrors.join('\n  '));
  }

  return valid;
}

// ─── Public API ───────────────────────────────────────────────────────────────

let _rules = [];
let _onReload = null;

export function loadRules() {
  const raw = readFileSync(RULES_PATH, 'utf8');
  _rules = parseRules(raw);
  const enabled = _rules.filter((r) => r.enabled).length;
  console.log(`📋 Loaded ${_rules.length} rules (${enabled} enabled) from rules.json`);
  return _rules;
}

/** Returns only enabled rules */
export function getRules() {
  return _rules.filter((r) => r.enabled);
}

/** Returns all rules including disabled ones (for the management API) */
export function getAllRules() {
  return _rules;
}

/** Find a single rule by id */
export function getRuleById(id) {
  return _rules.find((r) => r.id === id) ?? null;
}

/** Register a callback that fires whenever rules.json changes on disk */
export function watchRules(onReload) {
  _onReload = onReload;
  watchFile(RULES_PATH, { interval: 2000 }, () => {
    console.log('🔄 rules.json changed — reloading rules…');
    try {
      loadRules();
      if (_onReload) _onReload(_rules);
    } catch (err) {
      console.error('❌ Failed to reload rules:', err.message);
    }
  });
  console.log('👁️  Watching rules.json for changes');
}
