import { applyFilters, compare, getField, groupBy, toDate } from './common.js';

function baseWindow(logs, windowSeconds = 60) {
  const cutoff = new Date(Date.now() - windowSeconds * 1000);
  return logs.filter((log) => toDate(log) >= cutoff);
}

function asHits(groups, getCount, operator, value) {
  const hits = [];
  for (const [groupValue, groupLogs] of groups) {
    const count = getCount(groupLogs);
    if (compare(count, operator, value)) {
      hits.push({ groupValue, count, matchedLogs: groupLogs });
    }
  }
  return hits;
}

function evalThreshold(logs, condition) {
  const recent = baseWindow(logs, condition.window_seconds ?? 60);
  return asHits(groupBy(recent, condition.group_by), (entries) => entries.length, condition.operator, condition.value);
}

function evalUniqueCount(logs, condition) {
  const recent = baseWindow(logs, condition.window_seconds ?? 60);
  return asHits(
    groupBy(recent, condition.group_by),
    (entries) => new Set(entries.map((entry) => getField(entry, condition.field))).size,
    condition.operator,
    condition.value
  );
}

function evalPatternMatch(logs, condition) {
  let regex;
  try {
    regex = new RegExp(condition.pattern, 'i');
  } catch {
    return [];
  }
  return logs
    .filter((log) => regex.test(String(getField(log, condition.field) ?? '')))
    .map((log) => ({
      groupValue: String(getField(log, condition.group_by ?? 'source_ip') ?? 'unknown'),
      count: 1,
      matchedLogs: [log],
    }));
}

function evalTimeWindow(logs, condition) {
  const [start, end] = Array.isArray(condition.value) ? condition.value : [];
  if (start === undefined || end === undefined) return [];
  const hour = new Date().getHours();
  const inside = hour >= start && hour < end;
  const matches = condition.operator === 'outside' ? !inside : inside;
  if (!matches || logs.length === 0) return [];
  return [{ groupValue: 'time', count: logs.length, matchedLogs: logs }];
}

function evalRateSpike(logs, condition) {
  const windowSeconds = condition.window_seconds ?? 60;
  const now = Date.now();
  const currentCutoff = now - windowSeconds * 1000;
  const previousCutoff = now - windowSeconds * 2000;

  const currentWindow = logs.filter((log) => toDate(log).getTime() >= currentCutoff);
  const previousWindow = logs.filter((log) => {
    const ts = toDate(log).getTime();
    return ts >= previousCutoff && ts < currentCutoff;
  });

  const currentGroups = groupBy(currentWindow, condition.group_by);
  const previousGroups = groupBy(previousWindow, condition.group_by);
  const minCurrentCount = condition.min_current_count ?? 20;
  const multiplier = Number(condition.multiplier ?? 2);
  const hits = [];

  for (const [groupValue, groupLogs] of currentGroups) {
    const currentCount = groupLogs.length;
    const previousCount = (previousGroups.get(groupValue) ?? []).length;
    const ratio = previousCount === 0 ? currentCount : currentCount / previousCount;
    if (currentCount >= minCurrentCount && ratio >= multiplier) {
      hits.push({
        groupValue,
        count: currentCount,
        matchedLogs: groupLogs,
        metrics: { currentCount, previousCount, ratio: Number(ratio.toFixed(2)) },
      });
    }
  }
  return hits;
}

const EVALUATOR_REGISTRY = {
  threshold: evalThreshold,
  unique_count: evalUniqueCount,
  pattern_match: evalPatternMatch,
  time_window: evalTimeWindow,
  rate_spike: evalRateSpike,
};

export function evaluateCondition(type, logs, condition) {
  const evaluator = EVALUATOR_REGISTRY[type];
  if (!evaluator) return [];
  return evaluator(logs, condition);
}

export function evaluateRuleWithFilters(rule, logs) {
  const filteredLogs = applyFilters(logs, rule.filters);
  if (!filteredLogs.length) return [];
  return evaluateCondition(rule.condition?.type, filteredLogs, rule.condition ?? {});
}
