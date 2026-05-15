export function getField(log, field) {
  return field.split('.').reduce((obj, key) => obj?.[key], log);
}

export function compare(actual, operator, expected) {
  switch (operator) {
    case '>':
      return Number(actual) > Number(expected);
    case '<':
      return Number(actual) < Number(expected);
    case '>=':
      return Number(actual) >= Number(expected);
    case '<=':
      return Number(actual) <= Number(expected);
    case '==':
    case 'eq':
      return String(actual).toLowerCase() === String(expected).toLowerCase();
    case '!=':
    case 'neq':
      return String(actual).toLowerCase() !== String(expected).toLowerCase();
    case 'in':
      return Array.isArray(expected) &&
        expected.map((v) => String(v).toLowerCase()).includes(String(actual).toLowerCase());
    case 'not_in':
      return Array.isArray(expected) &&
        !expected.map((v) => String(v).toLowerCase()).includes(String(actual).toLowerCase());
    case 'matches':
      try {
        return new RegExp(expected, 'i').test(String(actual ?? ''));
      } catch {
        return false;
      }
    default:
      return false;
  }
}

export function toDate(log) {
  const ts = log.timestamp || log['@timestamp'] || log._ingestedAt;
  return ts ? new Date(ts) : new Date();
}

export function applyFilters(logs, filters = []) {
  if (!filters.length) return logs;
  return logs.filter((log) =>
    filters.every((filterRule) => compare(getField(log, filterRule.field), filterRule.operator, filterRule.value))
  );
}

export function groupBy(logs, field) {
  const groups = new Map();
  for (const log of logs) {
    const key = field ? String(getField(log, field) ?? 'unknown') : 'all';
    if (!groups.has(key)) groups.set(key, []);
    groups.get(key).push(log);
  }
  return groups;
}
