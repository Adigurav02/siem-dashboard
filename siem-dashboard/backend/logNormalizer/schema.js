/**
 * schema.js
 * Defines the canonical normalized log schema for the SIEM system.
 *
 * Every log stored in Elasticsearch and processed by the detection engine
 * MUST conform to this structure.  Optional fields may be null/undefined.
 *
 * Canonical schema:
 * {
 *   // ── Required ──────────────────────────────────────────────────────────
 *   timestamp   : ISO-8601 string          e.g. "2026-05-04T12:00:00.000Z"
 *   source_ip   : string                   e.g. "203.0.113.45"  | "unknown"
 *   event_type  : string (enum)            see EVENT_TYPES below
 *   status      : string (enum)            see STATUSES below
 *   severity    : string (enum)            see SEVERITIES below
 *
 *   // ── Recommended ───────────────────────────────────────────────────────
 *   source      : string                   service/host name
 *   message     : string                   human-readable description
 *   level       : string (enum)            see LOG_LEVELS below
 *
 *   // ── Optional ──────────────────────────────────────────────────────────
 *   user        : string | null            username involved
 *   destination_ip   : string | null
 *   destination_port : number | null
 *   protocol    : string | null            "tcp" | "udp" | "http" | …
 *   bytes_in    : number | null
 *   bytes_out   : number | null
 *   direction   : "inbound" | "outbound" | null
 *   tags        : string[]
 *   raw         : object | null            original unmodified log (for audit)
 *   normalizer  : string                   which parser produced this record
 * }
 */

export const EVENT_TYPES = [
  'Failed Login',
  'Successful Login',
  'Port Scan',
  'Brute Force Attack',
  'SQL Injection Attempt',
  'XSS Attack',
  'Malware Detected',
  'Data Exfiltration',
  'Suspicious Traffic',
  'Unauthorized Access',
  'Privilege Escalation Attempt',
  'DDoS Attack',
  'File Upload',
  'Configuration Change',
  'System Error',
  'Network Connection',
  'HTTP Request',
  'DNS Query',
  'Process Execution',
  'Unknown',
];

export const STATUSES = ['allowed', 'blocked', 'investigating', 'quarantined', 'unknown'];

export const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'];

export const LOG_LEVELS = ['critical', 'error', 'warning', 'info', 'debug', 'trace'];

/** The set of required top-level fields */
export const REQUIRED_FIELDS = ['timestamp', 'source_ip', 'event_type', 'status', 'severity'];

/**
 * Returns a blank normalized log with all fields at their defaults.
 * Use this as the base when building a normalized record.
 */
export function emptyNormalizedLog() {
  return {
    timestamp:        new Date().toISOString(),
    source_ip:        'unknown',
    event_type:       'Unknown',
    status:           'unknown',
    severity:         'info',
    source:           'unknown',
    message:          '',
    level:            'info',
    user:             null,
    destination_ip:   null,
    destination_port: null,
    protocol:         null,
    bytes_in:         null,
    bytes_out:        null,
    direction:        null,
    tags:             [],
    raw:              null,
    normalizer:       'unknown',
  };
}

/**
 * Validate a normalized log object.
 * Returns { valid: boolean, errors: string[] }
 */
export function validateNormalizedLog(log) {
  const errors = [];

  for (const field of REQUIRED_FIELDS) {
    if (log[field] === undefined || log[field] === null || log[field] === '') {
      errors.push(`Missing required field: "${field}"`);
    }
  }

  if (log.timestamp && isNaN(Date.parse(log.timestamp))) {
    errors.push(`Invalid timestamp: "${log.timestamp}"`);
  }

  if (log.severity && !SEVERITIES.includes(log.severity)) {
    errors.push(`Unknown severity: "${log.severity}"`);
  }

  if (log.status && !STATUSES.includes(log.status)) {
    errors.push(`Unknown status: "${log.status}"`);
  }

  if (log.level && !LOG_LEVELS.includes(log.level)) {
    errors.push(`Unknown log level: "${log.level}"`);
  }

  return { valid: errors.length === 0, errors };
}
