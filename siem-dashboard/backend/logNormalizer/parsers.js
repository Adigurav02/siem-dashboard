/**
 * parsers.js
 * Format-specific parsers.  Each parser receives a raw log object and
 * returns a partially-filled normalized log (only the fields it can extract).
 * The normalizer merges the result with emptyNormalizedLog() defaults.
 *
 * Adding a new log source = adding one function here + registering it below.
 */

import { emptyNormalizedLog } from './schema.js';

// ─── Shared helpers ───────────────────────────────────────────────────────────

/** Extract the first IPv4 address found in a string */
function extractIp(str) {
  if (!str) return null;
  const m = String(str).match(/\b(\d{1,3}\.){3}\d{1,3}\b/);
  return m ? m[0] : null;
}

/** Coerce a value to a valid ISO-8601 string, or return null */
function toTimestamp(val) {
  if (!val) return null;
  const d = new Date(val);
  return isNaN(d.getTime()) ? null : d.toISOString();
}

/** Map common level strings to the canonical set */
function normalizeLevel(raw) {
  const map = {
    critical: 'critical', crit: 'critical',
    error: 'error', err: 'error', fatal: 'error',
    warning: 'warning', warn: 'warning',
    info: 'info', information: 'info', notice: 'info',
    debug: 'debug', verbose: 'debug', trace: 'trace',
  };
  return map[String(raw ?? '').toLowerCase()] ?? 'info';
}

/** Derive severity from level when no explicit severity is present */
function levelToSeverity(level) {
  const map = { critical: 'critical', error: 'high', warning: 'medium', info: 'low', debug: 'info', trace: 'info' };
  return map[level] ?? 'info';
}

/** Derive status from event_type and level */
function deriveStatus(eventType, level) {
  const blocked = ['Failed Login', 'Port Scan', 'Brute Force Attack', 'SQL Injection Attempt',
                   'XSS Attack', 'Malware Detected', 'Data Exfiltration', 'DDoS Attack',
                   'Unauthorized Access', 'Privilege Escalation Attempt'];
  if (blocked.includes(eventType)) return 'blocked';
  if (eventType === 'Successful Login') return 'allowed';
  if (level === 'error' || level === 'critical') return 'blocked';
  if (level === 'warning') return 'investigating';
  return 'unknown';
}

/** Map raw event strings to canonical event_type values */
function mapEventType(raw) {
  if (!raw) return null;
  const s = String(raw).toLowerCase();

  if (/failed.login|login.fail|auth.fail|authentication.fail|invalid.password/.test(s)) return 'Failed Login';
  if (/success.login|login.success|authenticated|session.open|logged.in/.test(s))       return 'Successful Login';
  if (/port.scan|port.probe|scanning/.test(s))                                           return 'Port Scan';
  if (/brute.force|multiple.fail|repeated.attempt/.test(s))                              return 'Brute Force Attack';
  if (/sql.inject|union.select|drop.table/.test(s))                                      return 'SQL Injection Attempt';
  if (/xss|cross.site.script|<script/.test(s))                                           return 'XSS Attack';
  if (/malware|virus|trojan|ransomware|exploit/.test(s))                                 return 'Malware Detected';
  if (/exfiltrat|data.transfer|data.leak/.test(s))                                       return 'Data Exfiltration';
  if (/suspicious.traffic|anomalous.traffic/.test(s))                                    return 'Suspicious Traffic';
  if (/unauthorized|access.denied|permission.denied/.test(s))                            return 'Unauthorized Access';
  if (/privilege.escal/.test(s))                                                         return 'Privilege Escalation Attempt';
  if (/ddos|denial.of.service|flood/.test(s))                                            return 'DDoS Attack';
  if (/file.upload|upload/.test(s))                                                      return 'File Upload';
  if (/config.change|configuration/.test(s))                                             return 'Configuration Change';
  if (/error|exception|crash/.test(s))                                                   return 'System Error';
  if (/http.request|get |post |put |delete /.test(s))                                    return 'HTTP Request';
  if (/dns.query|dns.lookup/.test(s))                                                    return 'DNS Query';
  if (/process.exec|command.exec/.test(s))                                               return 'Process Execution';
  if (/network.connect|tcp.connect|udp/.test(s))                                         return 'Network Connection';

  return null; // caller will fall back to 'Unknown'
}

// ─── Parser: already-normalized log ──────────────────────────────────────────
// Passes through logs that already have the canonical fields set.

export function parseNormalized(raw) {
  if (!raw.event_type && !raw.source_ip) return null; // not this format
  const base = emptyNormalizedLog();
  return {
    ...base,
    timestamp:        toTimestamp(raw.timestamp ?? raw['@timestamp']) ?? base.timestamp,
    source_ip:        raw.source_ip ?? extractIp(raw.message) ?? base.source_ip,
    event_type:       raw.event_type ?? base.event_type,
    status:           raw.status    ?? deriveStatus(raw.event_type, normalizeLevel(raw.level)),
    severity:         raw.severity  ?? levelToSeverity(normalizeLevel(raw.level)),
    source:           raw.source    ?? base.source,
    message:          raw.message   ?? base.message,
    level:            normalizeLevel(raw.level),
    user:             raw.user      ?? null,
    destination_ip:   raw.destination_ip   ?? null,
    destination_port: raw.destination_port ?? null,
    protocol:         raw.protocol  ?? null,
    bytes_in:         raw.bytes_in  ?? null,
    bytes_out:        raw.bytes_out ?? null,
    direction:        raw.direction ?? null,
    tags:             Array.isArray(raw.tags) ? raw.tags : [],
    raw:              raw,
    normalizer:       'normalized',
  };
}

// ─── Parser: ECS (Elastic Common Schema) ─────────────────────────────────────
// Handles logs already in ECS format (from Filebeat, Metricbeat, etc.)

export function parseECS(raw) {
  // ECS logs have '@timestamp' and nested dot-notation fields
  if (!raw['@timestamp'] && !raw.timestamp) return null;
  if (!raw['log.level'] && !raw['event.action'] && !raw['source.ip']) return null;

  const level     = normalizeLevel(raw['log.level'] ?? raw.level);
  const eventType = mapEventType(raw['event.action']) ?? 'Unknown';
  const base      = emptyNormalizedLog();

  return {
    ...base,
    timestamp:        toTimestamp(raw['@timestamp'] ?? raw.timestamp) ?? base.timestamp,
    source_ip:        raw['source.ip'] ?? extractIp(raw.message) ?? base.source_ip,
    event_type:       eventType,
    status:           raw['event.outcome'] === 'success' ? 'allowed'
                    : raw['event.outcome'] === 'failure' ? 'blocked'
                    : deriveStatus(eventType, level),
    severity:         raw['alert.severity'] ?? levelToSeverity(level),
    source:           raw['service.name'] ?? raw['host.name'] ?? base.source,
    message:          raw.message ?? base.message,
    level,
    user:             raw['user.name'] ?? raw['user.email'] ?? null,
    destination_ip:   raw['destination.ip']   ?? null,
    destination_port: raw['destination.port'] ?? null,
    protocol:         raw['network.protocol'] ?? null,
    bytes_in:         raw['network.bytes']    ?? null,
    bytes_out:        raw['network.bytes']    ?? null,
    direction:        raw['network.direction'] ?? null,
    tags:             Array.isArray(raw.tags) ? raw.tags : [],
    raw,
    normalizer:       'ecs',
  };
}

// ─── Parser: Syslog (RFC 3164 / RFC 5424) ────────────────────────────────────
// Handles raw syslog strings or pre-parsed syslog objects.

const SYSLOG_PATTERN = /^(?:<(\d+)>)?(\w{3}\s+\d+\s+[\d:]+)\s+(\S+)\s+(\S+):\s+(.*)$/;

export function parseSyslog(raw) {
  const msg = typeof raw === 'string' ? raw : raw.message;
  if (!msg) return null;

  const match = String(msg).match(SYSLOG_PATTERN);
  if (!match && typeof raw !== 'object') return null;

  const base      = emptyNormalizedLog();
  const message   = match ? match[5] : msg;
  const hostname  = match ? match[3] : (raw.host ?? raw.hostname ?? 'unknown');
  const process   = match ? match[4] : (raw.process ?? 'unknown');
  const eventType = mapEventType(message) ?? 'Unknown';
  const level     = normalizeLevel(raw.level ?? raw.severity ?? (eventType === 'Failed Login' ? 'error' : 'info'));

  return {
    ...base,
    timestamp:  toTimestamp(raw.timestamp ?? raw['@timestamp'] ?? (match ? match[2] : null)) ?? base.timestamp,
    source_ip:  extractIp(message) ?? raw.source_ip ?? base.source_ip,
    event_type: eventType,
    status:     deriveStatus(eventType, level),
    severity:   levelToSeverity(level),
    source:     `${hostname}/${process}`,
    message,
    level,
    user:       raw.user ?? null,
    tags:       ['syslog'],
    raw:        typeof raw === 'string' ? { original: raw } : raw,
    normalizer: 'syslog',
  };
}

// ─── Parser: Windows Event Log ────────────────────────────────────────────────
// Handles Windows Security/System/Application event log entries.

const WIN_EVENT_MAP = {
  4624: { event_type: 'Successful Login',            level: 'info',    severity: 'info'   },
  4625: { event_type: 'Failed Login',                level: 'error',   severity: 'high'   },
  4648: { event_type: 'Successful Login',            level: 'warning', severity: 'medium' },
  4672: { event_type: 'Privilege Escalation Attempt',level: 'warning', severity: 'high'   },
  4688: { event_type: 'Process Execution',           level: 'info',    severity: 'info'   },
  4698: { event_type: 'Configuration Change',        level: 'warning', severity: 'medium' },
  4720: { event_type: 'Configuration Change',        level: 'info',    severity: 'low'    },
  4740: { event_type: 'Brute Force Attack',          level: 'error',   severity: 'high'   },
  4776: { event_type: 'Failed Login',                level: 'error',   severity: 'high'   },
  7045: { event_type: 'Configuration Change',        level: 'warning', severity: 'medium' },
};

export function parseWindowsEvent(raw) {
  const eventId = raw.EventID ?? raw.event_id ?? raw['winlog.event_id'];
  if (!eventId && !raw.EventCode) return null;

  const id      = parseInt(eventId ?? raw.EventCode, 10);
  const mapping = WIN_EVENT_MAP[id] ?? { event_type: 'Unknown', level: 'info', severity: 'info' };
  const base    = emptyNormalizedLog();

  return {
    ...base,
    timestamp:  toTimestamp(raw.TimeCreated ?? raw.timestamp ?? raw['@timestamp']) ?? base.timestamp,
    source_ip:  raw.IpAddress ?? raw['source.ip'] ?? extractIp(raw.Message ?? raw.message) ?? base.source_ip,
    event_type: mapping.event_type,
    status:     deriveStatus(mapping.event_type, mapping.level),
    severity:   mapping.severity,
    source:     raw.Computer ?? raw.hostname ?? raw['host.name'] ?? 'Windows',
    message:    raw.Message ?? raw.message ?? `Windows Event ${id}`,
    level:      mapping.level,
    user:       raw.SubjectUserName ?? raw.TargetUserName ?? raw.user ?? null,
    tags:       ['windows', `event_id_${id}`],
    raw,
    normalizer: 'windows_event',
  };
}

// ─── Parser: Apache / Nginx access log ───────────────────────────────────────
// Handles combined log format: IP - - [date] "METHOD /path HTTP/1.x" status bytes

const APACHE_PATTERN =
  /^(\S+)\s+\S+\s+(\S+)\s+\[([^\]]+)\]\s+"(\S+)\s+(\S+)\s+\S+"\s+(\d+)\s+(\d+)/;

export function parseApacheLog(raw) {
  const line = typeof raw === 'string' ? raw : raw.message;
  if (!line) return null;

  const match = String(line).match(APACHE_PATTERN);
  if (!match) return null;

  const [, ip, user, dateStr, method, path, statusCode, bytes] = match;
  const code     = parseInt(statusCode, 10);
  const base     = emptyNormalizedLog();
  const isSQLi   = /union.select|drop.table|insert.into|'.*or.*'.*=|;.*--/i.test(path);
  const isXSS    = /<script|javascript:|onerror=/i.test(path);
  const eventType = isSQLi ? 'SQL Injection Attempt'
                 : isXSS   ? 'XSS Attack'
                 : 'HTTP Request';
  const level    = code >= 500 ? 'error' : code >= 400 ? 'warning' : 'info';
  const severity = isSQLi || isXSS ? 'high' : levelToSeverity(level);

  return {
    ...base,
    timestamp:        toTimestamp(raw.timestamp ?? raw['@timestamp'] ?? dateStr) ?? base.timestamp,
    source_ip:        ip,
    event_type:       eventType,
    status:           code >= 400 ? 'blocked' : 'allowed',
    severity,
    source:           raw.source ?? 'Web Server',
    message:          `${method} ${path} → ${statusCode}`,
    level,
    user:             user !== '-' ? user : null,
    destination_port: 80,
    protocol:         'http',
    bytes_out:        parseInt(bytes, 10) || null,
    tags:             ['web', 'apache', ...(isSQLi ? ['sql_injection'] : []), ...(isXSS ? ['xss'] : [])],
    raw:              typeof raw === 'string' ? { original: raw } : raw,
    normalizer:       'apache',
  };
}

// ─── Parser: Firewall / network log ──────────────────────────────────────────
// Handles generic firewall log objects with action/src/dst fields.

export function parseFirewallLog(raw) {
  const hasFirewallFields = raw.action || raw.src_ip || raw.dst_ip || raw.proto;
  if (!hasFirewallFields) return null;

  const base      = emptyNormalizedLog();
  const action    = String(raw.action ?? '').toLowerCase();
  const eventType = mapEventType(raw.event_type ?? raw.type ?? action) ?? 'Network Connection';
  const level     = action === 'deny' || action === 'drop' || action === 'block' ? 'warning' : 'info';

  return {
    ...base,
    timestamp:        toTimestamp(raw.timestamp ?? raw['@timestamp']) ?? base.timestamp,
    source_ip:        raw.src_ip ?? raw.source_ip ?? base.source_ip,
    event_type:       eventType,
    status:           action === 'allow' || action === 'accept' ? 'allowed'
                    : action === 'deny'  || action === 'drop' || action === 'block' ? 'blocked'
                    : 'unknown',
    severity:         levelToSeverity(level),
    source:           raw.device ?? raw.source ?? 'Firewall',
    message:          raw.message ?? `${action.toUpperCase()} ${raw.proto ?? ''} ${raw.src_ip ?? '?'} → ${raw.dst_ip ?? '?'}:${raw.dst_port ?? '?'}`,
    level,
    user:             raw.user ?? null,
    destination_ip:   raw.dst_ip   ?? null,
    destination_port: raw.dst_port ?? null,
    protocol:         raw.proto    ?? null,
    bytes_in:         raw.bytes_in  ?? raw.bytes ?? null,
    bytes_out:        raw.bytes_out ?? null,
    direction:        raw.direction ?? (raw.dst_ip ? 'outbound' : null),
    tags:             ['firewall', ...(raw.tags ?? [])],
    raw,
    normalizer:       'firewall',
  };
}

// ─── Parser: Generic / fallback ──────────────────────────────────────────────
// Extracts what it can from any object.  Always succeeds.

export function parseGeneric(raw) {
  const base      = emptyNormalizedLog();
  const msg       = raw.message ?? raw.msg ?? raw.log ?? JSON.stringify(raw).slice(0, 200);
  const level     = normalizeLevel(raw.level ?? raw.severity ?? raw.log_level);
  const eventType = mapEventType(raw.event_type ?? raw.eventType ?? raw.type ?? msg) ?? 'Unknown';

  return {
    ...base,
    timestamp:        toTimestamp(raw.timestamp ?? raw['@timestamp'] ?? raw.time ?? raw.date) ?? base.timestamp,
    source_ip:        raw.source_ip ?? raw.src_ip ?? raw.ip ?? extractIp(msg) ?? base.source_ip,
    event_type:       eventType,
    status:           raw.status ?? deriveStatus(eventType, level),
    severity:         raw.severity ?? levelToSeverity(level),
    source:           raw.source ?? raw.service ?? raw.host ?? raw.hostname ?? base.source,
    message:          msg,
    level,
    user:             raw.user ?? raw.username ?? raw.user_name ?? null,
    destination_ip:   raw.destination_ip ?? raw.dst_ip ?? null,
    destination_port: raw.destination_port ?? raw.dst_port ?? null,
    protocol:         raw.protocol ?? raw.proto ?? null,
    bytes_in:         raw.bytes_in  ?? null,
    bytes_out:        raw.bytes_out ?? null,
    direction:        raw.direction ?? null,
    tags:             Array.isArray(raw.tags) ? raw.tags : [],
    raw,
    normalizer:       'generic',
  };
}

// ─── Parser registry ──────────────────────────────────────────────────────────
// Parsers are tried in order; the first one that returns a non-null result wins.

export const PARSERS = [
  { name: 'normalized',     fn: parseNormalized    },
  { name: 'ecs',            fn: parseECS           },
  { name: 'windows_event',  fn: parseWindowsEvent  },
  { name: 'apache',         fn: parseApacheLog     },
  { name: 'firewall',       fn: parseFirewallLog   },
  { name: 'syslog',         fn: parseSyslog        },
  { name: 'generic',        fn: parseGeneric       }, // always last — always succeeds
];
