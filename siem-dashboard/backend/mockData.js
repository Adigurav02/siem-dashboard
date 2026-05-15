/**
 * mockData.js
 * All mock data generators now produce logs in the canonical normalized schema.
 * This ensures the frontend, detection engine, and Elasticsearch all see
 * the same field names regardless of whether ES is online.
 */

// ─── Canonical field pools ────────────────────────────────────────────────────

const LEVELS    = ['error', 'warning', 'info', 'debug'];
const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'];
const STATUSES  = ['blocked', 'allowed', 'investigating', 'quarantined', 'unknown'];

const SOURCES = [
  'Auth Service', 'Firewall', 'Web Server', 'Database',
  'API Gateway', 'Payment Service', 'Cache Server',
  'Load Balancer', 'Email Service', 'Storage',
];

const EVENT_TYPES = [
  'Failed Login', 'Successful Login', 'Port Scan', 'Brute Force Attack',
  'SQL Injection Attempt', 'XSS Attack', 'Malware Detected', 'Data Exfiltration',
  'Suspicious Traffic', 'Unauthorized Access', 'Privilege Escalation Attempt',
  'DDoS Attack', 'File Upload', 'Configuration Change', 'System Error',
  'Network Connection', 'HTTP Request', 'DNS Query', 'Process Execution',
];

const MESSAGES = [
  'Failed login attempt from IP {ip}',
  'Blocked suspicious traffic from external source',
  'User session started for {user}',
  'Query executed successfully in 45ms',
  'Rate limit approaching for client ID: abc123',
  'Transaction failed: insufficient funds',
  'Cache cleared successfully',
  'Health check passed for all nodes',
  'Notification sent to {user}',
  'Disk usage at 75% capacity',
  'Connection timeout after 30s',
  'SSL certificate validated',
  'Backup completed successfully',
  'Configuration updated by {user}',
  'Port probe detected on port {port}',
  'Malware signature matched in uploaded file',
  "SQL injection pattern detected: ' OR 1=1--",
  'Privilege escalation attempt by {user}',
];

const MOCK_IPS = [
  '203.0.113.45', '91.108.4.200', '185.220.101.5', '77.88.8.8',
  '5.188.206.14', '114.114.114.114', '192.168.1.45', '10.0.0.23',
  '172.16.0.88', '198.51.100.22', '45.33.32.156', '104.21.14.101',
];

const USERS = ['admin', 'jsmith', 'svc_account', 'root', 'deploy', 'analyst'];

// ─── Helpers ──────────────────────────────────────────────────────────────────

function pick(arr) { return arr[Math.floor(Math.random() * arr.length)]; }
function randInt(min, max) { return Math.floor(Math.random() * (max - min + 1)) + min; }

function timeAgo(ms) {
  const mins  = Math.floor(ms / 60000);
  const hours = Math.floor(mins / 60);
  const days  = Math.floor(hours / 24);
  if (mins  < 60) return `${mins} min ago`;
  if (hours < 24) return `${hours} hour${hours > 1 ? 's' : ''} ago`;
  return `${days} day${days > 1 ? 's' : ''} ago`;
}

function levelToSeverity(level) {
  return { error: 'high', critical: 'critical', warning: 'medium', info: 'low', debug: 'info' }[level] ?? 'info';
}

function eventToStatus(eventType) {
  const blocked = ['Failed Login', 'Port Scan', 'Brute Force Attack', 'SQL Injection Attempt',
                   'XSS Attack', 'Malware Detected', 'Data Exfiltration', 'DDoS Attack',
                   'Unauthorized Access', 'Privilege Escalation Attempt'];
  if (blocked.includes(eventType)) return 'blocked';
  if (eventType === 'Successful Login') return 'allowed';
  return pick(['investigating', 'unknown']);
}

function fillTemplate(tpl, ip, user) {
  return tpl
    .replace('{ip}',   ip)
    .replace('{user}', user)
    .replace('{port}', String(randInt(1024, 65535)));
}

// ─── Dashboard statistics ─────────────────────────────────────────────────────

export function generateStats() {
  return [
    { title: 'Total Logs',     value: '156,429', change: '+8.2%', trend: 'up',      color: '#3b82f6', icon: '📊' },
    { title: 'Active Alerts',  value: String(randInt(15, 45)),    change: pick(['+3', '-2', '+5']), trend: pick(['up', 'down']), color: '#ef4444', icon: '🚨' },
    { title: 'Suspicious IPs', value: String(randInt(30, 60)),    change: `+${randInt(1, 15)}`,    trend: 'up',      color: '#f59e0b', icon: '🌐' },
    { title: 'System Status',  value: 'Healthy', change: '99.8%', trend: 'neutral', color: '#10b981', icon: '✓'  },
  ];
}

// ─── System logs (canonical schema) ──────────────────────────────────────────

export function generateLogs(count = 50) {
  const now  = Date.now();
  const logs = [];

  for (let i = 0; i < count; i++) {
    const ts        = new Date(now - i * 60000);
    const level     = pick(LEVELS);
    const source    = pick(SOURCES);
    const eventType = pick(EVENT_TYPES);
    const ip        = pick(MOCK_IPS);
    const user      = pick(USERS);
    const msgTpl    = pick(MESSAGES);

    logs.push({
      // ── Canonical required fields ──────────────────────────────────────
      timestamp:   ts.toISOString(),
      source_ip:   ip,
      event_type:  eventType,
      status:      eventToStatus(eventType),
      severity:    levelToSeverity(level),
      // ── Canonical recommended fields ───────────────────────────────────
      source:      source,
      message:     fillTemplate(msgTpl, ip, user),
      level:       level,
      // ── Optional fields ────────────────────────────────────────────────
      user:        Math.random() > 0.5 ? user : null,
      destination_port: Math.random() > 0.6 ? randInt(1, 65535) : null,
      protocol:    pick(['tcp', 'udp', 'http', 'https', null]),
      tags:        [],
      normalizer:  'mock',
      // ── Legacy display fields (kept for UI compatibility) ──────────────
      id:          i + 1,
    });
  }

  return logs;
}

// ─── Recent security events (canonical schema) ────────────────────────────────

export function generateRecentLogs(count = 6) {
  const now  = Date.now();
  const logs = [];

  const securityEvents = [
    'Failed Login', 'Suspicious Traffic', 'Port Scan', 'Successful Login',
    'Data Exfiltration', 'Malware Detected', 'Brute Force Attack',
    'SQL Injection Attempt', 'XSS Attack', 'DDoS Attack',
    'Unauthorized Access', 'File Upload',
  ];

  for (let i = 0; i < count; i++) {
    const ts        = new Date(now - i * 60000);
    const eventType = pick(securityEvents);
    const ip        = pick(MOCK_IPS);
    const level     = eventType.includes('Login') && eventType.includes('Failed') ? 'error'
                    : eventType === 'Successful Login' ? 'info' : 'warning';

    logs.push({
      // ── Canonical required fields ──────────────────────────────────────
      timestamp:  ts.toISOString(),
      source_ip:  ip,
      event_type: eventType,
      status:     eventToStatus(eventType),
      severity:   levelToSeverity(level),
      // ── Canonical recommended fields ───────────────────────────────────
      source:     pick(SOURCES),
      message:    `${eventType} detected from ${ip}`,
      level,
      // ── Optional ───────────────────────────────────────────────────────
      user:       Math.random() > 0.5 ? pick(USERS) : null,
      tags:       ['security_event'],
      normalizer: 'mock',
      // ── Legacy display fields ──────────────────────────────────────────
      id:         i + 1,
      ip,           // kept for dashboard table compatibility
      eventType,    // kept for dashboard table compatibility
    });
  }

  return logs;
}

// ─── Security alerts ──────────────────────────────────────────────────────────

export function generateAlerts(count = 20) {
  const now    = Date.now();
  const alerts = [];

  const titles = [
    'Brute Force Attack Detected', 'Multiple Failed Login Attempts',
    'Potential Data Exfiltration', 'Unusual Network Traffic Pattern',
    'Unauthorized Access Attempt', 'System Update Available',
    'Certificate Expiring Soon', 'Malware Signature Detected',
    'SQL Injection Attempt', 'Cross-Site Scripting Detected',
    'DDoS Attack in Progress', 'Suspicious File Upload',
    'Port Scan Detected', 'Privilege Escalation Attempt',
    'Configuration Change Detected',
  ];

  const alertStatuses = ['active', 'investigating', 'resolved', 'pending'];

  for (let i = 0; i < count; i++) {
    const ts       = new Date(now - i * 300000);
    const severity = pick(SEVERITIES);
    const status   = pick(alertStatuses);
    const title    = pick(titles);
    const ip       = pick(MOCK_IPS);

    alerts.push({
      id:          i + 1,
      severity,
      title,
      source:      ip,
      source_ip:   ip,
      time:        timeAgo(now - ts.getTime()),
      timestamp:   ts.toISOString(),
      status,
      description: `${title} detected from ${ip}`,
      // Canonical fields
      event_type:  title,
      normalizer:  'mock',
    });
  }

  return alerts;
}
