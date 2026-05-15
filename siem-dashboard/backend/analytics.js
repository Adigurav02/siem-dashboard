/**
 * analytics.js
 * Computes in-memory analytics from the stored alerts and the detection
 * engine's event buffer.  Falls back to rich mock data when Elasticsearch
 * is offline so the charts always have something to show.
 *
 * Exported functions are called by server.js REST routes and also pushed
 * over WebSocket whenever a new alert fires.
 *
 * Supports time range: hours = 1 | 6 | 24 | 168 (7 days)
 */

import { getStoredAlerts } from './detectionEngine/index.js';

// ─── Helpers ──────────────────────────────────────────────────────────────────

function randInt(min, max) {
  return Math.floor(Math.random() * (max - min + 1)) + min;
}

function isPublicIp(ip) {
  if (!ip || ip === 'unknown') return false;
  return !(
    ip.startsWith('10.')      ||
    ip.startsWith('192.168.') ||
    ip.startsWith('172.16.')  ||
    ip === '127.0.0.1'        ||
    ip === '::1'
  );
}

// ─── Mock seed data (deterministic, realistic) ────────────────────────────────

const MOCK_IPS = [
  { ip: '203.0.113.45',   country: 'RU', hits: 142 },
  { ip: '185.220.101.5',  country: 'DE', hits: 98  },
  { ip: '91.108.4.200',   country: 'NL', hits: 87  },
  { ip: '5.188.206.14',   country: 'RU', hits: 76  },
  { ip: '114.114.114.114',country: 'CN', hits: 61  },
  { ip: '77.88.8.8',      country: 'RU', hits: 54  },
  { ip: '198.51.100.22',  country: 'UA', hits: 43  },
  { ip: '45.33.32.156',   country: 'US', hits: 31  },
];

const MOCK_ATTACK_TYPES = [
  { type: 'Brute Force Attack',          count: 234, color: '#ef4444' },
  { type: 'Port Scan',                   count: 187, color: '#f97316' },
  { type: 'SQL Injection Attempt',       count: 143, color: '#f59e0b' },
  { type: 'Failed Login',                count: 312, color: '#8b5cf6' },
  { type: 'Suspicious Traffic',          count: 98,  color: '#3b82f6' },
  { type: 'Malware Detected',            count: 67,  color: '#ec4899' },
  { type: 'Unauthorized Access',         count: 89,  color: '#14b8a6' },
  { type: 'XSS Attack',                  count: 54,  color: '#f59e0b' },
];

const MOCK_SEVERITY = [
  { label: 'Critical', value: 23,  color: '#ef4444' },
  { label: 'High',     value: 58,  color: '#f97316' },
  { label: 'Medium',   value: 94,  color: '#f59e0b' },
  { label: 'Low',      value: 127, color: '#3b82f6' },
];

/**
 * Generate a mock trend with the given number of hours and bucket size.
 * bucketHours = 1 → one point per hour
 * bucketHours = 6 → one point per 6 hours
 */
function buildMockTrend(hours = 24, bucketHours = 1) {
  const now    = Date.now();
  const points = [];
  const buckets = Math.ceil(hours / bucketHours);

  for (let b = buckets - 1; b >= 0; b--) {
    const ts   = new Date(now - b * bucketHours * 3600000);
    const hour = ts.getHours();
    // Business hours spike, night quiet
    const base = hour >= 8 && hour <= 18 ? randInt(40, 120) : randInt(5, 30);
    const label = bucketHours >= 24
      ? ts.toLocaleDateString('en-US', { month: 'short', day: 'numeric' })
      : ts.toLocaleTimeString('en-US', { hour: '2-digit', minute: '2-digit', hour12: false });

    points.push({
      hour:      label,
      timestamp: ts.toISOString(),
      total:     base,
      critical:  Math.floor(base * 0.12),
      high:      Math.floor(base * 0.22),
      medium:    Math.floor(base * 0.35),
      low:       Math.floor(base * 0.31),
    });
  }
  return points;
}

// ─── Live analytics from in-memory alert store ────────────────────────────────

const TYPE_COLORS = {
  'Brute Force Attack':               '#ef4444',
  'Port Scan':                        '#f97316',
  'SQL Injection Attempt':            '#f59e0b',
  'Failed Login':                     '#8b5cf6',
  'Suspicious Traffic':               '#3b82f6',
  'Malware Detected':                 '#ec4899',
  'Unauthorized Access':              '#14b8a6',
  'XSS Attack':                       '#f59e0b',
  'Data Exfiltration':                '#ef4444',
  'Privilege Escalation Attempt':     '#f97316',
  'Credential Stuffing Attack':       '#ef4444',
  'Lateral Movement Detected':        '#8b5cf6',
  'DDoS Attack':                      '#3b82f6',
  'Reconnaissance Followed by Exploitation': '#f97316',
  'Malware C2 Communication Pattern': '#ec4899',
};

function computeFromAlerts(alerts, hours = 24) {
  const now = Date.now();
  const windowMs = hours * 3600000;
  const windowAlerts = alerts.filter((a) => {
    const ts = new Date(a.timestamp ?? 0).getTime();
    return now - ts <= windowMs;
  });

  // ── Top attacking IPs ──────────────────────────────────────────────────────
  const ipCounts = new Map();
  for (const a of windowAlerts) {
    const ip = a.source ?? a.source_ip;
    if (!ip || !isPublicIp(ip)) continue;
    ipCounts.set(ip, (ipCounts.get(ip) ?? 0) + 1);
  }
  const topIps = [...ipCounts.entries()]
    .sort((a, b) => b[1] - a[1])
    .slice(0, 8)
    .map(([ip, hits]) => ({ ip, hits }));

  // ── Attack types ───────────────────────────────────────────────────────────
  const typeCounts = new Map();
  for (const a of windowAlerts) {
    const t = a.title ?? a.event_type ?? 'Unknown';
    typeCounts.set(t, (typeCounts.get(t) ?? 0) + 1);
  }
  const attackTypes = [...typeCounts.entries()]
    .sort((a, b) => b[1] - a[1])
    .slice(0, 8)
    .map(([type, count], i) => ({
      type,
      count,
      color: TYPE_COLORS[type] ?? `hsl(${(i * 47 + 10) % 360}, 70%, 55%)`,
    }));

  // ── Severity distribution ──────────────────────────────────────────────────
  const sevCounts = { critical: 0, high: 0, medium: 0, low: 0 };
  for (const a of windowAlerts) {
    const s = (a.severity ?? 'low').toLowerCase();
    if (s in sevCounts) sevCounts[s]++;
  }
  const severity = [
    { label: 'Critical', value: sevCounts.critical, color: '#ef4444' },
    { label: 'High',     value: sevCounts.high,     color: '#f97316' },
    { label: 'Medium',   value: sevCounts.medium,   color: '#f59e0b' },
    { label: 'Low',      value: sevCounts.low,      color: '#3b82f6' },
  ];

  // ── Time-bucketed trend ────────────────────────────────────────────────────
  // Choose bucket size based on time range
  const bucketHours = hours <= 6 ? 0.5 : hours <= 24 ? 1 : hours <= 72 ? 4 : 24;
  const bucketMs    = bucketHours * 3600000;
  const numBuckets  = Math.ceil(hours / bucketHours);

  // Build bucket array (oldest → newest)
  const buckets = Array.from({ length: numBuckets }, (_, i) => {
    const bucketStart = now - (numBuckets - 1 - i) * bucketMs;
    const ts = new Date(bucketStart);
    const label = bucketHours >= 24
      ? ts.toLocaleDateString('en-US', { month: 'short', day: 'numeric' })
      : ts.toLocaleTimeString('en-US', { hour: '2-digit', minute: '2-digit', hour12: false });
    return {
      hour:      label,
      timestamp: ts.toISOString(),
      bucketStart,
      total:     0,
      critical:  0,
      high:      0,
      medium:    0,
      low:       0,
    };
  });

  // Assign each alert to its bucket
  for (const a of windowAlerts) {
    const ts  = new Date(a.timestamp ?? 0).getTime();
    const age = now - ts;
    if (age > windowMs) continue;

    // Find the bucket index
    const idx = Math.floor((numBuckets - 1) - (age / bucketMs));
    const bucket = buckets[Math.max(0, Math.min(numBuckets - 1, idx))];
    if (!bucket) continue;

    bucket.total++;
    const s = (a.severity ?? 'low').toLowerCase();
    if (s in bucket) bucket[s]++;
  }

  // Strip internal bucketStart before returning
  const trend = buckets.map(({ bucketStart: _bs, ...rest }) => rest);

  return { topIps, attackTypes, severity, trend };
}

// ─── Public API ───────────────────────────────────────────────────────────────

/**
 * Get full analytics snapshot.
 * @param {number} [hours=24]  Time window in hours (1, 6, 24, 168)
 */
export function getAnalytics(hours = 24) {
  const h = Number(hours) || 24;
  const alerts = getStoredAlerts();

  if (alerts.length >= 3) {
    const live = computeFromAlerts(alerts, h);

    // Supplement sparse live data with mock data
    if (live.topIps.length < 3)     live.topIps      = MOCK_IPS.slice(0, 8);
    if (live.attackTypes.length < 3) live.attackTypes = MOCK_ATTACK_TYPES;
    if (live.trend.every((b) => b.total === 0)) {
      const bucketHours = h <= 6 ? 0.5 : h <= 24 ? 1 : h <= 72 ? 4 : 24;
      live.trend = buildMockTrend(h, bucketHours);
    }
    return { ...live, hours: h };
  }

  // Full mock fallback
  const bucketHours = h <= 6 ? 0.5 : h <= 24 ? 1 : h <= 72 ? 4 : 24;
  return {
    topIps:      MOCK_IPS,
    attackTypes: MOCK_ATTACK_TYPES,
    severity:    MOCK_SEVERITY,
    trend:       buildMockTrend(h, bucketHours),
    hours:       h,
  };
}

export function getAnalyticsSnapshot() {
  return getAnalytics();
}
