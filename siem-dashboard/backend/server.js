import express from 'express';
import { createServer } from 'http';
import { Server as SocketIOServer } from 'socket.io';
import cors from 'cors';
import dotenv from 'dotenv';

import {
  checkConnection,
  getTotalLogsCount,
  getTotalAlertsCount,
  getLogs,
  getRecentSecurityEvents,
  getAlerts,
  getLogsTimeline,
  getAlertsSeverityDistribution,
  getSuspiciousIPsCount,
} from './elasticsearch.js';

import {
  initEngine,
  runEngine,
  getEngineStats,
  getAllRules,
  getRuleById,
  getStoredAlerts,
  loadRules,
  getCorrelationRules,
  getDedupStats,
} from './detectionEngine/index.js';

import { normalizeBatch, getNormalizerStats } from './logNormalizer/index.js';
import { lookupIp, lookupBatch, getThreatIntelStats, flushCache } from './threatIntel/index.js';
import { getAnalytics } from './analytics.js';
import { prioritizeAlerts, scoreToPriorityLabel } from './alertPriority.js';
import { getTimelineForIp, getTimelineIps } from './incidentTimeline.js';
import { searchLogs, searchLogsMock } from './logSearch.js';
import {
  loadResponseRules,
  watchResponseRules,
  getResponseRules,
  getResponseStats,
  getActionLog,
  getActionLogForAlert,
  executeManualAction,
  setResponseEmitter,
  blockedIps,
  rateLimitedIps,
  flaggedAccounts,
  isolatedHosts,
  processAlert,
} from './responseEngine.js';
import { setResponseEngine } from './detectionEngine/alertManager.js';
import { sendAlertEmail, sendTestEmail, isEmailConfigured } from './emailNotifier.js';
import { notifyCase, sendTestWebhook, isWebhookConfigured, getWebhookStatus } from './webhookNotifier.js';
import { generateLogs, generateRecentLogs, generateAlerts } from './mockData.js';
import {
  audit,
  setAuditEmitter,
  queryAuditLog,
  getAuditStats,
} from './auditLogger.js';
import {
  authenticateUser,
  createSession,
  getTokenFromRequest,
  getSession,
  isAuthRequired,
  requireAuth,
  requireRole,
  requirePermission,
  hasPermission,
  getRolePermissions,
  revokeSession,
} from './middleware/auth.js';
import { ok, fail, getPagination, pickQuery } from './utils/apiResponse.js';

dotenv.config();

const app  = express();
const http = createServer(app);
const PORT        = process.env.PORT        || 3001;
const CORS_ORIGIN = process.env.CORS_ORIGIN || 'http://localhost:5173';
const ALLOW_MOCK_DATA = process.env.ALLOW_MOCK_DATA === 'true';
const responseCache = new Map();
const RESPONSE_CACHE_TTL_MS = 15000;
const caseStore = [];
let caseIdCounter = 1;

// ─── False Positive Store ─────────────────────────────────────────────────────
// Tracks which alerts have been marked as false positives, keyed by ruleId
const fpStore = []; // [{ alertId, ruleId, ruleName, markedBy, reason, timestamp }]
const fpRuleStats = new Map(); // ruleId → { total, fp, lastFpAt }

function getCached(key) {
  const entry = responseCache.get(key);
  if (!entry) return null;
  if (entry.expiresAt < Date.now()) {
    responseCache.delete(key);
    return null;
  }
  return entry.value;
}

function setCached(key, value, ttlMs = RESPONSE_CACHE_TTL_MS) {
  responseCache.set(key, { value, expiresAt: Date.now() + ttlMs });
}

function clearResponseCache() {
  responseCache.clear();
}

// ─── Socket.IO ────────────────────────────────────────────────────────────────
const io = new SocketIOServer(http, {
  cors: { origin: CORS_ORIGIN, methods: ['GET', 'POST'] },
});

// Initialise the detection engine (loads rules, wires socket emitter)
initEngine(io);

// Initialise the response engine
loadResponseRules();
watchResponseRules(() => console.log('🔄 Response rules reloaded'));
setResponseEmitter(io);
// Inject response engine into alertManager so it fires on every new alert
setResponseEngine({ processAlert });

// Inject case creator into response engine for auto-case-creation
import('./responseEngine.js').then(({ setCaseCreator }) => {
  setCaseCreator(async (payload) => {
    const { alertId, title, severity, source, createdBy, notes, assignee } = payload;
    const existing = caseStore.find((item) => String(item.alertId) === String(alertId));
    if (existing) return existing;
    const newCase = {
      id:        `CASE-${String(caseIdCounter++).padStart(5, '0')}`,
      alertId:   String(alertId),
      title:     title ?? `Investigation for alert #${alertId}`,
      severity:  severity ?? 'medium',
      source:    source ?? 'unknown',
      status:    'open',
      assignee:  assignee ?? null,
      notes:     notes ?? '',
      comments:  [],
      createdBy: createdBy ?? 'soar-engine',
      createdAt: new Date().toISOString(),
      updatedAt: new Date().toISOString(),
    };
    caseStore.unshift(newCase);
    clearResponseCache();
    io.emit('case_created', newCase);
    // Notify Slack/Teams about the new auto-created case
    notifyCase(newCase).catch(() => {});
    return newCase;
  });
});

// Initialise the audit logger
setAuditEmitter(io);
audit({ category: 'system', action: 'system.start', actor: 'system', detail: 'SIEM Dashboard server started' });

io.on('connection', (socket) => {
  console.log(`🔌 Client connected: ${socket.id}`);

  socket.on('trigger_test_alert', () => {
    const raw    = buildTestLogBatch();
    const logs   = normalizeBatch(raw);
    const result = runEngine(logs);
    console.log(`🧪 Test run: ${result.alertsFired} rule + ${result.correlationAlertsFired} correlation alert(s) fired`);
    // Push updated analytics to all clients
    io.emit('analytics_update', getAnalytics());
  });

  socket.on('disconnect', () => {
    console.log(`🔌 Client disconnected: ${socket.id}`);
  });
});

if (isAuthRequired()) {
  io.use((socket, next) => {
    const token =
      socket.handshake.auth?.token ||
      socket.handshake.headers?.authorization?.replace(/^Bearer\s+/i, '') ||
      null;
    const session = getSession(token);
    if (!session) return next(new Error('Unauthorized websocket client'));
    socket.data.user = session.user;
    return next();
  });
}

// ─── Express middleware ───────────────────────────────────────────────────────
app.use(cors({ origin: CORS_ORIGIN }));
app.use(express.json());
app.use((req, res, next) => {
  if (req.path.startsWith('/api/auth/') || req.path === '/api/health') return next();
  return requireAuth(req, res, next);
});

// ─── Mock log simulator ───────────────────────────────────────────────────────
// Generates a realistic log batch and runs the detection engine every 20 s
// when Elasticsearch is offline.

const MOCK_IPS = [
  '203.0.113.45', '91.108.4.200', '185.220.101.5',
  '77.88.8.8',    '5.188.206.14', '114.114.114.114',
  '192.168.1.45', '10.0.0.23',
];

function buildTestLogBatch() {
  const now  = Date.now();
  const logs = [];

  // ── Rule engine triggers ────────────────────────────────────────────────────

  // Brute force: 8 failed logins from one IP in the last 30 s
  for (let i = 0; i < 8; i++) {
    logs.push({
      timestamp:   new Date(now - i * 3000).toISOString(),
      source_ip:   '203.0.113.45',
      source:      'Auth Service',
      event_type:  'Failed Login',
      level:       'error',
      message:     'Failed login attempt',
      user:        'admin',
    });
  }

  // Port scan: 15 distinct ports from one IP
  for (let p = 0; p < 15; p++) {
    logs.push({
      timestamp:        new Date(now - p * 2000).toISOString(),
      source_ip:        '91.108.4.200',
      source:           'Firewall',
      event_type:       'Port Scan',
      destination_port: 1000 + p * 7,
      level:            'warning',
      message:          `Port probe on ${1000 + p * 7}`,
    });
  }

  // SQL injection attempt
  logs.push({
    timestamp:  new Date(now).toISOString(),
    source_ip:  '185.220.101.5',
    source:     'Web Server',
    event_type: 'HTTP Request',
    level:      'warning',
    message:    "GET /search?q=' UNION SELECT username,password FROM users--",
  });

  // ── Correlation triggers ────────────────────────────────────────────────────

  // Credential stuffing: 5 failed logins → 1 successful login (same IP)
  for (let i = 0; i < 5; i++) {
    logs.push({
      timestamp:  new Date(now - 90000 - i * 5000).toISOString(), // 90 s ago
      source_ip:  '77.88.8.8',
      source:     'Auth Service',
      event_type: 'Failed Login',
      level:      'error',
      message:    'Failed login attempt',
      user:       'jsmith',
    });
  }
  logs.push({
    timestamp:  new Date(now - 10000).toISOString(), // 10 s ago — AFTER the failures
    source_ip:  '77.88.8.8',
    source:     'Auth Service',
    event_type: 'Successful Login',
    level:      'info',
    message:    'Login successful',
    user:       'jsmith',
  });

  // Recon → exploit: port scan then web attack from same IP
  logs.push({
    timestamp:  new Date(now - 200000).toISOString(), // 200 s ago
    source_ip:  '5.188.206.14',
    source:     'Firewall',
    event_type: 'Port Scan',
    level:      'warning',
    message:    'Port scan detected',
  });
  logs.push({
    timestamp:  new Date(now - 30000).toISOString(), // 30 s ago — AFTER the scan
    source_ip:  '5.188.206.14',
    source:     'Web Server',
    event_type: 'SQL Injection Attempt',
    level:      'error',
    message:    "POST /login body: ' OR 1=1--",
  });

  // Lateral movement: same user logs in from 3 different IPs
  const lateralIPs = ['10.0.1.5', '10.0.2.8', '10.0.3.12'];
  lateralIPs.forEach((ip, i) => {
    logs.push({
      timestamp:  new Date(now - (lateralIPs.length - i) * 40000).toISOString(),
      source_ip:  ip,
      source:     'Auth Service',
      event_type: 'Successful Login',
      level:      'info',
      message:    'Login successful',
      user:       'svc_account',
    });
  });

  return logs;
}

// ─── Mock log emitter ─────────────────────────────────────────────────────────
// Streams individual normalized logs to connected clients every few seconds
// so the frontend Logs page shows live updates without Elasticsearch.

const MOCK_EVENT_TYPES = [
  'Failed Login', 'Successful Login', 'Port Scan', 'HTTP Request',
  'SQL Injection Attempt', 'Malware Detected', 'Suspicious Traffic',
  'Unauthorized Access', 'DNS Query', 'Network Connection',
];
const MOCK_SOURCES = [
  'Auth Service', 'Firewall', 'Web Server', 'Database',
  'API Gateway', 'IDS/IPS', 'VPN Gateway',
];
const MOCK_LEVELS = ['error', 'warning', 'info', 'info', 'info', 'debug'];
const MOCK_STATUSES = ['blocked', 'allowed', 'allowed', 'investigating', 'quarantined'];

function buildSingleMockLog() {
  const ip = MOCK_IPS[Math.floor(Math.random() * MOCK_IPS.length)];
  const eventType = MOCK_EVENT_TYPES[Math.floor(Math.random() * MOCK_EVENT_TYPES.length)];
  const source = MOCK_SOURCES[Math.floor(Math.random() * MOCK_SOURCES.length)];
  const level = MOCK_LEVELS[Math.floor(Math.random() * MOCK_LEVELS.length)];
  const status = MOCK_STATUSES[Math.floor(Math.random() * MOCK_STATUSES.length)];
  return {
    timestamp:  new Date().toISOString(),
    source_ip:  ip,
    source,
    event_type: eventType,
    level,
    status,
    severity:   level === 'error' ? 'high' : level === 'warning' ? 'medium' : 'low',
    message:    `[${source}] ${eventType} from ${ip}`,
    normalizer: 'mock',
  };
}

function startMockSimulator() {
  if (!ALLOW_MOCK_DATA) {
    console.log('🧊 Mock log simulator disabled (set ALLOW_MOCK_DATA=true to enable)');
    return null;
  }
  console.log('🎲 Mock log simulator started — logs every 3 s, engine run every 20 s');

  // Emit a single realistic log every 3 seconds
  const logInterval = setInterval(() => {
    if (io.engine.clientsCount === 0) return; // no clients — skip
    const raw = buildSingleMockLog();
    const [normalized] = normalizeBatch([raw]);
    if (normalized) {
      io.emit('new_log', { timestamp: new Date().toISOString(), log: normalized });
    }
  }, 3000);

  // Run the full detection engine every 20 seconds and push analytics
  const engineInterval = setInterval(() => {
    const raw    = buildTestLogBatch();
    const logs   = normalizeBatch(raw);
    const result = runEngine(logs);
    if (result.alertsFired === 0 && result.correlationAlertsFired === 0) {
      console.log('🔍 Engine run: no new alerts (all on cooldown or no match)');
    }
    // Push fresh analytics to all connected clients
    io.emit('analytics_update', getAnalytics());
  }, 20000);

  // Return an object so both intervals can be cleared on shutdown
  return { logInterval, engineInterval };
}

// ─── REST routes ──────────────────────────────────────────────────────────────

// Health
app.get('/api/health', async (req, res) => {
  try {
    const esConnection = await checkConnection();
    res.json({
      success:    true,
      status:     'healthy',
      elasticsearch: esConnection,
      websocket:  { clients: io.engine.clientsCount },
      engine:     getEngineStats(),
      uptime:     process.uptime(),
      timestamp:  new Date().toISOString(),
    });
  } catch (err) {
    res.status(500).json({ success: false, error: err.message });
  }
});

// ── Authentication (audit-aware) ──────────────────────────────────────────────

// POST /api/auth/login — records login audit event
app.post('/api/auth/login', (req, res) => {
  const { email, password } = req.body ?? {};
  if (!email || !password) return fail(res, 400, 'Both "email" and "password" are required');
  const user = authenticateUser(email, password);
  if (!user) return fail(res, 401, 'Invalid credentials');
  const token = createSession(user);

  audit({
    category:   'auth',
    action:     'login',
    actor:      email,
    actorRole:  user.role ?? 'unknown',
    detail:     `User "${user.name ?? email}" logged in (role: ${user.role ?? 'unknown'})`,
    metadata:   { email, role: user.role },
    ip:         req.ip,
    outcome:    'success',
  });

  return ok(res, { token, user }, { authRequired: isAuthRequired() });
});

// POST /api/auth/logout — records logout audit event
app.post('/api/auth/logout', (req, res) => {
  const token = getTokenFromRequest(req);
  const session = getSession(token);
  const user = session?.user;
  revokeSession(token);

  audit({
    category:   'auth',
    action:     'logout',
    actor:      user?.email ?? 'unknown',
    actorRole:  user?.role  ?? 'unknown',
    detail:     `User "${user?.name ?? user?.email ?? 'unknown'}" logged out`,
    metadata:   { email: user?.email, role: user?.role },
    ip:         req.ip,
    outcome:    'success',
  });

  return ok(res, { loggedOut: true });
});

// POST /api/auth/login-failed — records failed login attempt
app.post('/api/auth/login-failed', (req, res) => {
  const { email } = req.body ?? {};

  audit({
    category:   'auth',
    action:     'login.failed',
    actor:      email ?? 'unknown',
    detail:     `Failed login attempt for "${email ?? 'unknown'}"`,
    metadata:   { email },
    ip:         req.ip,
    severity:   'critical',
    outcome:    'failure',
  });

  res.json({ success: true });
});

// ── Alert actions (audit-aware) ───────────────────────────────────────────────

// POST /api/alerts/:id/action — record alert action (resolve, dismiss, investigate, escalate)
app.post('/api/alerts/:id/action', (req, res) => {
  const { action, actor, actorRole, alertTitle, alertSeverity, note } = req.body ?? {};
  const alertId = req.params.id;

  if (!action) return res.status(400).json({ success: false, error: '"action" required' });

  const ACTION_LABELS = {
    resolved:       'resolved',
    dismissed:      'dismissed',
    investigating:  'marked as investigating',
    escalated:      'escalated',
    noted:          'added a note to',
    false_positive: 'marked as false positive',
  };

  audit({
    category:   'alert',
    action:     `alert.${action}`,
    actor:      actor     ?? 'unknown',
    actorRole:  actorRole ?? 'unknown',
    target:     String(alertId),
    targetType: 'alert',
    detail:     `${actor ?? 'User'} ${ACTION_LABELS[action] ?? action} alert #${alertId}${alertTitle ? ` "${alertTitle}"` : ''}${note ? ` — Note: ${note}` : ''}`,
    metadata:   { alertId, alertTitle, alertSeverity, note },
    severity:   action === 'escalated' ? 'critical' : 'warning',
    ip:         req.ip,
    outcome:    'success',
  });
  clearResponseCache();
  res.json({ success: true });
});

// POST /api/alerts/:id/false-positive — mark an alert as a false positive (analyst+)
app.post('/api/alerts/:id/false-positive', requirePermission('canMarkFalsePositive'), (req, res) => {
  const alertId = req.params.id;
  const { ruleId, ruleName, reason, actor, actorRole } = req.body ?? {};

  // Prevent duplicate FP entries for the same alert
  const existing = fpStore.find((e) => String(e.alertId) === String(alertId));
  if (existing) {
    return ok(res, existing, { deduplicated: true });
  }

  const entry = {
    alertId:   String(alertId),
    ruleId:    ruleId   ?? 'unknown',
    ruleName:  ruleName ?? 'Unknown Rule',
    markedBy:  actor    ?? req.user?.email ?? 'unknown',
    reason:    reason   ?? '',
    timestamp: new Date().toISOString(),
  };
  fpStore.unshift(entry);

  // Update per-rule FP stats
  const stats = fpRuleStats.get(entry.ruleId) ?? { total: 0, fp: 0, lastFpAt: null };
  stats.fp += 1;
  stats.lastFpAt = entry.timestamp;
  fpRuleStats.set(entry.ruleId, stats);

  audit({
    category:   'alert',
    action:     'alert.false_positive',
    actor:      actor     ?? req.user?.email ?? 'unknown',
    actorRole:  actorRole ?? req.user?.role  ?? 'unknown',
    target:     String(alertId),
    targetType: 'alert',
    detail:     `Alert #${alertId} marked as false positive${reason ? ` — Reason: ${reason}` : ''}`,
    metadata:   { alertId, ruleId, ruleName, reason },
    severity:   'info',
    ip:         req.ip,
    outcome:    'success',
  });

  clearResponseCache();

  // Emit real-time patch so all clients update the card immediately
  io.emit('alert_updated', { id: alertId, isFalsePositive: true, status: 'dismissed' });

  return ok(res, entry);
});

// GET /api/rules/accuracy — per-rule false positive stats
app.get('/api/rules/accuracy', (req, res) => {
  const allRules = [...getAllRules(), ...getCorrelationRules()];

  // Seed total counts from engine stats (alerts fired per rule)
  const engineStats = getEngineStats();
  const ruleAlertCounts = {};
  // Build from stored alerts
  const storedAlerts = getStoredAlerts();
  for (const alert of storedAlerts) {
    const rid = alert.ruleId ?? alert.rule_id ?? 'unknown';
    ruleAlertCounts[rid] = (ruleAlertCounts[rid] ?? 0) + 1;
  }

  const accuracy = allRules.map((rule) => {
    const rid   = rule.id;
    const stats = fpRuleStats.get(rid) ?? { total: 0, fp: 0, lastFpAt: null };
    const total = ruleAlertCounts[rid] ?? stats.total ?? 0;
    const fp    = stats.fp ?? 0;
    const fpRate = total > 0 ? Math.round((fp / total) * 100) : 0;
    return {
      ruleId:    rid,
      ruleName:  rule.name,
      severity:  rule.severity,
      isCorrelation: Boolean(rule.steps),
      total,
      fp,
      fpRate,
      lastFpAt:  stats.lastFpAt,
      noisy:     fpRate > 20 && fp >= 2,
    };
  });

  // Sort: noisiest first
  accuracy.sort((a, b) => b.fpRate - a.fpRate || b.fp - a.fp);

  return ok(res, accuracy, { count: accuracy.length });
});

// GET /api/alerts/false-positives — list all FP entries
app.get('/api/alerts/false-positives', (req, res) => {
  return ok(res, fpStore, { count: fpStore.length });
});

// ── Investigation Cases ───────────────────────────────────────────────────────
app.post('/api/cases', requirePermission('canCreateCases'), (req, res) => {
  const { alertId, title, severity, source, createdBy, notes, assignee } = req.body ?? {};
  if (!alertId) return fail(res, 400, '"alertId" is required');

  const existing = caseStore.find((item) => String(item.alertId) === String(alertId));
  if (existing) {
    return ok(res, existing, { deduplicated: true });
  }

  const newCase = {
    id:         `CASE-${String(caseIdCounter++).padStart(5, '0')}`,
    alertId:    String(alertId),
    title:      title    ?? `Investigation for alert #${alertId}`,
    severity:   severity ?? 'medium',
    source:     source   ?? 'unknown',
    status:     'open',
    assignee:   assignee ?? null,
    notes:      notes    ?? '',
    comments:   [],
    createdBy:  createdBy ?? req.user?.email ?? 'system',
    createdAt:  new Date().toISOString(),
    updatedAt:  new Date().toISOString(),
  };
  caseStore.unshift(newCase);
  clearResponseCache();

  audit({
    category:   'case',
    action:     'case.created',
    actor:      req.user?.email ?? createdBy ?? 'unknown',
    actorRole:  req.user?.role ?? 'unknown',
    target:     newCase.id,
    targetType: 'case',
    detail:     `Created case ${newCase.id} for alert #${alertId}`,
    metadata:   { alertId, source, severity },
    ip:         req.ip,
    outcome:    'success',
  });

  // Emit real-time event
  io.emit('case_created', newCase);
  // Notify Slack/Teams about the new case
  notifyCase(newCase).catch(() => {});

  return ok(res, newCase);
});

app.get('/api/cases', requirePermission('canViewCases'), (req, res) => {
  const { page, limit } = getPagination(req.query, { defaultLimit: 25, maxLimit: 100 });

  let filtered = req.query.alertId
    ? caseStore.filter((item) => String(item.alertId) === String(req.query.alertId))
    : caseStore;

  // Filter by status
  if (req.query.status && req.query.status !== 'all') {
    filtered = filtered.filter((item) => item.status === req.query.status);
  }

  // Filter by severity
  if (req.query.severity && req.query.severity !== 'all') {
    filtered = filtered.filter((item) => item.severity === req.query.severity);
  }

  // Search by title or assignee
  if (req.query.q) {
    const q = req.query.q.toLowerCase();
    filtered = filtered.filter((item) =>
      item.title?.toLowerCase().includes(q) ||
      item.assignee?.toLowerCase().includes(q) ||
      item.id?.toLowerCase().includes(q)
    );
  }

  const data = filtered.slice((page - 1) * limit, page * limit);
  return ok(res, data, {
    pagination: {
      page,
      limit,
      total: filtered.length,
      totalPages: Math.ceil(filtered.length / limit),
    },
  });
});

// GET /api/cases/:id — single case
app.get('/api/cases/:id', requirePermission('canViewCases'), (req, res) => {
  const found = caseStore.find((item) => item.id === req.params.id);
  if (!found) return fail(res, 404, `Case ${req.params.id} not found`);
  return ok(res, found);
});

// GET /api/cases/:id/report — generate PDF incident report
app.get('/api/cases/:id/report', requirePermission('canViewCases'), async (req, res) => {
  const caseData = caseStore.find((item) => item.id === req.params.id);
  if (!caseData) return fail(res, 404, `Case ${req.params.id} not found`);

  try {
    const { generateIncidentReport } = await import('./reportGenerator.js');

    // Gather related data
    const alertData  = getStoredAlerts().find((a) => String(a.id) === String(caseData.alertId)) ?? null;
    const auditData  = queryAuditLog({ q: caseData.id, limit: 100 }).data;
    const actionData = getActionLogForAlert(caseData.alertId) ?? [];

    audit({
      category:   'case',
      action:     'case.report_generated',
      actor:      req.user?.email ?? 'unknown',
      actorRole:  req.user?.role  ?? 'unknown',
      target:     caseData.id,
      targetType: 'case',
      detail:     `PDF incident report generated for case ${caseData.id}`,
      ip:         req.ip,
      outcome:    'success',
    });

    generateIncidentReport(caseData, alertData, auditData, actionData, res);
  } catch (err) {
    console.error('Report generation error:', err.message);
    if (!res.headersSent) {
      res.status(500).json({ success: false, error: `Report generation failed: ${err.message}` });
    }
  }
});

// PUT /api/cases/:id — update status, assignee, notes; add a comment
app.put('/api/cases/:id', requirePermission('canUpdateCases'), (req, res) => {
  const found = caseStore.find((item) => item.id === req.params.id);
  if (!found) return fail(res, 404, `Case ${req.params.id} not found`);

  const { status, assignee, notes, comment } = req.body ?? {};
  const actor = req.user?.email ?? req.body.actor ?? 'unknown';

  // Apply field updates
  if (status !== undefined) {
    const VALID_STATUSES = ['open', 'in_progress', 'resolved', 'closed'];
    if (!VALID_STATUSES.includes(status)) {
      return fail(res, 400, `Invalid status. Must be one of: ${VALID_STATUSES.join(', ')}`);
    }
    found.status = status;
  }
  if (assignee !== undefined) found.assignee = assignee;
  if (notes    !== undefined) found.notes    = notes;

  // Append a comment to the timeline
  if (comment?.trim()) {
    if (!Array.isArray(found.comments)) found.comments = [];
    found.comments.push({
      id:        `CMT-${Date.now()}`,
      author:    actor,
      text:      comment.trim(),
      createdAt: new Date().toISOString(),
    });
  }

  found.updatedAt = new Date().toISOString();
  clearResponseCache();

  audit({
    category:   'case',
    action:     'case.updated',
    actor,
    actorRole:  req.user?.role ?? 'unknown',
    target:     found.id,
    targetType: 'case',
    detail:     `Updated case ${found.id}${status ? ` → status: ${status}` : ''}${assignee ? ` → assigned: ${assignee}` : ''}${comment ? ' (comment added)' : ''}`,
    metadata:   { caseId: found.id, status, assignee, hasComment: Boolean(comment) },
    ip:         req.ip,
    outcome:    'success',
  });

  // Emit real-time update to all connected clients
  io.emit('case_updated', found);

  return ok(res, found);
});

// ── Audit log endpoints ───────────────────────────────────────────────────────

// GET /api/audit — query audit log with filters (manager+)
app.get('/api/audit', requirePermission('canViewAuditLog'), (req, res) => {
  const result = queryAuditLog(req.query);
  res.json({ success: true, ...result, timestamp: new Date().toISOString() });
});

// GET /api/audit/stats — summary statistics (manager+)
app.get('/api/audit/stats', requirePermission('canViewAuditLog'), (req, res) => {
  res.json({ success: true, data: getAuditStats() });
});

// ── Detection Engine management ───────────────────────────────────────────────

// GET /api/engine/stats
app.get('/api/engine/stats', (req, res) => {
  res.json({ success: true, data: getEngineStats() });
});

// GET /api/engine/rules — list all single-event rules
app.get('/api/engine/rules', (req, res) => {
  res.json({ success: true, data: getAllRules() });
});

// GET /api/engine/rules/:id — single rule
app.get('/api/engine/rules/:id', (req, res) => {
  const rule = getRuleById(req.params.id);
  if (!rule) return res.status(404).json({ success: false, error: 'Rule not found' });
  res.json({ success: true, data: rule });
});

// GET /api/engine/correlation-rules — list all correlation rules
app.get('/api/engine/correlation-rules', (req, res) => {
  res.json({ success: true, data: getCorrelationRules() });
});

// POST /api/engine/run — manually trigger a detection run against mock logs (admin only)
app.post('/api/engine/run', requirePermission('canTriggerEngine'), (req, res) => {
  const raw    = req.body.logs ?? buildTestLogBatch();
  const logs   = normalizeBatch(Array.isArray(raw) ? raw : [raw]);
  const result = runEngine(logs);
  res.json({ success: true, data: result });
});

// GET /api/engine/alerts — alerts generated by the engine (in-memory)
app.get('/api/engine/alerts', (req, res) => {
  res.json({ success: true, data: getStoredAlerts() });
});

// GET /api/engine/dedup-stats — deduplication statistics
app.get('/api/engine/dedup-stats', (req, res) => {
  res.json({ success: true, data: getDedupStats() });
});

// GET /api/engine/correlation-rules — list all correlation rules with metadata
app.get('/api/engine/correlation-rules-detail', (req, res) => {
  const rules = getCorrelationRules();
  res.json({
    success: true,
    data: rules.map((r) => ({
      id:             r.id,
      name:           r.name,
      description:    r.description,
      severity:       r.severity,
      enabled:        r.enabled,
      window_seconds: r.window_seconds,
      group_by:       r.group_by,
      steps:          r.steps?.map((s) => ({ id: s.id, label: s.label, must_follow: s.must_follow })),
      tags:           r.tags,
    })),
    count: rules.length,
  });
});

// GET /api/engine/correlated-alerts — alerts that were generated by the correlation engine
app.get('/api/engine/correlated-alerts', (req, res) => {
  const all = getStoredAlerts();
  const correlated = all.filter((a) => a.isCorrelation === true);
  res.json({ success: true, data: correlated, count: correlated.length });
});

// POST /api/engine/reload — hot-reload rules.json without restarting (admin only)
app.post('/api/engine/reload', requirePermission('canManageRules'), (req, res) => {
  try {
    loadRules();
    audit({ category: 'system', action: 'system.rules_reloaded', actor: req.body.actor ?? 'system', detail: 'Detection rules reloaded', ip: req.ip });
    res.json({ success: true, message: 'Rules reloaded', stats: getEngineStats() });
  } catch (err) {
    res.status(500).json({ success: false, error: err.message });
  }
});

// ── Normalizer ────────────────────────────────────────────────────────────────

// GET /api/normalizer/stats — normalizer throughput and parser breakdown
app.get('/api/normalizer/stats', (req, res) => {
  res.json({ success: true, data: getNormalizerStats() });
});

// POST /api/normalizer/normalize — normalize a single log or batch (preview)
app.post('/api/normalizer/normalize', (req, res) => {
  const input = req.body;
  if (!input) return res.status(400).json({ success: false, error: 'Request body required' });
  const raw    = Array.isArray(input) ? input : [input];
  const result = normalizeBatch(raw);
  res.json({ success: true, data: result, count: result.length });
});

// ── Threat Intelligence ───────────────────────────────────────────────────────

// GET /api/threat-intel/ip/:ip — look up a single IP
app.get('/api/threat-intel/ip/:ip', async (req, res) => {
  try {
    const result = await lookupIp(req.params.ip);
    res.json({ success: true, data: result });
  } catch (err) {
    res.status(500).json({ success: false, error: err.message });
  }
});

// POST /api/threat-intel/batch — look up multiple IPs at once
// Body: { ips: ["1.2.3.4", "5.6.7.8"] }
app.post('/api/threat-intel/batch', async (req, res) => {
  const { ips } = req.body ?? {};
  if (!Array.isArray(ips) || ips.length === 0) {
    return res.status(400).json({ success: false, error: '"ips" array required' });
  }
  if (ips.length > 50) {
    return res.status(400).json({ success: false, error: 'Max 50 IPs per batch' });
  }
  try {
    const map    = await lookupBatch(ips);
    const result = Object.fromEntries(map);
    res.json({ success: true, data: result, count: map.size });
  } catch (err) {
    res.status(500).json({ success: false, error: err.message });
  }
});

// GET /api/threat-intel/stats — cache hit rate, provider info
app.get('/api/threat-intel/stats', (req, res) => {
  res.json({ success: true, data: getThreatIntelStats() });
});

// POST /api/threat-intel/flush — clear the IP reputation cache (admin only)
app.post('/api/threat-intel/flush', requirePermission('canTriggerEngine'), (req, res) => {
  flushCache();
  res.json({ success: true, message: 'Threat intel cache flushed' });
});

// ── Analytics ─────────────────────────────────────────────────────────────────

// GET /api/analytics — full analytics snapshot (manager+)
// Supports ?hours=1|6|24|168 (default 24)
app.get('/api/analytics', requirePermission('canViewAnalytics'), (req, res) => {
  const hours    = Number(req.query.hours) || 24;
  const cacheKey = `analytics:${hours}`;
  const cached   = getCached(cacheKey);
  if (cached) return ok(res, cached, { cached: true });
  const data = getAnalytics(hours);
  setCached(cacheKey, data, 10000); // 10s TTL
  return ok(res, data, { cached: false });
});

// ── Prioritized alerts ────────────────────────────────────────────────────────

// GET /api/alerts/prioritized — alerts sorted by computed priority score
// Supports query params: severity, status, ip, q, date_from, date_to,
//                        correlated, min_score, max_score
app.get('/api/alerts/prioritized', async (req, res) => {
  try {
    const cacheKey = `alerts:prioritized:${JSON.stringify(req.query ?? {})}`;
    const cached = getCached(cacheKey);
    if (cached) return ok(res, cached.data, { ...cached.meta, cached: true });

    // Get base alerts (from ES or mock)
    const filters = {};
    if (req.query.severity) filters.severity = req.query.severity;
    if (req.query.status)   filters.status   = req.query.status;

    let alerts = [];
    try {
      const { getAlerts } = await import('./elasticsearch.js');
      const result = await getAlerts(filters);
      if (result.success && result.data?.length) alerts = result.data;
    } catch { /* fall through */ }

    if (alerts.length === 0) alerts = getStoredAlerts();

    // When running in mock/dev mode with no real alerts yet, seed with generated ones
    if (alerts.length === 0 && ALLOW_MOCK_DATA) {
      const { generateAlerts } = await import('./mockData.js');
      alerts = generateAlerts(12);
    }

    // Optionally enrich with threat intel (best-effort, non-blocking)
    const { lookupBatch } = await import('./threatIntel/index.js');
    const ips = [...new Set(alerts.map((a) => a.source ?? a.source_ip).filter(Boolean))];
    let threatMap = new Map();
    try {
      threatMap = await lookupBatch(ips.slice(0, 20)); // cap to avoid rate limits
    } catch { /* ignore */ }

    let prioritized = prioritizeAlerts(alerts, threatMap).map((a) => ({
      ...a,
      priorityLabel: scoreToPriorityLabel(a.priorityScore),
    }));

    // ── In-memory post-filters ─────────────────────────────────────────────
    const { ip, q, date_from, date_to, correlated, min_score, max_score } = req.query;

    // IP filter — match source or source_ip
    if (ip?.trim()) {
      const ipLower = ip.trim().toLowerCase();
      const isWildcard = ipLower.includes('*');
      if (isWildcard) {
        const pattern = new RegExp('^' + ipLower.replace(/\*/g, '.*') + '$');
        prioritized = prioritized.filter((a) =>
          pattern.test((a.source ?? a.source_ip ?? '').toLowerCase())
        );
      } else {
        prioritized = prioritized.filter((a) =>
          (a.source ?? a.source_ip ?? '').toLowerCase().includes(ipLower)
        );
      }
    }

    // Keyword search — title, description, source, tags
    if (q?.trim()) {
      const terms = q.trim().toLowerCase().split(/\s+/).filter(Boolean);
      prioritized = prioritized.filter((a) => {
        const haystack = [
          a.title, a.description, a.source, a.source_ip,
          ...(a.tags ?? []),
        ].join(' ').toLowerCase();
        return terms.every((t) => haystack.includes(t));
      });
    }

    // Date range filter
    if (date_from) {
      const from = new Date(date_from).getTime();
      prioritized = prioritized.filter((a) => {
        const ts = new Date(a.timestamp ?? a.lastSeen ?? 0).getTime();
        return ts >= from;
      });
    }
    if (date_to) {
      const to = new Date(date_to).getTime();
      prioritized = prioritized.filter((a) => {
        const ts = new Date(a.timestamp ?? a.lastSeen ?? 0).getTime();
        return ts <= to;
      });
    }

    // Correlated-only filter
    if (correlated === 'true') {
      prioritized = prioritized.filter((a) => a.isCorrelation === true);
    }

    // Score range filter
    if (min_score !== undefined) {
      const min = Number(min_score);
      if (!isNaN(min)) prioritized = prioritized.filter((a) => (a.priorityScore ?? 0) >= min);
    }
    if (max_score !== undefined) {
      const max = Number(max_score);
      if (!isNaN(max)) prioritized = prioritized.filter((a) => (a.priorityScore ?? 0) <= max);
    }

    const payload = {
      data: prioritized,
      meta: {
        count:  prioritized.length,
        source: alerts.length === 0 ? 'mock' : 'live',
        // Return facet counts for the filter panel
        facets: {
          severities: ['critical', 'high', 'medium', 'low'].map((s) => ({
            key: s,
            count: prioritized.filter((a) => a.severity === s).length,
          })),
          statuses: ['active', 'investigating', 'resolved'].map((s) => ({
            key: s,
            count: prioritized.filter((a) => a.status === s).length,
          })),
          correlated: prioritized.filter((a) => a.isCorrelation).length,
        },
      },
    };
    setCached(cacheKey, payload, 5000);
    return ok(res, payload.data, { ...payload.meta, cached: false });
  } catch (err) {
    res.status(500).json({ success: false, error: err.message });
  }
});

// ── Incident Timeline ─────────────────────────────────────────────────────────

// GET /api/timeline/ips — list of IPs that have timeline data
app.get('/api/timeline/ips', (req, res) => {
  res.json({ success: true, data: getTimelineIps() });
});

// GET /api/timeline/:ip — full event timeline for a specific IP
app.get('/api/timeline/:ip', (req, res) => {
  const ip = decodeURIComponent(req.params.ip);
  const events = getTimelineForIp(ip);
  res.json({ success: true, ip, data: events, count: events.length });
});

// ── Response Engine ───────────────────────────────────────────────────────────

// GET /api/response/rules — list all response rules
app.get('/api/response/rules', (req, res) => {
  res.json({ success: true, data: getResponseRules() });
});

// GET /api/response/stats — action counts and recent activity
app.get('/api/response/stats', (req, res) => {
  res.json({ success: true, data: getResponseStats() });
});

// GET /api/response/actions — full action log (newest first)
app.get('/api/response/actions', (req, res) => {
  const { page, limit } = getPagination(req.query, { defaultLimit: 50, maxLimit: 200 });
  const allActions = getActionLog();
  const data = allActions.slice((page - 1) * limit, page * limit);
  return ok(res, data, {
    pagination: {
      page,
      limit,
      total: allActions.length,
      totalPages: Math.ceil(allActions.length / limit),
    },
  });
});

// GET /api/response/actions/alert/:alertId — actions for a specific alert
app.get('/api/response/actions/alert/:alertId', (req, res) => {
  const actions = getActionLogForAlert(req.params.alertId);
  res.json({ success: true, data: actions });
});

// GET /api/response/blocked-ips — current simulated block list
app.get('/api/response/blocked-ips', (req, res) => {
  const list = [...blockedIps.entries()].map(([ip, info]) => ({ ip, ...info }));
  res.json({ success: true, data: list, count: list.length });
});

// GET /api/response/flagged-accounts — current simulated flagged accounts
app.get('/api/response/flagged-accounts', (req, res) => {
  const list = [...flaggedAccounts.entries()].map(([user, info]) => ({ user, ...info }));
  res.json({ success: true, data: list, count: list.length });
});

// POST /api/response/action — manually trigger an action against an alert
// Body: { alertId, action }
app.post('/api/response/action', (req, res) => {
  const { alertId, action } = req.body ?? {};
  if (!alertId || !action) {
    return fail(res, 400, '"alertId" and "action" are required');
  }

  // Find the alert in the store
  const alerts = getStoredAlerts();
  const alert  = alerts.find((a) => String(a.id) === String(alertId));

  if (!alert) {
    // Build a minimal alert object from the request body for manual actions
    const minimalAlert = {
      id:       alertId,
      title:    req.body.title    ?? 'Manual Action',
      severity: req.body.severity ?? 'high',
      source:   req.body.source   ?? 'unknown',
      status:   'active',
    };
    const result = executeManualAction(action, minimalAlert);
    return result.success ? ok(res, result.data) : fail(res, 400, result.error || 'Manual action failed');
  }

  const result = executeManualAction(action, alert);

  if (result.success) {
    audit({
      category:   'response',
      action:     `response.${action}`,
      actor:      req.body.actor     ?? 'unknown',
      actorRole:  req.body.actorRole ?? 'unknown',
      target:     result.data?.target ?? String(alertId),
      targetType: result.data?.targetType ?? 'alert',
      detail:     result.data?.description ?? `Manual response action "${action}" on alert #${alertId}`,
      metadata:   { alertId, action, simulated: true },
      severity:   ['block_ip','isolate_host','generate_critical_alert'].includes(action) ? 'critical' : 'warning',
      ip:         req.ip,
      outcome:    'success',
    });
  }
  if (result.success) clearResponseCache();
  return result.success ? ok(res, result.data) : fail(res, 400, result.error || 'Manual action failed');
});

// POST /api/response/reload — hot-reload responseRules.json
app.post('/api/response/reload', (req, res) => {
  loadResponseRules();
  res.json({ success: true, message: 'Response rules reloaded', count: getResponseRules().length });
});

// POST /api/notifications/test — send a test email to verify configuration
app.post('/api/notifications/test', async (req, res) => {
  try {
    const result = await sendTestEmail();
    if (result.success) {
      res.json({ success: true, message: `Test email sent to ${result.to}` });
    } else {
      res.json({ success: false, error: result.error ?? 'Email not configured' });
    }
  } catch (err) {
    res.status(500).json({ success: false, error: err.message });
  }
});

// GET /api/notifications/status — check email configuration
app.get('/api/notifications/status', (req, res) => {
  res.json({
    success: true,
    data: {
      emailConfigured: isEmailConfigured(),
      emailHost:       process.env.EMAIL_HOST ?? null,
      emailUser:       process.env.EMAIL_USER ?? null,
      emailTo:         process.env.EMAIL_TO ?? process.env.EMAIL_USER ?? null,
      webhooks:        getWebhookStatus(),
    },
  });
});

// POST /api/notifications/webhook/test — send a test webhook notification
app.post('/api/notifications/webhook/test', async (req, res) => {
  const { target = 'both' } = req.body ?? {};
  try {
    const result = await sendTestWebhook(target);
    res.json(result);
  } catch (err) {
    res.status(500).json({ success: false, error: err.message });
  }
});

// POST /api/logs/ingest — ingest raw logs from any source, normalize, run engine
app.post('/api/logs/ingest', async (req, res) => {
  const input = req.body;
  if (!input) return res.status(400).json({ success: false, error: 'Request body required' });

  const raw        = Array.isArray(input) ? input : [input];
  const normalized = normalizeBatch(raw);
  const engineResult = runEngine(normalized);
  clearResponseCache();

  // Emit real-time log events to connected clients
  try {
    for (const log of normalized) {
      io.emit('new_log', {
        timestamp: new Date().toISOString(),
        log,
      });
    }
  } catch {
    // best-effort; don't fail ingestion
  }

  // If Elasticsearch is available, index the normalized logs
  let esIndexed = 0;
  try {
    const { esClient } = await import('./elasticsearch.js');
    const today = new Date().toISOString().split('T')[0];
    for (const log of normalized) {
      await esClient.index({
        index: `logs-${today}`,
        document: {
          '@timestamp':       log.timestamp,
          'source.ip':        log.source_ip,
          'event.action':     log.event_type,
          'event.outcome':    log.status === 'allowed' ? 'success' : 'failure',
          'log.level':        log.level,
          'alert.severity':   log.severity,
          'service.name':     log.source,
          'message':          log.message,
          'user.name':        log.user,
          'destination.ip':   log.destination_ip,
          'destination.port': log.destination_port,
          'network.protocol': log.protocol,
          'network.bytes_in': log.bytes_in,
          'network.bytes_out':log.bytes_out,
          'network.direction':log.direction,
          'tags':             log.tags,
          'normalizer':       log.normalizer,
          // Full canonical doc also stored flat for easy querying
          ...log,
        },
      });
      esIndexed++;
    }
  } catch {
    // ES offline — engine still ran, just not persisted
  }

  res.json({
    success:     true,
    received:    raw.length,
    normalized:  normalized.length,
    esIndexed,
    engine:      engineResult,
  });
});

// ── Legacy / existing routes ──────────────────────────────────────────────────

app.get('/api/stats', async (req, res) => {
  try {
    const [logsCount, alertsCount, suspiciousIPs] = await Promise.all([
      getTotalLogsCount(), getTotalAlertsCount(), getSuspiciousIPsCount(),
    ]);
    res.json({
      success: true,
      data: [
        { title: 'Total Logs',     value: logsCount.success     ? logsCount.count.toLocaleString()    : '156,429', change: '+8.2%', trend: 'up',      color: '#3b82f6', icon: '📊' },
        { title: 'Active Alerts',  value: alertsCount.success   ? alertsCount.count.toString()        : String(getStoredAlerts().filter(a => a.status === 'active').length), change: '-5', trend: 'down', color: '#ef4444', icon: '🚨' },
        { title: 'Suspicious IPs', value: suspiciousIPs.success ? suspiciousIPs.count.toString()      : '47',      change: '+12',   trend: 'up',      color: '#f59e0b', icon: '🌐' },
        { title: 'System Status',  value: 'Healthy',                                                               change: '99.8%', trend: 'neutral', color: '#10b981', icon: '✓'  },
      ],
      timestamp: new Date().toISOString(),
    });
  } catch (err) {
    res.status(500).json({ success: false, error: 'Failed to fetch statistics' });
  }
});

app.get('/api/logs', async (req, res) => {
  try {
    const { page, limit } = getPagination(req.query, { defaultLimit: 50, maxLimit: 200 });
    const filters = pickQuery(req.query, ['level', 'source', 'ip']);
    const cacheKey = `logs:${JSON.stringify({ page, limit, filters })}`;
    const cached = getCached(cacheKey);
    if (cached) return ok(res, cached.data, { ...cached.meta, cached: true });
    const result = await getLogs(page, limit, filters);
    if (result.success) {
      const payload = {
        data: result.data,
        meta: {
        pagination: { page: result.page, limit: result.limit, total: result.total, totalPages: result.totalPages },
        },
      };
      setCached(cacheKey, payload, 5000);
      return ok(res, payload.data, { ...payload.meta, cached: false });
    } else {
      if (ALLOW_MOCK_DATA) {
        const data = generateLogs(limit);
        return ok(res, data, { pagination: { page, limit, total: 100, totalPages: Math.ceil(100 / limit) }, source: 'mock' });
      }
      return fail(res, 503, 'Elasticsearch is offline — no real logs available');
    }
  } catch {
    if (ALLOW_MOCK_DATA) {
      const { page, limit } = getPagination(req.query, { defaultLimit: 50, maxLimit: 200 });
      return ok(res, generateLogs(limit), { pagination: { page, limit, total: 100, totalPages: Math.ceil(100 / limit) }, source: 'mock' });
    }
    return fail(res, 503, 'Elasticsearch is offline — no real logs available');
  }
});

// GET /api/logs/search — advanced search with full ES query support
// Must be registered BEFORE /api/logs/recent so Express matches it first
app.get('/api/logs/search', async (req, res) => {
  try {
    const cacheKey = `logs:search:${JSON.stringify(req.query ?? {})}`;
    const cached = getCached(cacheKey);
    if (cached) return ok(res, cached.data, { ...cached.meta, cached: true });
    const result = await searchLogs(req.query);
    if (result.success) {
      const payload = {
        data: result.data,
        meta: {
      pagination: { page: result.page, limit: result.limit, total: result.total, totalPages: result.totalPages },
      facets: result.facets,
      took: result.took,
        },
      };
      setCached(cacheKey, payload, 5000);
      return ok(res, payload.data, { ...payload.meta, cached: false });
    }
    if (ALLOW_MOCK_DATA) {
      const fallback = searchLogsMock(req.query);
      return ok(res, fallback.data, {
        pagination: { page: fallback.page, limit: fallback.limit, total: fallback.total, totalPages: fallback.totalPages },
        facets: fallback.facets,
        took: fallback.took,
        source: 'mock',
      });
    }
    return fail(res, 503, 'Elasticsearch is offline — search unavailable');
  } catch {
    if (ALLOW_MOCK_DATA) {
      const fallback = searchLogsMock(req.query);
      return ok(res, fallback.data, {
        pagination: { page: fallback.page, limit: fallback.limit, total: fallback.total, totalPages: fallback.totalPages },
        facets: fallback.facets,
        took: fallback.took,
        source: 'mock',
      });
    }
    return fail(res, 503, 'Elasticsearch is offline — search unavailable');
  }
});

app.get('/api/logs/recent', async (req, res) => {
  try {
    const limit  = parseInt(req.query.limit) || 6;
    const result = await getRecentSecurityEvents(limit);
    result.success
      ? res.json({ success: true, data: result.data, timestamp: result.timestamp })
      : res.json({ success: true, data: generateRecentLogs(limit) });
  } catch {
    res.json({ success: true, data: generateRecentLogs(6) });
  }
});

app.get('/api/alerts', async (req, res) => {
  try {
    const { page, limit } = getPagination(req.query, { defaultLimit: 50, maxLimit: 200 });
    const cacheKey = `alerts:${JSON.stringify({ page, limit, query: req.query ?? {} })}`;
    const cached = getCached(cacheKey);
    if (cached) return ok(res, cached.data, { ...cached.meta, cached: true });
    const filters = {};
    if (req.query.severity) filters.severity = req.query.severity;
    if (req.query.status)   filters.status   = req.query.status;
    const result = await getAlerts(page, limit, filters);
    if (result.success) {
      const payload = {
        data: result.data ?? [],
        meta: {
          pagination: { page: result.page ?? page, limit: result.limit ?? limit, total: result.count ?? 0, totalPages: result.totalPages ?? 0 },
        },
      };
      setCached(cacheKey, payload, 5000);
      return ok(res, payload.data, { ...payload.meta, cached: false });
    }
    let fallbackAlerts = getStoredAlerts();
    if (fallbackAlerts.length === 0 && ALLOW_MOCK_DATA) {
      fallbackAlerts = generateAlerts(12);
    }
    const paged = fallbackAlerts.slice((page - 1) * limit, page * limit);
    return ok(res, paged, {
      pagination: { page, limit, total: fallbackAlerts.length, totalPages: Math.ceil(fallbackAlerts.length / limit) },
      source: fallbackAlerts.length > 0 ? 'memory' : 'mock',
    });
  } catch {
    const { page, limit } = getPagination(req.query, { defaultLimit: 50, maxLimit: 200 });
    let fallbackAlerts = getStoredAlerts();
    if (fallbackAlerts.length === 0 && ALLOW_MOCK_DATA) {
      fallbackAlerts = generateAlerts(12);
    }
    const paged = fallbackAlerts.slice((page - 1) * limit, page * limit);
    return ok(res, paged, {
      pagination: { page, limit, total: fallbackAlerts.length, totalPages: Math.ceil(fallbackAlerts.length / limit) },
      source: 'mock',
    });
  }
});

app.get('/api/charts/logs-timeline', async (req, res) => {
  try {
    const hours  = parseInt(req.query.hours) || 24;
    const result = await getLogsTimeline(hours);
    if (result.success) {
      return ok(res, result.data, { period: result.period });
    }

    // ES offline fallback — generate a lightweight synthetic timeline
    const points = [];
    const now = Date.now();
    const buckets = Math.min(48, Math.max(6, hours));
    const stepMs = Math.floor((hours * 60 * 60 * 1000) / buckets);
    for (let i = buckets - 1; i >= 0; i--) {
      const ts = new Date(now - i * stepMs);
      points.push({
        hour: ts.toISOString().slice(11, 16),
        value: Math.floor(20 + (Math.random() * 120)),
        timestamp: ts.toISOString(),
        _mock: true,
      });
    }
    return ok(res, points, { period: `${hours} hours`, source: 'mock' });
  } catch (err) {
    return fail(res, 500, 'Failed to fetch timeline data', err?.message);
  }
});

app.get('/api/charts/alerts-severity', async (req, res) => {
  try {
    const result = await getAlertsSeverityDistribution();
    if (result.success) return ok(res, result.data);

    // ES offline fallback — stable severity buckets
    const fallback = [
      { label: 'Critical', value: Math.floor(Math.random() * 8),  color: '#C0392B' },
      { label: 'High',     value: Math.floor(Math.random() * 18), color: '#E74C3C' },
      { label: 'Medium',   value: Math.floor(Math.random() * 28), color: '#F39C12' },
      { label: 'Low',      value: Math.floor(Math.random() * 40), color: '#3498DB' },
      { label: 'Info',     value: Math.floor(Math.random() * 25), color: '#95a5a6' },
    ];
    return ok(res, fallback, { source: 'mock' });
  } catch (err) {
    return fail(res, 500, 'Failed to fetch severity data', err?.message);
  }
});

// POST /api/alerts/simulate — push a single engine-generated alert (admin only)
app.post('/api/alerts/simulate', requirePermission('canTriggerEngine'), (req, res) => {
  const logs   = buildTestLogBatch();
  const result = runEngine(logs);
  res.json({ success: true, data: result });
});

// ── RBAC endpoints ────────────────────────────────────────────────────────────

// GET /api/rbac/permissions — return the full permission matrix (admin only)
app.get('/api/rbac/permissions', requirePermission('canManageUsers'), (req, res) => {
  return ok(res, getRolePermissions());
});

// GET /api/rbac/my-permissions — return the current user's permissions
app.get('/api/rbac/my-permissions', (req, res) => {
  if (!REQUIRE_AUTH) {
    return ok(res, { role: 'admin', permissions: Object.keys(getRolePermissions()) });
  }
  const role = req.user?.role ?? 'viewer';
  const allPerms = getRolePermissions();
  const myPerms  = Object.entries(allPerms)
    .filter(([, roles]) => roles.includes(role))
    .map(([perm]) => perm);
  return ok(res, { role, permissions: myPerms });
});

// GET /api/users — list demo users (manager+)
app.get('/api/users', requirePermission('canManageUsers'), (req, res) => {
  const demoUsers = [
    { id: 1, email: 'admin@siem.local',   name: 'Admin User',    role: 'admin',   initials: 'AU', status: 'active', lastLogin: new Date().toISOString() },
    { id: 2, email: 'analyst@siem.local', name: 'Jane Analyst',  role: 'analyst', initials: 'JA', status: 'active', lastLogin: new Date(Date.now() - 3600000).toISOString() },
    { id: 3, email: 'manager@siem.local', name: 'Mark Manager',  role: 'manager', initials: 'MM', status: 'active', lastLogin: new Date(Date.now() - 7200000).toISOString() },
    { id: 4, email: 'viewer@siem.local',  name: 'Victor Viewer', role: 'viewer',  initials: 'VV', status: 'active', lastLogin: new Date(Date.now() - 86400000).toISOString() },
  ];
  return ok(res, demoUsers, { count: demoUsers.length });
});

app.use((req, res) => res.status(404).json({ success: false, error: 'Endpoint not found' }));

// ─── Start ────────────────────────────────────────────────────────────────────
let mockSimulatorInterval = null;

// Retry listen on EADDRINUSE — happens when `node --watch` restarts before
// the OS releases the port. Retry up to 10 times with a 500 ms gap.
http.on('error', (err) => {
  if (err.code === 'EADDRINUSE') {
    console.warn(`⚠️  Port ${PORT} busy — retrying in 500 ms…`);
    setTimeout(() => {
      http.close();
      http.listen(PORT);
    }, 500);
  } else {
    console.error('HTTP server error:', err);
    process.exit(1);
  }
});

http.listen(PORT, async () => {
  console.log(`\n🚀 SIEM Dashboard API  →  http://localhost:${PORT}`);
  console.log(`🔌 WebSocket (Socket.IO) on the same port`);
  console.log(`\n📋 Detection Engine endpoints:`);
  console.log(`   GET  /api/engine/stats`);
  console.log(`   GET  /api/engine/rules`);
  console.log(`   GET  /api/engine/rules/:id`);
  console.log(`   GET  /api/engine/correlation-rules`);
  console.log(`   GET  /api/engine/alerts`);
  console.log(`   POST /api/engine/run`);
  console.log(`   POST /api/engine/reload`);
  console.log(`\n🔄 Normalizer endpoints:`);
  console.log(`   GET  /api/normalizer/stats`);
  console.log(`   POST /api/normalizer/normalize`);
  console.log(`   POST /api/logs/ingest`);
  console.log(`\n🔍 Threat Intelligence endpoints:`);
  console.log(`   GET  /api/threat-intel/ip/:ip`);
  console.log(`   POST /api/threat-intel/batch`);
  console.log(`   GET  /api/threat-intel/stats`);
  console.log(`   POST /api/threat-intel/flush\n`);

  try {
    const connection = await checkConnection();
    if (connection.success) {
      console.log(`✅ Elasticsearch: Connected (${connection.version})`);
    } else {
      console.log(`⚠️  Elasticsearch offline`);
      mockSimulatorInterval = startMockSimulator();
    }
  } catch {
    console.log(`⚠️  Elasticsearch offline`);
    mockSimulatorInterval = startMockSimulator();
  }
});

// ─── Graceful shutdown ────────────────────────────────────────────────────────
// Closes the HTTP server (releases the port) before the process exits.
// This is critical for `node --watch` on Windows — without it the port stays
// bound between restarts and the next start fails with EADDRINUSE.

function shutdown(signal) {
  console.log(`\n🛑 ${signal} received — shutting down gracefully…`);

  // Stop mock simulator timers
  if (mockSimulatorInterval) {
    clearInterval(mockSimulatorInterval.logInterval   ?? mockSimulatorInterval);
    clearInterval(mockSimulatorInterval.engineInterval ?? null);
  }

  // Close Socket.IO (stops accepting new WS connections)
  io.close();

  // Close the HTTP server — this releases port 3001
  http.close(() => {
    console.log('✅ HTTP server closed');
    process.exit(0);
  });

  // Force-exit after 3 s if something hangs
  setTimeout(() => process.exit(1), 3000).unref();
}

process.on('SIGINT',  () => shutdown('SIGINT'));
process.on('SIGTERM', () => shutdown('SIGTERM'));
// SIGUSR2 is sent by `node --watch` before restarting on some platforms
process.on('SIGUSR2', () => shutdown('SIGUSR2'));
