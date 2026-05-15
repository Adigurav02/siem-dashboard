/**
 * auth.js — Backend authentication & RBAC middleware.
 *
 * Roles (least → most privileged):
 *   viewer → analyst → manager → admin
 *
 * Usage:
 *   requireAuth          — any authenticated user
 *   requireRole('admin') — exact role match
 *   requireAnyRole('analyst', 'admin') — any of the listed roles
 *   requirePermission('canManageUsers') — permission-based check
 */

import crypto from 'crypto';

const SESSION_TTL_MS = 8 * 60 * 60 * 1000; // 8 hours
const REQUIRE_AUTH   = process.env.REQUIRE_AUTH === 'true';

// ─── Role hierarchy ───────────────────────────────────────────────────────────

export const ROLES = {
  ADMIN:   'admin',
  ANALYST: 'analyst',
  MANAGER: 'manager',
  VIEWER:  'viewer',
};

// ─── Permission matrix (mirrors frontend auth.js) ─────────────────────────────

const ROLE_PERMISSIONS = {
  // Viewer
  canViewDashboard:     ['viewer', 'analyst', 'manager', 'admin'],
  canViewAlerts:        ['viewer', 'analyst', 'manager', 'admin'],
  canViewLogs:          ['viewer', 'analyst', 'manager', 'admin'],
  canViewTimeline:      ['viewer', 'analyst', 'manager', 'admin'],
  canViewMap:           ['viewer', 'analyst', 'manager', 'admin'],

  // Analyst
  canInvestigateAlerts: ['analyst', 'manager', 'admin'],
  canResolveAlerts:     ['analyst', 'manager', 'admin'],
  canCreateCases:       ['analyst', 'manager', 'admin'],
  canViewCases:         ['analyst', 'manager', 'admin'],
  canUpdateCases:       ['analyst', 'manager', 'admin'],
  canMarkFalsePositive: ['analyst', 'manager', 'admin'],
  canExportLogs:        ['analyst', 'manager', 'admin'],
  canViewRules:         ['analyst', 'manager', 'admin'],

  // Manager
  canViewAnalytics:     ['manager', 'admin'],
  canViewAuditLog:      ['manager', 'admin'],
  canManageUsers:       ['manager', 'admin'],

  // Admin only
  canViewSettings:      ['admin'],
  canManageRules:       ['admin'],
  canTriggerEngine:     ['admin'],
  canViewResponseEngine:['admin'],
};

// ─── Demo users ───────────────────────────────────────────────────────────────

const DEMO_USERS = [
  { email: 'admin@siem.local',   password: 'admin123',   role: 'admin',   name: 'Admin User',    initials: 'AU' },
  { email: 'analyst@siem.local', password: 'analyst123', role: 'analyst', name: 'Jane Analyst',  initials: 'JA' },
  { email: 'manager@siem.local', password: 'manager123', role: 'manager', name: 'Mark Manager',  initials: 'MM' },
  { email: 'viewer@siem.local',  password: 'viewer123',  role: 'viewer',  name: 'Victor Viewer', initials: 'VV' },
];

// ─── Session store ────────────────────────────────────────────────────────────

const sessions = new Map();

// ─── Helpers ──────────────────────────────────────────────────────────────────

export function isAuthRequired() {
  return REQUIRE_AUTH;
}

export function sanitizeUser(user) {
  const { password: _password, ...safe } = user;
  return safe;
}

export function authenticateUser(email, password) {
  const user = DEMO_USERS.find(
    (u) => u.email.toLowerCase() === String(email).toLowerCase() && u.password === password
  );
  return user ? sanitizeUser(user) : null;
}

export function createSession(user) {
  const token = crypto.randomBytes(24).toString('hex');
  sessions.set(token, {
    user,
    expiresAt: Date.now() + SESSION_TTL_MS,
  });
  return token;
}

export function revokeSession(token) {
  sessions.delete(token);
}

export function getSession(token) {
  if (!token) return null;
  const session = sessions.get(token);
  if (!session) return null;
  if (session.expiresAt < Date.now()) {
    sessions.delete(token);
    return null;
  }
  return session;
}

export function getTokenFromRequest(req) {
  const authHeader = req.headers.authorization || '';
  const bearer = authHeader.startsWith('Bearer ') ? authHeader.slice(7).trim() : null;
  return bearer || req.headers['x-auth-token'] || null;
}

// ─── Middleware ───────────────────────────────────────────────────────────────

/**
 * requireAuth — any authenticated user (or bypass if REQUIRE_AUTH=false).
 */
export function requireAuth(req, res, next) {
  if (!REQUIRE_AUTH) return next();
  const token   = getTokenFromRequest(req);
  const session = getSession(token);
  if (!session) {
    return res.status(401).json({
      success: false,
      data:    null,
      error:   { code: 'UNAUTHORIZED', message: 'Authentication required' },
      meta:    { timestamp: new Date().toISOString() },
    });
  }
  req.user      = session.user;
  req.authToken = token;
  return next();
}

/**
 * requireRole(...roles) — user must have one of the specified roles.
 *
 * Example:
 *   app.delete('/api/users/:id', requireAuth, requireRole('admin'), handler)
 */
export function requireRole(...roles) {
  return (req, res, next) => {
    if (!REQUIRE_AUTH) return next();
    const userRole = req.user?.role;
    if (!userRole || !roles.includes(userRole)) {
      return res.status(403).json({
        success: false,
        data:    null,
        error:   {
          code:    'FORBIDDEN',
          message: `Access denied. Required role(s): ${roles.join(', ')}. Your role: ${userRole ?? 'none'}`,
        },
        meta: { timestamp: new Date().toISOString() },
      });
    }
    return next();
  };
}

// Alias for readability
export const requireAnyRole = requireRole;

/**
 * requirePermission(perm) — user must hold the named permission.
 *
 * Example:
 *   app.post('/api/cases', requireAuth, requirePermission('canCreateCases'), handler)
 */
export function requirePermission(perm) {
  return (req, res, next) => {
    if (!REQUIRE_AUTH) return next();
    const userRole = req.user?.role;
    const allowed  = ROLE_PERMISSIONS[perm] ?? [];
    if (!userRole || !allowed.includes(userRole)) {
      return res.status(403).json({
        success: false,
        data:    null,
        error:   {
          code:       'FORBIDDEN',
          message:    `Permission denied: "${perm}"`,
          userRole:   userRole ?? 'none',
          permission: perm,
        },
        meta: { timestamp: new Date().toISOString() },
      });
    }
    return next();
  };
}

/**
 * Utility: check a permission programmatically (not as middleware).
 */
export function hasPermission(user, perm) {
  const allowed = ROLE_PERMISSIONS[perm] ?? [];
  return allowed.includes(user?.role);
}

/**
 * Expose the full permission map for introspection endpoints.
 */
export function getRolePermissions() {
  return ROLE_PERMISSIONS;
}
