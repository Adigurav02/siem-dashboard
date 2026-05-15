/**
 * auth.js — Frontend RBAC: roles, permissions, demo credentials.
 *
 * Roles (least → most privileged):
 *   viewer   → read-only access
 *   analyst  → investigate alerts, create cases
 *   manager  → manage users, view analytics
 *   admin    → full access (superset of all roles)
 */

// ─── Role constants ───────────────────────────────────────────────────────────

export const ROLES = {
  ADMIN:   'admin',
  ANALYST: 'analyst',
  MANAGER: 'manager',
  VIEWER:  'viewer',
};

// ─── Permission matrix ────────────────────────────────────────────────────────
// Each key is a permission string; value is the set of roles that hold it.

export const ROLE_PERMISSIONS = {
  // ── Viewer (read-only) ──────────────────────────────────────────────────────
  canViewDashboard:    [ROLES.VIEWER, ROLES.ANALYST, ROLES.MANAGER, ROLES.ADMIN],
  canViewAlerts:       [ROLES.VIEWER, ROLES.ANALYST, ROLES.MANAGER, ROLES.ADMIN],
  canViewLogs:         [ROLES.VIEWER, ROLES.ANALYST, ROLES.MANAGER, ROLES.ADMIN],
  canViewTimeline:     [ROLES.VIEWER, ROLES.ANALYST, ROLES.MANAGER, ROLES.ADMIN],
  canViewMap:          [ROLES.VIEWER, ROLES.ANALYST, ROLES.MANAGER, ROLES.ADMIN],

  // ── Analyst ─────────────────────────────────────────────────────────────────
  canInvestigateAlerts:[ROLES.ANALYST, ROLES.MANAGER, ROLES.ADMIN],
  canResolveAlerts:    [ROLES.ANALYST, ROLES.MANAGER, ROLES.ADMIN],
  canCreateCases:      [ROLES.ANALYST, ROLES.MANAGER, ROLES.ADMIN],
  canViewCases:        [ROLES.ANALYST, ROLES.MANAGER, ROLES.ADMIN],
  canUpdateCases:      [ROLES.ANALYST, ROLES.MANAGER, ROLES.ADMIN],
  canMarkFalsePositive:[ROLES.ANALYST, ROLES.MANAGER, ROLES.ADMIN],
  canExportLogs:       [ROLES.ANALYST, ROLES.MANAGER, ROLES.ADMIN],
  canViewRules:        [ROLES.ANALYST, ROLES.MANAGER, ROLES.ADMIN],

  // ── Manager ─────────────────────────────────────────────────────────────────
  canViewAnalytics:    [ROLES.MANAGER, ROLES.ADMIN],
  canViewAuditLog:     [ROLES.MANAGER, ROLES.ADMIN],
  canManageUsers:      [ROLES.MANAGER, ROLES.ADMIN],

  // ── Admin only ──────────────────────────────────────────────────────────────
  canViewSettings:     [ROLES.ADMIN],
  canManageRules:      [ROLES.ADMIN],
  canTriggerEngine:    [ROLES.ADMIN],
  canViewResponseEngine:[ROLES.ADMIN],
};

// ─── Permission check ─────────────────────────────────────────────────────────

/**
 * Returns true if the given user holds the requested permission.
 * @param {object|null} user  - user object with a `role` field
 * @param {string}      perm  - permission key from ROLE_PERMISSIONS
 */
export function can(user, perm) {
  if (!user?.role) return false;
  const allowed = ROLE_PERMISSIONS[perm];
  if (!allowed) return false;
  return allowed.includes(user.role);
}

/**
 * Returns true if the user has at least one of the given permissions.
 */
export function canAny(user, ...perms) {
  return perms.some((p) => can(user, p));
}

/**
 * Returns true if the user holds ALL of the given permissions.
 */
export function canAll(user, ...perms) {
  return perms.every((p) => can(user, p));
}

// ─── Role metadata (for UI display) ──────────────────────────────────────────

export const ROLE_META = {
  admin:   { label: 'Admin',   color: '#7c3aed', bg: '#ede9fe', description: 'Full system access'          },
  analyst: { label: 'Analyst', color: '#2563eb', bg: '#dbeafe', description: 'Investigate & create cases'  },
  manager: { label: 'Manager', color: '#0891b2', bg: '#cffafe', description: 'Manage users & analytics'    },
  viewer:  { label: 'Viewer',  color: '#059669', bg: '#d1fae5', description: 'Read-only access'            },
};

// ─── Demo user accounts ───────────────────────────────────────────────────────

const USERS = [
  { email: 'admin@siem.local',   password: 'admin123',   role: ROLES.ADMIN,   name: 'Admin User',    initials: 'AU' },
  { email: 'analyst@siem.local', password: 'analyst123', role: ROLES.ANALYST, name: 'Jane Analyst',  initials: 'JA' },
  { email: 'manager@siem.local', password: 'manager123', role: ROLES.MANAGER, name: 'Mark Manager',  initials: 'MM' },
  { email: 'viewer@siem.local',  password: 'viewer123',  role: ROLES.VIEWER,  name: 'Victor Viewer', initials: 'VV' },
];

export function authenticate(email, password) {
  const user = USERS.find(
    (u) => u.email.toLowerCase() === email.toLowerCase() && u.password === password
  );
  if (!user) return null;
  const { password: _pw, ...safeUser } = user;
  return safeUser;
}

export const DEMO_CREDENTIALS = [
  { role: 'Admin',   email: 'admin@siem.local',   password: 'admin123',   hint: 'Full access'         },
  { role: 'Analyst', email: 'analyst@siem.local', password: 'analyst123', hint: 'Investigate & cases' },
  { role: 'Manager', email: 'manager@siem.local', password: 'manager123', hint: 'Users & analytics'   },
  { role: 'Viewer',  email: 'viewer@siem.local',  password: 'viewer123',  hint: 'Read-only'           },
];
