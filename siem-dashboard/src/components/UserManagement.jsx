/**
 * UserManagement — visible to Manager and Admin roles.
 * Displays the user roster with roles, and shows the RBAC permission matrix.
 */

import { useState, useEffect, useCallback } from 'react';
import { can, ROLE_META } from '../auth';
import './UserManagement.css';

// ─── Static demo users (mirrors backend) ─────────────────────────────────────

const DEMO_USERS = [
  { id: 1, email: 'admin@siem.local',   name: 'Admin User',    role: 'admin',   initials: 'AU', status: 'active',   lastLogin: new Date().toISOString() },
  { id: 2, email: 'analyst@siem.local', name: 'Jane Analyst',  role: 'analyst', initials: 'JA', status: 'active',   lastLogin: new Date(Date.now() - 3600000).toISOString() },
  { id: 3, email: 'manager@siem.local', name: 'Mark Manager',  role: 'manager', initials: 'MM', status: 'active',   lastLogin: new Date(Date.now() - 7200000).toISOString() },
  { id: 4, email: 'viewer@siem.local',  name: 'Victor Viewer', role: 'viewer',  initials: 'VV', status: 'inactive', lastLogin: new Date(Date.now() - 86400000).toISOString() },
];

// ─── Permission matrix for display ───────────────────────────────────────────

const PERMISSION_GROUPS = [
  {
    group: 'Read-Only (Viewer)',
    color: '#059669',
    permissions: [
      { key: 'canViewDashboard', label: 'View Dashboard' },
      { key: 'canViewAlerts',    label: 'View Alerts'    },
      { key: 'canViewLogs',      label: 'View Logs'      },
      { key: 'canViewTimeline',  label: 'View Timeline'  },
      { key: 'canViewMap',       label: 'View Geo Map'   },
    ],
  },
  {
    group: 'Analyst',
    color: '#2563eb',
    permissions: [
      { key: 'canInvestigateAlerts', label: 'Investigate Alerts'   },
      { key: 'canResolveAlerts',     label: 'Resolve Alerts'       },
      { key: 'canCreateCases',       label: 'Create Cases'         },
      { key: 'canViewCases',         label: 'View Cases'           },
      { key: 'canUpdateCases',       label: 'Update Cases'         },
      { key: 'canMarkFalsePositive', label: 'Mark False Positives' },
      { key: 'canExportLogs',        label: 'Export Logs'          },
      { key: 'canViewRules',         label: 'View Detection Rules' },
    ],
  },
  {
    group: 'Manager',
    color: '#0891b2',
    permissions: [
      { key: 'canViewAnalytics', label: 'View Analytics'   },
      { key: 'canViewAuditLog',  label: 'View Audit Log'   },
      { key: 'canManageUsers',   label: 'Manage Users'     },
    ],
  },
  {
    group: 'Admin Only',
    color: '#7c3aed',
    permissions: [
      { key: 'canViewSettings',      label: 'View Settings'        },
      { key: 'canManageRules',       label: 'Manage Rules'         },
      { key: 'canTriggerEngine',     label: 'Trigger Engine'       },
      { key: 'canViewResponseEngine',label: 'View Response Engine' },
    ],
  },
];

const ROLES_ORDER = ['viewer', 'analyst', 'manager', 'admin'];

// ─── Helpers ──────────────────────────────────────────────────────────────────

function timeAgo(iso) {
  if (!iso) return '—';
  const diff = Date.now() - new Date(iso).getTime();
  const mins = Math.floor(diff / 60000);
  if (mins < 1)  return 'just now';
  if (mins < 60) return `${mins}m ago`;
  const hrs = Math.floor(mins / 60);
  if (hrs < 24)  return `${hrs}h ago`;
  return `${Math.floor(hrs / 24)}d ago`;
}

// ─── Role badge ───────────────────────────────────────────────────────────────

function RoleBadge({ role }) {
  const meta = ROLE_META[role] ?? { label: role, color: '#6b7280', bg: '#f3f4f6' };
  return (
    <span
      className="um-role-badge"
      style={{ color: meta.color, background: meta.bg }}
    >
      {meta.label}
    </span>
  );
}

// ─── Permission check mark ────────────────────────────────────────────────────

function PermCheck({ granted }) {
  return granted ? (
    <span className="perm-check perm-yes" aria-label="Granted">
      <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5">
        <polyline points="20 6 9 17 4 12"/>
      </svg>
    </span>
  ) : (
    <span className="perm-check perm-no" aria-label="Denied">
      <svg width="11" height="11" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5">
        <line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/>
      </svg>
    </span>
  );
}

// ─── Permission matrix (which roles have which permissions) ──────────────────

const ROLE_PERMISSIONS_MAP = {
  canViewDashboard:     ['viewer', 'analyst', 'manager', 'admin'],
  canViewAlerts:        ['viewer', 'analyst', 'manager', 'admin'],
  canViewLogs:          ['viewer', 'analyst', 'manager', 'admin'],
  canViewTimeline:      ['viewer', 'analyst', 'manager', 'admin'],
  canViewMap:           ['viewer', 'analyst', 'manager', 'admin'],
  canInvestigateAlerts: ['analyst', 'manager', 'admin'],
  canResolveAlerts:     ['analyst', 'manager', 'admin'],
  canCreateCases:       ['analyst', 'manager', 'admin'],
  canViewCases:         ['analyst', 'manager', 'admin'],
  canUpdateCases:       ['analyst', 'manager', 'admin'],
  canMarkFalsePositive: ['analyst', 'manager', 'admin'],
  canExportLogs:        ['analyst', 'manager', 'admin'],
  canViewRules:         ['analyst', 'manager', 'admin'],
  canViewAnalytics:     ['manager', 'admin'],
  canViewAuditLog:      ['manager', 'admin'],
  canManageUsers:       ['manager', 'admin'],
  canViewSettings:      ['admin'],
  canManageRules:       ['admin'],
  canTriggerEngine:     ['admin'],
  canViewResponseEngine:['admin'],
};

// ─── Main component ───────────────────────────────────────────────────────────

export default function UserManagement({ user }) {
  const [activeTab, setActiveTab] = useState('users');
  const [toast, setToast]         = useState(null);
  const isAdmin = user?.role === 'admin';

  // Auto-dismiss toast
  useEffect(() => {
    if (!toast) return;
    const t = setTimeout(() => setToast(null), 3000);
    return () => clearTimeout(t);
  }, [toast]);

  const handleRoleChange = useCallback((userId, newRole) => {
    if (!isAdmin) {
      setToast({ type: 'error', msg: 'Only Admins can change user roles.' });
      return;
    }
    // In a real app this would call PATCH /api/users/:id
    setToast({ type: 'info', msg: `Role change to "${newRole}" would be saved in a real backend.` });
  }, [isAdmin]);

  return (
    <div className="um-content">

      {/* ── Header ── */}
      <div className="page-header">
        <div className="page-header-text">
          <h1>User Management</h1>
          <p>Manage team members and role-based access control</p>
        </div>
        <div className="um-role-pill">
          <RoleBadge role={user?.role} />
          <span className="um-role-pill-label">Your role</span>
        </div>
      </div>

      {/* ── Toast ── */}
      {toast && (
        <div className={`um-toast um-toast-${toast.type}`}>
          {toast.msg}
          <button className="um-toast-close" onClick={() => setToast(null)}>×</button>
        </div>
      )}

      {/* ── Tabs ── */}
      <div className="um-tabs">
        <button
          className={`um-tab${activeTab === 'users' ? ' active' : ''}`}
          onClick={() => setActiveTab('users')}
        >
          <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
            <path d="M17 21v-2a4 4 0 0 0-4-4H5a4 4 0 0 0-4 4v2"/>
            <circle cx="9" cy="7" r="4"/>
            <path d="M23 21v-2a4 4 0 0 0-3-3.87"/>
            <path d="M16 3.13a4 4 0 0 1 0 7.75"/>
          </svg>
          Users ({DEMO_USERS.length})
        </button>
        <button
          className={`um-tab${activeTab === 'matrix' ? ' active' : ''}`}
          onClick={() => setActiveTab('matrix')}
        >
          <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
            <rect x="3" y="3" width="7" height="7"/><rect x="14" y="3" width="7" height="7"/>
            <rect x="14" y="14" width="7" height="7"/><rect x="3" y="14" width="7" height="7"/>
          </svg>
          Permission Matrix
        </button>
      </div>

      {/* ── Users tab ── */}
      {activeTab === 'users' && (
        <div className="um-users-panel">
          {/* Summary cards */}
          <div className="um-summary-strip">
            {ROLES_ORDER.map((role) => {
              const meta  = ROLE_META[role];
              const count = DEMO_USERS.filter((u) => u.role === role).length;
              return (
                <div key={role} className="um-summary-card" style={{ '--role-color': meta.color, '--role-bg': meta.bg }}>
                  <div className="um-summary-count">{count}</div>
                  <div className="um-summary-label">{meta.label}</div>
                  <div className="um-summary-desc">{meta.description}</div>
                </div>
              );
            })}
          </div>

          {/* User table */}
          <div className="um-table-wrap">
            <div className="um-table-header">
              <span>User</span>
              <span>Email</span>
              <span>Role</span>
              <span>Status</span>
              <span>Last Login</span>
              {isAdmin && <span>Actions</span>}
            </div>

            {DEMO_USERS.map((u) => (
              <div key={u.id} className="um-table-row">
                {/* Avatar + name */}
                <span className="um-user-cell">
                  <div className="um-avatar" style={{ background: ROLE_META[u.role]?.bg, color: ROLE_META[u.role]?.color }}>
                    {u.initials}
                  </div>
                  <span className="um-user-name">{u.name}</span>
                  {u.email === user?.email && (
                    <span className="um-you-badge">You</span>
                  )}
                </span>

                <span className="um-email-cell">{u.email}</span>

                <span><RoleBadge role={u.role} /></span>

                <span>
                  <span className={`um-status-dot ${u.status}`} />
                  <span className="um-status-label">{u.status}</span>
                </span>

                <span className="um-time-cell">{timeAgo(u.lastLogin)}</span>

                {isAdmin && (
                  <span className="um-actions-cell">
                    <select
                      className="um-role-select"
                      defaultValue={u.role}
                      onChange={(e) => handleRoleChange(u.id, e.target.value)}
                      disabled={u.email === user?.email}
                      title={u.email === user?.email ? "Can't change your own role" : 'Change role'}
                    >
                      {ROLES_ORDER.map((r) => (
                        <option key={r} value={r}>{ROLE_META[r].label}</option>
                      ))}
                    </select>
                  </span>
                )}
              </div>
            ))}
          </div>

          {!isAdmin && (
            <p className="um-readonly-note">
              <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
                <circle cx="12" cy="12" r="10"/>
                <line x1="12" y1="8" x2="12" y2="12"/>
                <line x1="12" y1="16" x2="12.01" y2="16"/>
              </svg>
              Role changes require Admin access. You have read-only view.
            </p>
          )}
        </div>
      )}

      {/* ── Permission matrix tab ── */}
      {activeTab === 'matrix' && (
        <div className="um-matrix-panel">
          <p className="um-matrix-intro">
            Each row is a permission. Columns show which roles hold it.
            Roles inherit all permissions of less-privileged roles.
          </p>

          <div className="um-matrix-table-wrap">
            {/* Column headers */}
            <div className="um-matrix-table">
              <div className="um-matrix-header-row">
                <div className="um-matrix-perm-col">Permission</div>
                {ROLES_ORDER.map((role) => {
                  const meta = ROLE_META[role];
                  return (
                    <div key={role} className="um-matrix-role-col" style={{ color: meta.color }}>
                      {meta.label}
                    </div>
                  );
                })}
              </div>

              {PERMISSION_GROUPS.map((group) => (
                <div key={group.group} className="um-matrix-group">
                  <div className="um-matrix-group-header" style={{ color: group.color }}>
                    {group.group}
                  </div>
                  {group.permissions.map((perm) => {
                    const allowed = ROLE_PERMISSIONS_MAP[perm.key] ?? [];
                    return (
                      <div key={perm.key} className="um-matrix-row">
                        <div className="um-matrix-perm-col">{perm.label}</div>
                        {ROLES_ORDER.map((role) => (
                          <div key={role} className="um-matrix-role-col">
                            <PermCheck granted={allowed.includes(role)} />
                          </div>
                        ))}
                      </div>
                    );
                  })}
                </div>
              ))}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
