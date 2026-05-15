/**
 * ResponseActions
 * Displays automated and manual response actions for a single alert.
 *
 * Props:
 *   alertId      string | number   — the alert to show/trigger actions for
 *   alertMeta    object            — { title, severity, source } for manual triggers
 *   actions      object[]          — pre-fetched action list (optional)
 *   compact      boolean           — show only badges, no manual trigger panel
 */

import { useState, useEffect, useCallback } from 'react';
import { getResponseActionsForAlert, triggerManualAction } from '../services/api';
import socket from '../services/socket';
import './ResponseActions.css';

// ─── Action metadata ──────────────────────────────────────────────────────────
const ACTION_META = {
  block_ip: {
    label:   'IP Blocked',
    icon:    (
      <svg width="11" height="11" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5">
        <circle cx="12" cy="12" r="10"/>
        <line x1="4.93" y1="4.93" x2="19.07" y2="19.07"/>
      </svg>
    ),
    color:   'var(--color-red)',
    bg:      'var(--color-red-light)',
    border:  'var(--color-red-mid)',
  },
  rate_limit_ip: {
    label:   'Rate Limited',
    icon:    (
      <svg width="11" height="11" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5">
        <circle cx="12" cy="12" r="10"/>
        <polyline points="12 6 12 12 16 14"/>
      </svg>
    ),
    color:   'var(--color-amber)',
    bg:      'var(--color-amber-light)',
    border:  'var(--color-amber-mid)',
  },
  flag_account: {
    label:   'Account Flagged',
    icon:    (
      <svg width="11" height="11" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5">
        <path d="M4 15s1-1 4-1 5 2 8 2 4-1 4-1V3s-1 1-4 1-5-2-8-2-4 1-4 1z"/>
        <line x1="4" y1="22" x2="4" y2="15"/>
      </svg>
    ),
    color:   '#f97316',
    bg:      '#fff4ee',
    border:  '#fed7aa',
  },
  isolate_host: {
    label:   'Host Isolated',
    icon:    (
      <svg width="11" height="11" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5">
        <rect x="2" y="3" width="20" height="14" rx="2"/>
        <line x1="8" y1="21" x2="16" y2="21"/>
        <line x1="12" y1="17" x2="12" y2="21"/>
      </svg>
    ),
    color:   'var(--color-purple)',
    bg:      'var(--color-purple-light)',
    border:  'var(--color-purple-mid)',
  },
  generate_critical_alert: {
    label:   'Alert Escalated',
    icon:    (
      <svg width="11" height="11" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5">
        <path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/>
        <line x1="12" y1="9" x2="12" y2="13"/>
        <line x1="12" y1="17" x2="12.01" y2="17"/>
      </svg>
    ),
    color:   'var(--color-red)',
    bg:      'var(--color-red-light)',
    border:  'var(--color-red-mid)',
  },
  notify_admin: {
    label:   'Admin Notified',
    icon:    (
      <svg width="11" height="11" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5">
        <path d="M4 4h16c1.1 0 2 .9 2 2v12c0 1.1-.9 2-2 2H4c-1.1 0-2-.9-2-2V6c0-1.1.9-2 2-2z"/>
        <polyline points="22,6 12,13 2,6"/>
      </svg>
    ),
    color:   'var(--color-blue)',
    bg:      'var(--color-blue-light)',
    border:  'var(--color-blue-mid)',
  },
};

// Available manual actions
const MANUAL_ACTIONS = [
  { id: 'block_ip',               label: 'Block IP'          },
  { id: 'rate_limit_ip',          label: 'Rate Limit IP'     },
  { id: 'flag_account',           label: 'Flag Account'      },
  { id: 'isolate_host',           label: 'Isolate Host'      },
  { id: 'generate_critical_alert',label: 'Escalate Alert'    },
  { id: 'notify_admin',           label: 'Notify Admin'      },
];

// ─── Action badge ─────────────────────────────────────────────────────────────
function ActionBadge({ action, showTooltip = true }) {
  const [hover, setHover] = useState(false);
  const meta = ACTION_META[action.action] ?? {
    label: action.action, icon: '⚡', color: 'var(--color-text-muted)',
    bg: 'var(--color-surface-2)', border: 'var(--color-border)',
  };

  return (
    <span
      className="ra-badge"
      style={{ color: meta.color, background: meta.bg, borderColor: meta.border }}
      onMouseEnter={() => setHover(true)}
      onMouseLeave={() => setHover(false)}
    >
      <span className="ra-badge-icon">{meta.icon}</span>
      {meta.label}
      {action.simulated && <span className="ra-sim-dot" title="Simulated" />}

      {showTooltip && hover && (
        <div className="ra-tooltip">
          <div className="ra-tt-action">{meta.label}</div>
          <div className="ra-tt-desc">{action.description}</div>
          {action.target && (
            <div className="ra-tt-target">
              Target: <code>{action.target}</code>
            </div>
          )}
          {action.executedAt && (
            <div className="ra-tt-time">
              {new Date(action.executedAt).toLocaleTimeString()}
            </div>
          )}
          <div className="ra-tt-sim">⚠ Simulated — no real action taken</div>
        </div>
      )}
    </span>
  );
}

// ─── Main component ───────────────────────────────────────────────────────────
export default function ResponseActions({ alertId, alertMeta = {}, actions: propActions, compact = false }) {
  const [actions,    setActions]    = useState(propActions ?? []);
  const [expanded,   setExpanded]   = useState(false);
  const [triggering, setTriggering] = useState(null);
  const [feedback,   setFeedback]   = useState(null);

  // Load actions for this alert
  useEffect(() => {
    if (propActions) { setActions(propActions); return; }
    if (!alertId) return;

    getResponseActionsForAlert(alertId)
      .then((res) => { if (res.success) setActions(res.data ?? []); })
      .catch(() => {});
  }, [alertId, propActions]);

  // Listen for real-time response actions
  useEffect(() => {
    const handler = (action) => {
      if (String(action.alertId) === String(alertId)) {
        setActions((prev) => {
          if (prev.some((a) => a.id === action.id)) return prev;
          return [action, ...prev];
        });
      }
    };
    socket.on('response_action', handler);
    return () => socket.off('response_action', handler);
  }, [alertId]);

  const handleManualAction = useCallback(async (actionId) => {
    setTriggering(actionId);
    setFeedback(null);
    try {
      const res = await triggerManualAction(alertId, actionId, alertMeta);
      if (res.success) {
        setActions((prev) => [res.data, ...prev]);
        setFeedback({ type: 'success', msg: `${ACTION_META[actionId]?.label ?? actionId} executed` });
      } else {
        setFeedback({ type: 'error', msg: res.error ?? 'Action failed' });
      }
    } catch {
      setFeedback({ type: 'error', msg: 'Could not reach server' });
    } finally {
      setTriggering(null);
      setTimeout(() => setFeedback(null), 3000);
    }
  }, [alertId, alertMeta]);

  if (compact) {
    if (actions.length === 0) return null;
    return (
      <div className="ra-compact">
        {actions.slice(0, 3).map((a, i) => (
          <ActionBadge key={i} action={a} />
        ))}
        {actions.length > 3 && (
          <span className="ra-more">+{actions.length - 3} more</span>
        )}
      </div>
    );
  }

  return (
    <div className="ra-wrap">
      {/* Header row */}
      <div className="ra-header" onClick={() => setExpanded((v) => !v)}>
        <div className="ra-header-left">
          <span className="ra-header-icon">
            <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
              <polygon points="13 2 3 14 12 14 11 22 21 10 12 10 13 2"/>
            </svg>
          </span>
          <span className="ra-header-title">Response Actions</span>
          {actions.length > 0 && (
            <span className="ra-count">{actions.length}</span>
          )}
        </div>
        <span className="ra-chevron">{expanded ? '▲' : '▼'}</span>
      </div>

      {/* Executed actions */}
      {actions.length > 0 && (
        <div className="ra-badges-row">
          {actions.map((a, i) => (
            <ActionBadge key={i} action={a} />
          ))}
        </div>
      )}

      {/* Expanded: manual trigger panel */}
      {expanded && (
        <div className="ra-manual-panel">
          <div className="ra-manual-title">Manual Actions</div>
          <div className="ra-manual-grid">
            {MANUAL_ACTIONS.map((ma) => {
              const meta = ACTION_META[ma.id];
              const isRunning = triggering === ma.id;
              return (
                <button
                  key={ma.id}
                  className="ra-manual-btn"
                  style={{ '--btn-color': meta?.color, '--btn-bg': meta?.bg }}
                  onClick={() => handleManualAction(ma.id)}
                  disabled={!!triggering}
                  title={`[SIMULATED] ${ma.label}`}
                >
                  {isRunning ? (
                    <span className="ra-btn-spinner" />
                  ) : (
                    <span className="ra-btn-icon">{meta?.icon}</span>
                  )}
                  {isRunning ? 'Running…' : ma.label}
                </button>
              );
            })}
          </div>

          {feedback && (
            <div className={`ra-feedback ra-feedback-${feedback.type}`}>
              {feedback.type === 'success' ? '✓' : '✕'} {feedback.msg}
              <span className="ra-sim-note"> (simulated)</span>
            </div>
          )}

          <div className="ra-sim-disclaimer">
            ⚠ All actions are simulated — no real network changes are made
          </div>
        </div>
      )}
    </div>
  );
}
