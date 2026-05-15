/**
 * InvestigationPanel
 * Slide-in drawer that shows a full SOC investigation view for a single alert.
 *
 * Rendered via ReactDOM.createPortal into document.body so that
 * position:fixed works correctly even when the parent has overflow:auto.
 *
 * Sections:
 *   1. Alert Details   — severity, IP, event type, timestamp, description
 *   2. Threat Intel    — risk score bar, country, ISP, abuse categories
 *   3. Related Logs    — chronological log entries from the same IP / time window
 *   4. Attack Timeline — sequence of events with suspicious-transition highlights
 *
 * Actions:
 *   - Mark as Resolved
 *   - Create Case (simulated)
 *   - Close (X button, backdrop click, ESC key)
 */

import { useState, useEffect, useCallback } from 'react';
import { createPortal } from 'react-dom';
import { createCaseForAlert, updateAlertStatus } from '../services/api';
import './InvestigationPanel.css';

// ─── Helpers ──────────────────────────────────────────────────────────────────

function countryFlag(code) {
  if (!code || code === '??' || code === '--') return '🌐';
  try {
    return code.toUpperCase().split('').map((c) =>
      String.fromCodePoint(0x1F1E6 + c.charCodeAt(0) - 65)
    ).join('');
  } catch { return '🌐'; }
}

function formatTs(iso) {
  if (!iso) return '—';
  try {
    return new Date(iso).toLocaleString('en-US', {
      month: 'short', day: 'numeric',
      hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: false,
    });
  } catch { return iso; }
}

function formatTime(iso) {
  if (!iso) return '—';
  try {
    return new Date(iso).toLocaleTimeString('en-US', {
      hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: false,
    });
  } catch { return iso; }
}

// ─── Severity / status colour maps ───────────────────────────────────────────

const SEV_STYLES = {
  critical: { bg: 'var(--color-red-light)',    color: 'var(--color-red)'    },
  high:     { bg: '#fff4ee',                   color: '#f97316'             },
  medium:   { bg: 'var(--color-amber-light)',  color: 'var(--color-amber)'  },
  low:      { bg: 'var(--color-blue-light)',   color: 'var(--color-blue)'   },
  info:     { bg: 'var(--color-surface-2)',    color: 'var(--color-text-muted)' },
};

const STATUS_STYLES = {
  blocked:       { bg: 'var(--color-red-light)',    color: 'var(--color-red)'    },
  allowed:       { bg: 'var(--color-green-light)',  color: 'var(--color-green)'  },
  investigating: { bg: 'var(--color-amber-light)',  color: 'var(--color-amber)'  },
  quarantined:   { bg: 'var(--color-purple-light)', color: 'var(--color-purple)' },
  active:        { bg: 'var(--color-red-light)',    color: 'var(--color-red)'    },
  resolved:      { bg: 'var(--color-green-light)',  color: 'var(--color-green)'  },
  pending:       { bg: 'var(--color-surface-2)',    color: 'var(--color-text-muted)' },
};

const LEVEL_STYLES = {
  error:   { bg: 'var(--color-red-light)',    color: 'var(--color-red)'    },
  warning: { bg: 'var(--color-amber-light)',  color: 'var(--color-amber)'  },
  info:    { bg: 'var(--color-blue-light)',   color: 'var(--color-blue)'   },
  debug:   { bg: 'var(--color-surface-2)',    color: 'var(--color-text-muted)' },
};

// ─── Sub-components ───────────────────────────────────────────────────────────

function SectionHeader({ icon, title, count }) {
  return (
    <div className="inv-section-header">
      <span className="inv-section-icon">{icon}</span>
      <h3 className="inv-section-title">{title}</h3>
      {count !== undefined && (
        <span className="inv-section-count">{count}</span>
      )}
    </div>
  );
}

function DetailRow({ label, children }) {
  return (
    <div className="inv-detail-row">
      <span className="inv-detail-label">{label}</span>
      <span className="inv-detail-value">{children}</span>
    </div>
  );
}

function RiskScoreBar({ score }) {
  const color = score >= 75 ? 'var(--color-red)'
              : score >= 25 ? 'var(--color-amber)'
              : 'var(--color-green)';
  const label = score >= 75 ? 'Malicious' : score >= 25 ? 'Suspicious' : 'Safe';
  return (
    <div className="inv-risk-bar-wrap">
      <div className="inv-risk-bar-track">
        <div className="inv-risk-bar-fill" style={{ width: `${score}%`, background: color }} />
      </div>
      <div className="inv-risk-bar-labels">
        <span className="inv-risk-score" style={{ color }}>{score}/100</span>
        <span className="inv-risk-label" style={{ color }}>{label}</span>
      </div>
    </div>
  );
}

function SkeletonSection({ rows = 3 }) {
  return (
    <div className="inv-skeleton">
      {Array.from({ length: rows }).map((_, i) => (
        <div key={i} className="inv-skel-row">
          <div className="inv-skel" style={{ width: '30%', height: 12 }} />
          <div className="inv-skel" style={{ width: '55%', height: 12 }} />
        </div>
      ))}
    </div>
  );
}

// ─── Section 0: Correlation Steps (shown only for correlated alerts) ──────────

function CorrelationStepsSection({ alert }) {
  const steps = alert.correlationSteps ?? [];
  if (!alert.isCorrelation || steps.length === 0) return null;

  const windowSecs = alert.dedupWindowSeconds ?? alert.detection?.windowSeconds ?? null;
  const windowLabel = windowSecs
    ? windowSecs >= 3600 ? `${windowSecs / 3600}h window`
    : windowSecs >= 60   ? `${windowSecs / 60}m window`
    : `${windowSecs}s window`
    : null;

  return (
    <div className="inv-section inv-section-correlation">
      <div className="inv-section-header">
        <span className="inv-section-icon">🔗</span>
        <h3 className="inv-section-title">Correlated Attack Chain</h3>
        <span className="inv-corr-badge">CORRELATED</span>
      </div>

      {/* Window info */}
      {windowLabel && (
        <div className="inv-corr-meta">
          <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
            <circle cx="12" cy="12" r="10"/>
            <polyline points="12 6 12 12 16 14"/>
          </svg>
          Detected within {windowLabel}
          {alert.firstEventAt && alert.lastEventAt && (
            <span className="inv-corr-span">
              {' '}· {formatTs(alert.firstEventAt)} → {formatTs(alert.lastEventAt)}
            </span>
          )}
        </div>
      )}

      {/* Step chain */}
      <div className="inv-corr-steps">
        {steps.map((step, i) => {
          const isLast = i === steps.length - 1;
          return (
            <div key={step.id ?? i} className="inv-corr-step">
              {/* Step number bubble */}
              <div className="inv-corr-step-num">{i + 1}</div>

              {/* Connector line */}
              {!isLast && <div className="inv-corr-connector" />}

              {/* Step content */}
              <div className="inv-corr-step-body">
                <div className="inv-corr-step-label">{step.label}</div>
                {step.count !== undefined && (
                  <div className="inv-corr-step-count">
                    {step.count} event{step.count !== 1 ? 's' : ''} matched
                  </div>
                )}
              </div>
            </div>
          );
        })}
      </div>

      {/* Step summary text */}
      {alert.stepSummary && (
        <div className="inv-corr-summary">
          <strong>Chain:</strong> {alert.stepSummary}
        </div>
      )}
    </div>
  );
}

// ─── Section: MITRE ATT&CK ────────────────────────────────────────────────────

const TACTIC_COLORS = {
  'Credential Access':                    { bg: '#fef2f2', color: '#ef4444' },
  'Discovery':                            { bg: '#fffbeb', color: '#f59e0b' },
  'Reconnaissance':                       { bg: '#fff7ed', color: '#f97316' },
  'Exfiltration':                         { bg: '#fdf4ff', color: '#a855f7' },
  'Initial Access':                       { bg: '#fff7ed', color: '#f97316' },
  'Privilege Escalation':                 { bg: '#fef2f2', color: '#ef4444' },
  'Defense Evasion':                      { bg: '#f0fdf4', color: '#22c55e' },
  'Lateral Movement':                     { bg: '#eff6ff', color: '#3b82f6' },
  'Command and Control':                  { bg: '#fdf4ff', color: '#a855f7' },
  'Impact':                               { bg: '#fef2f2', color: '#ef4444' },
  'Execution':                            { bg: '#fff7ed', color: '#f97316' },
  'Persistence':                          { bg: '#f0fdf4', color: '#22c55e' },
};

function MitreSection({ alert }) {
  const techniques = alert.mitre ?? [];
  if (techniques.length === 0) return null;

  return (
    <div className="inv-section inv-section-mitre">
      <div className="inv-section-header">
        <span className="inv-section-icon">🛡️</span>
        <h3 className="inv-section-title">MITRE ATT&CK</h3>
        <span className="inv-mitre-count">{techniques.length} technique{techniques.length !== 1 ? 's' : ''}</span>
      </div>

      <div className="inv-mitre-list">
        {techniques.map((tech) => {
          const tacticStyle = TACTIC_COLORS[tech.tactic?.split(' / ')[0]] ?? { bg: 'var(--color-surface-2)', color: 'var(--color-text-muted)' };
          return (
            <div key={tech.id} className="inv-mitre-card">
              {/* Header row */}
              <div className="inv-mitre-header">
                <a
                  href={tech.url}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="inv-mitre-id"
                  title="Open in MITRE ATT&CK"
                >
                  {tech.id}
                  <svg width="10" height="10" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5" style={{ marginLeft: 3 }}>
                    <path d="M18 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6"/>
                    <polyline points="15 3 21 3 21 9"/>
                    <line x1="10" y1="14" x2="21" y2="3"/>
                  </svg>
                </a>
                <span
                  className="inv-mitre-tactic"
                  style={{ background: tacticStyle.bg, color: tacticStyle.color }}
                >
                  {tech.tactic?.split(' / ')[0]}
                </span>
              </div>

              {/* Technique name */}
              <div className="inv-mitre-name">{tech.name}</div>

              {/* Description */}
              <div className="inv-mitre-desc">{tech.description}</div>

              {/* Sub-techniques if any */}
              {tech.subtechniques?.length > 0 && (
                <div className="inv-mitre-subs">
                  <span className="inv-mitre-subs-label">Sub-techniques:</span>
                  {tech.subtechniques.map((sub) => (
                    <a
                      key={sub}
                      href={`https://attack.mitre.org/techniques/${sub.replace('.', '/')}/`}
                      target="_blank"
                      rel="noopener noreferrer"
                      className="inv-mitre-sub-tag"
                    >
                      {sub}
                    </a>
                  ))}
                </div>
              )}
            </div>
          );
        })}
      </div>
    </div>
  );
}

// ─── Section 1: Alert Details ─────────────────────────────────────────────────

function AlertDetailsSection({ alert }) {
  const sev    = SEV_STYLES[alert.severity]  ?? SEV_STYLES.info;
  const status = STATUS_STYLES[alert.status] ?? STATUS_STYLES.pending;

  return (
    <div className="inv-section">
      <SectionHeader icon="🚨" title="Alert Details" />
      <div className="inv-detail-grid">
        <DetailRow label="Title">
          <strong>{alert.title}</strong>
        </DetailRow>
        <DetailRow label="Description">
          {alert.description ?? '—'}
        </DetailRow>
        <DetailRow label="Severity">
          <span className="inv-badge" style={{ background: sev.bg, color: sev.color }}>
            {alert.severity?.toUpperCase()}
          </span>
        </DetailRow>
        <DetailRow label="Status">
          <span className="inv-badge" style={{ background: status.bg, color: status.color }}>
            {alert.status}
          </span>
        </DetailRow>
        <DetailRow label="Source IP">
          <code className="inv-ip">{alert.source ?? '—'}</code>
        </DetailRow>
        <DetailRow label="Event Type">
          {alert.title ?? alert.event_type ?? '—'}
        </DetailRow>
        <DetailRow label="Detected">
          {formatTs(alert.timestamp) || alert.time || '—'}
        </DetailRow>
        {alert.count > 1 && (
          <DetailRow label="Occurrences">
            <strong>{alert.count}</strong> events
          </DetailRow>
        )}
        {alert.aiDetected && (
          <DetailRow label="AI Detection">
            <span className="inv-ai-badge">
              🤖 Confidence: {((alert.aiScore ?? 0) * 100).toFixed(1)}%
            </span>
          </DetailRow>
        )}
      </div>
    </div>
  );
}

// ─── Section 2: Threat Intelligence ──────────────────────────────────────────

function ThreatIntelSection({ threatIntel, loading }) {
  if (loading) return (
    <div className="inv-section">
      <SectionHeader icon="🔍" title="Threat Intelligence" />
      <SkeletonSection rows={4} />
    </div>
  );

  if (!threatIntel) return (
    <div className="inv-section">
      <SectionHeader icon="🔍" title="Threat Intelligence" />
      <div className="inv-empty-mini">No threat intelligence data available for this source.</div>
    </div>
  );

  const flag = countryFlag(threatIntel.countryCode);

  return (
    <div className="inv-section">
      <SectionHeader icon="🔍" title="Threat Intelligence" />
      <RiskScoreBar score={threatIntel.riskScore ?? 0} />
      <div className="inv-detail-grid" style={{ marginTop: 'var(--space-4)' }}>
        <DetailRow label="Country">
          {flag} {threatIntel.country ?? '—'}
        </DetailRow>
        <DetailRow label="ISP">
          {threatIntel.isp ?? '—'}
        </DetailRow>
        {threatIntel.usageType && (
          <DetailRow label="Usage Type">{threatIntel.usageType}</DetailRow>
        )}
        {threatIntel.totalReports > 0 && (
          <DetailRow label="Abuse Reports">
            <strong>{threatIntel.totalReports}</strong>
          </DetailRow>
        )}
        {threatIntel.lastReported && (
          <DetailRow label="Last Reported">
            {new Date(threatIntel.lastReported).toLocaleDateString()}
          </DetailRow>
        )}
        <DetailRow label="Data Source">
          <span className="inv-source-badge">
            {threatIntel.source === 'mock' ? 'Built-in DB' : threatIntel.source}
          </span>
        </DetailRow>
      </div>
      {threatIntel.abuseTypes?.length > 0 && (
        <div className="inv-abuse-tags">
          {threatIntel.abuseTypes.map((t) => (
            <span key={t} className="inv-abuse-tag">{t}</span>
          ))}
        </div>
      )}
    </div>
  );
}

// ─── Section 3: Related Logs ──────────────────────────────────────────────────

function RelatedLogsSection({ logs, loading }) {
  if (loading) return (
    <div className="inv-section">
      <SectionHeader icon="📋" title="Related Logs" />
      <SkeletonSection rows={5} />
    </div>
  );

  return (
    <div className="inv-section">
      <SectionHeader icon="📋" title="Related Logs" count={logs.length} />
      {logs.length === 0 ? (
        <div className="inv-empty-mini">No related logs found in the time window.</div>
      ) : (
        <div className="inv-logs-list">
          {logs.map((log, i) => {
            const lvl    = LEVEL_STYLES[log.level] ?? LEVEL_STYLES.debug;
            const stStyle = STATUS_STYLES[log.status] ?? null;
            return (
              <div key={log.id ?? i} className="inv-log-row">
                <span className="inv-log-time">{formatTs(log.timestamp)}</span>
                <span className="inv-log-level" style={{ background: lvl.bg, color: lvl.color }}>
                  {log.level}
                </span>
                <span className="inv-log-event">{log.event_type ?? log.eventType ?? '—'}</span>
                {stStyle && (
                  <span className="inv-log-status" style={{ background: stStyle.bg, color: stStyle.color }}>
                    {log.status}
                  </span>
                )}
                <span className="inv-log-msg" title={log.message}>{log.message}</span>
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
}

// ─── Section 4: Attack Timeline ───────────────────────────────────────────────

function AttackTimelineSection({ timeline, loading }) {
  if (loading) return (
    <div className="inv-section">
      <SectionHeader icon="⏱️" title="Attack Timeline" />
      <SkeletonSection rows={4} />
    </div>
  );

  return (
    <div className="inv-section">
      <SectionHeader icon="⏱️" title="Attack Timeline" count={timeline.length} />
      {timeline.length === 0 ? (
        <div className="inv-empty-mini">No timeline events found for this source.</div>
      ) : (
        <div className="inv-timeline">
          {timeline.map((event, i) => {
            const sev    = SEV_STYLES[event.severity]  ?? SEV_STYLES.info;
            const status = STATUS_STYLES[event.status] ?? STATUS_STYLES.pending;
            const isLast = i === timeline.length - 1;
            return (
              <div key={event.id ?? i} className={`inv-tl-event${event.isSuspicious ? ' inv-tl-suspicious' : ''}`}>
                {/* Connector */}
                {!isLast && <div className="inv-tl-connector" />}

                {/* Dot */}
                <div className="inv-tl-dot-wrap">
                  <div
                    className={`inv-tl-dot${event.isSuspicious ? ' inv-tl-dot-pulse' : ''}`}
                    style={{ background: sev.color }}
                  />
                </div>

                {/* Content */}
                <div className="inv-tl-body">
                  {event.isSuspicious && (
                    <div className="inv-tl-warning">
                      <svg width="11" height="11" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5">
                        <path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/>
                        <line x1="12" y1="9" x2="12" y2="13"/>
                        <line x1="12" y1="17" x2="12.01" y2="17"/>
                      </svg>
                      {event.suspiciousLabel}
                    </div>
                  )}
                  <div className="inv-tl-header">
                    <span className="inv-tl-time">{formatTime(event.timestamp)}</span>
                    <div className="inv-tl-badges">
                      <span className="inv-badge" style={{ background: sev.bg, color: sev.color }}>
                        {event.severity}
                      </span>
                      <span className="inv-badge" style={{ background: status.bg, color: status.color }}>
                        {event.status}
                      </span>
                    </div>
                  </div>
                  <div className="inv-tl-action">{event.action}</div>
                  <div className="inv-tl-msg">{event.message}</div>
                </div>
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
}

// ─── Main panel ───────────────────────────────────────────────────────────────

export default function InvestigationPanel({ state, onClose, onResolved, user }) {
  const { open, alert, loading, error, logs, threatIntel, timeline } = state;

  const [resolving,     setResolving]     = useState(false);
  const [creatingCase,  setCreatingCase]  = useState(false);
  const [actionFeedback, setActionFeedback] = useState(null); // { type, msg }
  const [resolved,      setResolved]      = useState(false);
  const [createdCaseId, setCreatedCaseId] = useState(null);

  // Reset local state when a new alert is opened
  useEffect(() => {
    if (alert) {
      setResolved(alert.status === 'resolved');
      setActionFeedback(null);
      setCreatedCaseId(null);
    }
  }, [alert?.id]);

  // Auto-dismiss feedback after 3 s
  useEffect(() => {
    if (!actionFeedback) return;
    const t = setTimeout(() => setActionFeedback(null), 3000);
    return () => clearTimeout(t);
  }, [actionFeedback]);

  // Close on Escape key
  useEffect(() => {
    if (!open) return;
    const handler = (e) => { if (e.key === 'Escape') onClose(); };
    document.addEventListener('keydown', handler);
    return () => document.removeEventListener('keydown', handler);
  }, [open, onClose]);

  const handleResolve = useCallback(async () => {
    if (!alert || resolving || resolved) return;
    setResolving(true);
    try {
      await updateAlertStatus(alert.id, 'resolved', user, {
        alertTitle:    alert.title,
        alertSeverity: alert.severity,
      });
      setResolved(true);
      setActionFeedback({ type: 'success', msg: 'Alert marked as resolved' });
      onResolved?.(alert.id);
    } catch {
      setActionFeedback({ type: 'error', msg: 'Could not resolve alert — please try again' });
    } finally {
      setResolving(false);
    }
  }, [alert, resolving, resolved, user, onResolved]);

  const handleCreateCase = useCallback(async () => {
    if (!alert || creatingCase || createdCaseId) return;
    setCreatingCase(true);
    try {
      const response = await createCaseForAlert({
        alertId: alert.id,
        title: `Investigation: ${alert.title}`,
        severity: alert.severity,
        source: alert.source,
        createdBy: user?.email ?? 'unknown',
        notes: `Created from investigation panel for alert #${alert.id}`,
      });
      if (!response.success || !response.data?.id) {
        throw new Error(response.error ?? 'Case creation failed');
      }
      setCreatedCaseId(response.data.id);
      setActionFeedback({
        type: 'success',
        msg: `Case ${response.data.id} created for alert #${alert.id}`,
      });
    } catch {
      setActionFeedback({ type: 'error', msg: 'Could not create case' });
    } finally {
      setCreatingCase(false);
    }
  }, [alert, creatingCase, createdCaseId, user?.email]);

  if (!open && !alert) return null;

  const panel = (
    <>
      {/* Backdrop — clicking it closes the panel */}
      <div
        className={`inv-backdrop${open ? ' inv-backdrop-visible' : ''}`}
        onClick={onClose}
        aria-hidden="true"
      />

      {/* Drawer — stopPropagation prevents backdrop from firing when clicking inside */}
      <aside
        className={`inv-drawer${open ? ' inv-drawer-open' : ''}`}
        role="dialog"
        aria-modal="true"
        aria-label="Alert Investigation"
        onClick={(e) => e.stopPropagation()}
      >
        {/* ── Drawer header ── */}
        <div className="inv-drawer-header">
          <div className="inv-drawer-title-row">
            <div className="inv-drawer-icon">
              <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
                <circle cx="11" cy="11" r="8"/>
                <line x1="21" y1="21" x2="16.65" y2="16.65"/>
                <line x1="11" y1="8" x2="11" y2="14"/>
                <line x1="8" y1="11" x2="14" y2="11"/>
              </svg>
            </div>
            <div>
              <h2 className="inv-drawer-title">
                {alert?.isCorrelation ? 'Correlated Alert' : 'Investigation'}
              </h2>
              <p className="inv-drawer-subtitle">
                {alert ? `Alert #${alert.id}` : 'Loading…'}
              </p>
            </div>
          </div>
          <button
            className="inv-close-btn"
            onClick={onClose}
            aria-label="Close investigation"
            type="button"
          >
            <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5">
              <line x1="18" y1="6" x2="6" y2="18"/>
              <line x1="6" y1="6" x2="18" y2="18"/>
            </svg>
          </button>
        </div>

        {/* ── Action feedback banner ── */}
        {actionFeedback && (
          <div className={`inv-feedback inv-feedback-${actionFeedback.type}`} role="alert">
            {actionFeedback.type === 'success' ? (
              <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5">
                <polyline points="20 6 9 17 4 12"/>
              </svg>
            ) : (
              <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
                <circle cx="12" cy="12" r="10"/>
                <line x1="12" y1="8" x2="12" y2="12"/>
                <line x1="12" y1="16" x2="12.01" y2="16"/>
              </svg>
            )}
            {actionFeedback.msg}
          </div>
        )}

        {/* ── Error state ── */}
        {error && !loading && (
          <div className="inv-error-banner">
            <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
              <circle cx="12" cy="12" r="10"/>
              <line x1="12" y1="8" x2="12" y2="12"/>
              <line x1="12" y1="16" x2="12.01" y2="16"/>
            </svg>
            {error} — showing partial data
          </div>
        )}

        {/* ── Scrollable content ── */}
        <div className="inv-drawer-body">
          {alert && (
            <>
              <CorrelationStepsSection alert={alert} />
              <MitreSection            alert={alert} />
              <AlertDetailsSection     alert={alert} />
              <ThreatIntelSection  threatIntel={threatIntel} loading={loading} />
              <RelatedLogsSection  logs={logs}               loading={loading} />
              <AttackTimelineSection timeline={timeline}     loading={loading} />
            </>
          )}
        </div>

        {/* ── Sticky action bar ── */}
        {alert && (
          <div className="inv-action-bar">
            <button
              className="inv-btn-case"
              onClick={handleCreateCase}
              disabled={creatingCase || Boolean(createdCaseId)}
              type="button"
            >
              {creatingCase ? (
                <span className="inv-btn-spinner" />
              ) : createdCaseId ? (
                <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5">
                  <polyline points="20 6 9 17 4 12"/>
                </svg>
              ) : (
                <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
                  <path d="M22 19a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h5l2 3h9a2 2 0 0 1 2 2z"/>
                  <line x1="12" y1="11" x2="12" y2="17"/>
                  <line x1="9" y1="14" x2="15" y2="14"/>
                </svg>
              )}
              {creatingCase ? 'Creating…' : createdCaseId ? createdCaseId : 'Create Case'}
            </button>

            {!resolved ? (
              <button
                className="inv-btn-resolve"
                onClick={handleResolve}
                disabled={resolving}
                type="button"
              >
                {resolving ? (
                  <span className="inv-btn-spinner" />
                ) : (
                  <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5">
                    <polyline points="20 6 9 17 4 12"/>
                  </svg>
                )}
                {resolving ? 'Resolving…' : 'Mark Resolved'}
              </button>
            ) : (
              <span className="inv-resolved-label">
                <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5">
                  <polyline points="20 6 9 17 4 12"/>
                </svg>
                Resolved
              </span>
            )}
          </div>
        )}
      </aside>
    </>
  );

  // Portal renders directly into document.body, escaping any overflow:auto
  // ancestor that would break position:fixed
  return createPortal(panel, document.body);
}
