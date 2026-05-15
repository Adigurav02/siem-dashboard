/**
 * CasesContent
 * Full case management page — list, filter, detail view, status updates, comments.
 *
 * Workflow: Alert → Create Case (from InvestigationPanel) → Cases page → Resolution
 */

import { useState, useEffect, useCallback, useMemo, useRef } from 'react';
import { getCases, updateCase } from '../services/api';
import { can } from '../auth';
import socket from '../services/socket';
import './CasesContent.css';

// ─── Constants ────────────────────────────────────────────────────────────────

const STATUS_META = {
  open:        { label: 'Open',        color: 'var(--color-blue)',   bg: 'var(--color-blue-light)',   border: 'var(--color-blue-mid)'   },
  in_progress: { label: 'In Progress', color: 'var(--color-amber)',  bg: 'var(--color-amber-light)',  border: 'var(--color-amber-mid)'  },
  resolved:    { label: 'Resolved',    color: 'var(--color-green)',  bg: 'var(--color-green-light)',  border: 'var(--color-green-mid)'  },
  closed:      { label: 'Closed',      color: 'var(--color-text-muted)', bg: 'var(--color-surface-2)', border: 'var(--color-border)' },
};

const SEV_META = {
  critical: { color: 'var(--color-red)',   bg: 'var(--color-red-light)',   label: 'Critical' },
  high:     { color: '#f97316',            bg: '#fff4ee',                  label: 'High'     },
  medium:   { color: 'var(--color-amber)', bg: 'var(--color-amber-light)', label: 'Medium'   },
  low:      { color: 'var(--color-blue)',  bg: 'var(--color-blue-light)',  label: 'Low'      },
};

const STATUS_ORDER = ['open', 'in_progress', 'resolved', 'closed'];

// ─── Helpers ──────────────────────────────────────────────────────────────────

function formatTs(iso) {
  if (!iso) return '—';
  try {
    return new Date(iso).toLocaleString('en-US', {
      month: 'short', day: 'numeric', year: 'numeric',
      hour: '2-digit', minute: '2-digit', hour12: false,
    });
  } catch { return iso; }
}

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

function useDebounce(value, delay = 300) {
  const [debounced, setDebounced] = useState(value);
  useEffect(() => {
    const t = setTimeout(() => setDebounced(value), delay);
    return () => clearTimeout(t);
  }, [value, delay]);
  return debounced;
}

// ─── Sub-components ───────────────────────────────────────────────────────────

function StatusBadge({ status }) {
  const meta = STATUS_META[status] ?? STATUS_META.open;
  return (
    <span
      className="case-status-badge"
      style={{ color: meta.color, background: meta.bg, borderColor: meta.border }}
    >
      {meta.label}
    </span>
  );
}

function SeverityBadge({ severity }) {
  const meta = SEV_META[severity] ?? SEV_META.medium;
  return (
    <span
      className="case-sev-badge"
      style={{ color: meta.color, background: meta.bg }}
    >
      {meta.label}
    </span>
  );
}

function SkeletonRows({ count = 5 }) {
  return Array.from({ length: count }).map((_, i) => (
    <div key={i} className="case-row case-row-skeleton">
      <div className="skel" style={{ width: 90, height: 13 }} />
      <div className="skel" style={{ width: '55%', height: 13 }} />
      <div className="skel" style={{ width: 70, height: 20, borderRadius: 20 }} />
      <div className="skel" style={{ width: 60, height: 20, borderRadius: 20 }} />
      <div className="skel" style={{ width: 80, height: 13 }} />
      <div className="skel" style={{ width: 100, height: 13 }} />
    </div>
  ));
}

// ─── Case Detail Panel ────────────────────────────────────────────────────────

function CaseDetailPanel({ caseItem, user, onClose, onUpdated }) {
  const [status,   setStatus]   = useState(caseItem.status);
  const [assignee, setAssignee] = useState(caseItem.assignee ?? '');
  const [notes,    setNotes]    = useState(caseItem.notes ?? '');
  const [comment,  setComment]  = useState('');
  const [saving,   setSaving]   = useState(false);
  const [commenting, setCommenting] = useState(false);
  const [feedback, setFeedback] = useState(null);
  const commentsEndRef = useRef(null);

  // Sync when a different case is opened
  useEffect(() => {
    setStatus(caseItem.status);
    setAssignee(caseItem.assignee ?? '');
    setNotes(caseItem.notes ?? '');
    setComment('');
    setFeedback(null);
  }, [caseItem.id]);

  // Auto-dismiss feedback
  useEffect(() => {
    if (!feedback) return;
    const t = setTimeout(() => setFeedback(null), 3000);
    return () => clearTimeout(t);
  }, [feedback]);

  // Scroll to latest comment
  useEffect(() => {
    commentsEndRef.current?.scrollIntoView({ behavior: 'smooth' });
  }, [caseItem.comments?.length]);

  const isDirty = status !== caseItem.status ||
                  assignee !== (caseItem.assignee ?? '') ||
                  notes !== (caseItem.notes ?? '');

  const handleSave = useCallback(async () => {
    if (!isDirty || saving) return;
    setSaving(true);
    try {
      const res = await updateCase(caseItem.id, { status, assignee: assignee || null, notes, actor: user?.email });
      if (res.success) {
        onUpdated(res.data);
        setFeedback({ type: 'success', msg: 'Case updated successfully' });
      } else {
        setFeedback({ type: 'error', msg: res.error ?? 'Update failed' });
      }
    } catch {
      setFeedback({ type: 'error', msg: 'Could not reach the server' });
    } finally {
      setSaving(false);
    }
  }, [isDirty, saving, caseItem.id, status, assignee, notes, user, onUpdated]);

  const handleAddComment = useCallback(async () => {
    if (!comment.trim() || commenting) return;
    setCommenting(true);
    try {
      const res = await updateCase(caseItem.id, { comment: comment.trim(), actor: user?.email });
      if (res.success) {
        onUpdated(res.data);
        setComment('');
        setFeedback({ type: 'success', msg: 'Comment added' });
      } else {
        setFeedback({ type: 'error', msg: res.error ?? 'Failed to add comment' });
      }
    } catch {
      setFeedback({ type: 'error', msg: 'Could not reach the server' });
    } finally {
      setCommenting(false);
    }
  }, [comment, commenting, caseItem.id, user, onUpdated]);

  const sev = SEV_META[caseItem.severity] ?? SEV_META.medium;

  return (
    <div className="case-detail-panel">
      {/* Header */}
      <div className="case-detail-header">
        <div className="case-detail-title-row">
          <div>
            <div className="case-detail-id">{caseItem.id}</div>
            <h2 className="case-detail-title">{caseItem.title}</h2>
          </div>
          <button className="case-detail-close" onClick={onClose} aria-label="Close" type="button">
            <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5">
              <line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/>
            </svg>
          </button>
        </div>

        <div className="case-detail-meta-row">
          <SeverityBadge severity={caseItem.severity} />
          <StatusBadge status={caseItem.status} />
          <span className="case-detail-meta-text">
            Alert #{caseItem.alertId} · Created {timeAgo(caseItem.createdAt)} by {caseItem.createdBy}
          </span>
        </div>
      </div>

      {/* Feedback */}
      {feedback && (
        <div className={`case-feedback case-feedback-${feedback.type}`}>
          {feedback.type === 'success'
            ? <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5"><polyline points="20 6 9 17 4 12"/></svg>
            : <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2"><circle cx="12" cy="12" r="10"/><line x1="12" y1="8" x2="12" y2="12"/><line x1="12" y1="16" x2="12.01" y2="16"/></svg>
          }
          {feedback.msg}
        </div>
      )}

      {/* Scrollable body */}
      <div className="case-detail-body">

        {/* ── Edit fields ── */}
        <section className="case-detail-section">
          <h3 className="case-detail-section-title">Case Details</h3>

          <div className="case-field-grid">
            {/* Status */}
            <div className="case-field">
              <label className="case-field-label">Status</label>
              <select
                className="case-field-select"
                value={status}
                onChange={(e) => setStatus(e.target.value)}
              >
                {STATUS_ORDER.map((s) => (
                  <option key={s} value={s}>{STATUS_META[s].label}</option>
                ))}
              </select>
            </div>

            {/* Assignee */}
            <div className="case-field">
              <label className="case-field-label">Assigned To</label>
              <input
                className="case-field-input"
                type="text"
                placeholder="analyst@siem.local"
                value={assignee}
                onChange={(e) => setAssignee(e.target.value)}
              />
            </div>

            {/* Source IP */}
            <div className="case-field">
              <label className="case-field-label">Source IP</label>
              <span className="case-field-mono">{caseItem.source ?? '—'}</span>
            </div>

            {/* Created */}
            <div className="case-field">
              <label className="case-field-label">Created</label>
              <span className="case-field-value">{formatTs(caseItem.createdAt)}</span>
            </div>

            {/* Updated */}
            <div className="case-field">
              <label className="case-field-label">Last Updated</label>
              <span className="case-field-value">{formatTs(caseItem.updatedAt)}</span>
            </div>
          </div>

          {/* Notes */}
          <div className="case-field case-field-full">
            <label className="case-field-label">Investigation Notes</label>
            <textarea
              className="case-field-textarea"
              rows={4}
              placeholder="Add investigation notes, findings, or context…"
              value={notes}
              onChange={(e) => setNotes(e.target.value)}
            />
          </div>

          <div className="case-detail-save-row">
            <button
              className="case-btn-save"
              onClick={handleSave}
              disabled={!isDirty || saving}
              type="button"
            >
              {saving ? <span className="case-spinner" /> : (
                <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5">
                  <polyline points="20 6 9 17 4 12"/>
                </svg>
              )}
              {saving ? 'Saving…' : isDirty ? 'Save Changes' : 'No Changes'}
            </button>
            <a
              href={`http://localhost:3001/api/cases/${caseItem.id}/report`}
              target="_blank"
              rel="noopener noreferrer"
              className="case-btn-report"
              title="Download PDF incident report"
            >
              <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
                <path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/>
                <polyline points="14 2 14 8 20 8"/>
                <line x1="12" y1="18" x2="12" y2="12"/>
                <line x1="9" y1="15" x2="15" y2="15"/>
              </svg>
              Generate Report
            </a>
          </div>
        </section>

        {/* ── Comments ── */}
        <section className="case-detail-section">
          <h3 className="case-detail-section-title">
            Comments
            {caseItem.comments?.length > 0 && (
              <span className="case-comment-count">{caseItem.comments.length}</span>
            )}
          </h3>

          <div className="case-comments-list">
            {(!caseItem.comments || caseItem.comments.length === 0) ? (
              <div className="case-comments-empty">No comments yet. Add the first one below.</div>
            ) : (
              caseItem.comments.map((c) => (
                <div key={c.id} className="case-comment">
                  <div className="case-comment-header">
                    <div className="case-comment-avatar">
                      {(c.author?.[0] ?? '?').toUpperCase()}
                    </div>
                    <span className="case-comment-author">{c.author}</span>
                    <span className="case-comment-time">{timeAgo(c.createdAt)}</span>
                  </div>
                  <p className="case-comment-text">{c.text}</p>
                </div>
              ))
            )}
            <div ref={commentsEndRef} />
          </div>

          {/* Add comment */}
          <div className="case-comment-form">
            <textarea
              className="case-field-textarea"
              rows={3}
              placeholder="Add a comment…"
              value={comment}
              onChange={(e) => setComment(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === 'Enter' && (e.ctrlKey || e.metaKey)) handleAddComment();
              }}
            />
            <div className="case-comment-form-footer">
              <span className="case-comment-hint">Ctrl+Enter to submit</span>
              <button
                className="case-btn-comment"
                onClick={handleAddComment}
                disabled={!comment.trim() || commenting}
                type="button"
              >
                {commenting ? <span className="case-spinner" /> : (
                  <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
                    <line x1="22" y1="2" x2="11" y2="13"/>
                    <polygon points="22 2 15 22 11 13 2 9 22 2"/>
                  </svg>
                )}
                {commenting ? 'Posting…' : 'Post Comment'}
              </button>
            </div>
          </div>
        </section>

      </div>
    </div>
  );
}

// ─── Main component ───────────────────────────────────────────────────────────

export default function CasesContent({ user, onNavigate }) {
  const [cases,      setCases]      = useState([]);
  const [loading,    setLoading]    = useState(true);
  const [error,      setError]      = useState(null);
  const [selected,   setSelected]   = useState(null); // case being viewed
  const [search,     setSearch]     = useState('');
  const [statusFilter, setStatusFilter] = useState('all');
  const [sevFilter,  setSevFilter]  = useState('all');
  const [toast,      setToast]      = useState(null);

  const debouncedSearch = useDebounce(search, 300);

  // Auto-dismiss toast
  useEffect(() => {
    if (!toast) return;
    const t = setTimeout(() => setToast(null), 3000);
    return () => clearTimeout(t);
  }, [toast]);

  // ── Fetch ──────────────────────────────────────────────────────────────────
  const fetchCases = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await getCases({ limit: 100 });
      if (res.success) {
        setCases(res.data ?? []);
      } else {
        setError(res.error ?? 'Failed to load cases');
      }
    } catch {
      setError('Could not reach the server');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => { fetchCases(); }, [fetchCases]);

  // ── Real-time updates via WebSocket ────────────────────────────────────────
  useEffect(() => {
    const handleCreated = (newCase) => {
      setCases((prev) => {
        if (prev.some((c) => c.id === newCase.id)) return prev;
        return [newCase, ...prev];
      });
      setToast({ type: 'info', msg: `New case ${newCase.id} created` });
    };

    const handleUpdated = (updated) => {
      setCases((prev) => prev.map((c) => c.id === updated.id ? updated : c));
      // Also update the detail panel if it's open for this case
      setSelected((prev) => prev?.id === updated.id ? updated : prev);
    };

    socket.on('case_created', handleCreated);
    socket.on('case_updated', handleUpdated);
    return () => {
      socket.off('case_created', handleCreated);
      socket.off('case_updated', handleUpdated);
    };
  }, []);

  // ── Filtering ──────────────────────────────────────────────────────────────
  const filtered = useMemo(() => {
    return cases.filter((c) => {
      if (statusFilter !== 'all' && c.status !== statusFilter) return false;
      if (sevFilter    !== 'all' && c.severity !== sevFilter)  return false;
      if (debouncedSearch) {
        const q = debouncedSearch.toLowerCase();
        if (
          !c.id?.toLowerCase().includes(q) &&
          !c.title?.toLowerCase().includes(q) &&
          !c.assignee?.toLowerCase().includes(q) &&
          !c.source?.toLowerCase().includes(q)
        ) return false;
      }
      return true;
    });
  }, [cases, statusFilter, sevFilter, debouncedSearch]);

  // ── Counts ─────────────────────────────────────────────────────────────────
  const counts = useMemo(() => {
    return cases.reduce((acc, c) => {
      acc[c.status] = (acc[c.status] ?? 0) + 1;
      return acc;
    }, { open: 0, in_progress: 0, resolved: 0, closed: 0 });
  }, [cases]);

  // ── Handlers ───────────────────────────────────────────────────────────────
  const handleUpdated = useCallback((updated) => {
    setCases((prev) => prev.map((c) => c.id === updated.id ? updated : c));
    setSelected(updated);
    setToast({ type: 'success', msg: `Case ${updated.id} updated` });
  }, []);

  const handleQuickStatus = useCallback(async (caseItem, newStatus, e) => {
    e.stopPropagation();
    try {
      const res = await updateCase(caseItem.id, { status: newStatus, actor: user?.email });
      if (res.success) {
        setCases((prev) => prev.map((c) => c.id === res.data.id ? res.data : c));
        if (selected?.id === res.data.id) setSelected(res.data);
        setToast({ type: 'success', msg: `Case ${caseItem.id} → ${STATUS_META[newStatus].label}` });
      }
    } catch {
      setToast({ type: 'error', msg: 'Update failed' });
    }
  }, [user, selected]);

  return (
    <div className={`cases-content${selected ? ' cases-split' : ''}`}>

      {/* ── Left panel: list ── */}
      <div className="cases-list-panel">

        {/* Header */}
        <div className="page-header">
          <div className="page-header-text">
            <h1>Case Management</h1>
            <p>Track and resolve security incidents end-to-end</p>
          </div>
          <button className="btn-ghost" onClick={fetchCases} disabled={loading}>
            {loading ? 'Loading…' : 'Refresh'}
          </button>
        </div>

        {/* Toast */}
        {toast && (
          <div className={`cases-toast cases-toast-${toast.type}`}>
            {toast.msg}
            <button className="cases-toast-close" onClick={() => setToast(null)}>×</button>
          </div>
        )}

        {/* Status summary strip */}
        <div className="cases-summary-strip">
          {[
            { key: 'all',         label: 'All',         count: cases.length },
            { key: 'open',        label: 'Open',        count: counts.open        ?? 0 },
            { key: 'in_progress', label: 'In Progress', count: counts.in_progress ?? 0 },
            { key: 'resolved',    label: 'Resolved',    count: counts.resolved    ?? 0 },
            { key: 'closed',      label: 'Closed',      count: counts.closed      ?? 0 },
          ].map(({ key, label, count }) => {
            const meta = key === 'all' ? null : STATUS_META[key];
            return (
              <button
                key={key}
                className={`cases-summary-chip${statusFilter === key ? ' active' : ''}`}
                style={statusFilter === key && meta ? {
                  background: meta.bg,
                  color: meta.color,
                  borderColor: meta.border,
                } : {}}
                onClick={() => setStatusFilter(key)}
              >
                <span className="cases-chip-label">{label}</span>
                <span className="cases-chip-count">{count}</span>
              </button>
            );
          })}
        </div>

        {/* Search + severity filter */}
        <div className="cases-filters">
          <div className="cases-search-wrap">
            <svg className="cases-search-icon" width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
              <circle cx="11" cy="11" r="8"/><line x1="21" y1="21" x2="16.65" y2="16.65"/>
            </svg>
            <input
              className="cases-search-input"
              type="text"
              placeholder="Search by ID, title, assignee, IP…"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
            />
            {search && (
              <button className="cases-search-clear" onClick={() => setSearch('')}>
                <svg width="11" height="11" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5">
                  <line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/>
                </svg>
              </button>
            )}
          </div>

          <select
            className="cases-sev-select"
            value={sevFilter}
            onChange={(e) => setSevFilter(e.target.value)}
          >
            <option value="all">All Severities</option>
            <option value="critical">Critical</option>
            <option value="high">High</option>
            <option value="medium">Medium</option>
            <option value="low">Low</option>
          </select>
        </div>

        {/* Results count */}
        <div className="cases-results-bar">
          <span className="cases-results-count">
            {loading ? 'Loading…' : error ? (
              <span className="cases-error">⚠ {error}</span>
            ) : (
              <><strong>{filtered.length}</strong> case{filtered.length !== 1 ? 's' : ''}</>
            )}
          </span>
        </div>

        {/* List */}
        <div className="cases-list">
          {/* Header row */}
          <div className="case-row case-row-header">
            <span>Case ID</span>
            <span>Title</span>
            <span>Status</span>
            <span>Severity</span>
            <span>Assigned</span>
            <span>Updated</span>
          </div>

          {loading ? (
            <SkeletonRows count={6} />
          ) : error ? (
            <div className="cases-empty">
              <div className="cases-empty-icon">⚠</div>
              <h3>Could not load cases</h3>
              <p>{error}</p>
              <button className="btn-ghost" onClick={fetchCases}>Retry</button>
            </div>
          ) : filtered.length === 0 ? (
            <div className="cases-empty">
              <div className="cases-empty-icon">
                <svg width="28" height="28" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.5">
                  <path d="M22 19a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h5l2 3h9a2 2 0 0 1 2 2z"/>
                </svg>
              </div>
              <h3>No cases found</h3>
              <p>
                {cases.length === 0
                  ? 'Create a case from the Investigate panel on any alert.'
                  : 'Try adjusting your filters.'}
              </p>
              {cases.length === 0 && (
                <button className="btn-ghost" onClick={() => onNavigate?.('alerts')}>
                  Go to Alerts
                </button>
              )}
            </div>
          ) : (
            filtered.map((c) => {
              const isSelected = selected?.id === c.id;
              const statusMeta = STATUS_META[c.status] ?? STATUS_META.open;
              const nextStatus = STATUS_ORDER[STATUS_ORDER.indexOf(c.status) + 1];
              return (
                <div
                  key={c.id}
                  className={`case-row case-row-data${isSelected ? ' case-row-selected' : ''}`}
                  onClick={() => setSelected(isSelected ? null : c)}
                  role="button"
                  tabIndex={0}
                  onKeyDown={(e) => e.key === 'Enter' && setSelected(isSelected ? null : c)}
                >
                  <span className="case-id-cell">{c.id}</span>

                  <span className="case-title-cell">
                    <span className="case-title-text">{c.title}</span>
                    {c.comments?.length > 0 && (
                      <span className="case-comment-badge" title={`${c.comments.length} comment(s)`}>
                        <svg width="10" height="10" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
                          <path d="M21 15a2 2 0 0 1-2 2H7l-4 4V5a2 2 0 0 1 2-2h14a2 2 0 0 1 2 2z"/>
                        </svg>
                        {c.comments.length}
                      </span>
                    )}
                  </span>

                  <span>
                    <StatusBadge status={c.status} />
                  </span>

                  <span>
                    <SeverityBadge severity={c.severity} />
                  </span>

                  <span className="case-assignee-cell">
                    {c.assignee ? (
                      <span className="case-assignee-chip" title={c.assignee}>
                        <span className="case-assignee-avatar">
                          {c.assignee[0].toUpperCase()}
                        </span>
                        <span className="case-assignee-name">{c.assignee.split('@')[0]}</span>
                      </span>
                    ) : (
                      <span className="case-unassigned">Unassigned</span>
                    )}
                  </span>

                  <span className="case-time-cell">
                    <span title={formatTs(c.updatedAt)}>{timeAgo(c.updatedAt)}</span>
                    {nextStatus && (
                      <button
                        className="case-advance-btn"
                        title={`Advance to ${STATUS_META[nextStatus].label}`}
                        onClick={(e) => handleQuickStatus(c, nextStatus, e)}
                        type="button"
                      >
                        <svg width="11" height="11" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5">
                          <polyline points="9 18 15 12 9 6"/>
                        </svg>
                      </button>
                    )}
                  </span>
                </div>
              );
            })
          )}
        </div>
      </div>

      {/* ── Right panel: detail ── */}
      {selected && (
        <CaseDetailPanel
          caseItem={selected}
          user={user}
          onClose={() => setSelected(null)}
          onUpdated={handleUpdated}
        />
      )}
    </div>
  );
}
