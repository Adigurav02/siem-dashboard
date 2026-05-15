/**
 * AuditContent — Chronological audit log viewer.
 * Shows all analyst actions: logins, alert resolutions, case updates, etc.
 */

import { useState, useEffect, useCallback, useMemo } from 'react';
import { getAuditLogs, getAuditStats } from '../services/api';
import './AuditContent.css';

// ─── Constants ────────────────────────────────────────────────────────────────

const CATEGORY_META = {
  auth:     { label: 'Auth',     color: '#3b82f6', bg: '#eff6ff', icon: '🔐' },
  alert:    { label: 'Alert',    color: '#f59e0b', bg: '#fffbeb', icon: '🚨' },
  case:     { label: 'Case',     color: '#8b5cf6', bg: '#f5f3ff', icon: '📁' },
  response: { label: 'Response', color: '#ef4444', bg: '#fef2f2', icon: '⚡' },
  system:   { label: 'System',   color: '#6b7280', bg: '#f9fafb', icon: '⚙️' },
};

const SEVERITY_META = {
  critical: { color: '#ef4444', bg: '#fef2f2' },
  warning:  { color: '#f59e0b', bg: '#fffbeb' },
  info:     { color: '#3b82f6', bg: '#eff6ff' },
};

// ─── Helpers ──────────────────────────────────────────────────────────────────

function formatTs(iso) {
  if (!iso) return '—';
  try {
    return new Date(iso).toLocaleString('en-US', {
      month: 'short', day: 'numeric', year: 'numeric',
      hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: false,
    });
  } catch { return iso; }
}

function timeAgo(iso) {
  if (!iso) return '—';
  const diff = Date.now() - new Date(iso).getTime();
  const secs = Math.floor(diff / 1000);
  if (secs < 60)  return `${secs}s ago`;
  const mins = Math.floor(secs / 60);
  if (mins < 60)  return `${mins}m ago`;
  const hrs = Math.floor(mins / 60);
  if (hrs < 24)   return `${hrs}h ago`;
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

// ─── Stat tile ────────────────────────────────────────────────────────────────

function StatTile({ label, value, icon, color }) {
  return (
    <div className="audit-stat-tile" style={{ borderTop: `3px solid ${color}` }}>
      <div className="audit-stat-icon">{icon}</div>
      <div className="audit-stat-value">{value ?? '—'}</div>
      <div className="audit-stat-label">{label}</div>
    </div>
  );
}

// ─── Skeleton rows ────────────────────────────────────────────────────────────

function SkeletonRows({ count = 8 }) {
  return Array.from({ length: count }).map((_, i) => (
    <div key={i} className="audit-row audit-row-skeleton">
      <div className="skel" style={{ width: 36, height: 36, borderRadius: '50%' }} />
      <div style={{ flex: 1, display: 'flex', flexDirection: 'column', gap: 6 }}>
        <div className="skel" style={{ width: '60%', height: 13 }} />
        <div className="skel" style={{ width: '40%', height: 11 }} />
      </div>
      <div className="skel" style={{ width: 80, height: 11 }} />
    </div>
  ));
}

// ─── Main component ───────────────────────────────────────────────────────────

export default function AuditContent() {
  const [entries,    setEntries]    = useState([]);
  const [stats,      setStats]      = useState(null);
  const [loading,    setLoading]    = useState(true);
  const [error,      setError]      = useState(null);
  const [search,     setSearch]     = useState('');
  const [category,   setCategory]   = useState('all');
  const [severity,   setSeverity]   = useState('all');
  const [page,       setPage]       = useState(1);
  const [totalPages, setTotalPages] = useState(1);
  const [total,      setTotal]      = useState(0);
  const LIMIT = 50;

  const debouncedSearch = useDebounce(search, 350);

  const fetchEntries = useCallback(async (pg = 1) => {
    setLoading(true);
    setError(null);
    try {
      const params = { page: pg, limit: LIMIT };
      if (debouncedSearch) params.q        = debouncedSearch;
      if (category !== 'all') params.category = category;
      if (severity !== 'all') params.severity = severity;

      const [logsRes, statsRes] = await Promise.all([
        getAuditLogs(params),
        pg === 1 ? getAuditStats() : Promise.resolve(null),
      ]);

      if (logsRes.success) {
        setEntries(logsRes.data ?? []);
        setTotal(logsRes.total ?? logsRes.data?.length ?? 0);
        setTotalPages(Math.ceil((logsRes.total ?? logsRes.data?.length ?? 0) / LIMIT));
      } else {
        setError(logsRes.error ?? 'Failed to load audit log');
      }

      if (statsRes?.success) setStats(statsRes.data);
    } catch {
      setError('Could not reach the server');
    } finally {
      setLoading(false);
    }
  }, [debouncedSearch, category, severity]);

  useEffect(() => {
    setPage(1);
    fetchEntries(1);
  }, [fetchEntries]);

  const handlePageChange = useCallback((newPage) => {
    setPage(newPage);
    fetchEntries(newPage);
  }, [fetchEntries]);

  return (
    <div className="audit-content">

      {/* Header */}
      <div className="page-header">
        <div className="page-header-text">
          <h1>Audit Log</h1>
          <p>Immutable chain-of-custody record of all analyst actions</p>
        </div>
        <button className="btn-ghost" onClick={() => fetchEntries(page)} disabled={loading}>
          {loading ? 'Loading…' : 'Refresh'}
        </button>
      </div>

      {/* Stats strip */}
      {stats && (
        <div className="audit-stats-strip">
          <StatTile label="Total Events"   value={stats.total}          icon="📋" color="#3b82f6" />
          <StatTile label="Auth Events"    value={stats.byCategory?.auth ?? 0}     icon="🔐" color="#3b82f6" />
          <StatTile label="Alert Actions"  value={stats.byCategory?.alert ?? 0}    icon="🚨" color="#f59e0b" />
          <StatTile label="Case Actions"   value={stats.byCategory?.case ?? 0}     icon="📁" color="#8b5cf6" />
          <StatTile label="Response Actions" value={stats.byCategory?.response ?? 0} icon="⚡" color="#ef4444" />
          <StatTile label="System Events"  value={stats.byCategory?.system ?? 0}   icon="⚙️" color="#6b7280" />
        </div>
      )}

      {/* Filters */}
      <div className="audit-filters">
        <div className="audit-search-wrap">
          <svg className="audit-search-icon" width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
            <circle cx="11" cy="11" r="8"/><line x1="21" y1="21" x2="16.65" y2="16.65"/>
          </svg>
          <input
            className="audit-search-input"
            type="text"
            placeholder="Search by actor, action, detail, target…"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
          />
          {search && (
            <button className="audit-search-clear" onClick={() => setSearch('')}>
              <svg width="11" height="11" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5">
                <line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/>
              </svg>
            </button>
          )}
        </div>

        <select
          className="audit-filter-select"
          value={category}
          onChange={(e) => setCategory(e.target.value)}
        >
          <option value="all">All Categories</option>
          <option value="auth">Auth</option>
          <option value="alert">Alert</option>
          <option value="case">Case</option>
          <option value="response">Response</option>
          <option value="system">System</option>
        </select>

        <select
          className="audit-filter-select"
          value={severity}
          onChange={(e) => setSeverity(e.target.value)}
        >
          <option value="all">All Severities</option>
          <option value="critical">Critical</option>
          <option value="warning">Warning</option>
          <option value="info">Info</option>
        </select>
      </div>

      {/* Results count */}
      <div className="audit-results-bar">
        {!loading && !error && (
          <span className="audit-results-count">
            Showing <strong>{entries.length}</strong> of <strong>{total}</strong> events
          </span>
        )}
      </div>

      {/* Timeline */}
      <div className="audit-timeline-card">
        {loading ? (
          <div className="audit-rows">
            <SkeletonRows count={8} />
          </div>
        ) : error ? (
          <div className="audit-empty">
            <div className="audit-empty-icon">⚠</div>
            <h3>Could not load audit log</h3>
            <p>{error}</p>
            <button className="btn-ghost" onClick={() => fetchEntries(page)}>Retry</button>
          </div>
        ) : entries.length === 0 ? (
          <div className="audit-empty">
            <div className="audit-empty-icon">📋</div>
            <h3>No audit events found</h3>
            <p>Try adjusting your filters or search query.</p>
          </div>
        ) : (
          <div className="audit-rows">
            {entries.map((entry, idx) => {
              const cat  = CATEGORY_META[entry.category] ?? CATEGORY_META.system;
              const sev  = SEVERITY_META[entry.severity] ?? SEVERITY_META.info;
              const isSuccess = entry.outcome === 'success';
              return (
                <div key={entry.id ?? idx} className="audit-row">
                  {/* Category icon */}
                  <div
                    className="audit-row-icon"
                    style={{ background: cat.bg, color: cat.color }}
                    title={cat.label}
                  >
                    {cat.icon}
                  </div>

                  {/* Main content */}
                  <div className="audit-row-body">
                    <div className="audit-row-top">
                      <span className="audit-row-action">{entry.action}</span>
                      <span
                        className="audit-row-cat-badge"
                        style={{ background: cat.bg, color: cat.color }}
                      >
                        {cat.label}
                      </span>
                      {entry.severity && entry.severity !== 'info' && (
                        <span
                          className="audit-row-sev-badge"
                          style={{ background: sev.bg, color: sev.color }}
                        >
                          {entry.severity}
                        </span>
                      )}
                      {entry.outcome && (
                        <span className={`audit-row-outcome ${isSuccess ? 'success' : 'failure'}`}>
                          {isSuccess ? '✓' : '✗'} {entry.outcome}
                        </span>
                      )}
                    </div>
                    <div className="audit-row-detail">{entry.detail}</div>
                    <div className="audit-row-meta">
                      {entry.actor && (
                        <span className="audit-meta-chip">
                          <svg width="10" height="10" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
                            <path d="M20 21v-2a4 4 0 0 0-4-4H8a4 4 0 0 0-4 4v2"/>
                            <circle cx="12" cy="7" r="4"/>
                          </svg>
                          {entry.actor}
                          {entry.actorRole && entry.actorRole !== 'unknown' && (
                            <span className="audit-meta-role">({entry.actorRole})</span>
                          )}
                        </span>
                      )}
                      {entry.target && (
                        <span className="audit-meta-chip">
                          <svg width="10" height="10" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
                            <circle cx="12" cy="12" r="10"/>
                            <line x1="12" y1="8" x2="12" y2="12"/>
                            <line x1="12" y1="16" x2="12.01" y2="16"/>
                          </svg>
                          {entry.targetType ? `${entry.targetType}: ` : ''}{entry.target}
                        </span>
                      )}
                      {entry.ip && entry.ip !== '::1' && entry.ip !== '::ffff:127.0.0.1' && (
                        <span className="audit-meta-chip audit-meta-ip">
                          {entry.ip}
                        </span>
                      )}
                    </div>
                  </div>

                  {/* Timestamp */}
                  <div className="audit-row-time" title={formatTs(entry.timestamp)}>
                    {timeAgo(entry.timestamp)}
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </div>

      {/* Pagination */}
      {totalPages > 1 && (
        <div className="audit-pagination">
          <button
            className="audit-page-btn"
            onClick={() => handlePageChange(page - 1)}
            disabled={page <= 1 || loading}
          >
            ← Prev
          </button>
          <span className="audit-page-info">Page {page} of {totalPages}</span>
          <button
            className="audit-page-btn"
            onClick={() => handlePageChange(page + 1)}
            disabled={page >= totalPages || loading}
          >
            Next →
          </button>
        </div>
      )}
    </div>
  );
}
