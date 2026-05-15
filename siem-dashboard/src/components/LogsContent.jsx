import { useState, useEffect, useCallback, useRef, useMemo } from 'react';
import { searchLogs } from '../services/api';
import { can } from '../auth';
import { exportToCsv } from '../utils/exportCsv';
import IpRepBadge from './IpRepBadge';
import { useLogSocket } from '../hooks/useLogSocket';
import './LogsContent.css';

// ─── Constants ────────────────────────────────────────────────────────────────

const EVENT_TYPES = [
  'Failed Login', 'Successful Login', 'Port Scan', 'Brute Force Attack',
  'SQL Injection Attempt', 'XSS Attack', 'Malware Detected', 'Data Exfiltration',
  'Suspicious Traffic', 'Unauthorized Access', 'Privilege Escalation Attempt',
  'DDoS Attack', 'HTTP Request', 'DNS Query', 'System Error', 'Network Connection',
];

const LEVEL_STYLES = {
  error:    { bg: 'var(--color-red-light)',    color: 'var(--color-red)'    },
  warning:  { bg: 'var(--color-amber-light)',  color: 'var(--color-amber)'  },
  info:     { bg: 'var(--color-blue-light)',   color: 'var(--color-blue)'   },
  debug:    { bg: 'var(--color-surface-2)',    color: 'var(--color-text-muted)' },
  critical: { bg: 'var(--color-red-light)',    color: 'var(--color-red)'    },
};

const STATUS_STYLES = {
  blocked:       { bg: 'var(--color-red-light)',    color: 'var(--color-red)'    },
  allowed:       { bg: 'var(--color-green-light)',  color: 'var(--color-green)'  },
  investigating: { bg: 'var(--color-amber-light)',  color: 'var(--color-amber)'  },
  quarantined:   { bg: 'var(--color-purple-light)', color: 'var(--color-purple)' },
};

const EMPTY_PARAMS = {
  q:          '',
  ip:         '',
  event_type: '',
  level:      '',
  source:     '',
  status:     '',
  date_from:  '',
  date_to:    '',
  sort_field: 'timestamp',
  sort_dir:   'desc',
};

// ─── Helpers ──────────────────────────────────────────────────────────────────

function useDebounce(value, delay = 350) {
  const [debounced, setDebounced] = useState(value);
  useEffect(() => {
    const t = setTimeout(() => setDebounced(value), delay);
    return () => clearTimeout(t);
  }, [value, delay]);
  return debounced;
}

function formatTs(ts) {
  if (!ts) return '—';
  try {
    return new Date(ts).toLocaleString('en-US', {
      month: 'short', day: 'numeric',
      hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: false,
    });
  } catch { return ts; }
}

function activeFilterCount(params) {
  return Object.entries(params).filter(([k, v]) =>
    v && v !== '' && k !== 'sort_field' && k !== 'sort_dir'
  ).length;
}

// ─── Sub-components ───────────────────────────────────────────────────────────

function SkeletonEntries({ count = 8 }) {
  return Array.from({ length: count }).map((_, i) => (
    <div key={i} className="log-entry-skeleton">
      <div style={{ width: '80%' }} />
      <div style={{ width: '60%' }} />
      <div style={{ width: '70%' }} />
      <div style={{ width: '50%' }} />
      <div style={{ width: '90%' }} />
    </div>
  ));
}

function ActiveFilterChip({ label, value, onRemove }) {
  return (
    <span className="active-chip">
      <span className="active-chip-label">{label}:</span>
      <span className="active-chip-value">{value}</span>
      <button className="active-chip-remove" onClick={onRemove} aria-label={`Remove ${label} filter`}>
        <svg width="10" height="10" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5">
          <line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/>
        </svg>
      </button>
    </span>
  );
}

// Highlight search terms in message text
function HighlightedMessage({ message, highlight }) {
  if (!highlight?.message?.[0]) {
    return <span className="log-message" title={message}>{message}</span>;
  }
  return (
    <span
      className="log-message log-message-highlighted"
      title={message}
      dangerouslySetInnerHTML={{ __html: highlight.message[0] }}
    />
  );
}

// ─── Main component ───────────────────────────────────────────────────────────

export default function LogsContent({ user }) {
  const [logs,       setLogs]       = useState([]);
  const [loading,    setLoading]    = useState(false);
  const [params,     setParams]     = useState(EMPTY_PARAMS);
  const [page,       setPage]       = useState(1);
  const [total,      setTotal]      = useState(0);
  const [totalPages, setTotalPages] = useState(0);
  const [facets,     setFacets]     = useState({});
  const [took,       setTook]       = useState(null);
  const [isMock,     setIsMock]     = useState(false);
  const [showAdvanced, setShowAdvanced] = useState(false);
  const [exporting,  setExporting]  = useState(false);
  const [error,      setError]      = useState(null);
  const [pendingLiveCount, setPendingLiveCount] = useState(0);
  const [newLogIds,  setNewLogIds]  = useState(new Set());

  const canExport = can(user, 'canExportLogs');

  // Debounce the free-text query and IP fields
  const debouncedQ  = useDebounce(params.q,  400);
  const debouncedIp = useDebounce(params.ip, 400);

  // Trigger search whenever debounced values or other params change
  const searchParamsRef = useRef(null);
  const seenLiveRef = useRef(new Set());
  const paramsRef = useRef(params);
  const pageRef = useRef(page);

  useEffect(() => { paramsRef.current = params; }, [params]);
  useEffect(() => { pageRef.current = page; }, [page]);

  const isLiveInsertSafe = useCallback(() => {
    const p = paramsRef.current;
    const noFilters =
      !p.q && !p.ip && !p.event_type && !p.level && !p.source && !p.status && !p.date_from && !p.date_to;
    const newestFirst = (p.sort_field ?? 'timestamp') === 'timestamp' && (p.sort_dir ?? 'desc') === 'desc';
    return noFilters && newestFirst && pageRef.current === 1;
  }, []);

  useLogSocket(useCallback((log) => {
    // Dedupe using id when available, otherwise use a stable-ish fingerprint.
    const fp = String(
      log?.id ??
      `${log?.timestamp ?? ''}|${log?.source_ip ?? log?.ip ?? ''}|${log?.source ?? ''}|${log?.event_type ?? log?.eventType ?? ''}|${log?.message ?? ''}`
    );

    const seen = seenLiveRef.current;
    if (seen.has(fp)) return;
    seen.add(fp);
    if (seen.size > 2000) {
      const keep = [...seen].slice(-1000);
      seen.clear();
      for (const k of keep) seen.add(k);
    }

    if (!isLiveInsertSafe()) {
      setPendingLiveCount((n) => Math.min(999, n + 1));
      return;
    }

    const logId = log?.id ?? fp;
    setLogs((prev) => {
      const next = [log, ...prev];
      return next.length > 200 ? next.slice(0, 200) : next;
    });
    setTotal((t) => t + 1);

    // Highlight the new row for 3 seconds
    setNewLogIds((prev) => new Set([...prev, logId]));
    setTimeout(() => {
      setNewLogIds((prev) => {
        const s = new Set(prev);
        s.delete(logId);
        return s;
      });
    }, 3000);
  }, [isLiveInsertSafe]));

  const doSearch = useCallback(async (searchPage = 1, { force = false } = {}) => {
    const searchParams = {
      ...params,
      q:    debouncedQ,
      ip:   debouncedIp,
      page: searchPage,
      limit: 50,
    };

    // Skip if nothing changed
    const key = JSON.stringify(searchParams);
    if (!force && key === searchParamsRef.current) return;
    searchParamsRef.current = key;

    setLoading(true);
    setError(null);
    try {
      const res = await searchLogs(searchParams);
      if (res.success) {
        const pagination = res.meta?.pagination ?? {};
        setLogs(res.data ?? []);
        setTotal(pagination.total ?? 0);
        setTotalPages(pagination.totalPages ?? 0);
        setFacets(res.meta?.facets ?? {});
        setTook(res.meta?.took ?? null);
        setIsMock((res.meta?.source ?? '') === 'mock');
        setPage(searchPage);
        setPendingLiveCount(0);
        setNewLogIds(new Set()); // clear highlights on fresh search
      } else {
        setError(res.error ?? 'Search failed');
      }
    } catch (err) {
      setError('Could not reach the server');
    } finally {
      setLoading(false);
    }
  }, [params, debouncedQ, debouncedIp]);

  // Run search on mount and whenever params change
  useEffect(() => { doSearch(1); }, [debouncedQ, debouncedIp, params.event_type, params.level, params.source, params.status, params.date_from, params.date_to, params.sort_field, params.sort_dir]);

  const setParam = useCallback((key, value) => {
    setParams((p) => ({ ...p, [key]: value }));
    setPage(1);
  }, []);

  const clearAll = useCallback(() => {
    setParams(EMPTY_PARAMS);
    setPage(1);
  }, []);

  const handleExport = async () => {
    setExporting(true);
    await new Promise((r) => setTimeout(r, 300));
    exportToCsv(
      logs.map(({ id, timestamp, level, source_ip, source, event_type, status, message }) => ({
        id, timestamp, level, source_ip: source_ip ?? '', source, event_type: event_type ?? '', status: status ?? '', message,
      })),
      'siem_logs'
    );
    setExporting(false);
  };

  // Build active filter chips
  const activeFilters = useMemo(() => [
    params.q          && { key: 'q',          label: 'Query',      value: params.q          },
    params.ip         && { key: 'ip',          label: 'IP',         value: params.ip         },
    params.event_type && { key: 'event_type',  label: 'Event',      value: params.event_type },
    params.level      && { key: 'level',       label: 'Level',      value: params.level      },
    params.source     && { key: 'source',      label: 'Source',     value: params.source     },
    params.status     && { key: 'status',      label: 'Status',     value: params.status     },
    params.date_from  && { key: 'date_from',   label: 'From',       value: params.date_from.replace('T', ' ') },
    params.date_to    && { key: 'date_to',     label: 'To',         value: params.date_to.replace('T', ' ')   },
  ].filter(Boolean), [params]);

  const filterCount = activeFilters.length;

  return (
    <div className="logs-content">

      {/* ── Header ── */}
      <div className="page-header">
        <div className="page-header-text">
          <h1>System Logs</h1>
          <p>
            Advanced search across all log sources
            {took !== null && !isMock && (
              <span className="logs-took"> · {took}ms</span>
            )}
            {isMock && <span className="logs-mock-badge">mock data</span>}
          </p>
        </div>
        <div className="logs-header-actions">
          {pendingLiveCount > 0 && (
            <button
              className="btn-live-pill"
              onClick={() => doSearch(1, { force: true })}
              disabled={loading}
              title="New logs arrived — refresh to view"
            >
              Live: {pendingLiveCount} new
            </button>
          )}
          <button
            className="btn-ghost"
            onClick={() => doSearch(page, { force: true })}
            disabled={loading}
            title="Reload logs with current filters"
          >
            {loading ? 'Loading…' : 'Refresh'}
          </button>
          {canExport && (
            <button
              className="btn-export"
              onClick={handleExport}
              disabled={exporting || logs.length === 0}
            >
              {exporting ? <span className="btn-spinner-dark" /> : (
                <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
                  <path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/>
                  <polyline points="7 10 12 15 17 10"/>
                  <line x1="12" y1="15" x2="12" y2="3"/>
                </svg>
              )}
              {exporting ? 'Exporting…' : `Export CSV (${logs.length})`}
            </button>
          )}
        </div>
      </div>

      {/* ── Search panel ── */}
      <div className="logs-search-panel">

        {/* Primary search bar */}
        <div className="logs-search-primary">
          <div className="search-field search-field-main">
            <span className="search-field-icon">
              <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
                <circle cx="11" cy="11" r="8"/><line x1="21" y1="21" x2="16.65" y2="16.65"/>
              </svg>
            </span>
            <input
              type="text"
              placeholder='Search logs… (supports ES syntax: source_ip:"203.0.113.45" AND level:error)'
              value={params.q}
              onChange={(e) => setParam('q', e.target.value)}
              className="search-input-main"
            />
            {params.q && (
              <button className="search-clear-btn" onClick={() => setParam('q', '')}>
                <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5">
                  <line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/>
                </svg>
              </button>
            )}
          </div>

          <button
            className={`btn-advanced-toggle${showAdvanced ? ' active' : ''}`}
            onClick={() => setShowAdvanced((v) => !v)}
          >
            <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
              <line x1="4" y1="6" x2="20" y2="6"/>
              <line x1="8" y1="12" x2="16" y2="12"/>
              <line x1="11" y1="18" x2="13" y2="18"/>
            </svg>
            Filters
            {filterCount > 0 && <span className="filter-count-badge">{filterCount}</span>}
          </button>
        </div>

        {/* Advanced filter panel */}
        {showAdvanced && (
          <div className="logs-advanced-panel">
            <div className="adv-grid">

              {/* IP address */}
              <div className="adv-field">
                <label className="adv-label">Source IP</label>
                <div className="adv-input-wrap">
                  <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" className="adv-icon">
                    <circle cx="12" cy="12" r="10"/>
                    <line x1="2" y1="12" x2="22" y2="12"/>
                    <path d="M12 2a15.3 15.3 0 0 1 4 10 15.3 15.3 0 0 1-4 10 15.3 15.3 0 0 1-4-10 15.3 15.3 0 0 1 4-10z"/>
                  </svg>
                  <input
                    type="text"
                    placeholder="e.g. 203.0.113.45 or 203.0.*"
                    value={params.ip}
                    onChange={(e) => setParam('ip', e.target.value)}
                    className="adv-input"
                  />
                </div>
              </div>

              {/* Event type */}
              <div className="adv-field">
                <label className="adv-label">Event Type</label>
                <select
                  className="adv-select"
                  value={params.event_type}
                  onChange={(e) => setParam('event_type', e.target.value)}
                >
                  <option value="">All Event Types</option>
                  {EVENT_TYPES.map((t) => <option key={t} value={t}>{t}</option>)}
                </select>
              </div>

              {/* Level */}
              <div className="adv-field">
                <label className="adv-label">Log Level</label>
                <select
                  className="adv-select"
                  value={params.level}
                  onChange={(e) => setParam('level', e.target.value)}
                >
                  <option value="">All Levels</option>
                  <option value="error">Error</option>
                  <option value="warning">Warning</option>
                  <option value="info">Info</option>
                  <option value="debug">Debug</option>
                </select>
              </div>

              {/* Status */}
              <div className="adv-field">
                <label className="adv-label">Status</label>
                <select
                  className="adv-select"
                  value={params.status}
                  onChange={(e) => setParam('status', e.target.value)}
                >
                  <option value="">All Statuses</option>
                  <option value="blocked">Blocked</option>
                  <option value="allowed">Allowed</option>
                  <option value="investigating">Investigating</option>
                  <option value="quarantined">Quarantined</option>
                </select>
              </div>

              {/* Date from */}
              <div className="adv-field">
                <label className="adv-label">From Date</label>
                <div className="adv-input-wrap">
                  <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" className="adv-icon">
                    <rect x="3" y="4" width="18" height="18" rx="2" ry="2"/>
                    <line x1="16" y1="2" x2="16" y2="6"/>
                    <line x1="8" y1="2" x2="8" y2="6"/>
                    <line x1="3" y1="10" x2="21" y2="10"/>
                  </svg>
                  <input
                    type="datetime-local"
                    value={params.date_from}
                    onChange={(e) => setParam('date_from', e.target.value)}
                    className="adv-input adv-date"
                  />
                </div>
              </div>

              {/* Date to */}
              <div className="adv-field">
                <label className="adv-label">To Date</label>
                <div className="adv-input-wrap">
                  <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" className="adv-icon">
                    <rect x="3" y="4" width="18" height="18" rx="2" ry="2"/>
                    <line x1="16" y1="2" x2="16" y2="6"/>
                    <line x1="8" y1="2" x2="8" y2="6"/>
                    <line x1="3" y1="10" x2="21" y2="10"/>
                  </svg>
                  <input
                    type="datetime-local"
                    value={params.date_to}
                    onChange={(e) => setParam('date_to', e.target.value)}
                    className="adv-input adv-date"
                  />
                </div>
              </div>

              {/* Sort */}
              <div className="adv-field">
                <label className="adv-label">Sort By</label>
                <div className="adv-sort-row">
                  <select
                    className="adv-select"
                    value={params.sort_field}
                    onChange={(e) => setParam('sort_field', e.target.value)}
                  >
                    <option value="timestamp">Timestamp</option>
                    <option value="level">Level</option>
                    <option value="source">Source</option>
                    <option value="event_type">Event Type</option>
                    <option value="status">Status</option>
                  </select>
                  <button
                    className="sort-dir-btn"
                    onClick={() => setParam('sort_dir', params.sort_dir === 'desc' ? 'asc' : 'desc')}
                    title={params.sort_dir === 'desc' ? 'Descending' : 'Ascending'}
                  >
                    {params.sort_dir === 'desc' ? '↓' : '↑'}
                  </button>
                </div>
              </div>

            </div>

            {/* Quick date presets */}
            <div className="adv-presets">
              <span className="adv-presets-label">Quick range:</span>
              {[
                { label: 'Last 15 min', mins: 15 },
                { label: 'Last hour',   mins: 60 },
                { label: 'Last 6 h',    mins: 360 },
                { label: 'Last 24 h',   mins: 1440 },
                { label: 'Last 7 days', mins: 10080 },
              ].map(({ label, mins }) => (
                <button
                  key={label}
                  className="adv-preset-btn"
                  onClick={() => {
                    const now  = new Date();
                    const from = new Date(now.getTime() - mins * 60000);
                    setParams((p) => ({
                      ...p,
                      date_from: from.toISOString().slice(0, 16),
                      date_to:   now.toISOString().slice(0, 16),
                    }));
                  }}
                >
                  {label}
                </button>
              ))}
              {(params.date_from || params.date_to) && (
                <button
                  className="adv-preset-btn adv-preset-clear"
                  onClick={() => setParams((p) => ({ ...p, date_from: '', date_to: '' }))}
                >
                  Clear dates
                </button>
              )}
            </div>

            {filterCount > 0 && (
              <button className="adv-clear-all" onClick={clearAll}>
                Clear all filters
              </button>
            )}
          </div>
        )}

        {/* Active filter chips */}
        {activeFilters.length > 0 && (
          <div className="active-filters-row">
            {activeFilters.map((f) => (
              <ActiveFilterChip
                key={f.key}
                label={f.label}
                value={f.value}
                onRemove={() => setParam(f.key, '')}
              />
            ))}
            <button className="active-filters-clear" onClick={clearAll}>
              Clear all
            </button>
          </div>
        )}
      </div>

      {/* ── Results summary ── */}
      <div className="logs-results-bar">
        <span className="logs-count">
          {loading ? 'Searching…' : error ? (
            <span className="logs-error">⚠ {error}</span>
          ) : (
            <>
              <strong>{total.toLocaleString()}</strong> result{total !== 1 ? 's' : ''}
              {logs.length < total && ` · showing ${logs.length}`}
            </>
          )}
        </span>

        {/* Facet pills — quick filter shortcuts */}
        {!loading && facets.levels?.length > 0 && (
          <div className="facet-pills">
            {facets.levels.slice(0, 4).map((b) => {
              const style = LEVEL_STYLES[b.key] ?? LEVEL_STYLES.debug;
              return (
                <button
                  key={b.key}
                  className={`facet-pill${params.level === b.key ? ' active' : ''}`}
                  style={params.level === b.key ? { background: style.bg, color: style.color, borderColor: style.color } : {}}
                  onClick={() => setParam('level', params.level === b.key ? '' : b.key)}
                >
                  {b.key} <span className="facet-pill-count">{b.doc_count}</span>
                </button>
              );
            })}
          </div>
        )}
      </div>

      {/* ── Log list ── */}
      <div className="logs-list">
        <div className="logs-list-header">
          <span>Timestamp</span>
          <span>Level</span>
          <span>Source</span>
          <span>IP</span>
          <span>Event</span>
          <span>Status</span>
          <span>Message</span>
        </div>

        {loading ? (
          <SkeletonEntries count={8} />
        ) : logs.length === 0 ? (
          <div className="logs-empty">
            <div className="logs-empty-icon">
              <svg width="28" height="28" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.5">
                <circle cx="11" cy="11" r="8"/><line x1="21" y1="21" x2="16.65" y2="16.65"/>
              </svg>
            </div>
            <h3>No logs match your search</h3>
            <p>Try broadening your filters or adjusting the date range.</p>
            {filterCount > 0 && (
              <button className="btn-ghost" style={{ marginTop: 'var(--space-3)' }} onClick={clearAll}>
                Clear all filters
              </button>
            )}
          </div>
        ) : (
          logs.map((log, i) => {
            const lvlStyle = LEVEL_STYLES[log.level]   ?? LEVEL_STYLES.debug;
            const stStyle  = STATUS_STYLES[log.status] ?? null;
            const logId    = log.id ?? i;
            return (
              <div key={logId} className={`log-entry log-entry-wide${newLogIds.has(logId) ? ' is-new' : ''}`}>
                <span className="log-timestamp">{formatTs(log.timestamp)}</span>
                <span className="log-level-badge" style={{ background: lvlStyle.bg, color: lvlStyle.color }}>
                  {log.level}
                </span>
                <span className="log-source" title={log.source}>{log.source}</span>
                <span className="log-ip">
                  {log.source_ip || log.ip
                    ? <IpRepBadge ip={log.source_ip ?? log.ip} compact />
                    : <span className="log-ip-none">—</span>
                  }
                </span>
                <span className="log-event-type" title={log.event_type ?? log.eventType}>
                  {log.event_type ?? log.eventType ?? '—'}
                </span>
                <span className="log-status">
                  {stStyle ? (
                    <span className="log-status-badge" style={{ background: stStyle.bg, color: stStyle.color }}>
                      {log.status}
                    </span>
                  ) : (
                    <span className="log-ip-none">—</span>
                  )}
                </span>
                <HighlightedMessage message={log.message} highlight={log._highlight} />
              </div>
            );
          })
        )}
      </div>

      {/* ── Pagination ── */}
      {!loading && totalPages > 1 && (
        <div className="logs-pagination">
          <button
            className="page-btn"
            disabled={page <= 1}
            onClick={() => doSearch(page - 1)}
          >
            ← Prev
          </button>

          <div className="page-numbers">
            {Array.from({ length: Math.min(7, totalPages) }, (_, i) => {
              // Show pages around current
              let p;
              if (totalPages <= 7) {
                p = i + 1;
              } else if (page <= 4) {
                p = i + 1;
              } else if (page >= totalPages - 3) {
                p = totalPages - 6 + i;
              } else {
                p = page - 3 + i;
              }
              return (
                <button
                  key={p}
                  className={`page-num${p === page ? ' active' : ''}`}
                  onClick={() => doSearch(p)}
                >
                  {p}
                </button>
              );
            })}
          </div>

          <button
            className="page-btn"
            disabled={page >= totalPages}
            onClick={() => doSearch(page + 1)}
          >
            Next →
          </button>

          <span className="page-info">
            Page {page} of {totalPages} · {total.toLocaleString()} total
          </span>
        </div>
      )}

    </div>
  );
}
