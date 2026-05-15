import { useState, useEffect, useCallback, useMemo, useRef } from 'react';
import { getAlerts, getPrioritizedAlerts, updateAlertStatus, markFalsePositive } from '../services/api';
import { can } from '../auth';
import { useAlertSocket } from '../hooks/useAlertSocket';
import GeoMap from './GeoMap';
import IpRepBadge from './IpRepBadge';
import InvestigationPanel from './InvestigationPanel';
import { useInvestigation } from '../hooks/useInvestigation';
import { getGeoForIps } from '../utils/geoData';
import './AlertsContent.css';

const SEV_STYLES = {
  critical: { bg: 'var(--color-red-light)',   color: 'var(--color-red)',   accent: 'var(--color-red)',   dot: '\uD83D\uDD34' },
  high:     { bg: '#fff4ee',                  color: '#f97316',            accent: '#f97316',            dot: '\uD83D\DFE0' },
  medium:   { bg: 'var(--color-amber-light)', color: 'var(--color-amber)', accent: 'var(--color-amber)', dot: '\uD83D\DFE1' },
  low:      { bg: 'var(--color-blue-light)',  color: 'var(--color-blue)',  accent: 'var(--color-blue)',  dot: '\uD83D\DFE3' },
};

const STATUS_STYLES = {
  active:        { bg: 'var(--color-red-light)',   color: 'var(--color-red)'        },
  investigating: { bg: 'var(--color-amber-light)', color: 'var(--color-amber)'      },
  resolved:      { bg: 'var(--color-green-light)', color: 'var(--color-green)'      },
  pending:       { bg: 'var(--color-surface-2)',   color: 'var(--color-text-muted)' },
};

const SORT_OPTIONS = [
  { id: 'priority',    label: 'Priority Score' },
  { id: 'severity',    label: 'Severity'       },
  { id: 'time',        label: 'Most Recent'    },
  { id: 'occurrences', label: 'Occurrences'    },
];

const SEV_ORDER = { critical: 0, high: 1, medium: 2, low: 3 };

// ─── Score helpers ────────────────────────────────────────────────────────────

function scoreToRiskColor(score) {
  if (score >= 75) return '#ef4444';
  if (score >= 50) return '#f97316';
  if (score >= 25) return '#f59e0b';
  return '#10b981';
}

function scoreToPriorityLabel(score) {
  if (score >= 75) return 'Critical';
  if (score >= 50) return 'High';
  if (score >= 25) return 'Medium';
  return 'Low';
}

function clientSideScore(alert) {
  const SEVERITY_SCORE = { critical: 35, high: 26, medium: 15, low: 6, info: 1 };
  const ATTACK_DANGER = {
    'Malware Detected': 15, 'Data Exfiltration': 15, 'Malware C2 Communication Pattern': 15,
    'Lateral Movement Detected': 14, 'Privilege Escalation Attempt': 14,
    'Credential Stuffing Attack': 13, 'Brute Force Attack': 12, 'SQL Injection Attempt': 12,
    'XSS Attack': 10, 'Unauthorized Access': 10, 'DDoS Attack': 10,
    'Port Scan': 7, 'Suspicious Traffic': 6, 'Failed Login': 4,
  };
  const sevPts = SEVERITY_SCORE[(alert.severity ?? 'low').toLowerCase()] ?? 6;
  const typePts = ATTACK_DANGER[alert.title ?? ''] ?? 4;
  const count = Math.max(1, alert.count ?? 1);
  const countPts = Math.min(15, Math.round((Math.log10(count) / Math.log10(1000)) * 15));
  const ageMs = Date.now() - new Date(alert.timestamp ?? 0).getTime();
  let velocityPts = 0;
  if (count >= 50 && ageMs < 5 * 60000) velocityPts = 10;
  else if (count >= 20 && ageMs < 10 * 60000) velocityPts = 8;
  else if (count >= 10 && ageMs < 30 * 60000) velocityPts = 6;
  else if (count >= 5 && ageMs < 60 * 60000) velocityPts = 4;
  else if (count >= 2 && ageMs < 120 * 60000) velocityPts = 2;
  const recencyPts = ageMs < 5 * 60000 ? 5 : ageMs < 30 * 60000 ? 3 : ageMs < 120 * 60000 ? 1 : 0;
  return Math.min(100, sevPts + typePts + countPts + velocityPts + recencyPts);
}

function useDebounce(value, delay = 250) {
  const [debounced, setDebounced] = useState(value);
  useEffect(() => {
    const timer = setTimeout(() => setDebounced(value), delay);
    return () => clearTimeout(timer);
  }, [value, delay]);
  return debounced;
}

// ─── Score gauge ──────────────────────────────────────────────────────────────

function ScoreGauge({ score, size = 52 }) {
  const color = scoreToRiskColor(score);
  const label = scoreToPriorityLabel(score);
  const r = (size - 6) / 2;
  const circ = 2 * Math.PI * r;
  const filled = (score / 100) * circ;
  const cx = size / 2;
  const cy = size / 2;
  return (
    <div className="score-gauge" title={`Risk score: ${score}/100 — ${label}`}>
      <svg width={size} height={size} viewBox={`0 0 ${size} ${size}`}>
        <circle cx={cx} cy={cy} r={r} fill="none" stroke="var(--color-border-soft)" strokeWidth="5" />
        <circle
          cx={cx} cy={cy} r={r} fill="none" stroke={color} strokeWidth="5"
          strokeLinecap="round"
          strokeDasharray={`${filled} ${circ}`}
          transform={`rotate(-90 ${cx} ${cy})`}
          style={{ transition: 'stroke-dasharray .6s cubic-bezier(.34,1.56,.64,1), stroke .3s ease' }}
        />
      </svg>
      <span className="score-gauge-num" style={{ color }}>{score}</span>
    </div>
  );
}

// ─── Breakdown tooltip ────────────────────────────────────────────────────────

function BreakdownTooltip({ breakdown, score }) {
  const ROWS = [
    { key: 'severity',    label: 'Severity',    max: 35 },
    { key: 'attackType',  label: 'Attack Type', max: 15 },
    { key: 'threatIntel', label: 'Threat Intel', max: 20 },
    { key: 'occurrences', label: 'Frequency',   max: 15 },
    { key: 'velocity',    label: 'Velocity',    max: 10 },
    { key: 'recency',     label: 'Recency',     max: 5  },
  ];
  return (
    <div className="score-breakdown-tooltip">
      <div className="sbt-header">
        <span className="sbt-title">Score Breakdown</span>
        <span className="sbt-total" style={{ color: scoreToRiskColor(score) }}>{score}/100</span>
      </div>
      {ROWS.map(({ key, label, max }) => {
        const pts = breakdown[key] ?? 0;
        const pct = Math.round((pts / max) * 100);
        return (
          <div key={key} className="sbt-row">
            <span className="sbt-label">{label}</span>
            <div className="sbt-bar-track">
              <div className="sbt-bar-fill" style={{
                width: `${pct}%`,
                background: pct >= 80 ? '#ef4444' : pct >= 50 ? '#f97316' : pct >= 25 ? '#f59e0b' : '#10b981',
              }} />
            </div>
            <span className="sbt-pts">+{pts}</span>
          </div>
        );
      })}
    </div>
  );
}

// ─── Skeleton cards ───────────────────────────────────────────────────────────

function SkeletonCards({ count = 6 }) {
  return Array.from({ length: count }).map((_, i) => (
    <div key={i} className="alert-card-skeleton">
      <div className="skel" style={{ height: 22, width: '40%' }} />
      <div className="skel" style={{ height: 18, width: '80%' }} />
      <div className="skel" style={{ height: 14, width: '65%' }} />
      <div className="skel" style={{ height: 52, borderRadius: 8 }} />
      <div style={{ display: 'flex', gap: 8 }}>
        <div className="skel" style={{ height: 36, flex: 1 }} />
        <div className="skel" style={{ height: 36, width: 80 }} />
      </div>
    </div>
  ));
}

// ─── Filter defaults ──────────────────────────────────────────────────────────

const EMPTY_ALERT_FILTERS = {
  ip: '', q: '', status: '', date_from: '', date_to: '',
  correlated: false, min_score: '', max_score: '',
};

function AlertFilterChip({ label, value, onRemove }) {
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

// ─── Main component ───────────────────────────────────────────────────────────

function AlertsContent({ user, triggerTest, onNavigate }) {
  const [alerts, setAlerts]           = useState([]);
  const [loading, setLoading]         = useState(false);
  const [severityFilter, setSeverity] = useState('all');
  const [showAIOnly, setShowAIOnly]   = useState(false);
  const [search, setSearch]           = useState('');
  const [viewMode, setViewMode]       = useState('cards');
  const [showMap, setShowMap]         = useState(false);
  const [resolving, setResolving]     = useState(null);
  const [newIds, setNewIds]           = useState(new Set());
  const [sortBy, setSortBy]           = useState('priority');
  const [sortDir, setSortDir]         = useState('desc');
  const [toast, setToast]             = useState(null);
  const [showFilters, setShowFilters] = useState(false);
  const [filters, setFilters]         = useState(EMPTY_ALERT_FILTERS);
  const [fpIds, setFpIds]             = useState(new Set()); // locally-marked FP alert IDs
  const filtersRef                    = useRef(filters);

  useEffect(() => { filtersRef.current = filters; }, [filters]);

  const debouncedSearch = useDebounce(search, 250);
  const debouncedIp     = useDebounce(filters.ip, 400);
  const debouncedQ      = useDebounce(filters.q, 400);

  const setFilter = useCallback((key, value) => {
    setFilters((prev) => ({ ...prev, [key]: value }));
  }, []);

  const clearFilters = useCallback(() => setFilters(EMPTY_ALERT_FILTERS), []);

  const activeFilterCount = useMemo(() =>
    Object.entries(filters).filter(([, v]) => v !== '' && v !== false).length,
  [filters]);

  const activeFilterChips = useMemo(() => [
    filters.ip         && { key: 'ip',        label: 'IP',        value: filters.ip },
    filters.q          && { key: 'q',          label: 'Keyword',   value: filters.q },
    filters.status     && { key: 'status',     label: 'Status',    value: filters.status },
    filters.date_from  && { key: 'date_from',  label: 'From',      value: filters.date_from.replace('T', ' ') },
    filters.date_to    && { key: 'date_to',    label: 'To',        value: filters.date_to.replace('T', ' ') },
    filters.correlated && { key: 'correlated', label: 'Type',      value: 'Correlated only' },
    filters.min_score  && { key: 'min_score',  label: 'Min Score', value: filters.min_score },
    filters.max_score  && { key: 'max_score',  label: 'Max Score', value: filters.max_score },
  ].filter(Boolean), [filters]);

  const canResolve     = can(user, 'canResolveAlerts');
  const canViewMap     = can(user, 'canViewMap');
  const canInvestigate = can(user, 'canInvestigateAlerts');
  const canCreateCase  = can(user, 'canCreateCases');
  const isReadOnly     = !canResolve && !canInvestigate;

  const investigation = useInvestigation();
  const { open: openInvestigation, close: closeInvestigation, invalidate: invalidateInvestigation } = investigation;

  useEffect(() => {
    if (!toast) return;
    const t = setTimeout(() => setToast(null), 3000);
    return () => clearTimeout(t);
  }, [toast]);

  const showToast = useCallback((type, msg) => setToast({ type, msg }), []);

  const handleRealtimeCreate = useCallback((alert) => {
    setAlerts((prev) => {
      if (prev.some((a) => String(a.id) === String(alert.id))) return prev;
      return [alert, ...prev];
    });
    setNewIds((prev) => new Set([...prev, alert.id]));
    setTimeout(() => {
      setNewIds((prev) => { const s = new Set(prev); s.delete(alert.id); return s; });
    }, 4000);
  }, []);

  const handleRealtimeUpdate = useCallback((patch) => {
    if (!patch?.id) return;
    setAlerts((prev) =>
      prev.map((a) => String(a.id) === String(patch.id) ? { ...a, ...patch } : a)
    );
  }, []);

  useAlertSocket(handleRealtimeCreate, handleRealtimeUpdate);

  const fetchAlerts = useCallback(async () => {
    const f = filtersRef.current;
    const apiParams = {};
    if (severityFilter !== 'all') apiParams.severity = severityFilter;
    if (f.ip)         apiParams.ip         = f.ip;
    if (f.q)          apiParams.q          = f.q;
    if (f.status)     apiParams.status     = f.status;
    if (f.date_from)  apiParams.date_from  = f.date_from;
    if (f.date_to)    apiParams.date_to    = f.date_to;
    if (f.correlated) apiParams.correlated = 'true';
    if (f.min_score)  apiParams.min_score  = f.min_score;
    if (f.max_score)  apiParams.max_score  = f.max_score;
    try {
      setLoading(true);
      try {
        const res = await getPrioritizedAlerts(apiParams);
        if (res.success && res.data) { setAlerts(res.data); return; }
      } catch { /* fall through */ }
      try {
        const res = await getAlerts(apiParams);
        if (res.success && res.data) { setAlerts(res.data); return; }
      } catch { /* fall through */ }
      showToast('error', 'Could not load alerts — backend unavailable');
    } catch {
      showToast('error', 'Could not load alerts — backend unavailable');
    } finally {
      setLoading(false);
    }
  }, [severityFilter, showToast]);

  useEffect(() => { fetchAlerts(); }, [fetchAlerts]);
  // eslint-disable-next-line react-hooks/exhaustive-deps
  useEffect(() => { fetchAlerts(); }, [debouncedIp, debouncedQ]);
  useEffect(() => {
    const interval = setInterval(fetchAlerts, 30000);
    return () => clearInterval(interval);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const handleResolve = async (alert) => {
    if (resolving === alert.id) return;
    setResolving(alert.id);
    try {
      await updateAlertStatus(alert.id, 'resolved', user, {
        alertTitle: alert.title, alertSeverity: alert.severity,
      });
      setAlerts((prev) => prev.map((a) => a.id === alert.id ? { ...a, status: 'resolved' } : a));
      showToast('success', `Alert "${alert.title}" marked as resolved`);
    } catch {
      showToast('error', 'Could not update alert — please try again');
    } finally {
      setResolving(null);
    }
  };

  const handleInvestigate = useCallback((alert) => openInvestigation(alert), [openInvestigation]);

  const handleMarkFP = useCallback(async (alert) => {
    if (fpIds.has(alert.id)) return;
    // Optimistic update
    setFpIds((prev) => new Set([...prev, alert.id]));
    setAlerts((prev) => prev.map((a) =>
      a.id === alert.id ? { ...a, isFalsePositive: true, status: 'dismissed' } : a
    ));
    try {
      await markFalsePositive(alert.id, {
        ruleId:   alert.ruleId ?? alert.rule_id,
        ruleName: alert.title,
        actor:    user?.email,
        actorRole: user?.role,
      });
      showToast('success', `Alert "${alert.title}" marked as false positive`);
    } catch {
      // Rollback on failure
      setFpIds((prev) => { const s = new Set(prev); s.delete(alert.id); return s; });
      setAlerts((prev) => prev.map((a) =>
        a.id === alert.id ? { ...a, isFalsePositive: false, status: 'active' } : a
      ));
      showToast('error', 'Could not mark as false positive — please try again');
    }
  }, [fpIds, user, showToast]);

  const handlePanelResolved = useCallback((alertId) => {
    setAlerts((prev) => prev.map((a) => a.id === alertId ? { ...a, status: 'resolved' } : a));
    invalidateInvestigation(alertId);
    showToast('success', 'Alert marked as resolved');
  }, [invalidateInvestigation, showToast]);

  const sortedFiltered = useMemo(() => {
    const filtered = alerts.filter((a) => {
      if (severityFilter !== 'all' && a.severity !== severityFilter) return false;
      if (showAIOnly && !a.aiDetected) return false;
      if (debouncedSearch) {
        const q = debouncedSearch.toLowerCase();
        const hay = `${a.title ?? ''} ${a.source ?? ''} ${a.description ?? ''}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
    const dir = sortDir === 'desc' ? -1 : 1;
    return [...filtered].sort((a, b) => {
      if (sortBy === 'priority') {
        return dir * ((b.priorityScore ?? clientSideScore(b)) - (a.priorityScore ?? clientSideScore(a)));
      }
      if (sortBy === 'severity') {
        return dir * ((SEV_ORDER[a.severity] ?? 4) - (SEV_ORDER[b.severity] ?? 4));
      }
      if (sortBy === 'occurrences') return dir * ((b.count ?? 0) - (a.count ?? 0));
      return 0;
    });
  }, [alerts, severityFilter, showAIOnly, debouncedSearch, sortDir, sortBy]);

  const severityCounts = useMemo(() =>
    alerts.reduce((acc, a) => {
      acc[a.severity] = (acc[a.severity] ?? 0) + 1;
      if (a.aiDetected) acc.ai += 1;
      return acc;
    }, { critical: 0, high: 0, medium: 0, low: 0, ai: 0 }),
  [alerts]);

  const geoPoints = useMemo(() => {
    const uniqueIps = [...new Set(alerts.map((a) => a.source).filter((s) => /^\d/.test(s)))];
    return getGeoForIps(uniqueIps);
  }, [alerts]);

  return (
    <>
      <div className="alerts-content">

        {/* Toast */}
        {toast && (
          <div className={`alerts-toast alerts-toast-${toast.type}`} role="alert">
            {toast.type === 'success' && (
              <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5">
                <polyline points="20 6 9 17 4 12"/>
              </svg>
            )}
            {toast.type === 'error' && (
              <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
                <circle cx="12" cy="12" r="10"/><line x1="12" y1="8" x2="12" y2="12"/>
                <line x1="12" y1="16" x2="12.01" y2="16"/>
              </svg>
            )}
            {toast.msg}
            <button className="alerts-toast-close" onClick={() => setToast(null)}>x</button>
          </div>
        )}

        {/* Read-only banner for Viewer role */}
        {isReadOnly && (
          <div className="alerts-readonly-banner" role="status">
            <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
              <path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"/>
              <circle cx="12" cy="12" r="3"/>
            </svg>
            <strong>Read-only access.</strong> Your <em>{user?.role}</em> role can view alerts but cannot resolve, investigate, or create cases.
          </div>
        )}

        {/* Header */}
        <div className="page-header">
          <div className="page-header-text">
            <h1>Security Alerts</h1>
            <p>Monitor and respond to security incidents</p>
          </div>
          <div className="alerts-header-actions">
            <button className="btn-ghost" onClick={fetchAlerts} disabled={loading}>
              {loading ? 'Loading...' : 'Refresh'}
            </button>
            {canViewMap && (
              <button className={`btn-map-toggle${showMap ? ' active' : ''}`} onClick={() => setShowMap((v) => !v)}>
                <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
                  <polygon points="1 6 1 22 8 18 16 22 23 18 23 2 16 6 8 2 1 6"/>
                  <line x1="8" y1="2" x2="8" y2="18"/><line x1="16" y1="6" x2="16" y2="22"/>
                </svg>
                {showMap ? 'Hide Map' : 'IP Map'}
              </button>
            )}
            <button
              className={`btn-ghost${showFilters ? ' active' : ''}`}
              onClick={() => setShowFilters((v) => !v)}
              title="Advanced filters"
            >
              <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
                <line x1="4" y1="6" x2="20" y2="6"/>
                <line x1="8" y1="12" x2="16" y2="12"/>
                <line x1="11" y1="18" x2="13" y2="18"/>
              </svg>
              Filters
              {activeFilterCount > 0 && (
                <span style={{
                  marginLeft: 4, background: 'var(--color-blue)', color: '#fff',
                  borderRadius: '50%', width: 16, height: 16, fontSize: 10,
                  display: 'inline-flex', alignItems: 'center', justifyContent: 'center',
                  fontWeight: 700,
                }}>{activeFilterCount}</span>
              )}
            </button>
            <button className="btn-test-alert" onClick={triggerTest} title="Push a simulated alert via WebSocket">
              <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
                <polygon points="13 2 3 14 12 14 11 22 21 10 12 10 13 2"/>
              </svg>
              Test Alert
            </button>
          </div>
        </div>

        {/* Advanced filter panel */}
        {showFilters && (
          <div className="alerts-filter-panel">
            <div className="afp-grid">
              <div className="afp-field">
                <label className="afp-label">Source IP</label>
                <input
                  className="afp-input"
                  type="text"
                  placeholder="e.g. 203.0.113.45 or 203.0.*"
                  value={filters.ip}
                  onChange={(e) => setFilter('ip', e.target.value)}
                />
              </div>
              <div className="afp-field">
                <label className="afp-label">Keyword</label>
                <input
                  className="afp-input"
                  type="text"
                  placeholder="Search title, description..."
                  value={filters.q}
                  onChange={(e) => setFilter('q', e.target.value)}
                />
              </div>
              <div className="afp-field">
                <label className="afp-label">Status</label>
                <select className="afp-select" value={filters.status} onChange={(e) => setFilter('status', e.target.value)}>
                  <option value="">All Statuses</option>
                  <option value="active">Active</option>
                  <option value="investigating">Investigating</option>
                  <option value="resolved">Resolved</option>
                </select>
              </div>
              <div className="afp-field">
                <label className="afp-label">From Date</label>
                <input
                  className="afp-input"
                  type="datetime-local"
                  value={filters.date_from}
                  onChange={(e) => setFilter('date_from', e.target.value)}
                />
              </div>
              <div className="afp-field">
                <label className="afp-label">To Date</label>
                <input
                  className="afp-input"
                  type="datetime-local"
                  value={filters.date_to}
                  onChange={(e) => setFilter('date_to', e.target.value)}
                />
              </div>
              <div className="afp-field">
                <label className="afp-label">Min Score</label>
                <input
                  className="afp-input"
                  type="number"
                  min="0" max="100"
                  placeholder="0"
                  value={filters.min_score}
                  onChange={(e) => setFilter('min_score', e.target.value)}
                />
              </div>
              <div className="afp-field">
                <label className="afp-label">Max Score</label>
                <input
                  className="afp-input"
                  type="number"
                  min="0" max="100"
                  placeholder="100"
                  value={filters.max_score}
                  onChange={(e) => setFilter('max_score', e.target.value)}
                />
              </div>
              <div className="afp-field afp-field-toggle">
                <label className="afp-label">Correlated Only</label>
                <label className="toggle">
                  <input
                    type="checkbox"
                    checked={filters.correlated}
                    onChange={(e) => setFilter('correlated', e.target.checked)}
                  />
                  <span className="toggle-track" />
                </label>
              </div>
            </div>
            <div className="afp-footer">
              <div className="afp-presets">
                {[
                  { label: 'Last 1h',  mins: 60    },
                  { label: 'Last 6h',  mins: 360   },
                  { label: 'Last 24h', mins: 1440  },
                  { label: 'Last 7d',  mins: 10080 },
                ].map(({ label, mins }) => (
                  <button key={label} className="afp-preset-btn" onClick={() => {
                    const now  = new Date();
                    const from = new Date(now.getTime() - mins * 60000);
                    setFilters((p) => ({
                      ...p,
                      date_from: from.toISOString().slice(0, 16),
                      date_to:   now.toISOString().slice(0, 16),
                    }));
                  }}>{label}</button>
                ))}
              </div>
              {activeFilterCount > 0 && (
                <button className="afp-clear-btn" onClick={clearFilters}>Clear all filters</button>
              )}
            </div>
          </div>
        )}

        {/* Active filter chips */}
        {activeFilterChips.length > 0 && (
          <div className="active-filters-row">
            {activeFilterChips.map((f) => (
              <AlertFilterChip
                key={f.key}
                label={f.label}
                value={f.value}
                onRemove={() => setFilter(f.key, f.key === 'correlated' ? false : '')}
              />
            ))}
            <button className="active-filters-clear" onClick={clearFilters}>Clear all</button>
          </div>
        )}

        {/* Geo Map */}
        {showMap && canViewMap && (
          <div className="alerts-map-card card" style={{ marginBottom: 'var(--space-6)' }}>
            <div className="card-header">
              <div className="card-header-left">
                <h2>IP Geolocation</h2>
                <p>Geographic origin of alert sources</p>
              </div>
            </div>
            <div className="card-body">
              <GeoMap ipPoints={geoPoints} />
            </div>
          </div>
        )}

        {/* Summary tiles */}
        <div className="alerts-summary">
          {[
            { label: 'Critical',    sev: 'critical', icon: '\uD83D\uDD34', bg: 'var(--color-red-light)',    color: 'var(--color-red)'    },
            { label: 'High',        sev: 'high',     icon: '\uD83D\DFE0',  bg: '#fff4ee',                  color: '#f97316'             },
            { label: 'Medium',      sev: 'medium',   icon: '\uD83D\DFE1',  bg: 'var(--color-amber-light)', color: 'var(--color-amber)'  },
            { label: 'Low',         sev: 'low',      icon: '\uD83D\DFE3',  bg: 'var(--color-blue-light)',  color: 'var(--color-blue)'   },
            { label: 'AI Detected', sev: null,       icon: '\uD83E\uDD16', bg: 'var(--color-purple-light)',color: 'var(--color-purple)' },
          ].map(({ label, sev, icon, bg, color }) => (
            <div key={label} className="summary-tile">
              <div className="summary-tile-icon" style={{ background: bg, color }}>{icon}</div>
              <div>
                <div className="summary-tile-value">{sev ? (severityCounts[sev] ?? 0) : severityCounts.ai}</div>
                <div className="summary-tile-label">{label}</div>
              </div>
            </div>
          ))}
        </div>

        {/* Controls bar */}
        <div className="alerts-controls">
          <div className="filter-chips">
            {[
              { id: 'all',      label: `All (${alerts.length})` },
              { id: 'critical', label: `Critical (${severityCounts.critical})`, cls: 'chip-critical' },
              { id: 'high',     label: `High (${severityCounts.high})`,         cls: 'chip-high'     },
              { id: 'medium',   label: `Medium (${severityCounts.medium})`,     cls: 'chip-medium'   },
              { id: 'low',      label: `Low (${severityCounts.low})`,           cls: 'chip-low'      },
            ].map(({ id, label, cls = '' }) => (
              <button
                key={id}
                className={`chip ${cls} ${severityFilter === id ? 'active' : ''}`}
                onClick={() => setSeverity(id)}
              >{label}</button>
            ))}
            <button
              className={`chip chip-ai${showAIOnly ? ' active' : ''}`}
              onClick={() => setShowAIOnly((v) => !v)}
            >
              {'\uD83E\uDD16'} AI Detected ({severityCounts.ai})
            </button>
          </div>

          <div className="sort-controls">
            <span className="sort-label">Sort by:</span>
            <select className="sort-select" value={sortBy} onChange={(e) => setSortBy(e.target.value)}>
              {SORT_OPTIONS.map((opt) => (
                <option key={opt.id} value={opt.id}>{opt.label}</option>
              ))}
            </select>
            <button
              className="sort-dir-btn"
              onClick={() => setSortDir((d) => d === 'desc' ? 'asc' : 'desc')}
              title={sortDir === 'desc' ? 'Descending' : 'Ascending'}
            >
              {sortDir === 'desc' ? '\u2193' : '\u2191'}
            </button>
          </div>

          <div className="alerts-search">
            <span className="alerts-search-icon">
              <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
                <circle cx="11" cy="11" r="8"/><line x1="21" y1="21" x2="16.65" y2="16.65"/>
              </svg>
            </span>
            <input
              type="text"
              placeholder="Quick search..."
              value={search}
              onChange={(e) => setSearch(e.target.value)}
            />
          </div>

          <div className="view-toggle">
            <button
              className={`view-toggle-btn${viewMode === 'cards' ? ' active' : ''}`}
              onClick={() => setViewMode('cards')} title="Card view"
            >
              <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
                <rect x="3" y="3" width="7" height="7"/><rect x="14" y="3" width="7" height="7"/>
                <rect x="14" y="14" width="7" height="7"/><rect x="3" y="14" width="7" height="7"/>
              </svg>
            </button>
            <button
              className={`view-toggle-btn${viewMode === 'table' ? ' active' : ''}`}
              onClick={() => setViewMode('table')} title="Table view"
            >
              <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
                <line x1="8" y1="6" x2="21" y2="6"/><line x1="8" y1="12" x2="21" y2="12"/>
                <line x1="8" y1="18" x2="21" y2="18"/><line x1="3" y1="6" x2="3.01" y2="6"/>
                <line x1="3" y1="12" x2="3.01" y2="12"/><line x1="3" y1="18" x2="3.01" y2="18"/>
              </svg>
            </button>
          </div>
        </div>

        {/* Content */}
        {loading ? (
          <div className="alerts-cards"><SkeletonCards count={6} /></div>
        ) : sortedFiltered.length === 0 ? (
          <div className="alerts-empty">
            <div className="alerts-empty-icon">
              <svg width="26" height="26" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.5">
                <path d="M18 8A6 6 0 0 0 6 8c0 7-3 9-3 9h18s-3-2-3-9"/>
                <path d="M13.73 21a2 2 0 0 1-3.46 0"/>
              </svg>
            </div>
            <h3>No alerts found</h3>
            <p>Try adjusting your filters or search query.</p>
            {activeFilterCount > 0 && (
              <button className="btn-ghost" style={{ marginTop: 'var(--space-3)' }} onClick={clearFilters}>
                Clear all filters
              </button>
            )}
          </div>
        ) : viewMode === 'cards' ? (
          <div className="alerts-cards">
            {sortedFiltered.map((alert, idx) => {
              const sev        = SEV_STYLES[alert.severity] || SEV_STYLES.low;
              const status     = STATUS_STYLES[alert.status] || STATUS_STYLES.pending;
              const isResolved = alert.status === 'resolved';
              const score      = alert.priorityScore ?? clientSideScore(alert);
              const breakdown  = alert.priorityBreakdown;
              return (
                <div
                  key={alert.id}
                  className={[
                    'alert-card',
                    alert.aiDetected ? 'ai-detected' : '',
                    isResolved       ? 'is-resolved' : '',
                    newIds.has(alert.id) ? 'is-new' : '',
                    (alert.isFalsePositive || fpIds.has(alert.id)) ? 'is-false-positive' : '',
                  ].filter(Boolean).join(' ')}
                  style={{ '--card-accent': sev.accent, animationDelay: `${idx * 40}ms` }}
                >
                  <div className="alert-card-top">
                    <div className="alert-card-badges">
                      <span className="severity-badge" style={{ background: sev.bg, color: sev.color }}>
                        {sev.dot} {alert.severity.toUpperCase()}
                      </span>
                      {alert.aiDetected && <span className="ai-badge">{'\uD83E\uDD16'} AI Detected</span>}
                      {alert.isCorrelation && (
                        <span className="corr-badge">CORRELATED</span>
                      )}
                      {alert.mitre?.length > 0 && (
                        <span className="mitre-badge" title={alert.mitre.map((t) => `${t.id} · ${t.name}`).join('\n')}>
                          🛡️ {alert.mitre[0].id}
                          {alert.mitre.length > 1 && <span className="mitre-badge-more">+{alert.mitre.length - 1}</span>}
                        </span>
                      )}
                      {(alert.isFalsePositive || fpIds.has(alert.id)) && (
                        <span className="fp-badge" title="Marked as false positive">FP</span>
                      )}
                    </div>
                    <span className="status-badge" style={{ background: status.bg, color: status.color }}>
                      {alert.status}
                    </span>
                  </div>

                  <div className="alert-score-row">
                    <ScoreGauge score={score} size={52} />
                    <div className="alert-score-info">
                      <div className="alert-score-label" style={{ color: scoreToRiskColor(score) }}>
                        {scoreToPriorityLabel(score)} Risk
                      </div>
                      <div className="alert-score-bar-track">
                        <div
                          className="alert-score-bar-fill"
                          style={{
                            width: `${score}%`,
                            background: `linear-gradient(90deg, ${scoreToRiskColor(Math.max(0, score - 30))}, ${scoreToRiskColor(score)})`,
                          }}
                        />
                      </div>
                    </div>
                    {breakdown && <BreakdownTooltip breakdown={breakdown} score={score} />}
                  </div>

                  <div>
                    <h3 className="alert-card-title">{alert.title}</h3>
                    <p className="alert-card-desc">{alert.description}</p>
                  </div>

                  {alert.aiDetected && alert.aiScore && (
                    <div className="ai-confidence">
                      <div className="ai-confidence-label">
                        <span>AI Confidence</span>
                        <span>{(alert.aiScore * 100).toFixed(1)}%</span>
                      </div>
                      <div className="confidence-track">
                        <div className="confidence-fill" style={{ width: `${alert.aiScore * 100}%` }} />
                      </div>
                    </div>
                  )}

                  <div className="alert-card-meta">
                    <div className="meta-item">
                      <span className="meta-label">Source</span>
                      <span className="meta-value"><IpRepBadge ip={alert.source} compact /></span>
                    </div>
                    <div className="meta-item">
                      <span className="meta-label">Time</span>
                      <span className="meta-value">{alert.time}</span>
                    </div>
                  </div>

                  <div className="alert-card-actions">
                    {canResolve && !isResolved ? (
                      <button
                        className="btn-resolve"
                        onClick={() => handleResolve(alert)}
                        disabled={resolving === alert.id}
                      >
                        {resolving === alert.id ? (
                          <span className="btn-spinner" />
                        ) : (
                          <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5">
                            <polyline points="20 6 9 17 4 12"/>
                          </svg>
                        )}
                        {resolving === alert.id ? 'Resolving...' : 'Mark Resolved'}
                      </button>
                    ) : isResolved ? (
                      <span className="resolved-label">
                        <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5">
                          <polyline points="20 6 9 17 4 12"/>
                        </svg>
                        Resolved
                      </span>
                    ) : null}
                    <button className="btn-ghost" onClick={() => handleInvestigate(alert)}>
                      Investigate
                    </button>
                    {!isResolved && !(alert.isFalsePositive || fpIds.has(alert.id)) && (
                      <button
                        className="btn-fp"
                        onClick={() => handleMarkFP(alert)}
                        title="Mark as false positive — this alert is not a real threat"
                      >
                        FP
                      </button>
                    )}
                  </div>
                </div>
              );
            })}
          </div>
        ) : (
          <div className="alerts-table-wrap">
            <table className="alerts-table">
              <thead>
                <tr>
                  <th>Rank</th>
                  <th>Severity</th>
                  <th>Alert</th>
                  <th>Source IP</th>
                  <th>Risk Score</th>
                  <th>Time</th>
                  <th>Status</th>
                  <th>Actions</th>
                </tr>
              </thead>
              <tbody>
                {sortedFiltered.map((alert, idx) => {
                  const sev        = SEV_STYLES[alert.severity] || SEV_STYLES.low;
                  const status     = STATUS_STYLES[alert.status] || STATUS_STYLES.pending;
                  const isResolved = alert.status === 'resolved';
                  const score      = alert.priorityScore ?? clientSideScore(alert);
                  return (
                    <tr key={alert.id} className={isResolved ? 'row-resolved' : ''}>
                      <td className="table-rank">#{idx + 1}</td>
                      <td>
                        <span className="severity-badge" style={{ background: sev.bg, color: sev.color }}>
                          {sev.dot} {alert.severity}
                        </span>
                      </td>
                      <td>
                        <div className="table-alert-title">
                          {alert.title}
                          {alert.aiDetected && (
                            <span className="ai-badge" style={{ marginLeft: 8 }}>{'\uD83E\uDD16'} AI</span>
                          )}
                          {alert.isCorrelation && (
                            <span className="corr-badge" style={{ marginLeft: 8 }}>CORR</span>
                          )}
                          {alert.mitre?.length > 0 && (
                            <span className="mitre-badge" style={{ marginLeft: 8 }} title={alert.mitre.map((t) => `${t.id} · ${t.name}`).join('\n')}>
                              🛡️ {alert.mitre[0].id}
                            </span>
                          )}
                        </div>
                        <div className="table-alert-desc">{alert.description}</div>
                      </td>
                      <td className="table-source"><IpRepBadge ip={alert.source} /></td>
                      <td className="table-priority-cell">
                        <div className="table-priority-inner">
                          <ScoreGauge score={score} size={40} />
                          <span className="table-priority-label" style={{ color: scoreToRiskColor(score) }}>
                            {scoreToPriorityLabel(score)}
                          </span>
                        </div>
                      </td>
                      <td className="table-time">{alert.time}</td>
                      <td>
                        <span className="status-badge" style={{ background: status.bg, color: status.color }}>
                          {alert.status}
                        </span>
                      </td>
                      <td>
                        <div className="table-actions">
                          {!isResolved ? (
                            <button
                              className="btn-table-resolve"
                              onClick={() => handleResolve(alert)}
                              disabled={resolving === alert.id}
                            >
                              {resolving === alert.id ? '...' : 'Resolve'}
                            </button>
                          ) : (
                            <span className="table-resolved-label">Done</span>
                          )}
                          <button
                            className="btn-table-investigate"
                            onClick={() => handleInvestigate(alert)}
                            title="Open investigation panel"
                          >
                            <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
                              <circle cx="11" cy="11" r="8"/>
                              <line x1="21" y1="21" x2="16.65" y2="16.65"/>
                            </svg>
                            Investigate
                          </button>
                          {!isResolved && !(alert.isFalsePositive || fpIds.has(alert.id)) && (
                            <button
                              className="btn-table-fp"
                              onClick={() => handleMarkFP(alert)}
                              title="Mark as false positive"
                            >
                              FP
                            </button>
                          )}
                          {(alert.isFalsePositive || fpIds.has(alert.id)) && (
                            <span className="fp-badge">FP</span>
                          )}
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}

      </div>

      <InvestigationPanel
        state={investigation.state}
        onClose={closeInvestigation}
        onResolved={handlePanelResolved}
        user={user}
      />
    </>
  );
}

export default AlertsContent;
