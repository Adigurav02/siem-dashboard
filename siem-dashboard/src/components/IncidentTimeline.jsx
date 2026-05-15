/**
 * IncidentTimeline
 * Vertical timeline showing the sequence of events for a specific IP.
 * Highlights suspicious transitions between events.
 */
import { useState, useEffect, useCallback } from 'react';
import { getTimelineIps, getTimelineForIp } from '../services/api';
import IpRepBadge from './IpRepBadge';
import './IncidentTimeline.css';

// ─── Severity helpers ─────────────────────────────────────────────────────────
const SEV_COLOR = {
  critical: { dot: '#ef4444', bg: 'var(--color-red-light)',    text: 'var(--color-red)'    },
  high:     { dot: '#f97316', bg: '#fff4ee',                   text: '#f97316'             },
  medium:   { dot: '#f59e0b', bg: 'var(--color-amber-light)',  text: 'var(--color-amber)'  },
  low:      { dot: '#3b82f6', bg: 'var(--color-blue-light)',   text: 'var(--color-blue)'   },
  info:     { dot: '#94a3b8', bg: 'var(--color-surface-2)',    text: 'var(--color-text-muted)' },
};

const STATUS_COLOR = {
  blocked:       { bg: 'var(--color-red-light)',    color: 'var(--color-red)'    },
  allowed:       { bg: 'var(--color-green-light)',  color: 'var(--color-green)'  },
  investigating: { bg: 'var(--color-amber-light)',  color: 'var(--color-amber)'  },
  quarantined:   { bg: 'var(--color-purple-light)', color: 'var(--color-purple)' },
  unknown:       { bg: 'var(--color-surface-2)',    color: 'var(--color-text-muted)' },
};

function formatTime(iso) {
  try {
    return new Date(iso).toLocaleTimeString('en-US', { hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: false });
  } catch { return iso; }
}

function formatDate(iso) {
  try {
    return new Date(iso).toLocaleDateString('en-US', { month: 'short', day: 'numeric', year: 'numeric' });
  } catch { return ''; }
}

// ─── IP selector ─────────────────────────────────────────────────────────────
function IpSelector({ ips, selected, onSelect }) {
  if (!ips.length) return null;
  return (
    <div className="itl-ip-selector">
      {ips.map((item) => (
        <button
          key={item.ip}
          className={`itl-ip-btn${selected === item.ip ? ' active' : ''}${item.hasSuspicious ? ' suspicious' : ''}`}
          onClick={() => onSelect(item.ip)}
          title={`${item.eventCount} events · max severity: ${item.maxSeverity}`}
        >
          <span
            className="itl-ip-sev-dot"
            style={{ background: SEV_COLOR[item.maxSeverity]?.dot ?? '#94a3b8' }}
          />
          <span className="itl-ip-addr">{item.ip}</span>
          <span className="itl-ip-count">{item.eventCount}</span>
          {item.hasSuspicious && <span className="itl-ip-warn">⚠</span>}
        </button>
      ))}
    </div>
  );
}

// ─── Single timeline event ────────────────────────────────────────────────────
function TimelineEvent({ event, isLast }) {
  const [expanded, setExpanded] = useState(false);
  const sev    = SEV_COLOR[event.severity]  ?? SEV_COLOR.info;
  const status = STATUS_COLOR[event.status] ?? STATUS_COLOR.unknown;

  return (
    <div className={`itl-event${event.isSuspicious ? ' itl-event-suspicious' : ''}`}>
      {/* Connector line */}
      {!isLast && <div className="itl-connector" />}

      {/* Dot */}
      <div className="itl-dot-wrap">
        <div
          className={`itl-dot${event.isSuspicious ? ' itl-dot-pulse' : ''}`}
          style={{ background: sev.dot, boxShadow: event.isSuspicious ? `0 0 0 4px ${sev.dot}33` : 'none' }}
        />
      </div>

      {/* Content */}
      <div className="itl-event-body" onClick={() => setExpanded((v) => !v)}>
        {/* Suspicious transition banner */}
        {event.isSuspicious && (
          <div className="itl-suspicious-banner">
            <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5">
              <path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/>
              <line x1="12" y1="9" x2="12" y2="13"/>
              <line x1="12" y1="17" x2="12.01" y2="17"/>
            </svg>
            {event.suspiciousLabel}
          </div>
        )}

        <div className="itl-event-header">
          <div className="itl-event-meta">
            <span className="itl-event-time">{formatTime(event.timestamp)}</span>
            <span className="itl-event-date">{formatDate(event.timestamp)}</span>
          </div>
          <div className="itl-event-badges">
            <span className="itl-sev-badge" style={{ background: sev.bg, color: sev.text }}>
              {event.severity}
            </span>
            <span className="itl-status-badge" style={{ background: status.bg, color: status.color }}>
              {event.status}
            </span>
          </div>
        </div>

        <div className="itl-event-action">{event.action}</div>
        <div className="itl-event-message">{event.message}</div>

        {/* Expanded details */}
        {expanded && (
          <div className="itl-event-details">
            <div className="itl-detail-row">
              <span className="itl-detail-key">Source IP</span>
              <span className="itl-detail-val">
                <IpRepBadge ip={event.sourceIp} compact />
              </span>
            </div>
            {event.targetIp && (
              <div className="itl-detail-row">
                <span className="itl-detail-key">Target IP</span>
                <span className="itl-detail-val"><IpRepBadge ip={event.targetIp} compact /></span>
              </div>
            )}
            {event.user && (
              <div className="itl-detail-row">
                <span className="itl-detail-key">User</span>
                <span className="itl-detail-val">{event.user}</span>
              </div>
            )}
            {event.tags?.length > 0 && (
              <div className="itl-detail-row">
                <span className="itl-detail-key">Tags</span>
                <span className="itl-detail-val itl-tags">
                  {event.tags.map((t) => <span key={t} className="itl-tag">{t}</span>)}
                </span>
              </div>
            )}
          </div>
        )}

        <button className="itl-expand-btn" onClick={(e) => { e.stopPropagation(); setExpanded((v) => !v); }}>
          {expanded ? '▲ Less' : '▼ Details'}
        </button>
      </div>
    </div>
  );
}

// ─── Main component ───────────────────────────────────────────────────────────
export default function IncidentTimeline() {
  const [ips,       setIps]       = useState([]);
  const [selectedIp, setSelectedIp] = useState(null);
  const [events,    setEvents]    = useState([]);
  const [loading,   setLoading]   = useState(false);
  const [ipLoading, setIpLoading] = useState(true);
  const [search,    setSearch]    = useState('');

  // Load IP list
  useEffect(() => {
    setIpLoading(true);
    getTimelineIps()
      .then((res) => {
        if (res.success && res.data?.length) {
          setIps(res.data);
          setSelectedIp(res.data[0].ip);
        }
      })
      .catch(() => {})
      .finally(() => setIpLoading(false));
  }, []);

  // Load timeline when IP changes
  const loadTimeline = useCallback((ip) => {
    if (!ip) return;
    setLoading(true);
    getTimelineForIp(ip)
      .then((res) => { if (res.success) setEvents(res.data ?? []); })
      .catch(() => setEvents([]))
      .finally(() => setLoading(false));
  }, []);

  useEffect(() => { loadTimeline(selectedIp); }, [selectedIp, loadTimeline]);

  const suspiciousCount = events.filter((e) => e.isSuspicious).length;
  const filteredIps = search
    ? ips.filter((i) => i.ip.includes(search))
    : ips;

  return (
    <div className="itl-content">

      {/* ── Header ── */}
      <div className="page-header">
        <div className="page-header-text">
          <h1>Incident Timeline</h1>
          <p>Chronological attack sequence analysis per IP address</p>
        </div>
        {selectedIp && (
          <div className="itl-header-ip">
            <IpRepBadge ip={selectedIp} />
          </div>
        )}
      </div>

      <div className="itl-layout">

        {/* ── Left panel: IP list ── */}
        <div className="itl-sidebar">
          <div className="itl-sidebar-header">
            <span className="itl-sidebar-title">Attack Sources</span>
            <span className="itl-sidebar-count">{ips.length} IPs</span>
          </div>

          <div className="itl-ip-search">
            <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
              <circle cx="11" cy="11" r="8"/><line x1="21" y1="21" x2="16.65" y2="16.65"/>
            </svg>
            <input
              type="text"
              placeholder="Filter IPs…"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
            />
          </div>

          {ipLoading ? (
            <div className="itl-ip-skeleton">
              {Array.from({ length: 5 }).map((_, i) => (
                <div key={i} className="itl-ip-skel-row">
                  <div className="skel" style={{ width: 8, height: 8, borderRadius: '50%' }} />
                  <div className="skel" style={{ flex: 1, height: 12 }} />
                  <div className="skel" style={{ width: 20, height: 12 }} />
                </div>
              ))}
            </div>
          ) : (
            <IpSelector ips={filteredIps} selected={selectedIp} onSelect={setSelectedIp} />
          )}
        </div>

        {/* ── Right panel: Timeline ── */}
        <div className="itl-main">
          {selectedIp && (
            <div className="itl-timeline-header">
              <div className="itl-timeline-meta">
                <span className="itl-timeline-ip-label">Timeline for</span>
                <IpRepBadge ip={selectedIp} />
              </div>
              <div className="itl-timeline-stats">
                <span className="itl-stat">{events.length} events</span>
                {suspiciousCount > 0 && (
                  <span className="itl-stat itl-stat-warn">
                    ⚠ {suspiciousCount} suspicious transition{suspiciousCount !== 1 ? 's' : ''}
                  </span>
                )}
              </div>
            </div>
          )}

          {loading ? (
            <div className="itl-loading">
              <div className="itl-loading-spinner" />
              <span>Loading timeline…</span>
            </div>
          ) : events.length === 0 ? (
            <div className="itl-empty">
              <div className="itl-empty-icon">
                <svg width="28" height="28" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.5">
                  <circle cx="12" cy="12" r="10"/>
                  <polyline points="12 6 12 12 16 14"/>
                </svg>
              </div>
              <h3>No events found</h3>
              <p>Select an IP address to view its incident timeline.</p>
            </div>
          ) : (
            <div className="itl-timeline">
              {events.map((event, i) => (
                <TimelineEvent
                  key={event.id}
                  event={event}
                  isLast={i === events.length - 1}
                />
              ))}
            </div>
          )}
        </div>

      </div>
    </div>
  );
}
