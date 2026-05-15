import { useState, useEffect, useCallback } from 'react';
import AttackTrendChart  from './AttackTrendChart';
import TopAttackersChart from './TopAttackersChart';
import AttackTypesChart  from './AttackTypesChart';
import SeverityDonut     from './SeverityDonut';
import { getAnalytics }  from '../services/api';
import socket            from '../services/socket';
import './AnalyticsContent.css';

// ─── Time range options ───────────────────────────────────────────────────────
const TIME_RANGES = [
  { label: '1 h',  hours: 1   },
  { label: '6 h',  hours: 6   },
  { label: '24 h', hours: 24  },
  { label: '7 d',  hours: 168 },
];

// ─── Skeleton tile ────────────────────────────────────────────────────────────
function SkeletonCard({ height = 240 }) {
  return (
    <div className="analytics-card">
      <div className="analytics-card-header">
        <div className="skel" style={{ height: 16, width: '40%' }} />
        <div className="skel" style={{ height: 12, width: '20%' }} />
      </div>
      <div className="analytics-card-body">
        <div className="skel" style={{ height, borderRadius: 8 }} />
      </div>
    </div>
  );
}

// ─── Stat strip ───────────────────────────────────────────────────────────────
function QuickStat({ label, value, color, accent }) {
  return (
    <div className="analytics-quick-stat" style={{ '--stat-accent': accent ?? color }}>
      <div className="aqs-value" style={{ color }}>{value}</div>
      <div className="aqs-label">{label}</div>
    </div>
  );
}

// ─── Live badge ───────────────────────────────────────────────────────────────
function UpdatedAt({ ts, live }) {
  if (!ts) return null;
  return (
    <div className={`analytics-updated ${live ? 'live' : ''}`}>
      {live && <span className="analytics-live-dot" />}
      {live ? 'Live' : `Updated ${new Date(ts).toLocaleTimeString()}`}
    </div>
  );
}

// ─── Time range selector ──────────────────────────────────────────────────────
function TimeRangeSelector({ value, onChange }) {
  return (
    <div className="analytics-time-range">
      {TIME_RANGES.map((r) => (
        <button
          key={r.hours}
          className={`analytics-tr-btn${value === r.hours ? ' active' : ''}`}
          onClick={() => onChange(r.hours)}
        >
          {r.label}
        </button>
      ))}
    </div>
  );
}

// ─── Main component ───────────────────────────────────────────────────────────
export default function AnalyticsContent() {
  const [data,      setData]      = useState(null);
  const [loading,   setLoading]   = useState(true);
  const [hours,     setHours]     = useState(24);
  const [updatedAt, setUpdatedAt] = useState(null);
  const [liveFlash, setLiveFlash] = useState(false);

  const applyUpdate = useCallback((incoming) => {
    setData(incoming);
    setUpdatedAt(new Date().toISOString());
    setLiveFlash(true);
    setTimeout(() => setLiveFlash(false), 1500);
  }, []);

  // Fetch when hours changes
  useEffect(() => {
    setLoading(true);
    getAnalytics(hours)
      .then((res) => { if (res.success) applyUpdate(res.data); })
      .catch(() => {})
      .finally(() => setLoading(false));
  }, [hours, applyUpdate]);

  // Real-time push from WebSocket (always 24h snapshot from server)
  useEffect(() => {
    const handler = (incoming) => {
      // Only apply live push when viewing 24h (default) to avoid stale data
      if (hours === 24) applyUpdate(incoming);
    };
    socket.on('analytics_update', handler);
    return () => socket.off('analytics_update', handler);
  }, [hours, applyUpdate]);

  // Derived quick stats
  const totalAttacks   = data ? data.attackTypes.reduce((s, d) => s + d.count, 0) : 0;
  const topIp          = data?.topIps?.[0];
  const criticalCount  = data?.severity?.find((s) => s.label === 'Critical')?.value ?? 0;
  const uniqueIps      = data?.topIps?.length ?? 0;
  const trendPeak      = data ? Math.max(...data.trend.map((t) => t.total), 0) : 0;

  return (
    <div className="analytics-content">

      {/* ── Header ── */}
      <div className="page-header">
        <div className="page-header-text">
          <h1>Advanced Analytics</h1>
          <p>Attack patterns, trends, and threat intelligence insights</p>
        </div>
        <div className="analytics-header-right">
          <TimeRangeSelector value={hours} onChange={setHours} />
          <UpdatedAt ts={updatedAt} live={liveFlash} />
        </div>
      </div>

      {/* ── Quick stats strip ── */}
      <div className="analytics-quick-stats">
        <QuickStat label="Total Attacks"    value={loading ? '—' : totalAttacks.toLocaleString()} color="#ef4444" />
        <QuickStat label="Critical Alerts"  value={loading ? '—' : criticalCount}                 color="#ef4444" />
        <QuickStat label="Unique Attackers" value={loading ? '—' : uniqueIps}                     color="#f59e0b" />
        <QuickStat label="Top Attacker"     value={loading ? '—' : (topIp?.ip ?? '—')}            color="#3b82f6" />
        <QuickStat label="Peak Events/h"    value={loading ? '—' : trendPeak}                     color="#8b5cf6" />
      </div>

      {/* ── Row 1: Trend (full width) ── */}
      {loading ? (
        <SkeletonCard height={220} />
      ) : (
        <div className="analytics-card analytics-card-full">
          <div className="analytics-card-header">
            <div>
              <h2>Alerts Over Time</h2>
              <p>Event volume by severity — {TIME_RANGES.find((r) => r.hours === hours)?.label} window</p>
            </div>
            <span className="analytics-card-badge">
              {data?.trend?.length ?? 0} data points
            </span>
          </div>
          <div className="analytics-card-body">
            <AttackTrendChart data={data?.trend ?? []} />
          </div>
        </div>
      )}

      {/* ── Row 2: Top Attackers + Attack Types ── */}
      <div className="analytics-row-2">
        {loading ? (
          <>
            <SkeletonCard height={300} />
            <SkeletonCard height={300} />
          </>
        ) : (
          <>
            <div className="analytics-card">
              <div className="analytics-card-header">
                <div>
                  <h2>Top Attacking IPs</h2>
                  <p>Highest-volume threat sources</p>
                </div>
                <span className="analytics-card-badge">{data?.topIps?.length ?? 0} IPs</span>
              </div>
              <div className="analytics-card-body">
                <TopAttackersChart data={data?.topIps ?? []} />
              </div>
            </div>

            <div className="analytics-card">
              <div className="analytics-card-header">
                <div>
                  <h2>Attack Type Distribution</h2>
                  <p>Most frequent threat categories</p>
                </div>
                <span className="analytics-card-badge">{data?.attackTypes?.length ?? 0} types</span>
              </div>
              <div className="analytics-card-body">
                <AttackTypesChart data={data?.attackTypes ?? []} />
              </div>
            </div>
          </>
        )}
      </div>

      {/* ── Row 3: Severity donut (full width, compact) ── */}
      {loading ? (
        <SkeletonCard height={180} />
      ) : (
        <div className="analytics-card">
          <div className="analytics-card-header">
            <div>
              <h2>Severity Distribution</h2>
              <p>Alert breakdown by severity level</p>
            </div>
            <span className="analytics-card-badge">
              {(data?.severity ?? []).reduce((s, d) => s + d.value, 0)} total
            </span>
          </div>
          <div className="analytics-card-body">
            <SeverityDonut data={data?.severity ?? []} />
          </div>
        </div>
      )}

    </div>
  );
}
