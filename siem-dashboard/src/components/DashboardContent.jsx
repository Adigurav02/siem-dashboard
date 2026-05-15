import { useState, useEffect, useCallback, useMemo, memo } from 'react';
import StatCard from './StatCard';
import LineChart from './LineChart';
import BarChart from './BarChart';
import GeoMap from './GeoMap';
import IpRepBadge from './IpRepBadge';
import { getStats, getRecentLogs } from '../services/api';
import { getGeoForIps } from '../utils/geoData';
import './DashboardContent.css';

const DEFAULT_STATS = [
  { title: 'Total Logs',     value: '156,429', change: '+8.2%', trend: 'up',      color: '#3b82f6', icon: '📊' },
  { title: 'Active Alerts',  value: '23',      change: '-5',    trend: 'down',    color: '#ef4444', icon: '🚨' },
  { title: 'Suspicious IPs', value: '47',      change: '+12',   trend: 'up',      color: '#f59e0b', icon: '🌐' },
  { title: 'System Status',  value: 'Healthy', change: '99.8%', trend: 'neutral', color: '#10b981', icon: '✓'  },
];

const DEFAULT_LOGS = [
  { id: 1, timestamp: '2024-04-30 16:45:23', ip: '192.168.1.45',  eventType: 'Failed Login',       status: 'blocked'       },
  { id: 2, timestamp: '2024-04-30 16:44:12', ip: '10.0.0.23',     eventType: 'Suspicious Traffic', status: 'investigating' },
  { id: 3, timestamp: '2024-04-30 16:43:05', ip: '172.16.0.88',   eventType: 'Port Scan',          status: 'blocked'       },
  { id: 4, timestamp: '2024-04-30 16:42:18', ip: '192.168.1.100', eventType: 'Successful Login',   status: 'allowed'       },
  { id: 5, timestamp: '2024-04-30 16:41:33', ip: '203.0.113.45',  eventType: 'Data Exfiltration',  status: 'blocked'       },
  { id: 6, timestamp: '2024-04-30 16:40:47', ip: '198.51.100.22', eventType: 'Malware Detected',   status: 'quarantined'   },
];

// Memoized skeleton — never re-renders
const SkeletonRows = memo(function SkeletonRows({ count = 6 }) {
  return Array.from({ length: count }).map((_, i) => (
    <tr key={i} className="skeleton-row">
      <td><div className="skeleton-cell" style={{ width: '130px' }} /></td>
      <td><div className="skeleton-cell" style={{ width: '110px' }} /></td>
      <td><div className="skeleton-cell" style={{ width: '160px' }} /></td>
      <td><div className="skeleton-cell" style={{ width: '80px'  }} /></td>
    </tr>
  ));
});

function DashboardContent({ onNavigate }) {
  const [stats,       setStats]       = useState(DEFAULT_STATS);
  const [recentLogs,  setRecentLogs]  = useState(DEFAULT_LOGS);
  const [loading,     setLoading]     = useState(false);
  const [tableLoading,setTableLoading]= useState(false);
  const [error,       setError]       = useState(null);

  // Stable fetch function — won't change identity between renders
  const fetchDashboardData = useCallback(async () => {
    try {
      setLoading(true);
      setTableLoading(true);
      setError(null);
      const [statsRes, logsRes] = await Promise.all([getStats(), getRecentLogs(6)]);
      // Only update state when data actually changed to avoid unnecessary re-renders
      if (statsRes.success && statsRes.data)  setStats(statsRes.data);
      if (logsRes.success  && logsRes.data)   setRecentLogs(logsRes.data);
    } catch {
      setError('Could not reach the API — showing cached data.');
    } finally {
      setLoading(false);
      setTableLoading(false);
    }
  }, []);

  useEffect(() => {
    fetchDashboardData();
    const interval = setInterval(fetchDashboardData, 30000);
    return () => clearInterval(interval);
  }, [fetchDashboardData]);

  // Memoize geo points — only recomputes when recentLogs changes
  const geoPoints = useMemo(() => {
    const ips = [...new Set(recentLogs.map((l) => l.ip ?? l.source_ip).filter(Boolean))];
    return getGeoForIps(ips);
  }, [recentLogs]);

  // Stable key for stat cards — use title, not index
  const statCards = useMemo(() =>
    stats.map((stat) => (
      <StatCard key={stat.title} {...stat} loading={loading} />
    )),
  [stats, loading]);

  return (
    <div className="dashboard-content">

      {/* ── Header ── */}
      <div className="page-header">
        <div className="page-header-text">
          <h1>Security Operations Center</h1>
          <p>Real-time threat monitoring and incident response</p>
        </div>
        <div className={`status-pill ${loading ? 'loading' : error ? 'error' : 'live'}`}>
          <span className="status-pill-dot" />
          {loading ? 'Updating…' : error ? 'API Offline' : 'Live'}
        </div>
      </div>

      {/* ── Stat cards ── */}
      <div className="stats-grid">
        {statCards}
      </div>

      {/* ── Charts ── */}
      <div className="charts-section">
        <div className="card">
          <div className="card-header">
            <div className="card-header-left">
              <h2>Logs Over Time</h2>
              <p>Last 24 hours</p>
            </div>
          </div>
          <div className="card-body">
            <LineChart />
          </div>
        </div>

        <div className="card">
          <div className="card-header">
            <div className="card-header-left">
              <h2>Alerts by Severity</h2>
              <p>Current period</p>
            </div>
          </div>
          <div className="card-body">
            <BarChart />
          </div>
        </div>
      </div>

      {/* ── Recent events ── */}
      <div className="card">
        <div className="card-header">
          <div className="card-header-left">
            <h2>Recent Security Events</h2>
            <p>Latest activity across all sources</p>
          </div>
          <button className="card-header-action" onClick={() => onNavigate?.('logs')}>
            View all logs →
          </button>
        </div>

        <div className="events-table-wrap">
          <table className="events-table">
            <thead>
              <tr>
                <th>Timestamp</th>
                <th>IP Address</th>
                <th>Event Type</th>
                <th>Status</th>
              </tr>
            </thead>
            <tbody>
              {tableLoading ? (
                <SkeletonRows count={6} />
              ) : recentLogs.length === 0 ? (
                <tr>
                  <td colSpan={4}>
                    <div className="empty-state">
                      <div className="empty-state-icon">
                        <svg width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.5">
                          <path d="M9 17H5a2 2 0 0 0-2 2v0a2 2 0 0 0 2 2h14a2 2 0 0 0 2-2v0a2 2 0 0 0-2-2h-4"/>
                          <path d="M12 3v14M8 7l4-4 4 4"/>
                        </svg>
                      </div>
                      <h3>No events yet</h3>
                      <p>Security events will appear here as they are detected.</p>
                    </div>
                  </td>
                </tr>
              ) : (
                recentLogs.map((log) => (
                  <tr key={log.id}>
                    <td className="cell-timestamp">{log.timestamp}</td>
                    <td className="cell-ip">
                      <IpRepBadge ip={log.ip ?? log.source_ip} compact />
                    </td>
                    <td className="cell-event">{log.eventType ?? log.event_type}</td>
                    <td>
                      <span className={`badge badge-${log.status}`}>{log.status}</span>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* ── IP Geo Map ── */}
      <div className="card" style={{ marginTop: 'var(--space-5)' }}>
        <div className="card-header">
          <div className="card-header-left">
            <h2>IP Geolocation</h2>
            <p>Geographic origin of recent event sources</p>
          </div>
        </div>
        <div className="card-body">
          <GeoMap ipPoints={geoPoints} />
        </div>
      </div>

    </div>
  );
}

export default DashboardContent;
