import { memo } from 'react';
import './StatCard.css';

const TREND_META = {
  up:      { icon: '↑', label: 'up'      },
  down:    { icon: '↓', label: 'down'    },
  neutral: { icon: '→', label: 'neutral' },
};

function StatCard({ title, value, change, trend, color, icon, loading }) {
  const trendMeta = TREND_META[trend] ?? TREND_META.neutral;

  return (
    <div
      className={`stat-card${loading ? ' loading' : ''}`}
      style={{ '--card-accent': color }}
    >
      {/* Background glow */}
      <div className="stat-card-glow" />

      {/* Top row: icon + trend */}
      <div className="stat-header">
        <div className="stat-icon" style={{ background: `${color}18`, color }}>
          <span className="stat-icon-emoji">{icon}</span>
        </div>
        <div className={`stat-trend-badge trend-${trendMeta.label}`}>
          <span className="trend-arrow">{trendMeta.icon}</span>
          {change}
        </div>
      </div>

      {/* Value */}
      <div className="stat-value">{loading ? '' : value}</div>

      {/* Footer */}
      <div className="stat-footer">
        <span className="stat-title">{title}</span>
        <span className="stat-period">vs last period</span>
      </div>

      {/* Bottom accent bar */}
      <div className="stat-accent-bar" />
    </div>
  );
}

export default memo(StatCard, (prev, next) =>
  prev.value   === next.value   &&
  prev.loading === next.loading &&
  prev.change  === next.change  &&
  prev.trend   === next.trend   &&
  prev.color   === next.color
);
