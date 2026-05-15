/**
 * TopAttackersChart
 * Horizontal bar chart of the top attacking IPs.
 * Each bar shows the IP, hit count, and a threat intel badge.
 */
import { useState } from 'react';
import IpRepBadge from './IpRepBadge';
import './TopAttackersChart.css';

export default function TopAttackersChart({ data = [] }) {
  const [hoverIdx, setHoverIdx] = useState(null);

  if (data.length === 0) {
    return (
      <div className="tac-empty">
        <svg width="32" height="32" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.5">
          <circle cx="12" cy="12" r="10"/>
          <line x1="12" y1="8" x2="12" y2="12"/>
          <line x1="12" y1="16" x2="12.01" y2="16"/>
        </svg>
        <span>No attacker data yet</span>
      </div>
    );
  }

  const maxHits = Math.max(...data.map((d) => d.hits), 1);

  return (
    <div className="tac-wrap">
      {data.map((item, i) => {
        const pct     = (item.hits / maxHits) * 100;
        const isHover = hoverIdx === i;
        // Colour gradient: top IPs are redder
        const danger  = i < 3 ? '#ef4444' : i < 5 ? '#f97316' : '#f59e0b';

        return (
          <div
            key={item.ip}
            className={`tac-row${isHover ? ' tac-row-hover' : ''}`}
            onMouseEnter={() => setHoverIdx(i)}
            onMouseLeave={() => setHoverIdx(null)}
            style={{ animationDelay: `${i * 40}ms` }}
          >
            {/* Rank */}
            <span className="tac-rank" style={{ color: i < 3 ? danger : 'var(--color-text-muted)' }}>
              {i + 1}
            </span>

            {/* IP + threat badge */}
            <div className="tac-ip">
              <IpRepBadge ip={item.ip} compact />
            </div>

            {/* Bar */}
            <div className="tac-bar-track">
              <div
                className="tac-bar-fill"
                style={{
                  width: `${pct}%`,
                  background: `linear-gradient(90deg, ${danger}cc, ${danger}66)`,
                  boxShadow: isHover ? `0 0 8px ${danger}55` : 'none',
                }}
              />
            </div>

            {/* Count */}
            <span className="tac-count">{item.hits.toLocaleString()}</span>
          </div>
        );
      })}
    </div>
  );
}
