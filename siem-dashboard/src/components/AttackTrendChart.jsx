/**
 * AttackTrendChart
 * Multi-series area/line chart — alerts over time, broken down by severity.
 * Tooltip tracks the hovered column. Fully responsive via viewBox scaling.
 */
import { useState, useRef, useCallback } from 'react';
import './AttackTrendChart.css';

const SERIES = [
  { key: 'critical', label: 'Critical', color: '#ef4444' },
  { key: 'high',     label: 'High',     color: '#f97316' },
  { key: 'medium',   label: 'Medium',   color: '#f59e0b' },
  { key: 'low',      label: 'Low',      color: '#3b82f6' },
];

const W   = 700;
const H   = 210;
const PAD = { top: 20, right: 20, bottom: 36, left: 44 };
const IW  = W - PAD.left - PAD.right;
const IH  = H - PAD.top  - PAD.bottom;

function xScale(i, n)       { return PAD.left + (n <= 1 ? IW / 2 : (i / (n - 1)) * IW); }
function yScale(v, maxVal)  { return PAD.top + IH - (maxVal > 0 ? (v / maxVal) * IH : 0); }

function buildLinePath(points, maxVal) {
  if (points.length === 0) return '';
  return points
    .map((v, i) => `${i === 0 ? 'M' : 'L'} ${xScale(i, points.length).toFixed(1)} ${yScale(v, maxVal).toFixed(1)}`)
    .join(' ');
}

function buildAreaPath(points, maxVal) {
  if (points.length === 0) return '';
  const n    = points.length;
  const line = buildLinePath(points, maxVal);
  return `${line} L ${xScale(n - 1, n).toFixed(1)} ${(PAD.top + IH).toFixed(1)} L ${xScale(0, n).toFixed(1)} ${(PAD.top + IH).toFixed(1)} Z`;
}

export default function AttackTrendChart({ data = [] }) {
  const [hoverIdx, setHoverIdx] = useState(null);
  const svgRef = useRef(null);

  const handleMouseMove = useCallback((e) => {
    if (!svgRef.current || data.length < 2) return;
    const rect = svgRef.current.getBoundingClientRect();
    // Map client X to SVG coordinate space
    const svgX = ((e.clientX - rect.left) / rect.width) * W;
    const relX = svgX - PAD.left;
    const idx  = Math.round((relX / IW) * (data.length - 1));
    setHoverIdx(Math.max(0, Math.min(data.length - 1, idx)));
  }, [data.length]);

  if (data.length === 0) {
    return (
      <div className="atc-empty">
        <svg width="32" height="32" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.5">
          <polyline points="22 12 18 12 15 21 9 3 6 12 2 12"/>
        </svg>
        No trend data available
      </div>
    );
  }

  const maxVal = Math.max(...data.map((d) => d.total), 1);
  const n      = data.length;

  // Y-axis ticks — 4 evenly spaced
  const yTicks = [0, 0.33, 0.67, 1].map((f) => ({
    y:   PAD.top + IH - f * IH,
    val: Math.round(f * maxVal),
  }));

  // X-axis labels — show at most 8, always include first and last
  const step = Math.max(1, Math.floor(n / 7));
  const xLabels = data
    .map((d, i) => ({ i, label: d.hour }))
    .filter((_, i) => i % step === 0 || i === n - 1);

  const hovered = hoverIdx !== null ? data[hoverIdx] : null;

  return (
    <div className="atc-wrap">
      <svg
        ref={svgRef}
        viewBox={`0 0 ${W} ${H}`}
        className="atc-svg"
        onMouseMove={handleMouseMove}
        onMouseLeave={() => setHoverIdx(null)}
        aria-label="Attack trend chart"
      >
        <defs>
          {SERIES.map((s) => (
            <linearGradient key={s.key} id={`atc-grad-${s.key}`} x1="0" y1="0" x2="0" y2="1">
              <stop offset="0%"   stopColor={s.color} stopOpacity="0.22" />
              <stop offset="100%" stopColor={s.color} stopOpacity="0.01" />
            </linearGradient>
          ))}
          {/* Clip path so areas don't overflow */}
          <clipPath id="atc-clip">
            <rect x={PAD.left} y={PAD.top} width={IW} height={IH} />
          </clipPath>
        </defs>

        {/* Y-axis grid lines + labels */}
        {yTicks.map((t) => (
          <g key={t.val}>
            <line
              x1={PAD.left} y1={t.y} x2={PAD.left + IW} y2={t.y}
              stroke="var(--color-border-soft)" strokeWidth="1"
              strokeDasharray={t.val === 0 ? 'none' : '4 4'}
            />
            <text x={PAD.left - 8} y={t.y + 4} className="atc-axis-label" textAnchor="end">
              {t.val}
            </text>
          </g>
        ))}

        {/* X-axis labels */}
        {xLabels.map(({ i, label }) => (
          <text
            key={i}
            x={xScale(i, n)}
            y={H - 8}
            className="atc-axis-label"
            textAnchor="middle"
          >
            {label}
          </text>
        ))}

        {/* Area fills (clipped, bottom series first) */}
        <g clipPath="url(#atc-clip)">
          {[...SERIES].reverse().map((s) => (
            <path
              key={`area-${s.key}`}
              d={buildAreaPath(data.map((d) => d[s.key] ?? 0), maxVal)}
              fill={`url(#atc-grad-${s.key})`}
            />
          ))}
        </g>

        {/* Lines (clipped) */}
        <g clipPath="url(#atc-clip)">
          {SERIES.map((s) => (
            <path
              key={`line-${s.key}`}
              d={buildLinePath(data.map((d) => d[s.key] ?? 0), maxVal)}
              fill="none"
              stroke={s.color}
              strokeWidth="2"
              strokeLinecap="round"
              strokeLinejoin="round"
            />
          ))}
        </g>

        {/* Hover crosshair + dots */}
        {hoverIdx !== null && (
          <g>
            <line
              x1={xScale(hoverIdx, n)} y1={PAD.top}
              x2={xScale(hoverIdx, n)} y2={PAD.top + IH}
              stroke="var(--color-text-muted)"
              strokeWidth="1"
              strokeDasharray="4 3"
            />
            {SERIES.map((s) => {
              const val = data[hoverIdx][s.key] ?? 0;
              return (
                <circle
                  key={s.key}
                  cx={xScale(hoverIdx, n)}
                  cy={yScale(val, maxVal)}
                  r="4"
                  fill={s.color}
                  stroke="var(--color-surface)"
                  strokeWidth="2"
                />
              );
            })}
          </g>
        )}

        {/* Invisible hover capture rects */}
        {data.map((_, i) => {
          const colW = n > 1 ? IW / (n - 1) : IW;
          return (
            <rect
              key={i}
              x={xScale(i, n) - colW / 2}
              y={PAD.top}
              width={colW}
              height={IH}
              fill="transparent"
              onMouseEnter={() => setHoverIdx(i)}
            />
          );
        })}
      </svg>

      {/* Tooltip — positioned relative to hovered column */}
      {hovered && hoverIdx !== null && (
        <div
          className="atc-tooltip"
          style={{
            left: `${Math.min(
              85,
              Math.max(5, ((xScale(hoverIdx, n) - PAD.left) / IW) * 100)
            )}%`,
            transform: hoverIdx > n * 0.7 ? 'translateX(-100%)' : 'translateX(8px)',
          }}
        >
          <div className="atc-tt-time">{hovered.hour}</div>
          <div className="atc-tt-total">
            <span className="atc-tt-total-num">{hovered.total}</span>
            <span className="atc-tt-total-label"> events</span>
          </div>
          <div className="atc-tt-rows">
            {SERIES.map((s) => (
              <div key={s.key} className="atc-tt-row">
                <span className="atc-tt-dot" style={{ background: s.color }} />
                <span className="atc-tt-key">{s.label}</span>
                <span className="atc-tt-val">{hovered[s.key] ?? 0}</span>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* Legend */}
      <div className="atc-legend">
        {SERIES.map((s) => (
          <span key={s.key} className="atc-legend-item">
            <span className="atc-legend-dot" style={{ background: s.color }} />
            {s.label}
          </span>
        ))}
      </div>
    </div>
  );
}
