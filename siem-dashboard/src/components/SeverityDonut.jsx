/**
 * SeverityDonut
 * SVG donut chart showing alert severity distribution.
 * Hover on a segment highlights it and shows the count + percentage.
 */
import { useState } from 'react';
import './SeverityDonut.css';

const R_OUTER = 80;
const R_INNER = 52;
const CX = 100;
const CY = 100;

function polarToXY(cx, cy, r, angleDeg) {
  const rad = ((angleDeg - 90) * Math.PI) / 180;
  return {
    x: cx + r * Math.cos(rad),
    y: cy + r * Math.sin(rad),
  };
}

function buildArc(cx, cy, rOuter, rInner, startDeg, endDeg) {
  // Clamp to avoid full-circle degenerate case
  const sweep = Math.min(endDeg - startDeg, 359.99);
  const large = sweep > 180 ? 1 : 0;

  const o1 = polarToXY(cx, cy, rOuter, startDeg);
  const o2 = polarToXY(cx, cy, rOuter, startDeg + sweep);
  const i1 = polarToXY(cx, cy, rInner, startDeg + sweep);
  const i2 = polarToXY(cx, cy, rInner, startDeg);

  return [
    `M ${o1.x} ${o1.y}`,
    `A ${rOuter} ${rOuter} 0 ${large} 1 ${o2.x} ${o2.y}`,
    `L ${i1.x} ${i1.y}`,
    `A ${rInner} ${rInner} 0 ${large} 0 ${i2.x} ${i2.y}`,
    'Z',
  ].join(' ');
}

export default function SeverityDonut({ data = [] }) {
  const [hoverIdx, setHoverIdx] = useState(null);

  const total = data.reduce((s, d) => s + d.value, 0) || 1;

  // Build segments
  let cursor = 0;
  const segments = data.map((d, i) => {
    const sweep = (d.value / total) * 360;
    const seg   = { ...d, startDeg: cursor, sweep, i };
    cursor += sweep;
    return seg;
  });

  const hovered = hoverIdx !== null ? segments[hoverIdx] : null;

  return (
    <div className="sdnt-wrap">
      <svg viewBox="0 0 200 200" className="sdnt-svg">
        {segments.map((seg, i) => {
          if (seg.sweep < 0.5) return null;
          const isHover  = hoverIdx === i;
          const rOuter   = isHover ? R_OUTER + 5 : R_OUTER;
          const rInner   = isHover ? R_INNER - 2 : R_INNER;

          return (
            <path
              key={seg.label}
              d={buildArc(CX, CY, rOuter, rInner, seg.startDeg, seg.startDeg + seg.sweep)}
              fill={seg.color}
              opacity={hoverIdx !== null && !isHover ? 0.45 : 1}
              style={{ transition: 'opacity var(--ease-fast), d .15s ease' }}
              onMouseEnter={() => setHoverIdx(i)}
              onMouseLeave={() => setHoverIdx(null)}
              className="sdnt-segment"
            />
          );
        })}

        {/* Centre text */}
        {hovered ? (
          <>
            <text x={CX} y={CY - 8}  className="sdnt-center-num" fill={hovered.color}>
              {hovered.value}
            </text>
            <text x={CX} y={CY + 10} className="sdnt-center-label">
              {hovered.label}
            </text>
            <text x={CX} y={CY + 24} className="sdnt-center-pct" fill={hovered.color}>
              {((hovered.value / total) * 100).toFixed(1)}%
            </text>
          </>
        ) : (
          <>
            <text x={CX} y={CY - 6}  className="sdnt-center-total">{total}</text>
            <text x={CX} y={CY + 12} className="sdnt-center-label">Total</text>
          </>
        )}
      </svg>

      {/* Legend */}
      <div className="sdnt-legend">
        {data.map((d, i) => {
          const pct = ((d.value / total) * 100).toFixed(0);
          return (
            <div
              key={d.label}
              className={`sdnt-legend-row${hoverIdx === i ? ' sdnt-legend-active' : ''}`}
              onMouseEnter={() => setHoverIdx(i)}
              onMouseLeave={() => setHoverIdx(null)}
            >
              <span className="sdnt-legend-dot" style={{ background: d.color }} />
              <span className="sdnt-legend-label">{d.label}</span>
              <span className="sdnt-legend-count">{d.value}</span>
              <span className="sdnt-legend-pct" style={{ color: d.color }}>{pct}%</span>
            </div>
          );
        })}
      </div>
    </div>
  );
}
