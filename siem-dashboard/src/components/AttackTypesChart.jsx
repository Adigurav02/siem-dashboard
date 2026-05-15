/**
 * AttackTypesChart
 * Split view: SVG donut on the left + horizontal bar list on the right.
 * Hover on either side highlights the corresponding item on both sides.
 */
import { useState } from 'react';
import './AttackTypesChart.css';

// ─── Donut helpers ────────────────────────────────────────────────────────────
const R_OUT = 70;
const R_IN  = 44;
const CX    = 90;
const CY    = 90;

function polar(cx, cy, r, deg) {
  const rad = ((deg - 90) * Math.PI) / 180;
  return { x: cx + r * Math.cos(rad), y: cy + r * Math.sin(rad) };
}

function arcPath(cx, cy, rOut, rIn, startDeg, sweep) {
  const s = Math.min(sweep, 359.99);
  const large = s > 180 ? 1 : 0;
  const o1 = polar(cx, cy, rOut, startDeg);
  const o2 = polar(cx, cy, rOut, startDeg + s);
  const i1 = polar(cx, cy, rIn,  startDeg + s);
  const i2 = polar(cx, cy, rIn,  startDeg);
  return [
    `M ${o1.x.toFixed(2)} ${o1.y.toFixed(2)}`,
    `A ${rOut} ${rOut} 0 ${large} 1 ${o2.x.toFixed(2)} ${o2.y.toFixed(2)}`,
    `L ${i1.x.toFixed(2)} ${i1.y.toFixed(2)}`,
    `A ${rIn} ${rIn} 0 ${large} 0 ${i2.x.toFixed(2)} ${i2.y.toFixed(2)}`,
    'Z',
  ].join(' ');
}

// ─── Main component ───────────────────────────────────────────────────────────

export default function AttackTypesChart({ data = [] }) {
  const [hoverIdx, setHoverIdx] = useState(null);

  if (data.length === 0) {
    return (
      <div className="atypes-empty">
        <svg width="28" height="28" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.5">
          <path d="M21.21 15.89A10 10 0 1 1 8 2.83"/>
          <path d="M22 12A10 10 0 0 0 12 2v10z"/>
        </svg>
        No attack type data yet
      </div>
    );
  }

  const total  = data.reduce((s, d) => s + d.count, 0) || 1;
  const maxVal = Math.max(...data.map((d) => d.count), 1);

  // Build donut segments
  let cursor = 0;
  const segments = data.map((d, i) => {
    const sweep = (d.count / total) * 360;
    const seg   = { ...d, startDeg: cursor, sweep, i };
    cursor += sweep;
    return seg;
  });

  const hovered = hoverIdx !== null ? data[hoverIdx] : null;

  return (
    <div className="atypes-wrap">

      {/* ── Left: donut ── */}
      <div className="atypes-donut-col">
        <svg viewBox="0 0 180 180" className="atypes-donut-svg">
          {segments.map((seg, i) => {
            if (seg.sweep < 0.5) return null;
            const isHov  = hoverIdx === i;
            const rOut   = isHov ? R_OUT + 5 : R_OUT;
            const rIn    = isHov ? R_IN  - 2 : R_IN;
            return (
              <path
                key={seg.type}
                d={arcPath(CX, CY, rOut, rIn, seg.startDeg, seg.sweep)}
                fill={seg.color}
                opacity={hoverIdx !== null && !isHov ? 0.4 : 1}
                style={{ transition: 'opacity var(--ease-fast)', cursor: 'pointer' }}
                onMouseEnter={() => setHoverIdx(i)}
                onMouseLeave={() => setHoverIdx(null)}
              />
            );
          })}

          {/* Centre label */}
          {hovered ? (
            <>
              <text x={CX} y={CY - 8}  className="atypes-center-num"   fill={hovered.color}>
                {((hovered.count / total) * 100).toFixed(0)}%
              </text>
              <text x={CX} y={CY + 10} className="atypes-center-label">
                {hovered.type.split(' ').slice(0, 2).join(' ')}
              </text>
            </>
          ) : (
            <>
              <text x={CX} y={CY - 6}  className="atypes-center-total">{total.toLocaleString()}</text>
              <text x={CX} y={CY + 12} className="atypes-center-label">events</text>
            </>
          )}
        </svg>
      </div>

      {/* ── Right: bar list ── */}
      <div className="atypes-bars-col">
        {data.map((item, i) => {
          const pct    = ((item.count / total) * 100).toFixed(1);
          const barPct = (item.count / maxVal) * 100;
          const isHov  = hoverIdx === i;

          return (
            <div
              key={item.type}
              className={`atypes-row${isHov ? ' atypes-row-hover' : ''}`}
              onMouseEnter={() => setHoverIdx(i)}
              onMouseLeave={() => setHoverIdx(null)}
              style={{ animationDelay: `${i * 30}ms` }}
            >
              <div className="atypes-label-row">
                <span className="atypes-dot" style={{ background: item.color }} />
                <span className="atypes-name">{item.type}</span>
                <span className="atypes-pct" style={{ color: isHov ? item.color : undefined }}>
                  {isHov ? `${pct}%` : item.count.toLocaleString()}
                </span>
              </div>
              <div className="atypes-bar-track">
                <div
                  className="atypes-bar-fill"
                  style={{
                    width: `${barPct}%`,
                    background: item.color,
                    opacity: isHov ? 1 : 0.7,
                    transition: 'width .5s cubic-bezier(.34,1.56,.64,1), opacity var(--ease-fast)',
                  }}
                />
              </div>
            </div>
          );
        })}

        <div className="atypes-footer">
          <span className="atypes-total">{total.toLocaleString()} total events</span>
        </div>
      </div>

    </div>
  );
}
