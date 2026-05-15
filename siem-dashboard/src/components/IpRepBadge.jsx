/**
 * IpRepBadge
 * Displays an IP address with:
 *  - Colour coding (green / amber / red) based on risk score
 *  - Country flag emoji
 *  - Threat label (Safe / Suspicious / Malicious)
 *  - Hover tooltip with full details (score, ISP, country, abuse types)
 *
 * Props:
 *   ip          string   — the IP address to display
 *   reputation  object   — pre-fetched reputation (optional; fetches if absent)
 *   compact     boolean  — show only IP + flag, no label text (for tight spaces)
 */

import { useState, useEffect, useRef, useCallback } from 'react';
import { getThreatIntelForIp } from '../services/api';
import './IpRepBadge.css';

// ─── Country code → flag emoji ────────────────────────────────────────────────
function countryFlag(code) {
  if (!code || code === '??' || code === '--') return '🌐';
  try {
    return code
      .toUpperCase()
      .split('')
      .map((c) => String.fromCodePoint(0x1F1E6 + c.charCodeAt(0) - 65))
      .join('');
  } catch {
    return '🌐';
  }
}

// ─── Risk score → visual style ────────────────────────────────────────────────
function riskStyle(score, label) {
  if (label === 'Unknown' || label === undefined) {
    return { color: 'var(--color-text-muted)', bg: 'var(--color-surface-2)', dot: '#94a3b8' };
  }
  if (score >= 75 || label === 'Malicious') {
    return { color: 'var(--color-red)',   bg: 'var(--color-red-light)',   dot: 'var(--color-red)'   };
  }
  if (score >= 25 || label === 'Suspicious') {
    return { color: 'var(--color-amber)', bg: 'var(--color-amber-light)', dot: 'var(--color-amber)' };
  }
  return { color: 'var(--color-green)',  bg: 'var(--color-green-light)',  dot: 'var(--color-green)' };
}

// ─── Score bar ────────────────────────────────────────────────────────────────
function ScoreBar({ score }) {
  const color = score >= 75 ? 'var(--color-red)'
              : score >= 25 ? 'var(--color-amber)'
              : 'var(--color-green)';
  return (
    <div className="irb-score-bar-track">
      <div
        className="irb-score-bar-fill"
        style={{ width: `${score}%`, background: color }}
      />
    </div>
  );
}

// ─── Tooltip ──────────────────────────────────────────────────────────────────
function Tooltip({ rep, anchorRef }) {
  const tooltipRef = useRef(null);
  const [pos, setPos] = useState({ top: 0, left: 0, placement: 'bottom' });

  useEffect(() => {
    if (!anchorRef.current || !tooltipRef.current) return;
    const anchor  = anchorRef.current.getBoundingClientRect();
    const tooltip = tooltipRef.current.getBoundingClientRect();
    const vp      = { w: window.innerWidth, h: window.innerHeight };

    // Prefer below; flip above if not enough space
    const spaceBelow = vp.h - anchor.bottom;
    const placement  = spaceBelow >= tooltip.height + 12 ? 'bottom' : 'top';

    let left = anchor.left + anchor.width / 2 - tooltip.width / 2;
    left = Math.max(8, Math.min(left, vp.w - tooltip.width - 8));

    const top = placement === 'bottom'
      ? anchor.bottom + 8
      : anchor.top - tooltip.height - 8;

    setPos({ top, left, placement });
  }, [anchorRef]);

  const style = riskStyle(rep.riskScore, rep.label);
  const flag  = countryFlag(rep.countryCode);

  return (
    <div
      ref={tooltipRef}
      className={`irb-tooltip irb-tooltip-${pos.placement}`}
      style={{ top: pos.top, left: pos.left }}
      role="tooltip"
    >
      {/* Header */}
      <div className="irb-tt-header">
        <span className="irb-tt-ip">{rep.ip}</span>
        <span className="irb-tt-label" style={{ background: style.bg, color: style.color }}>
          {rep.label}
        </span>
      </div>

      {/* Score */}
      <div className="irb-tt-score-row">
        <span className="irb-tt-score-num" style={{ color: style.color }}>
          {rep.riskScore}
        </span>
        <span className="irb-tt-score-label">/ 100 risk score</span>
      </div>
      <ScoreBar score={rep.riskScore} />

      {/* Details grid */}
      <div className="irb-tt-grid">
        <span className="irb-tt-key">Country</span>
        <span className="irb-tt-val">{flag} {rep.country}</span>

        <span className="irb-tt-key">ISP</span>
        <span className="irb-tt-val">{rep.isp ?? '—'}</span>

        {rep.usageType && <>
          <span className="irb-tt-key">Usage</span>
          <span className="irb-tt-val">{rep.usageType}</span>
        </>}

        {rep.totalReports > 0 && <>
          <span className="irb-tt-key">Reports</span>
          <span className="irb-tt-val">{rep.totalReports}</span>
        </>}

        {rep.lastReported && <>
          <span className="irb-tt-key">Last seen</span>
          <span className="irb-tt-val">{new Date(rep.lastReported).toLocaleDateString()}</span>
        </>}
      </div>

      {/* Abuse categories */}
      {rep.abuseTypes?.length > 0 && (
        <div className="irb-tt-tags">
          {rep.abuseTypes.slice(0, 4).map((t) => (
            <span key={t} className="irb-tt-tag">{t}</span>
          ))}
        </div>
      )}

      {/* Source */}
      <div className="irb-tt-source">
        via {rep.source === 'mock' ? 'built-in data' : rep.source}
      </div>
    </div>
  );
}

// ─── Main component ───────────────────────────────────────────────────────────
export default function IpRepBadge({ ip, reputation: repProp, compact = false }) {
  const [rep,     setRep]     = useState(repProp ?? null);
  const [loading, setLoading] = useState(!repProp);
  const [hover,   setHover]   = useState(false);
  const anchorRef = useRef(null);

  // Fetch if not provided
  useEffect(() => {
    if (repProp) { setRep(repProp); setLoading(false); return; }
    if (!ip) return;

    let cancelled = false;
    setLoading(true);
    getThreatIntelForIp(ip)
      .then((res) => { if (!cancelled && res.success) setRep(res.data); })
      .catch(() => {})
      .finally(() => { if (!cancelled) setLoading(false); });

    return () => { cancelled = true; };
  }, [ip, repProp]);

  const handleMouseEnter = useCallback(() => setHover(true),  []);
  const handleMouseLeave = useCallback(() => setHover(false), []);

  if (!ip) return <span className="irb-empty">—</span>;

  if (loading) {
    return (
      <span className="irb-loading">
        <span className="irb-ip-text">{ip}</span>
        <span className="irb-spinner" />
      </span>
    );
  }

  const style = riskStyle(rep?.riskScore ?? 0, rep?.label);
  const flag  = rep ? countryFlag(rep.countryCode) : '🌐';
  const isMalicious = rep?.label === 'Malicious';

  return (
    <span
      ref={anchorRef}
      className={`irb-root${isMalicious ? ' irb-malicious' : ''}`}
      onMouseEnter={handleMouseEnter}
      onMouseLeave={handleMouseLeave}
    >
      {/* Risk dot */}
      <span className="irb-dot" style={{ background: style.dot }} />

      {/* Flag */}
      <span className="irb-flag" title={rep?.country}>{flag}</span>

      {/* IP */}
      <span className="irb-ip-text" style={{ color: isMalicious ? 'var(--color-red)' : undefined }}>
        {ip}
      </span>

      {/* Label — hidden in compact mode */}
      {!compact && rep && (
        <span className="irb-label" style={{ background: style.bg, color: style.color }}>
          {rep.label}
        </span>
      )}

      {/* Tooltip — rendered in a portal-like fixed position */}
      {hover && rep && <Tooltip rep={rep} anchorRef={anchorRef} />}
    </span>
  );
}
