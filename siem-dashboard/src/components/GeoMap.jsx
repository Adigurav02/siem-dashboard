import { useState } from 'react';
import { latLonToXY } from '../utils/geoData';
import './GeoMap.css';

// Simplified world land-mass paths (equirectangular, 1000×500 viewBox)
// These are approximate outlines sufficient for a SIEM dashboard context
const LAND_PATHS = [
  // North America
  "M 155 80 L 170 75 L 200 70 L 230 72 L 250 85 L 260 100 L 255 120 L 240 135 L 220 145 L 200 155 L 185 170 L 175 185 L 165 195 L 155 200 L 148 190 L 145 175 L 148 160 L 145 145 L 140 130 L 138 115 L 140 100 L 148 88 Z",
  // Greenland
  "M 230 45 L 250 40 L 270 42 L 280 50 L 275 62 L 260 68 L 245 65 L 235 58 Z",
  // South America
  "M 210 210 L 225 205 L 240 210 L 248 225 L 250 245 L 245 265 L 238 280 L 228 295 L 218 305 L 210 310 L 205 300 L 202 285 L 205 265 L 208 245 L 207 228 Z",
  // Europe
  "M 460 75 L 480 70 L 500 72 L 515 78 L 520 88 L 510 95 L 495 98 L 480 100 L 468 105 L 460 100 L 455 90 Z",
  // Scandinavia
  "M 480 55 L 495 50 L 505 55 L 508 65 L 500 72 L 488 70 L 480 65 Z",
  // Africa
  "M 470 145 L 490 140 L 510 142 L 525 150 L 530 165 L 528 185 L 522 205 L 515 225 L 505 245 L 495 260 L 485 268 L 475 265 L 468 250 L 462 230 L 458 210 L 456 190 L 458 170 L 462 155 Z",
  // Asia (simplified)
  "M 530 75 L 560 68 L 600 65 L 640 68 L 680 72 L 720 78 L 750 85 L 770 95 L 775 110 L 760 120 L 740 125 L 720 128 L 700 132 L 680 135 L 660 138 L 640 140 L 620 138 L 600 135 L 580 130 L 560 125 L 545 118 L 535 108 L 530 95 Z",
  // Indian subcontinent
  "M 620 140 L 640 138 L 655 145 L 658 160 L 650 175 L 638 182 L 625 178 L 618 165 L 618 150 Z",
  // Southeast Asia
  "M 700 140 L 720 138 L 735 145 L 738 158 L 728 168 L 715 165 L 705 155 Z",
  // Japan
  "M 760 95 L 770 90 L 778 95 L 775 105 L 765 108 L 758 103 Z",
  // Australia
  "M 720 270 L 750 262 L 780 265 L 800 275 L 808 292 L 800 310 L 782 320 L 760 322 L 740 315 L 725 300 L 720 285 Z",
  // UK / Ireland
  "M 455 80 L 462 76 L 468 80 L 465 88 L 458 90 L 453 86 Z",
  // Indonesia (simplified)
  "M 720 195 L 740 192 L 758 195 L 762 205 L 750 210 L 732 208 L 720 202 Z",
  // New Zealand
  "M 840 330 L 848 325 L 855 330 L 852 340 L 844 342 Z",
  // Madagascar
  "M 530 240 L 538 235 L 544 242 L 542 255 L 534 258 L 528 250 Z",
];

const W = 1000;
const H = 500;

export default function GeoMap({ ipPoints = [] }) {
  const [tooltip, setTooltip] = useState(null);

  return (
    <div className="geomap-wrap">
      <svg
        viewBox={`0 0 ${W} ${H}`}
        className="geomap-svg"
        aria-label="IP Geolocation Map"
      >
        {/* Ocean background */}
        <rect width={W} height={H} className="geomap-ocean" rx="8" />

        {/* Grid lines */}
        {[-60, -30, 0, 30, 60].map((lat) => {
          const { y } = latLonToXY(lat, 0, W, H);
          return <line key={lat} x1={0} y1={y} x2={W} y2={y} className="geomap-grid" />;
        })}
        {[-120, -60, 0, 60, 120].map((lon) => {
          const { x } = latLonToXY(0, lon, W, H);
          return <line key={lon} x1={x} y1={0} x2={x} y2={H} className="geomap-grid" />;
        })}

        {/* Land masses */}
        {LAND_PATHS.map((d, i) => (
          <path key={i} d={d} className="geomap-land" />
        ))}

        {/* IP points */}
        {ipPoints.map((pt, i) => {
          const { x, y } = latLonToXY(pt.lat, pt.lon, W, H);
          const cls = pt.threat ? 'geomap-dot threat' : 'geomap-dot safe';
          return (
            <g key={i}>
              {/* Pulse ring */}
              <circle
                cx={x} cy={y} r={10}
                className={`geomap-pulse ${pt.threat ? 'threat' : 'safe'}`}
                style={{ animationDelay: `${i * 300}ms` }}
              />
              {/* Dot */}
              <circle
                cx={x} cy={y} r={5}
                className={cls}
                onMouseEnter={() => setTooltip({ ...pt, x, y })}
                onMouseLeave={() => setTooltip(null)}
              />
            </g>
          );
        })}

        {/* Tooltip */}
        {tooltip && (() => {
          // Keep tooltip inside SVG bounds
          const tx = Math.min(tooltip.x + 12, W - 160);
          const ty = Math.max(tooltip.y - 60, 8);
          return (
            <g className="geomap-tooltip-group">
              <rect x={tx} y={ty} width={155} height={52} rx={6} className="geomap-tooltip-bg" />
              <text x={tx + 10} y={ty + 16} className="geomap-tooltip-ip">{tooltip.ip}</text>
              <text x={tx + 10} y={ty + 30} className="geomap-tooltip-city">{tooltip.city}</text>
              <text x={tx + 10} y={ty + 44} className="geomap-tooltip-country">{tooltip.country}</text>
            </g>
          );
        })()}
      </svg>

      {/* Legend */}
      <div className="geomap-legend">
        <span className="geomap-legend-item threat">
          <span className="geomap-legend-dot threat" /> Threat IP
        </span>
        <span className="geomap-legend-item safe">
          <span className="geomap-legend-dot safe" /> Known Safe
        </span>
        <span className="geomap-legend-count">
          {ipPoints.length} IP{ipPoints.length !== 1 ? 's' : ''} plotted
        </span>
      </div>
    </div>
  );
}
