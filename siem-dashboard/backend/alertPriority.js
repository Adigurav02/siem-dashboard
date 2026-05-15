/**
 * alertPriority.js
 * Computes a numeric risk score (0–100) for each alert.
 *
 * ── Scoring factors ───────────────────────────────────────────────────────────
 *
 *   Factor              Max pts  Description
 *   ─────────────────── ───────  ──────────────────────────────────────────────
 *   Severity level         35    critical=35, high=26, medium=15, low=6, info=1
 *   Attack type danger     15    per-type lookup (0–15)
 *   Threat intel risk      20    IP reputation score (0–100 → 0–20)
 *   Occurrence frequency   15    log-scaled count (1→0 … 1000→15)
 *   Velocity bonus         10    rapid repeat events in a short window
 *   Recency                 5    events in last 5 min get full 5
 *   ─────────────────── ───────
 *   Total max             100
 *
 * ── Color bands ───────────────────────────────────────────────────────────────
 *   ≥ 75  →  Critical  (red)
 *   ≥ 50  →  High      (orange)
 *   ≥ 25  →  Medium    (amber/yellow)
 *   <  25  →  Low       (green/blue)
 */

// ─── Weight tables ────────────────────────────────────────────────────────────

const SEVERITY_SCORE = {
  critical: 35,
  high:     26,
  medium:   15,
  low:       6,
  info:      1,
};

/**
 * Danger rating per attack type (0–15).
 * Higher = more dangerous / harder to remediate.
 */
const ATTACK_TYPE_DANGER = {
  // Tier 1 — immediate critical impact (15)
  'Malware Detected':                          15,
  'Data Exfiltration':                         15,
  'Ransomware Activity':                       15,
  'Malware C2 Communication Pattern':          15,

  // Tier 2 — high-impact lateral / privilege (13–14)
  'Lateral Movement Detected':                 14,
  'Privilege Escalation Attempt':              14,
  'Credential Stuffing Attack':                13,
  'Reconnaissance Followed by Exploitation':   13,

  // Tier 3 — active exploitation (10–12)
  'Brute Force Attack':                        12,
  'SQL Injection Attempt':                     12,
  'Command Injection':                         12,
  'XSS Attack':                                10,
  'Unauthorized Access':                       10,
  'DDoS Attack':                               10,

  // Tier 4 — reconnaissance / suspicious (5–8)
  'Port Scan':                                  7,
  'Suspicious Traffic':                         6,
  'High Request Volume':                        5,
  'Off-Hours System Access':                    5,

  // Tier 5 — informational (1–4)
  'Failed Login':                               4,
  'Repeated System Errors':                     3,
  'System Update Available':                    1,
  'Certificate Expiring Soon':                  1,
};

// Default danger for unknown attack types
const DEFAULT_DANGER = 4;

// ─── Core scorer ──────────────────────────────────────────────────────────────

/**
 * Compute a risk score (0–100) for a single alert.
 *
 * @param {object}  alert      Normalised alert object
 * @param {object}  [threatRep] Optional IP reputation { riskScore: 0–100 }
 * @returns {{ score: number, breakdown: object, riskLevel: string, riskColor: string }}
 */
export function scoreAlert(alert, threatRep = null) {
  // ── 1. Severity (0–35) ────────────────────────────────────────────────────
  const sevKey = (alert.severity ?? 'low').toLowerCase();
  const sevPts = SEVERITY_SCORE[sevKey] ?? 6;

  // ── 2. Attack type danger (0–15) ──────────────────────────────────────────
  const typeKey  = alert.title ?? alert.event_type ?? '';
  const typePts  = ATTACK_TYPE_DANGER[typeKey] ?? DEFAULT_DANGER;

  // ── 3. Threat intelligence (0–20) ─────────────────────────────────────────
  const tiScore = threatRep?.riskScore ?? 0;
  const tiPts   = Math.round((Math.min(100, Math.max(0, tiScore)) / 100) * 20);

  // ── 4. Occurrence frequency (0–15) — log-scaled ───────────────────────────
  // count=1→0, count=10→7, count=100→10, count=1000→15
  const count    = Math.max(1, alert.count ?? alert.occurrences ?? 1);
  const countPts = Math.min(15, Math.round((Math.log10(count) / Math.log10(1000)) * 15));

  // ── 5. Velocity bonus (0–10) ──────────────────────────────────────────────
  // Rapid repeat events in a short window signal an active, ongoing attack.
  // We approximate velocity from count + age: many events in a short window = high velocity.
  const ageMs = Date.now() - new Date(alert.timestamp ?? 0).getTime();
  let velocityPts = 0;
  if (count >= 50 && ageMs < 5  * 60 * 1000) velocityPts = 10;  // 50+ events in 5 min
  else if (count >= 20 && ageMs < 10 * 60 * 1000) velocityPts = 8;  // 20+ in 10 min
  else if (count >= 10 && ageMs < 30 * 60 * 1000) velocityPts = 6;  // 10+ in 30 min
  else if (count >= 5  && ageMs < 60 * 60 * 1000) velocityPts = 4;  // 5+ in 1 hr
  else if (count >= 2  && ageMs < 2  * 60 * 60 * 1000) velocityPts = 2;

  // ── 6. Recency (0–5) ──────────────────────────────────────────────────────
  const recencyPts = ageMs < 5  * 60 * 1000 ? 5
                   : ageMs < 30 * 60 * 1000 ? 3
                   : ageMs < 2  * 60 * 60 * 1000 ? 1
                   : 0;

  const raw   = sevPts + typePts + tiPts + countPts + velocityPts + recencyPts;
  const score = Math.min(100, Math.max(0, raw));

  const { riskLevel, riskColor } = scoreToRisk(score);

  return {
    score,
    riskLevel,
    riskColor,
    breakdown: {
      severity:    sevPts,
      attackType:  typePts,
      threatIntel: tiPts,
      occurrences: countPts,
      velocity:    velocityPts,
      recency:     recencyPts,
    },
  };
}

/**
 * Score and sort an array of alerts by risk score (highest first).
 * Attaches `priorityScore`, `priorityBreakdown`, `riskLevel`, `riskColor`
 * to each alert.
 *
 * @param {object[]} alerts
 * @param {Map<string, object>} [threatMap]  ip → reputation object
 * @returns {object[]}  Sorted alerts with risk fields attached
 */
export function prioritizeAlerts(alerts, threatMap = new Map()) {
  return alerts
    .map((alert) => {
      const ip  = alert.source ?? alert.source_ip;
      const rep = threatMap.get(ip) ?? null;
      const { score, breakdown, riskLevel, riskColor } = scoreAlert(alert, rep);
      return {
        ...alert,
        priorityScore:     score,
        priorityBreakdown: breakdown,
        riskLevel,
        riskColor,
        priorityLabel:     scoreToPriorityLabel(score),
      };
    })
    .sort((a, b) => b.priorityScore - a.priorityScore);
}

// ─── Helpers ──────────────────────────────────────────────────────────────────

/**
 * Map a numeric score to a human-readable priority label.
 * Matches the frontend color bands exactly.
 */
export function scoreToPriorityLabel(score) {
  if (score >= 75) return 'Critical';
  if (score >= 50) return 'High';
  if (score >= 25) return 'Medium';
  return 'Low';
}

/**
 * Map a score to a risk level + CSS color token.
 * Green → Yellow → Orange → Red
 */
export function scoreToRisk(score) {
  if (score >= 75) return { riskLevel: 'critical', riskColor: '#ef4444' };  // red
  if (score >= 50) return { riskLevel: 'high',     riskColor: '#f97316' };  // orange
  if (score >= 25) return { riskLevel: 'medium',   riskColor: '#f59e0b' };  // amber/yellow
  return              { riskLevel: 'low',      riskColor: '#10b981' };  // green
}
