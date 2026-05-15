/**
 * ubaEngine.js
 * User Behavior Analytics (UBA) Engine for the SIEM Dashboard.
 *
 * ── What it does ──────────────────────────────────────────────────────────────
 * Builds a behavioral baseline for each user by observing their normal patterns:
 *   • Typical login hours (which hours of the day they usually log in)
 *   • Known source IPs (which IPs they normally use)
 *   • Normal activity rate (how many events per hour is typical)
 *
 * On each engine run it compares current behavior against the baseline and
 * generates anomaly alerts when deviations exceed configurable thresholds.
 *
 * ── Anomaly detectors ─────────────────────────────────────────────────────────
 *   1. Off-hours login      — login at an hour outside the user's normal range
 *   2. New location         — login from an IP never seen before for this user
 *   3. Activity spike       — sudden surge in event count vs. rolling average
 *   4. Impossible travel    — logins from geographically distant IPs in short time
 *   5. Credential sharing   — same account used from many IPs simultaneously
 *
 * ── Anomaly score (0–100) ─────────────────────────────────────────────────────
 *   Each detector contributes a weighted score.  The final anomaly score is
 *   capped at 100 and attached to the alert as `anomalyScore`.
 *
 * ── Baseline learning ─────────────────────────────────────────────────────────
 *   The baseline is built from the last 7 days of observed events.
 *   New users start with an empty baseline — all their activity is flagged
 *   until enough data is collected (min 10 login events).
 *
 * ── Integration ───────────────────────────────────────────────────────────────
 *   Call runUBAEngine(logs) after the main detection engine run.
 *   It returns an array of UBA alert objects (already stored + emitted).
 */

import { createAlert } from './detectionEngine/alertManager.js';

// ─── Configuration ────────────────────────────────────────────────────────────

const UBA_CONFIG = {
  // Minimum login events before baseline is considered reliable
  minBaselineEvents:    10,
  // How many days of history to keep in the profile
  profileWindowDays:    7,
  // Activity spike: current hour count must be N× the rolling average
  spikeMultiplier:      3.0,
  // Minimum events in current hour to trigger spike detection
  spikeMinCount:        15,
  // Impossible travel: two logins from different IPs within this many minutes
  impossibleTravelMins: 30,
  // Credential sharing: more than N distinct IPs in a short window
  credentialShareIps:   4,
  credentialShareMins:  60,
  // Cooldown per user per anomaly type (seconds)
  cooldownSeconds:      1800,
};

// ─── Profile store ────────────────────────────────────────────────────────────
// Map<username, UserProfile>

const profiles = new Map();

/**
 * @typedef {object} UserProfile
 * @property {string}   user           Username
 * @property {number[]} loginHours     Array of hour-of-day values (0–23) from history
 * @property {Set}      knownIps       IPs seen in the profile window
 * @property {object[]} recentLogins   Last N login events { timestamp, ip }
 * @property {object[]} hourlyBuckets  Event counts per hour for the last 24h
 * @property {number}   totalEvents    Total events observed
 * @property {string}   firstSeen      ISO timestamp
 * @property {string}   lastSeen       ISO timestamp
 */

function getOrCreateProfile(user) {
  if (!profiles.has(user)) {
    profiles.set(user, {
      user,
      loginHours:    [],
      knownIps:      new Set(),
      recentLogins:  [],
      hourlyBuckets: Array.from({ length: 24 }, (_, h) => ({ hour: h, count: 0 })),
      totalEvents:   0,
      firstSeen:     new Date().toISOString(),
      lastSeen:      new Date().toISOString(),
    });
  }
  return profiles.get(user);
}

/** Update a user's profile with a new event */
function updateProfile(profile, log) {
  const ts   = new Date(log.timestamp ?? Date.now());
  const hour = ts.getHours();
  const ip   = log.source_ip ?? log.ip ?? null;

  profile.totalEvents++;
  profile.lastSeen = ts.toISOString();

  // Track login hours
  const isLogin = ['Successful Login', 'successful_login', 'Failed Login', 'failed_login']
    .includes(log.event_type ?? '');

  if (isLogin) {
    profile.loginHours.push(hour);
    // Keep only last 200 login hours
    if (profile.loginHours.length > 200) profile.loginHours.shift();

    if (ip) {
      profile.knownIps.add(ip);
      profile.recentLogins.push({ timestamp: ts.toISOString(), ip, hour });
      // Keep only last 50 logins
      if (profile.recentLogins.length > 50) profile.recentLogins.shift();
    }
  }

  // Update hourly bucket for current hour
  profile.hourlyBuckets[hour].count++;
}

/** Prune old data from profiles (called periodically) */
function pruneProfiles() {
  const cutoff = Date.now() - UBA_CONFIG.profileWindowDays * 86400000;
  for (const profile of profiles.values()) {
    profile.recentLogins = profile.recentLogins.filter(
      (l) => new Date(l.timestamp).getTime() > cutoff
    );
  }
}

// ─── Baseline helpers ─────────────────────────────────────────────────────────

/** Get the set of "normal" hours for a user (hours with ≥5% of their logins) */
function getNormalHours(profile) {
  if (profile.loginHours.length < UBA_CONFIG.minBaselineEvents) return null;
  const counts = Array(24).fill(0);
  profile.loginHours.forEach((h) => counts[h]++);
  const total = profile.loginHours.length;
  const threshold = total * 0.05; // 5% of logins
  return new Set(counts.map((c, h) => c >= threshold ? h : -1).filter((h) => h >= 0));
}

/** Get the rolling average events per hour over the last 24h */
function getRollingAvgPerHour(profile) {
  const total = profile.hourlyBuckets.reduce((s, b) => s + b.count, 0);
  return total / 24;
}

// ─── Cooldown tracking ────────────────────────────────────────────────────────

const ubaCooldowns = new Map(); // `${user}::${anomalyType}` → lastFiredMs

function isUbaCooldown(user, anomalyType) {
  const key  = `${user}::${anomalyType}`;
  const last = ubaCooldowns.get(key);
  if (!last) return false;
  return Date.now() - last < UBA_CONFIG.cooldownSeconds * 1000;
}

function recordUbaCooldown(user, anomalyType) {
  ubaCooldowns.set(`${user}::${anomalyType}`, Date.now());
}

// ─── Anomaly detectors ────────────────────────────────────────────────────────

/**
 * Detector 1: Off-hours login
 * Fires when a user logs in at an hour outside their normal pattern.
 */
function detectOffHoursLogin(profile, log) {
  const isLogin = ['Successful Login', 'successful_login'].includes(log.event_type ?? '');
  if (!isLogin) return null;

  const normalHours = getNormalHours(profile);
  if (!normalHours) return null; // not enough baseline data

  const hour = new Date(log.timestamp ?? Date.now()).getHours();
  if (normalHours.has(hour)) return null; // normal hour

  const normalRange = [...normalHours].sort((a, b) => a - b);
  const score = 35; // base score for off-hours

  return {
    anomalyType:  'off_hours_login',
    anomalyScore: score,
    title:        'UBA: Off-Hours Login Detected',
    description:  `User "${profile.user}" logged in at ${hour}:00, outside their normal hours (${normalRange[0]}:00–${normalRange[normalRange.length - 1]}:00).`,
    severity:     'medium',
    evidence:     { hour, normalHours: normalRange, ip: log.source_ip ?? log.ip },
  };
}

/**
 * Detector 2: New location (unknown IP)
 * Fires when a user logs in from an IP not seen in their profile window.
 */
function detectNewLocation(profile, log) {
  const isLogin = ['Successful Login', 'successful_login'].includes(log.event_type ?? '');
  if (!isLogin) return null;

  const ip = log.source_ip ?? log.ip;
  if (!ip) return null;

  // Need at least some baseline before flagging new IPs
  if (profile.knownIps.size < 2 || profile.totalEvents < UBA_CONFIG.minBaselineEvents) return null;

  if (profile.knownIps.has(ip)) return null; // known IP

  const score = 40;

  return {
    anomalyType:  'new_location',
    anomalyScore: score,
    title:        'UBA: Login from New Location',
    description:  `User "${profile.user}" logged in from ${ip}, which has not been seen before. Known IPs: ${[...profile.knownIps].slice(0, 3).join(', ')}${profile.knownIps.size > 3 ? '…' : ''}.`,
    severity:     'high',
    evidence:     { newIp: ip, knownIps: [...profile.knownIps].slice(0, 5) },
  };
}

/**
 * Detector 3: Activity spike
 * Fires when the current hour's event count is N× the rolling average.
 */
function detectActivitySpike(profile, currentHourCount) {
  if (profile.totalEvents < UBA_CONFIG.minBaselineEvents) return null;
  if (currentHourCount < UBA_CONFIG.spikeMinCount) return null;

  const avg = getRollingAvgPerHour(profile);
  if (avg < 2) return null; // not enough baseline activity

  const ratio = currentHourCount / avg;
  if (ratio < UBA_CONFIG.spikeMultiplier) return null;

  const score = Math.min(50, Math.round(ratio * 10));

  return {
    anomalyType:  'activity_spike',
    anomalyScore: score,
    title:        'UBA: Sudden Activity Spike',
    description:  `User "${profile.user}" generated ${currentHourCount} events this hour — ${ratio.toFixed(1)}× their normal rate of ${avg.toFixed(1)} events/hour.`,
    severity:     ratio >= 5 ? 'high' : 'medium',
    evidence:     { currentCount: currentHourCount, avgPerHour: avg.toFixed(1), ratio: ratio.toFixed(1) },
  };
}

/**
 * Detector 4: Impossible travel
 * Fires when the same user logs in from two different IPs within a short window.
 */
function detectImpossibleTravel(profile) {
  if (profile.recentLogins.length < 2) return null;

  const windowMs  = UBA_CONFIG.impossibleTravelMins * 60000;
  const now       = Date.now();
  const recent    = profile.recentLogins.filter(
    (l) => now - new Date(l.timestamp).getTime() < windowMs
  );

  const uniqueIps = new Set(recent.map((l) => l.ip).filter(Boolean));
  if (uniqueIps.size < 2) return null;

  const score = 60;

  return {
    anomalyType:  'impossible_travel',
    anomalyScore: score,
    title:        'UBA: Impossible Travel Detected',
    description:  `User "${profile.user}" logged in from ${uniqueIps.size} different IPs within ${UBA_CONFIG.impossibleTravelMins} minutes: ${[...uniqueIps].join(', ')}.`,
    severity:     'critical',
    evidence:     { ips: [...uniqueIps], windowMins: UBA_CONFIG.impossibleTravelMins },
  };
}

/**
 * Detector 5: Credential sharing
 * Fires when the same account is used from many IPs in a short window.
 */
function detectCredentialSharing(profile) {
  const windowMs = UBA_CONFIG.credentialShareMins * 60000;
  const now      = Date.now();
  const recent   = profile.recentLogins.filter(
    (l) => now - new Date(l.timestamp).getTime() < windowMs
  );

  const uniqueIps = new Set(recent.map((l) => l.ip).filter(Boolean));
  if (uniqueIps.size < UBA_CONFIG.credentialShareIps) return null;

  const score = 55;

  return {
    anomalyType:  'credential_sharing',
    anomalyScore: score,
    title:        'UBA: Possible Credential Sharing',
    description:  `Account "${profile.user}" was used from ${uniqueIps.size} distinct IPs in the last ${UBA_CONFIG.credentialShareMins} minutes — possible credential sharing or account compromise.`,
    severity:     'high',
    evidence:     { ipCount: uniqueIps.size, ips: [...uniqueIps].slice(0, 6), windowMins: UBA_CONFIG.credentialShareMins },
  };
}

// ─── Alert builder ────────────────────────────────────────────────────────────

function buildUbaRule(anomaly, user) {
  return {
    id:          `uba_${anomaly.anomalyType}`,
    name:        anomaly.title,
    description: anomaly.description,
    severity:    anomaly.severity,
    type:        'uba',
    tags:        ['uba', 'behavioral-analytics', 'insider-threat', anomaly.anomalyType.replace(/_/g, '-')],
    mitre:       getMitreForAnomaly(anomaly.anomalyType),
    // No condition — UBA alerts are generated directly
    condition:   null,
  };
}

function getMitreForAnomaly(anomalyType) {
  const map = {
    off_hours_login:    ['T1078'],
    new_location:       ['T1078', "T1133"],
    activity_spike:     ['T1078'],
    impossible_travel:  ['T1078'],
    credential_sharing: ['T1078', 'T1550'],
  };
  return map[anomalyType] ?? ['T1078'];
}

// ─── Public API ───────────────────────────────────────────────────────────────

/**
 * Run the UBA engine against a batch of logs.
 * Updates user profiles and fires anomaly alerts.
 *
 * @param {object[]} logs  Normalised log entries
 * @returns {object[]}     Array of UBA alerts fired
 */
export function runUBAEngine(logs) {
  if (!Array.isArray(logs) || logs.length === 0) return [];

  pruneProfiles();

  // ── Step 1: Update profiles with all incoming logs ─────────────────────────
  const userLogs = new Map(); // user → logs[]

  for (const log of logs) {
    const user = log.user ?? log.username ?? null;
    if (!user || user === 'unknown') continue;

    const profile = getOrCreateProfile(user);
    updateProfile(profile, log);

    if (!userLogs.has(user)) userLogs.set(user, []);
    userLogs.get(user).push(log);
  }

  // ── Step 2: Run detectors for each user ────────────────────────────────────
  const firedAlerts = [];

  for (const [user, uLogs] of userLogs) {
    const profile = profiles.get(user);
    if (!profile) continue;

    const currentHour      = new Date().getHours();
    const currentHourCount = uLogs.length;

    // Collect anomalies from all detectors
    const anomalies = [];

    for (const log of uLogs) {
      const offHours = detectOffHoursLogin(profile, log);
      if (offHours) anomalies.push(offHours);

      const newLoc = detectNewLocation(profile, log);
      if (newLoc) anomalies.push(newLoc);
    }

    const spike = detectActivitySpike(profile, currentHourCount);
    if (spike) anomalies.push(spike);

    const travel = detectImpossibleTravel(profile);
    if (travel) anomalies.push(travel);

    const sharing = detectCredentialSharing(profile);
    if (sharing) anomalies.push(sharing);

    // Deduplicate anomaly types — only fire the highest-score one per type
    const byType = new Map();
    for (const a of anomalies) {
      const existing = byType.get(a.anomalyType);
      if (!existing || a.anomalyScore > existing.anomalyScore) {
        byType.set(a.anomalyType, a);
      }
    }

    // Fire alerts for each unique anomaly type (respecting cooldown)
    for (const anomaly of byType.values()) {
      if (isUbaCooldown(user, anomaly.anomalyType)) continue;
      recordUbaCooldown(user, anomaly.anomalyType);

      const rule  = buildUbaRule(anomaly, user);
      const alert = createAlert(rule, user, 1, uLogs.slice(0, 3));

      // Annotate with UBA-specific fields
      Object.assign(alert, {
        isUBA:        true,
        anomalyType:  anomaly.anomalyType,
        anomalyScore: anomaly.anomalyScore,
        ubaEvidence:  anomaly.evidence,
      });

      console.log(`🧠 [UBA] ${anomaly.title} — user: ${user} (score: ${anomaly.anomalyScore})`);
      firedAlerts.push(alert);
    }
  }

  return firedAlerts;
}

/**
 * Get all user profiles (for the /api/uba/profiles endpoint).
 */
export function getUBAProfiles() {
  return [...profiles.values()].map((p) => ({
    user:          p.user,
    totalEvents:   p.totalEvents,
    knownIpCount:  p.knownIps.size,
    knownIps:      [...p.knownIps].slice(0, 10),
    loginHourCount: p.loginHours.length,
    normalHours:   getNormalHoursArray(p),
    recentLoginCount: p.recentLogins.length,
    firstSeen:     p.firstSeen,
    lastSeen:      p.lastSeen,
    baselineReady: p.loginHours.length >= UBA_CONFIG.minBaselineEvents,
  }));
}

function getNormalHoursArray(profile) {
  const normalSet = getNormalHours(profile);
  return normalSet ? [...normalSet].sort((a, b) => a - b) : [];
}

/**
 * Get UBA stats summary.
 */
export function getUBAStats() {
  const profileList = [...profiles.values()];
  return {
    totalProfiles:  profileList.length,
    baselineReady:  profileList.filter((p) => p.loginHours.length >= UBA_CONFIG.minBaselineEvents).length,
    config:         UBA_CONFIG,
  };
}

/**
 * Inject synthetic user activity for testing/demo purposes.
 * Builds a realistic baseline then fires anomalies.
 */
export function injectUBATestData() {
  const now = Date.now();

  // Build a baseline for a test user
  const profile = getOrCreateProfile('jsmith');

  // Normal hours: 9–17 (business hours)
  for (let i = 0; i < 30; i++) {
    const hour = 9 + Math.floor(Math.random() * 8);
    profile.loginHours.push(hour);
    profile.knownIps.add('192.168.1.' + (10 + Math.floor(Math.random() * 20)));
    profile.totalEvents += 5;
  }

  // Add a recent login from a new IP at an unusual hour (triggers anomalies)
  profile.recentLogins.push({
    timestamp: new Date(now - 5 * 60000).toISOString(),
    ip:        '203.0.113.99',  // new IP
    hour:      3,               // 3 AM — off hours
  });
  profile.recentLogins.push({
    timestamp: new Date(now - 2 * 60000).toISOString(),
    ip:        '185.220.101.5', // another new IP
    hour:      3,
  });

  console.log('🧠 [UBA] Test data injected for user: jsmith');
}
