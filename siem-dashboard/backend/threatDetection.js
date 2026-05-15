// Threat Detection Engine for SIEM Dashboard
import { esClient } from './elasticsearch.js';
import { runAnomalyDetection } from './anomalyDetection.js';

// Configuration
const LOGS_INDEX  = process.env.LOGS_INDEX  || 'logs-*';
const ALERTS_INDEX = process.env.ALERTS_INDEX || 'alerts-*';

// Socket.IO emitter — injected by server.js after io is created
let _io = null;
export function setSocketEmitter(io) { _io = io; }

function emitAlert(alert) {
  if (_io) _io.emit('new_alert', alert);
}

// Threat detection thresholds
const THRESHOLDS = {
  BRUTE_FORCE: {
    FAILED_LOGINS: 5,
    TIME_WINDOW: 60000, // 1 minute in milliseconds
    SEVERITY: 'high'
  },
  HIGH_TRAFFIC: {
    REQUEST_COUNT: 100,
    TIME_WINDOW: 60000, // 1 minute
    SEVERITY: 'medium'
  },
  SUSPICIOUS_IP: {
    SEVERITY: 'medium'
  }
};

// Known/whitelisted IPs (in production, load from database)
const KNOWN_IPS = new Set([
  '127.0.0.1',
  '::1',
  'localhost',
  '192.168.1.1',
  '10.0.0.1'
]);

// Alert storage (in-memory for demo, use database in production)
const recentAlerts = new Map();

/**
 * Create an alert in Elasticsearch
 */
async function createAlert(alertData) {
  try {
    const alert = {
      '@timestamp': new Date().toISOString(),
      'alert.severity': alertData.severity,
      'alert.status': 'active',
      'alert.name': alertData.name,
      'alert.description': alertData.description,
      'source.ip': alertData.sourceIp,
      'alert.rule': alertData.rule,
      'alert.count': alertData.count || 1,
      'alert.evidence': alertData.evidence || [],
      'message': alertData.description
    };

    // Store in Elasticsearch
    const response = await esClient.index({
      index: `alerts-${new Date().toISOString().split('T')[0]}`,
      document: alert
    });

    console.log(`✅ Alert created: ${alertData.name} (${alertData.severity})`);
    
    // Store in memory for quick access
    const alertKey = `${alertData.rule}-${alertData.sourceIp}`;
    recentAlerts.set(alertKey, {
      ...alert,
      id: response._id,
      createdAt: Date.now()
    });

    // Push to all connected WebSocket clients
    emitAlert({
      id:          response._id,
      severity:    alertData.severity,
      title:       alertData.name,
      source:      alertData.sourceIp,
      status:      'active',
      time:        'just now',
      timestamp:   alert['@timestamp'],
      description: alertData.description,
      rule:        alertData.rule,
    });

    return { success: true, alert, id: response._id };
  } catch (error) {
    console.error('Error creating alert:', error.message);
    return { success: false, error: error.message };
  }
}

/**
 * Check if alert already exists (to avoid duplicates)
 */
function isRecentAlert(rule, sourceIp, timeWindow = 300000) {
  const alertKey = `${rule}-${sourceIp}`;
  const existingAlert = recentAlerts.get(alertKey);
  
  if (existingAlert) {
    const age = Date.now() - existingAlert.createdAt;
    if (age < timeWindow) {
      return true; // Alert already exists and is recent
    } else {
      recentAlerts.delete(alertKey); // Clean up old alert
    }
  }
  
  return false;
}

/**
 * Detect Brute Force Attacks
 * Rule: More than 5 failed logins from same IP in 1 minute
 */
export async function detectBruteForce() {
  try {
    const now = new Date();
    const oneMinuteAgo = new Date(now.getTime() - THRESHOLDS.BRUTE_FORCE.TIME_WINDOW);

    const response = await esClient.search({
      index: LOGS_INDEX,
      body: {
        query: {
          bool: {
            must: [
              {
                range: {
                  '@timestamp': {
                    gte: oneMinuteAgo.toISOString(),
                    lte: now.toISOString()
                  }
                }
              },
              {
                bool: {
                  should: [
                    { match: { 'event.action': 'Failed Login' } },
                    { match: { 'event.outcome': 'failure' } },
                    { match: { 'log.level': 'error' } }
                  ],
                  minimum_should_match: 1
                }
              },
              {
                exists: { field: 'source.ip' }
              }
            ]
          }
        },
        aggs: {
          by_ip: {
            terms: {
              field: 'source.ip',
              size: 100,
              min_doc_count: THRESHOLDS.BRUTE_FORCE.FAILED_LOGINS
            }
          }
        },
        size: 0
      }
    });

    const suspiciousIPs = response.aggregations.by_ip.buckets;
    const alerts = [];

    for (const bucket of suspiciousIPs) {
      const ip = bucket.key;
      const count = bucket.doc_count;

      // Check if we already created an alert for this IP recently
      if (isRecentAlert('brute_force', ip)) {
        continue;
      }

      // Create alert
      const alert = await createAlert({
        severity: THRESHOLDS.BRUTE_FORCE.SEVERITY,
        name: 'Brute Force Attack Detected',
        description: `${count} failed login attempts from IP ${ip} in the last minute`,
        sourceIp: ip,
        rule: 'brute_force',
        count: count,
        evidence: [`Failed login count: ${count}`, `Time window: 1 minute`]
      });

      if (alert.success) {
        alerts.push(alert.alert);
      }
    }

    return {
      success: true,
      alertsCreated: alerts.length,
      alerts: alerts
    };
  } catch (error) {
    console.error('Error detecting brute force:', error.message);
    return {
      success: false,
      error: error.message,
      alertsCreated: 0
    };
  }
}

/**
 * Detect Suspicious IPs
 * Rule: Unknown IP accessing the system
 */
export async function detectSuspiciousIPs() {
  try {
    const now = new Date();
    const fiveMinutesAgo = new Date(now.getTime() - 300000);

    const response = await esClient.search({
      index: LOGS_INDEX,
      body: {
        query: {
          bool: {
            must: [
              {
                range: {
                  '@timestamp': {
                    gte: fiveMinutesAgo.toISOString(),
                    lte: now.toISOString()
                  }
                }
              },
              {
                exists: { field: 'source.ip' }
              }
            ]
          }
        },
        aggs: {
          unique_ips: {
            terms: {
              field: 'source.ip',
              size: 100
            }
          }
        },
        size: 0
      }
    });

    const allIPs = response.aggregations.unique_ips.buckets;
    const alerts = [];

    for (const bucket of allIPs) {
      const ip = bucket.key;
      const count = bucket.doc_count;

      // Skip known/whitelisted IPs
      if (KNOWN_IPS.has(ip)) {
        continue;
      }

      // Skip private IP ranges (optional)
      if (ip.startsWith('192.168.') || ip.startsWith('10.') || ip.startsWith('172.')) {
        continue;
      }

      // Check if we already created an alert for this IP recently
      if (isRecentAlert('suspicious_ip', ip, 600000)) { // 10 minutes
        continue;
      }

      // Create alert for unknown IP
      const alert = await createAlert({
        severity: THRESHOLDS.SUSPICIOUS_IP.SEVERITY,
        name: 'Suspicious IP Detected',
        description: `Unknown IP ${ip} accessing the system (${count} requests)`,
        sourceIp: ip,
        rule: 'suspicious_ip',
        count: count,
        evidence: [`Request count: ${count}`, `IP not in whitelist`]
      });

      if (alert.success) {
        alerts.push(alert.alert);
      }
    }

    return {
      success: true,
      alertsCreated: alerts.length,
      alerts: alerts
    };
  } catch (error) {
    console.error('Error detecting suspicious IPs:', error.message);
    return {
      success: false,
      error: error.message,
      alertsCreated: 0
    };
  }
}

/**
 * Detect High Traffic
 * Rule: Too many requests from same IP in short time
 */
export async function detectHighTraffic() {
  try {
    const now = new Date();
    const oneMinuteAgo = new Date(now.getTime() - THRESHOLDS.HIGH_TRAFFIC.TIME_WINDOW);

    const response = await esClient.search({
      index: LOGS_INDEX,
      body: {
        query: {
          bool: {
            must: [
              {
                range: {
                  '@timestamp': {
                    gte: oneMinuteAgo.toISOString(),
                    lte: now.toISOString()
                  }
                }
              },
              {
                exists: { field: 'source.ip' }
              }
            ]
          }
        },
        aggs: {
          by_ip: {
            terms: {
              field: 'source.ip',
              size: 100,
              min_doc_count: THRESHOLDS.HIGH_TRAFFIC.REQUEST_COUNT
            }
          }
        },
        size: 0
      }
    });

    const highTrafficIPs = response.aggregations.by_ip.buckets;
    const alerts = [];

    for (const bucket of highTrafficIPs) {
      const ip = bucket.key;
      const count = bucket.doc_count;

      // Check if we already created an alert for this IP recently
      if (isRecentAlert('high_traffic', ip)) {
        continue;
      }

      // Create alert
      const alert = await createAlert({
        severity: THRESHOLDS.HIGH_TRAFFIC.SEVERITY,
        name: 'High Traffic Detected',
        description: `${count} requests from IP ${ip} in the last minute (threshold: ${THRESHOLDS.HIGH_TRAFFIC.REQUEST_COUNT})`,
        sourceIp: ip,
        rule: 'high_traffic',
        count: count,
        evidence: [`Request count: ${count}`, `Time window: 1 minute`, `Threshold: ${THRESHOLDS.HIGH_TRAFFIC.REQUEST_COUNT}`]
      });

      if (alert.success) {
        alerts.push(alert.alert);
      }
    }

    return {
      success: true,
      alertsCreated: alerts.length,
      alerts: alerts
    };
  } catch (error) {
    console.error('Error detecting high traffic:', error.message);
    return {
      success: false,
      error: error.message,
      alertsCreated: 0
    };
  }
}

/**
 * Run all threat detection rules
 */
export async function runThreatDetection() {
  console.log('🔍 Running threat detection...');
  
  const results = {
    timestamp: new Date().toISOString(),
    rules: {}
  };

  try {
    // Run anomaly detection first (AI-based)
    const anomalyDetection = await runAnomalyDetection(esClient);
    results.rules.anomalyDetection = anomalyDetection;
    
    // Run traditional rule-based detection
    const [bruteForce, suspiciousIPs, highTraffic] = await Promise.all([
      detectBruteForce(),
      detectSuspiciousIPs(),
      detectHighTraffic()
    ]);

    results.rules.bruteForce = bruteForce;
    results.rules.suspiciousIPs = suspiciousIPs;
    results.rules.highTraffic = highTraffic;

    const totalAlerts = 
      (anomalyDetection.alertsCreated || 0) +
      bruteForce.alertsCreated + 
      suspiciousIPs.alertsCreated + 
      highTraffic.alertsCreated;

    results.totalAlerts = totalAlerts;
    results.success = true;

    if (totalAlerts > 0) {
      console.log(`✅ Threat detection complete: ${totalAlerts} new alerts created`);
      if (anomalyDetection.alertsCreated > 0) {
        console.log(`🤖 AI detected ${anomalyDetection.alertsCreated} threats using machine learning`);
      }
    } else {
      console.log('✅ Threat detection complete: No new threats detected');
    }

    return results;
  } catch (error) {
    console.error('❌ Threat detection failed:', error.message);
    results.success = false;
    results.error = error.message;
    return results;
  }
}

/**
 * Start continuous threat detection
 */
export function startThreatDetection(intervalMs = 60000) {
  console.log(`🚀 Starting threat detection engine (interval: ${intervalMs}ms)`);
  
  // Run immediately
  runThreatDetection();
  
  // Run periodically
  const interval = setInterval(() => {
    runThreatDetection();
  }, intervalMs);

  return interval;
}

/**
 * Stop threat detection
 */
export function stopThreatDetection(interval) {
  if (interval) {
    clearInterval(interval);
    console.log('🛑 Threat detection engine stopped');
  }
}

/**
 * Get threat detection statistics
 */
export async function getThreatStats() {
  try {
    const response = await esClient.search({
      index: ALERTS_INDEX,
      body: {
        query: {
          range: {
            '@timestamp': {
              gte: 'now-24h'
            }
          }
        },
        aggs: {
          by_severity: {
            terms: {
              field: 'alert.severity',
              size: 10
            }
          },
          by_rule: {
            terms: {
              field: 'alert.rule',
              size: 10
            }
          }
        },
        size: 0
      }
    });

    return {
      success: true,
      total: response.hits.total.value,
      bySeverity: response.aggregations.by_severity.buckets,
      byRule: response.aggregations.by_rule.buckets
    };
  } catch (error) {
    console.error('Error getting threat stats:', error.message);
    return {
      success: false,
      error: error.message
    };
  }
}

export default {
  detectBruteForce,
  detectSuspiciousIPs,
  detectHighTraffic,
  runThreatDetection,
  startThreatDetection,
  stopThreatDetection,
  getThreatStats,
  createAlert
};
