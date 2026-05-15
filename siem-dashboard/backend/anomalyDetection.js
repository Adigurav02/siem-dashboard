// Anomaly Detection using Isolation Forest
// Simple ML implementation for detecting unusual log patterns

// Configuration
const LOGS_INDEX = process.env.LOGS_INDEX || 'logs-*';

// Feature extraction for log analysis
function extractFeatures(logs) {
  // Extract numerical features from logs for ML analysis
  const features = [];
  
  for (const log of logs) {
    const featureVector = {
      // Time-based features
      hour: new Date(log['@timestamp']).getHours(),
      minute: new Date(log['@timestamp']).getMinutes(),
      
      // Log level encoding (numerical representation)
      level: getLevelEncoding(log['log.level'] || log.level || 'info'),
      
      // Source encoding (simplified)
      source: getSourceEncoding(log['source.name'] || log.source || 'unknown'),
      
      // Message length (anomaly indicator)
      messageLength: (log.message?.length || 0),
      
      // Event type encoding
      eventType: getEventTypeEncoding(log['event.action'] || log.eventType || 'unknown')
    };
    
    features.push(featureVector);
  }
  
  return features;
}

// Encode log levels to numerical values
function getLevelEncoding(level) {
  const levelMap = {
    'error': 4,
    'critical': 5,
    'warning': 2,
    'warn': 2,
    'info': 1,
    'debug': 0,
    'trace': 0
  };
  return levelMap[level?.toLowerCase()] || 1;
}

// Encode sources to numerical values
function getSourceEncoding(source) {
  const sourceMap = {
    'auth': 1,
    'firewall': 2,
    'web': 3,
    'database': 4,
    'api': 5,
    'system': 6,
    'network': 7
  };
  
  const sourceLower = source?.toLowerCase() || 'unknown';
  for (const [key, value] of Object.entries(sourceMap)) {
    if (sourceLower.includes(key)) {
      return value;
    }
  }
  return 0; // Unknown
}

// Encode event types to numerical values
function getEventTypeEncoding(eventType) {
  const eventMap = {
    'login': 1,
    'logout': 2,
    'access': 3,
    'failure': 4,
    'success': 5,
    'block': 6,
    'attack': 7,
    'scan': 8,
    'upload': 9,
    'query': 10
  };
  
  const eventLower = eventType?.toLowerCase() || 'unknown';
  for (const [key, value] of Object.entries(eventMap)) {
    if (eventLower.includes(key)) {
      return value;
    }
  }
  return 0;
}

// Simple Isolation Forest implementation
class IsolationForest {
  constructor(n_estimators = 100, sample_size = 256, contamination = 0.1) {
    this.n_estimators = n_estimators;
    this.sample_size = sample_size;
    this.contamination = contamination;
    this.trees = [];
    this.threshold = 0;
  }
  
  // Generate random isolation trees
  fit(X) {
    this.trees = [];
    
    for (let i = 0; i < this.n_estimators; i++) {
      // Random subsample
      const sample = this.randomSample(X, this.sample_size);
      const tree = this.buildTree(sample, 0);
      this.trees.push(tree);
    }
    
    // Calculate threshold based on contamination
    const scores = this.scoreSamples(X);
    this.threshold = this.calculateThreshold(scores, this.contamination);
  }
  
  // Random subsampling
  randomSample(data, size) {
    const sample = [];
    const indices = new Set();
    
    while (indices.size < Math.min(size, data.length)) {
      indices.add(Math.floor(Math.random() * data.length));
    }
    
    for (const idx of indices) {
      sample.push(data[idx]);
    }
    
    return sample;
  }
  
  // Build isolation tree
  buildTree(X, height) {
    if (X.length <= 1 || height >= 10) {
      return {
        type: 'leaf',
        size: X.length,
        height: height
      };
    }
    
    // Get feature ranges
    const features = Object.keys(X[0]);
    const feature = features[Math.floor(Math.random() * features.length)];
    
    const values = X.map(d => d[feature]);
    const minVal = Math.min(...values);
    const maxVal = Math.max(...values);
    
    // If all values are the same, create leaf
    if (minVal === maxVal) {
      return {
        type: 'leaf',
        size: X.length,
        height: height
      };
    }
    
    // Split at random threshold
    const threshold = minVal + (Math.random() * (maxVal - minVal));
    
    const left = X.filter(d => d[feature] < threshold);
    const right = X.filter(d => d[feature] >= threshold);
    
    if (left.length === 0 || right.length === 0) {
      return {
        type: 'leaf',
        size: X.length,
        height: height
      };
    }
    
    return {
      type: 'node',
      feature,
      threshold,
      left: this.buildTree(left, height + 1),
      right: this.buildTree(right, height + 1)
    };
  }
  
  // Calculate anomaly score for a sample
  pathLength(x, tree, height = 0) {
    if (tree.type === 'leaf') {
      // Apply c(n) correction
      return height + this.c(tree.size);
    }
    
    if (x[tree.feature] < tree.threshold) {
      return this.pathLength(x, tree.left, height + 1);
    } else {
      return this.pathLength(x, tree.right, height + 1);
    }
  }
  
  // Average path length correction
  c(n) {
    if (n <= 1) return 0;
    return 2 * (Math.log(n - 1) + 0.5772156649) - (2 * (n - 1) / n);
  }
  
  // Score samples (higher = more anomalous)
  scoreSamples(X) {
    const scores = [];
    
    for (const x of X) {
      // Average path length across all trees
      const avgPathLength = this.trees.reduce(
        (sum, tree) => sum + this.pathLength(x, tree, 0),
        0
      ) / this.trees.length;
      
      // Convert to anomaly score (0-1, higher = more anomalous)
      const score = Math.pow(2, -avgPathLength / this.c(this.sample_size));
      scores.push(score);
    }
    
    return scores;
  }
  
  // Calculate threshold for anomaly classification
  calculateThreshold(scores, contamination) {
    const sorted = [...scores].sort((a, b) => b - a);
    const anomalyCount = Math.floor(sorted.length * contamination);
    return sorted[anomalyCount] || 0.5;
  }
  
  // Predict anomalies
  predict(X) {
    const scores = this.scoreSamples(X);
    return scores.map(score => ({
      isAnomaly: score > this.threshold,
      score: Math.min(score, 1) // Clamp to 0-1
    }));
  }
}

// Normalize numerical values
function normalize(values) {
  const min = Math.min(...values);
  const max = Math.max(...values);
  const range = max - min || 1;
  return values.map(v => (v - min) / range);
}

// Anomaly detection results storage
const anomalyResults = new Map();

/**
 * Detect anomalies in logs using Isolation Forest
 */
export async function detectAnomalies(esClient, logs) {
  try {
    console.log('🤖 Starting anomaly detection...');
    
    if (!logs || logs.length === 0) {
      console.log('⚠️ No logs available for anomaly detection');
      return { success: true, anomalies: [], message: 'No logs to analyze' };
    }
    
    // Extract features from logs
    const features = extractFeatures(logs);
    
    // Normalize features for better ML performance
    const featureNames = Object.keys(features[0] || {});
    const normalizedFeatures = [];
    
    for (const featureName of featureNames) {
      const values = features.map(f => f[featureName]);
      const normalized = normalize(values);
      
      for (let i = 0; i < normalized.length; i++) {
        if (!normalizedFeatures[i]) {
          normalizedFeatures[i] = {};
        }
        normalizedFeatures[i][featureName] = normalized[i];
      }
    }
    
    // Train Isolation Forest
    const model = new IsolationForest({
      n_estimators: 50, // Reduced for performance
      sample_size: Math.min(256, logs.length),
      contamination: 0.1 // 10% contamination rate
    });
    
    model.fit(normalizedFeatures);
    
    // Detect anomalies
    const predictions = model.predict(normalizedFeatures);
    
    // Identify anomalous logs
    const anomalies = [];
    const now = new Date();
    
    for (let i = 0; i < logs.length; i++) {
      if (predictions[i].isAnomaly && predictions[i].score > 0.7) {
        anomalies.push({
          log: logs[i],
          score: predictions[i].score,
          detectedAt: now.toISOString(),
          features: normalizedFeatures[i]
        });
      }
    }
    
    // Store results
    anomalyResults.set('lastDetection', {
      timestamp: now.toISOString(),
      totalLogs: logs.length,
      anomaliesFound: anomalies.length,
      confidence: model.threshold
    });
    
    console.log(`🤖 Anomaly detection complete: ${anomalies.length} anomalies detected`);
    
    return {
      success: true,
      anomalies,
      totalLogs: logs.length,
      modelThreshold: model.threshold
    };
  } catch (error) {
    console.error('❌ Anomaly detection failed:', error);
    return {
      success: false,
      error: error.message,
      anomalies: []
    };
  }
}

/**
 * Generate alerts for detected anomalies
 */
export async function generateAnomalyAlerts(esClient, anomalies) {
  const alerts = [];
  
  for (const anomaly of anomalies) {
    const log = anomaly.log;
    const score = anomaly.score;
    
    // Create alert for anomaly
    const alert = {
      '@timestamp': new Date().toISOString(),
      'alert.severity': score > 0.9 ? 'critical' : score > 0.8 ? 'high' : 'medium',
      'alert.status': 'active',
      'alert.name': 'AI Detected Threat - Unusual Pattern',
      'alert.description': `Machine learning model detected unusual log pattern (confidence: ${(score * 100).toFixed(1)}%)`,
      'source.ip': log['source.ip'] || 'unknown',
      'alert.rule': 'anomaly_detection',
      'alert.count': 1,
      'alert.evidence': [
        `Anomaly score: ${(score * 100).toFixed(1)}%`,
        `Log level: ${log['log.level'] || log.level}`,
        `Message: ${log.message?.substring(0, 100) || 'N/A'}...`
      ],
      'message': `AI detected unusual pattern: ${log.message?.substring(0, 100) || 'N/A'}`
    };
    
    try {
      const response = await esClient.index({
        index: `alerts-${new Date().toISOString().split('T')[0]}`,
        document: alert
      });
      
      alerts.push({
        ...alert,
        id: response._id
      });
      
      console.log(`🚨 AI Alert created: ${alert['alert.name']} (score: ${(score * 100).toFixed(1)}%)`);
    } catch (error) {
      console.error('Error creating anomaly alert:', error.message);
    }
  }
  
  return alerts;
}

/**
 * Get anomaly detection results
 */
export function getAnomalyResults() {
  return anomalyResults.get('lastDetection') || null;
}

/**
 * Run complete anomaly detection pipeline
 */
export async function runAnomalyDetection(esClient) {
  try {
    const now = new Date();
    const oneHourAgo = new Date(now.getTime() - 3600000); // Last hour
    
    // Fetch recent logs for analysis
    const response = await esClient.search({
      index: LOGS_INDEX,
      body: {
        query: {
          range: {
            '@timestamp': {
              gte: oneHourAgo.toISOString(),
              lte: now.toISOString()
            }
          }
        },
        sort: [{ '@timestamp': { order: 'desc' } }],
        size: 500 // Limit for performance
      }
    });
    
    const logs = response.hits.hits.map(hit => hit._source);
    
    console.log(`📊 Analyzing ${logs.length} logs for anomalies...`);
    
    // Detect anomalies
    const detectionResult = await detectAnomalies(esClient, logs);
    
    if (!detectionResult.success) {
      return detectionResult;
    }
    
    // Generate alerts for high-confidence anomalies
    const alerts = [];
    if (detectionResult.anomalies.length > 0) {
      const newAlerts = await generateAnomalyAlerts(esClient, detectionResult.anomalies);
      alerts.push(...newAlerts);
    }
    
    return {
      success: true,
      timestamp: now.toISOString(),
      logsAnalyzed: detectionResult.totalLogs,
      anomaliesDetected: detectionResult.anomalies.length,
      alertsCreated: alerts.length,
      alerts,
      modelStats: {
        threshold: detectionResult.modelThreshold
      }
    };
  } catch (error) {
    console.error('❌ Anomaly detection pipeline failed:', error);
    return {
      success: false,
      error: error.message
    };
  }
}

export default {
  detectAnomalies,
  generateAnomalyAlerts,
  getAnomalyResults,
  runAnomalyDetection,
  IsolationForest
};
