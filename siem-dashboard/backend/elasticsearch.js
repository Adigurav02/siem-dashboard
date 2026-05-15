// Elasticsearch client for SIEM Dashboard
import { Client } from '@elastic/elasticsearch';

// Create Elasticsearch client
const esClient = new Client({
  node: process.env.ELASTICSEARCH_URL || 'http://localhost:9200',
  auth: {
    username: process.env.ELASTICSEARCH_USERNAME || 'elastic',
    password: process.env.ELASTICSEARCH_PASSWORD || 'changeme'
  },
  tls: {
    rejectUnauthorized: false // For development only
  }
});

// Default indices
const LOGS_INDEX = process.env.LOGS_INDEX || 'logs-*';
const ALERTS_INDEX = process.env.ALERTS_INDEX || 'alerts-*';

// Check Elasticsearch connection
export async function checkConnection() {
  try {
    const response = await esClient.ping();
    return {
      success: true,
      message: 'Connected to Elasticsearch',
      version: response.version?.number
    };
  } catch (error) {
    console.error('Elasticsearch connection error:', error?.message || String(error));
    return {
      success: false,
      error: error?.message || String(error)
    };
  }
}

// Get total logs count
export async function getTotalLogsCount() {
  try {
    const response = await esClient.count({
      index: LOGS_INDEX
    });
    
    return {
      success: true,
      count: response.count,
      timestamp: new Date().toISOString()
    };
  } catch (error) {
    console.error('Error getting total logs count:', error?.message || String(error));
    return {
      success: false,
      error: error?.message || String(error),
      count: 0
    };
  }
}

// Get total alerts count
export async function getTotalAlertsCount() {
  try {
    const response = await esClient.count({
      index: ALERTS_INDEX
    });
    
    return {
      success: true,
      count: response.count,
      timestamp: new Date().toISOString()
    };
  } catch (error) {
    console.error('Error getting total alerts count:', error?.message || String(error));
    return {
      success: false,
      error: error?.message || String(error),
      count: 0
    };
  }
}

// Get recent logs with pagination
export async function getLogs(page = 1, limit = 50, filters = {}) {
  try {
    const from = (page - 1) * limit;
    const clauses = [];

    if (filters.level) {
      clauses.push({
        term: { 'log.level': filters.level }
      });
    }

    if (filters.source) {
      if (String(filters.source).includes('*')) {
        clauses.push({ wildcard: { 'service.name': filters.source } });
      } else {
        clauses.push({ match_phrase_prefix: { 'service.name': String(filters.source) } });
      }
    }

    if (filters.ip) {
      if (String(filters.ip).includes('*')) {
        clauses.push({ wildcard: { 'source.ip': String(filters.ip) } });
      } else {
        clauses.push({ term: { 'source.ip': String(filters.ip) } });
      }
    }

    const query = clauses.length ? { bool: { filter: clauses } } : { match_all: {} };

    const response = await esClient.search({
      index: LOGS_INDEX,
      body: {
        query,
        sort: [
          { '@timestamp': { order: 'desc' } }
        ],
        from: from,
        size: limit,
        track_total_hits: true,
        request_cache: true,
        _source: [
          '@timestamp',
          'log.level',
          'service.name',
          'message',
          'source.ip',
          'event.action',
          'event.outcome'
        ]
      }
    });
    
    // Transform Elasticsearch response
    const logs = response.hits.hits.map(hit => ({
      id: hit._id,
      timestamp: hit._source['@timestamp'],
      level: hit._source['log.level'] || 'info',
      source: hit._source['service.name'] || 'Unknown',
      message: hit._source.message || 'No message',
      ip: hit._source['source.ip'] || '0.0.0.0',
      eventType: hit._source['event.action'] || 'Unknown',
      status: hit._source['event.outcome'] === 'success' ? 'allowed' : 'blocked'
    }));
    
    return {
      success: true,
      data: logs,
      total: response.hits.total.value,
      page: page,
      limit: limit,
      totalPages: Math.ceil(response.hits.total.value / limit),
      timestamp: new Date().toISOString()
    };
  } catch (error) {
    console.error('Error fetching logs:', error?.message || String(error));
    return {
      success: false,
      error: error?.message || String(error),
      data: [],
      total: 0,
      page: page,
      limit: limit,
      totalPages: 0
    };
  }
}

// Get recent security events for dashboard
export async function getRecentSecurityEvents(limit = 6) {
  try {
    const response = await esClient.search({
      index: LOGS_INDEX,
      body: {
        query: {
          bool: {
            must: [
              { exists: { field: 'source.ip' } },
              { exists: { field: 'event.action' } }
            ],
            should: [
              { term: { 'log.level': 'error' } },
              { term: { 'log.level': 'warning' } },
              { term: { 'event.outcome': 'failure' } }
            ],
            minimum_should_match: 1
          }
        },
        sort: [
          { '@timestamp': { order: 'desc' } }
        ],
        size: limit,
        _source: [
          '@timestamp',
          'source.ip',
          'event.action',
          'event.outcome',
          'log.level',
          'message'
        ]
      }
    });
    
    const events = response.hits.hits.map(hit => ({
      id: hit._id,
      timestamp: hit._source['@timestamp'],
      ip: hit._source['source.ip'] || '0.0.0.0',
      eventType: hit._source['event.action'] || 'Unknown',
      status: hit._source['event.outcome'] === 'success' ? 'allowed' : 'blocked',
      level: hit._source['log.level'] || 'info',
      message: hit._source.message || 'No message'
    }));
    
    return {
      success: true,
      data: events,
      timestamp: new Date().toISOString()
    };
  } catch (error) {
    console.error('Error fetching recent security events:', error?.message || String(error));
    return {
      success: false,
      error: error?.message || String(error),
      data: []
    };
  }
}

// Get security alerts
export async function getAlerts(pageOrFilters = 1, limit = 50, maybeFilters = {}) {
  try {
    const page = typeof pageOrFilters === 'number' ? pageOrFilters : 1;
    const filters = typeof pageOrFilters === 'number' ? maybeFilters : (pageOrFilters ?? {});
    const from = (page - 1) * limit;
    const clauses = [];

    if (filters.severity) {
      clauses.push({
        term: { 'alert.severity': filters.severity }
      });
    }

    if (filters.status) {
      clauses.push({
        term: { 'alert.status': filters.status }
      });
    }

    const query = clauses.length ? { bool: { filter: clauses } } : { match_all: {} };

    const response = await esClient.search({
      index: ALERTS_INDEX,
      body: {
        query,
        sort: [
          { '@timestamp': { order: 'desc' } }
        ],
        from,
        size: limit,
        track_total_hits: true,
        request_cache: true,
        _source: [
          '@timestamp',
          'alert.severity',
          'alert.status',
          'alert.name',
          'source.ip',
          'message'
        ]
      }
    });
    
    const alerts = response.hits.hits.map(hit => {
      const timestamp = new Date(hit._source['@timestamp']);
      const now = new Date();
      const diffMs = now - timestamp;
      const diffMins = Math.floor(diffMs / 60000);
      const diffHours = Math.floor(diffMins / 60);
      const diffDays = Math.floor(diffHours / 24);
      
      let timeAgo;
      if (diffMins < 60) {
        timeAgo = `${diffMins} min ago`;
      } else if (diffHours < 24) {
        timeAgo = `${diffHours} hour${diffHours > 1 ? 's' : ''} ago`;
      } else {
        timeAgo = `${diffDays} day${diffDays > 1 ? 's' : ''} ago`;
      }
      
      return {
        id: hit._id,
        severity: hit._source['alert.severity'] || 'medium',
        title: hit._source['alert.name'] || 'Security Alert',
        source: hit._source['source.ip'] || 'Unknown',
        time: timeAgo,
        timestamp: hit._source['@timestamp'],
        status: hit._source['alert.status'] || 'active'
      };
    });
    
    return {
      success: true,
      data: alerts,
      count: response.hits.total.value,
      page,
      limit,
      totalPages: Math.ceil(response.hits.total.value / limit),
      timestamp: new Date().toISOString()
    };
  } catch (error) {
    console.error('Error fetching alerts:', error?.message || String(error));
    return {
      success: false,
      error: error?.message || String(error),
      data: [],
      count: 0
    };
  }
}

// Get logs timeline data for charts
export async function getLogsTimeline(hours = 24) {
  try {
    const now = new Date();
    const startTime = new Date(now.getTime() - (hours * 60 * 60 * 1000));
    
    const response = await esClient.search({
      index: LOGS_INDEX,
      body: {
        query: {
          range: {
            '@timestamp': {
              gte: startTime.toISOString(),
              lte: now.toISOString()
            }
          }
        },
        aggs: {
          logs_over_time: {
            date_histogram: {
              field: '@timestamp',
              calendar_interval: '1h',
              format: 'HH:mm',
              time_zone: 'UTC'
            }
          }
        },
        size: 0
      }
    });
    
    const buckets = response.aggregations.logs_over_time.buckets;
    const data = buckets.map(bucket => ({
      hour: bucket.key_as_string,
      value: bucket.doc_count,
      timestamp: bucket.key_as_string
    }));
    
    return {
      success: true,
      data: data,
      period: `${hours} hours`,
      timestamp: new Date().toISOString()
    };
  } catch (error) {
    console.error('Error fetching logs timeline:', error?.message || String(error));
    return {
      success: false,
      error: error?.message || String(error),
      data: []
    };
  }
}

// Get alerts severity distribution for charts
export async function getAlertsSeverityDistribution() {
  try {
    const response = await esClient.search({
      index: ALERTS_INDEX,
      body: {
        query: {
          range: {
            '@timestamp': {
              gte: 'now-7d/d'
            }
          }
        },
        aggs: {
          severity_distribution: {
            terms: {
              field: 'alert.severity',
              size: 10
            }
          }
        },
        size: 0
      }
    });
    
    const buckets = response.aggregations.severity_distribution.buckets;
    
    // Map severity to colors
    const severityMap = {
      critical: { label: 'Critical', color: '#C0392B' },
      high: { label: 'High', color: '#E74C3C' },
      medium: { label: 'Medium', color: '#F39C12' },
      low: { label: 'Low', color: '#3498DB' },
      info: { label: 'Info', color: '#95a5a6' }
    };
    
    const data = buckets.map(bucket => {
      const severity = bucket.key.toLowerCase();
      const mapping = severityMap[severity] || { label: severity, color: '#95a5a6' };
      
      return {
        label: mapping.label,
        value: bucket.doc_count,
        color: mapping.color
      };
    });
    
    // Ensure we have all severity levels
    const allSeverities = ['low', 'medium', 'high'];
    allSeverities.forEach(severity => {
      if (!data.find(item => item.label.toLowerCase() === severity)) {
        const mapping = severityMap[severity] || { label: severity, color: '#95a5a6' };
        data.push({
          label: mapping.label,
          value: 0,
          color: mapping.color
        });
      }
    });
    
    // Sort by severity order
    data.sort((a, b) => {
      const order = { 'Critical': 0, 'High': 1, 'Medium': 2, 'Low': 3, 'Info': 4 };
      return (order[a.label] || 5) - (order[b.label] || 5);
    });
    
    return {
      success: true,
      data: data,
      timestamp: new Date().toISOString()
    };
  } catch (error) {
    console.error('Error fetching alerts severity distribution:', error?.message || String(error));
    return {
      success: false,
      error: error?.message || String(error),
      data: []
    };
  }
}

// Get suspicious IPs count
export async function getSuspiciousIPsCount() {
  try {
    const response = await esClient.search({
      index: LOGS_INDEX,
      body: {
        query: {
          bool: {
            must: [
              { exists: { field: 'source.ip' } },
              {
                bool: {
                  should: [
                    { term: { 'log.level': 'error' } },
                    { term: { 'log.level': 'warning' } },
                    { term: { 'event.outcome': 'failure' } }
                  ],
                  minimum_should_match: 1
                }
              }
            ]
          }
        },
        aggs: {
          unique_ips: {
            cardinality: {
              field: 'source.ip'
            }
          }
        },
        size: 0
      }
    });
    
    return {
      success: true,
      count: response.aggregations.unique_ips.value,
      timestamp: new Date().toISOString()
    };
  } catch (error) {
    console.error('Error getting suspicious IPs count:', error?.message || String(error));
    return {
      success: false,
      error: error?.message || String(error),
      count: 0
    };
  }
}

export default {
  checkConnection,
  getTotalLogsCount,
  getTotalAlertsCount,
  getLogs,
  getRecentSecurityEvents,
  getAlerts,
  getLogsTimeline,
  getAlertsSeverityDistribution,
  getSuspiciousIPsCount,
  esClient
};

// Export esClient separately for use in other modules
export { esClient };
