# 🛡️ Threat Detection Engine

## Overview

The SIEM Dashboard includes an automated threat detection engine that continuously monitors logs and generates alerts for suspicious activity.

---

## 🎯 Detection Rules

### 1. Brute Force Attack Detection
**Rule**: More than 5 failed logins from the same IP in 1 minute

**Severity**: High

**Triggers when**:
- Failed login attempts >= 5
- Time window: 60 seconds
- Same source IP

**Alert Created**:
```json
{
  "alert.name": "Brute Force Attack Detected",
  "alert.severity": "high",
  "alert.status": "active",
  "source.ip": "192.168.1.45",
  "alert.count": 7,
  "alert.description": "7 failed login attempts from IP 192.168.1.45 in the last minute"
}
```

### 2. Suspicious IP Detection
**Rule**: Unknown IP accessing the system

**Severity**: Medium

**Triggers when**:
- IP not in whitelist
- IP not in private ranges (192.168.x.x, 10.x.x.x)
- Recent activity detected

**Alert Created**:
```json
{
  "alert.name": "Suspicious IP Detected",
  "alert.severity": "medium",
  "alert.status": "active",
  "source.ip": "203.0.113.45",
  "alert.description": "Unknown IP 203.0.113.45 accessing the system (15 requests)"
}
```

### 3. High Traffic Detection
**Rule**: Too many requests from same IP in short time

**Severity**: Medium

**Triggers when**:
- Request count >= 100
- Time window: 60 seconds
- Same source IP

**Alert Created**:
```json
{
  "alert.name": "High Traffic Detected",
  "alert.severity": "medium",
  "alert.status": "active",
  "source.ip": "192.168.1.100",
  "alert.count": 150,
  "alert.description": "150 requests from IP 192.168.1.100 in the last minute"
}
```

---

## 🔄 How It Works

### Continuous Monitoring

```
┌─────────────────┐
│  Elasticsearch  │  ← Logs stored here
│   (logs-*)      │
└────────┬────────┘
         │
         ↓ Query every minute
┌─────────────────┐
│ Threat Engine   │  ← Analyzes patterns
│ (threatDetection│  ← Applies rules
│      .js)       │  ← Generates alerts
└────────┬────────┘
         │
         ↓ Creates alerts
┌─────────────────┐
│  Elasticsearch  │  ← Alerts stored here
│   (alerts-*)    │
└────────┬────────┘
         │
         ↓ API fetch
┌─────────────────┐
│ SIEM Dashboard  │  ← Displays alerts
│  (Frontend)     │
└─────────────────┘
```

### Detection Process

1. **Query Logs**: Search Elasticsearch for recent logs (last 1-5 minutes)
2. **Aggregate Data**: Group by IP address, count events
3. **Apply Rules**: Check if thresholds are exceeded
4. **Create Alerts**: Generate alert documents
5. **Store Alerts**: Save to Elasticsearch alerts index
6. **Prevent Duplicates**: Track recent alerts to avoid spam

---

## ⚙️ Configuration

### Thresholds

Edit `backend/threatDetection.js`:

```javascript
const THRESHOLDS = {
  BRUTE_FORCE: {
    FAILED_LOGINS: 5,        // Number of failed attempts
    TIME_WINDOW: 60000,      // 1 minute in milliseconds
    SEVERITY: 'high'
  },
  HIGH_TRAFFIC: {
    REQUEST_COUNT: 100,      // Number of requests
    TIME_WINDOW: 60000,      // 1 minute
    SEVERITY: 'medium'
  },
  SUSPICIOUS_IP: {
    SEVERITY: 'medium'
  }
};
```

### Whitelisted IPs

Add known/trusted IPs:

```javascript
const KNOWN_IPS = new Set([
  '127.0.0.1',
  '::1',
  'localhost',
  '192.168.1.1',
  '10.0.0.1',
  'your-trusted-ip-here'
]);
```

### Detection Interval

Change how often detection runs:

```javascript
// In server.js
startThreatDetection(60000); // 60 seconds (default)
startThreatDetection(30000); // 30 seconds (more frequent)
startThreatDetection(120000); // 2 minutes (less frequent)
```

---

## 🚀 Usage

### Automatic Detection

The threat detection engine starts automatically when the backend server starts:

```bash
cd backend
npm run dev
```

Output:
```
🚀 SIEM Dashboard API Server running on http://localhost:3001
✅ Elasticsearch: Connected (8.13.0)
🔍 Starting threat detection engine...
✅ Threat detection complete: No new threats detected
```

### Manual Trigger

Trigger detection manually via API:

```bash
curl http://localhost:3001/api/threat-detection/run
```

Response:
```json
{
  "success": true,
  "data": {
    "timestamp": "2024-04-30T16:45:23.000Z",
    "rules": {
      "bruteForce": {
        "success": true,
        "alertsCreated": 2,
        "alerts": [...]
      },
      "suspiciousIPs": {
        "success": true,
        "alertsCreated": 1,
        "alerts": [...]
      },
      "highTraffic": {
        "success": true,
        "alertsCreated": 0,
        "alerts": []
      }
    },
    "totalAlerts": 3
  }
}
```

### Get Statistics

View threat detection statistics:

```bash
curl http://localhost:3001/api/threat-detection/stats
```

Response:
```json
{
  "success": true,
  "data": {
    "total": 15,
    "bySeverity": [
      { "key": "high", "doc_count": 8 },
      { "key": "medium", "doc_count": 7 }
    ],
    "byRule": [
      { "key": "brute_force", "doc_count": 8 },
      { "key": "suspicious_ip", "doc_count": 5 },
      { "key": "high_traffic", "doc_count": 2 }
    ]
  }
}
```

---

## 🧪 Testing

### Generate Test Scenarios

#### Test 1: Brute Force Attack

```bash
# Generate 6 failed login attempts from same IP
for i in {1..6}; do
  curl -X POST "localhost:9200/logs-$(date +%Y.%m.%d)/_doc" -H 'Content-Type: application/json' -d'
  {
    "@timestamp": "'$(date -u +"%Y-%m-%dT%H:%M:%S.000Z")'",
    "log.level": "error",
    "service.name": "Auth Service",
    "message": "Failed login attempt from IP 192.168.1.45",
    "source.ip": "192.168.1.45",
    "event.action": "Failed Login",
    "event.outcome": "failure"
  }'
  sleep 1
done

# Wait for detection (runs every minute)
# Check alerts
curl "http://localhost:9200/alerts-*/_search?q=alert.rule:brute_force&pretty"
```

#### Test 2: Suspicious IP

```bash
# Generate logs from unknown IP
curl -X POST "localhost:9200/logs-$(date +%Y.%m.%d)/_doc" -H 'Content-Type: application/json' -d'
{
  "@timestamp": "'$(date -u +"%Y-%m-%dT%H:%M:%S.000Z")'",
  "log.level": "info",
  "service.name": "Web Server",
  "message": "Request from unknown IP",
  "source.ip": "203.0.113.45",
  "event.action": "HTTP Request",
  "event.outcome": "success"
}'

# Check alerts
curl "http://localhost:9200/alerts-*/_search?q=alert.rule:suspicious_ip&pretty"
```

#### Test 3: High Traffic

```bash
# Generate 101 requests from same IP
for i in {1..101}; do
  curl -X POST "localhost:9200/logs-$(date +%Y.%m.%d)/_doc" -H 'Content-Type: application/json' -d'
  {
    "@timestamp": "'$(date -u +"%Y-%m-%dT%H:%M:%S.000Z")'",
    "log.level": "info",
    "service.name": "Web Server",
    "message": "HTTP request",
    "source.ip": "192.168.1.100",
    "event.action": "HTTP Request",
    "event.outcome": "success"
  }' &
done
wait

# Check alerts
curl "http://localhost:9200/alerts-*/_search?q=alert.rule:high_traffic&pretty"
```

---

## 📊 Viewing Alerts

### In SIEM Dashboard

1. Open http://localhost:5173
2. Login
3. Click "Alerts" in sidebar
4. View alerts with severity badges:
   - 🔴 High (Red)
   - 🟠 Medium (Orange)
   - 🔵 Low (Blue)

### In Elasticsearch

```bash
# View all alerts
curl "http://localhost:9200/alerts-*/_search?pretty"

# View high severity alerts
curl "http://localhost:9200/alerts-*/_search?q=alert.severity:high&pretty"

# View active alerts
curl "http://localhost:9200/alerts-*/_search?q=alert.status:active&pretty"

# Count alerts by severity
curl "http://localhost:9200/alerts-*/_search?size=0&pretty" -H 'Content-Type: application/json' -d'
{
  "aggs": {
    "by_severity": {
      "terms": {
        "field": "alert.severity"
      }
    }
  }
}'
```

---

## 🔧 Customization

### Add New Detection Rule

Edit `backend/threatDetection.js`:

```javascript
export async function detectCustomRule() {
  try {
    const response = await esClient.search({
      index: LOGS_INDEX,
      body: {
        query: {
          // Your custom query
        }
      }
    });

    // Process results and create alerts
    const alert = await createAlert({
      severity: 'high',
      name: 'Custom Rule Triggered',
      description: 'Your custom rule description',
      sourceIp: ip,
      rule: 'custom_rule',
      count: count
    });

    return { success: true, alertsCreated: 1 };
  } catch (error) {
    return { success: false, error: error.message };
  }
}
```

Add to `runThreatDetection()`:

```javascript
const [bruteForce, suspiciousIPs, highTraffic, customRule] = await Promise.all([
  detectBruteForce(),
  detectSuspiciousIPs(),
  detectHighTraffic(),
  detectCustomRule() // Add your rule
]);
```

---

## 🚨 Alert Lifecycle

### 1. Detection
- Rule triggered
- Alert created
- Stored in Elasticsearch

### 2. Active
- Alert visible in dashboard
- Status: "active"
- Requires investigation

### 3. Investigation
- Security team reviews
- Status: "investigating"
- Evidence collected

### 4. Resolution
- Issue resolved
- Status: "resolved"
- Alert archived

---

## 📈 Performance

### Optimization Tips

1. **Adjust Detection Interval**: Balance between real-time and performance
2. **Limit Query Size**: Use `size: 0` for aggregations
3. **Use Time Windows**: Query only recent data
4. **Index Optimization**: Proper Elasticsearch index settings
5. **Alert Deduplication**: Prevent duplicate alerts

### Monitoring

```bash
# Check detection performance
curl "http://localhost:3001/api/health" | jq .threatDetection

# View Elasticsearch query performance
curl "http://localhost:9200/_nodes/stats/indices/search?pretty"
```

---

## 🔐 Security Best Practices

1. **Whitelist Management**: Keep known IPs updated
2. **Threshold Tuning**: Adjust based on your environment
3. **Alert Review**: Regularly review and act on alerts
4. **False Positive Handling**: Fine-tune rules to reduce noise
5. **Incident Response**: Have procedures for each alert type

---

## 🎯 Future Enhancements

- [ ] Machine learning for anomaly detection
- [ ] Correlation rules (multiple events)
- [ ] Automated response actions
- [ ] Alert prioritization scoring
- [ ] Integration with SOAR platforms
- [ ] Custom rule builder UI
- [ ] Alert notifications (email, Slack, etc.)
- [ ] Historical trend analysis

---

**Status**: ✅ Threat Detection Active
**Rules**: 3 (Brute Force, Suspicious IP, High Traffic)
**Interval**: 60 seconds
**Storage**: Elasticsearch alerts-* index
**Dashboard**: Real-time alert display
