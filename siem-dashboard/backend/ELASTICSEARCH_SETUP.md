# 🔍 Elasticsearch Integration Setup

## Overview

The SIEM Dashboard backend now integrates with Elasticsearch to fetch real security data instead of using mock data.

---

## 📋 Prerequisites

### 1. Install Elasticsearch

#### Option A: Docker (Recommended)
```bash
# Pull Elasticsearch image
docker pull docker.elastic.co/elasticsearch/elasticsearch:8.13.0

# Run Elasticsearch container
docker run -d \
  --name elasticsearch \
  -p 9200:9200 \
  -p 9300:9300 \
  -e "discovery.type=single-node" \
  -e "xpack.security.enabled=false" \
  -e "ES_JAVA_OPTS=-Xms512m -Xmx512m" \
  docker.elastic.co/elasticsearch/elasticsearch:8.13.0
```

#### Option B: Local Installation
1. Download Elasticsearch from [elastic.co/downloads](https://www.elastic.co/downloads/elasticsearch)
2. Extract and run:
```bash
# Windows
bin\elasticsearch.bat

# Linux/Mac
./bin/elasticsearch
```

### 2. Verify Elasticsearch is Running
```bash
curl http://localhost:9200
```

Expected response:
```json
{
  "name": "your-hostname",
  "cluster_name": "elasticsearch",
  "cluster_uuid": "xxxxx",
  "version": {
    "number": "8.13.0",
    "build_flavor": "default",
    "build_type": "tar",
    "build_hash": "xxxxx",
    "build_date": "2024-xx-xx",
    "build_snapshot": false,
    "lucene_version": "9.10.0",
    "minimum_wire_compatibility_version": "7.17.0",
    "minimum_index_compatibility_version": "7.0.0"
  },
  "tagline": "You Know, for Search"
}
```

---

## 🔧 Configuration

### 1. Environment Variables

Create a `.env` file in the `backend` directory:

```bash
# Elasticsearch Configuration
ELASTICSEARCH_URL=http://localhost:9200
ELASTICSEARCH_USERNAME=elastic
ELASTICSEARCH_PASSWORD=changeme

# Elasticsearch Indices
LOGS_INDEX=logs-*
ALERTS_INDEX=alerts-*

# Server Configuration
PORT=3001
NODE_ENV=development

# API Configuration
API_BASE_URL=http://localhost:3001/api
CORS_ORIGIN=http://localhost:5173

# Logging
LOG_LEVEL=info
```

### 2. Install Backend Dependencies

```bash
cd siem-dashboard/backend
npm install
```

This will install:
- `@elastic/elasticsearch` - Elasticsearch client
- `express` - Web framework
- `cors` - Cross-origin resource sharing
- `dotenv` - Environment variable management

---

## 📊 Data Structure

### Expected Elasticsearch Index Patterns

#### 1. Logs Index (`logs-*`)
```json
{
  "@timestamp": "2024-04-30T16:45:23.000Z",
  "log.level": "error",
  "service.name": "Auth Service",
  "message": "Failed login attempt from IP 192.168.1.45",
  "source.ip": "192.168.1.45",
  "event.action": "Failed Login",
  "event.outcome": "failure"
}
```

#### 2. Alerts Index (`alerts-*`)
```json
{
  "@timestamp": "2024-04-30T16:45:23.000Z",
  "alert.severity": "high",
  "alert.status": "active",
  "alert.name": "Brute Force Attack Detected",
  "source.ip": "192.168.1.45",
  "message": "Multiple failed login attempts detected"
}
```

---

## 🚀 Setting Up Sample Data

### Option A: Use Elasticsearch Sample Data

1. Open Kibana (if installed) or use Elasticsearch APIs
2. Load sample security data:
```bash
# Create sample logs
curl -X POST "localhost:9200/logs-2024.04.30/_doc" -H 'Content-Type: application/json' -d'
{
  "@timestamp": "'$(date -u +"%Y-%m-%dT%H:%M:%S.000Z")'",
  "log.level": "error",
  "service.name": "Auth Service",
  "message": "Failed login attempt from IP 192.168.1.45",
  "source.ip": "192.168.1.45",
  "event.action": "Failed Login",
  "event.outcome": "failure"
}'
```

### Option B: Use Mock Data Generator (Development)

If Elasticsearch is not available, the backend will fall back to mock data automatically.

---

## 🔌 Testing the Integration

### 1. Start Backend Server

```bash
cd siem-dashboard/backend
npm run dev
```

### 2. Check Elasticsearch Connection

```bash
curl http://localhost:3001/api/health
```

Expected response:
```json
{
  "success": true,
  "status": "healthy",
  "elasticsearch": {
    "success": true,
    "message": "Connected to Elasticsearch",
    "version": "8.13.0"
  },
  "uptime": 123.45,
  "timestamp": "2024-04-30T16:45:23.000Z"
}
```

### 3. Test API Endpoints

```bash
# Get dashboard statistics
curl http://localhost:3001/api/stats

# Get recent logs
curl http://localhost:3001/api/logs/recent

# Get alerts
curl http://localhost:3001/api/alerts

# Get logs timeline
curl http://localhost:3001/api/charts/logs-timeline

# Get alerts severity distribution
curl http://localhost:3001/api/charts/alerts-severity
```

---

## 🎯 API Endpoints with Elasticsearch

### 1. `/api/stats`
- **Source**: Elasticsearch aggregations
- **Data**: Real-time counts from indices
- **Fields**: Total logs, active alerts, suspicious IPs

### 2. `/api/logs`
- **Source**: `logs-*` index
- **Filters**: Level, source, IP address
- **Pagination**: Page-based with total count

### 3. `/api/logs/recent`
- **Source**: Recent security events from `logs-*`
- **Filters**: Error/warning level, failed outcomes
- **Limit**: Configurable (default: 6)

### 4. `/api/alerts`
- **Source**: `alerts-*` index
- **Filters**: Severity, status
- **Sort**: Most recent first

### 5. `/api/charts/logs-timeline`
- **Source**: Date histogram aggregation
- **Period**: Configurable (default: 24 hours)
- **Interval**: Hourly buckets

### 6. `/api/charts/alerts-severity`
- **Source**: Terms aggregation on severity field
- **Period**: Last 7 days
- **Mapping**: Severity to colors

---

## 🛠️ Troubleshooting

### Elasticsearch Connection Issues

**Error**: `Connection refused`
```bash
# Check if Elasticsearch is running
curl http://localhost:9200

# Check Docker container
docker ps | grep elasticsearch

# Start Elasticsearch if stopped
docker start elasticsearch
```

**Error**: `Authentication failed`
```bash
# Check credentials in .env file
# Default credentials: elastic/changeme

# Reset password (if using security)
docker exec -it elasticsearch /usr/share/elasticsearch/bin/elasticsearch-reset-password -u elastic
```

### Index Not Found

**Error**: `index_not_found_exception`
```bash
# Create sample index
curl -X PUT "localhost:9200/logs-2024.04.30"

# Add sample document
curl -X POST "localhost:9200/logs-2024.04.30/_doc" -H 'Content-Type: application/json' -d'
{
  "@timestamp": "'$(date -u +"%Y-%m-%dT%H:%M:%S.000Z")'",
  "log.level": "info",
  "service.name": "Test Service",
  "message": "Test log entry"
}'
```

### Backend Server Issues

**Error**: `Cannot find module '@elastic/elasticsearch'`
```bash
# Install dependencies
cd backend
npm install
```

**Error**: `Port 3001 already in use`
```bash
# Find and kill process
# Windows:
netstat -ano | findstr :3001
taskkill /PID <PID> /F

# Linux/Mac:
lsof -ti:3001 | xargs kill
```

---

## 📈 Performance Optimization

### 1. Index Optimization
```bash
# Create index with optimized settings
curl -X PUT "localhost:9200/logs-optimized" -H 'Content-Type: application/json' -d'
{
  "settings": {
    "number_of_shards": 1,
    "number_of_replicas": 0,
    "refresh_interval": "30s"
  }
}'
```

### 2. Query Optimization
- Use date range queries for time-based data
- Limit result size with pagination
- Use aggregations for statistics
- Cache frequent queries

### 3. Monitoring
```bash
# Check cluster health
curl "localhost:9200/_cluster/health?pretty"

# Check index statistics
curl "localhost:9200/logs-*/_stats?pretty"

# Monitor slow queries
curl "localhost:9200/_nodes/stats/indices/search?pretty"
```

---

## 🔐 Security Considerations

### 1. Production Security
- Enable Elasticsearch security features
- Use HTTPS for API communication
- Implement API key authentication
- Restrict network access
- Use environment variables for credentials

### 2. Data Protection
- Encrypt sensitive data
- Implement access controls
- Regular backups
- Audit logging

### 3. Network Security
- Firewall rules for Elasticsearch ports
- VPN for remote access
- Rate limiting for API endpoints
- DDoS protection

---

## 🔄 Real-time Updates

### 1. Auto-Refresh
- Dashboard: Every 30 seconds
- Charts: Every 60 seconds
- Logs/Alerts: Every 30 seconds

### 2. WebSocket Support (Future)
- Real-time event streaming
- Push notifications for critical alerts
- Live dashboard updates

### 3. Change Detection
- Watch for new documents
- Monitor index growth
- Alert on data anomalies

---

## 📚 Additional Resources

### Documentation
- [Elasticsearch Documentation](https://www.elastic.co/guide/en/elasticsearch/reference/current/index.html)
- [Node.js Elasticsearch Client](https://www.elastic.co/guide/en/elasticsearch/client/javascript-api/current/index.html)
- [Elasticsearch REST API](https://www.elastic.co/guide/en/elasticsearch/reference/current/rest-apis.html)

### Tools
- [Kibana](https://www.elastic.co/kibana) - Data visualization
- [Logstash](https://www.elastic.co/logstash) - Data processing
- [Beats](https://www.elastic.co/beats) - Data shippers

### Community
- [Elastic Community](https://discuss.elastic.co/)
- [Stack Overflow](https://stackoverflow.com/questions/tagged/elasticsearch)
- [GitHub Issues](https://github.com/elastic/elasticsearch-js/issues)

---

## 🎉 Success Checklist

- [ ] Elasticsearch running on port 9200
- [ ] Backend dependencies installed
- [ ] `.env` file configured
- [ ] Backend server running on port 3001
- [ ] API endpoints returning data
- [ ] Dashboard showing real-time updates
- [ ] Charts displaying Elasticsearch data
- [ ] Logs table showing real events

---

**Status**: ✅ Ready for Elasticsearch Integration
**Backend**: Node.js + Elasticsearch Client
**Frontend**: Auto-refresh with real data
**Data Source**: Elasticsearch indices
**Real-time**: 30-60 second updates
