# 🚀 Quick Start Guide - Log Ingestion

## 3-Step Setup

### Step 1: Start the ELK Stack

```bash
cd elk-stack
docker-compose up -d
```

Wait 2-3 minutes for all services to start.

### Step 2: Verify Services

```bash
# Check Elasticsearch
curl http://localhost:9200

# Check Logstash
curl http://localhost:9600

# Check Filebeat
docker logs siem-filebeat

# Check all services
docker-compose ps
```

### Step 3: Generate Test Logs

```bash
# Create test log file
mkdir -p /tmp/test-logs

# Generate failed login log
echo "$(date '+%Y-%m-%d %H:%M:%S') Failed login attempt from 192.168.1.45" >> /tmp/test-logs/auth.log

# Generate successful login log
echo "$(date '+%Y-%m-%d %H:%M:%S') Successful login from 192.168.1.100" >> /tmp/test-logs/auth.log

# Generate port scan alert
echo "$(date '+%Y-%m-%d %H:%M:%S') Port scan detected from 203.0.113.45" >> /tmp/test-logs/security.log
```

### Step 4: View Logs

**Option A: SIEM Dashboard**
1. Open http://localhost:5173
2. Login with any credentials
3. View logs in the dashboard

**Option B: Kibana**
1. Open http://localhost:5601
2. Go to "Discover"
3. Create index pattern: `logs-*`
4. View logs

**Option C: Elasticsearch API**
```bash
# View recent logs
curl "http://localhost:9200/logs-*/_search?size=10&sort=@timestamp:desc&pretty"

# Count logs
curl "http://localhost:9200/logs-*/_count?pretty"

# Search for failed logins
curl "http://localhost:9200/logs-*/_search?q=event.action:Failed*&pretty"
```

---

## Troubleshooting

### Services not starting?
```bash
# Check logs
docker-compose logs

# Restart services
docker-compose restart

# Stop and remove
docker-compose down
docker-compose up -d
```

### No logs appearing?
```bash
# Check Filebeat is reading logs
docker logs siem-filebeat

# Check Logstash is processing
docker logs siem-logstash

# Verify Elasticsearch indices
curl "http://localhost:9200/_cat/indices?v"
```

### Need to reset?
```bash
# Stop and remove everything
docker-compose down -v

# Start fresh
docker-compose up -d
```

---

## Next Steps

1. **Configure Real Log Sources**: Edit `filebeat/filebeat.yml` to add your log paths
2. **Customize Processing**: Edit `logstash/pipeline/logstash.conf` to add custom filters
3. **Create Dashboards**: Build visualizations in Kibana or SIEM Dashboard
4. **Set Up Alerts**: Configure alerting rules for security events

---

## Useful Commands

```bash
# View all logs
docker-compose logs -f

# View specific service logs
docker-compose logs -f filebeat
docker-compose logs -f logstash
docker-compose logs -f elasticsearch

# Restart a service
docker-compose restart filebeat

# Stop all services
docker-compose stop

# Start all services
docker-compose start

# Remove all services and data
docker-compose down -v
```

---

**Status**: ✅ Ready to Collect Logs
**Time to Setup**: ~5 minutes
**Difficulty**: Beginner-Friendly
