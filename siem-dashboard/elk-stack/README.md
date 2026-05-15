# 📥 ELK Stack for SIEM Dashboard

Complete log ingestion pipeline using Filebeat, Logstash, and Elasticsearch.

---

## 📁 Directory Structure

```
elk-stack/
├── docker-compose.yml          # Docker orchestration
├── filebeat/
│   └── filebeat.yml           # Filebeat configuration
├── logstash/
│   ├── config/
│   │   └── logstash.yml       # Logstash settings
│   └── pipeline/
│       └── logstash.conf      # Log processing pipeline
├── LOG_INGESTION_GUIDE.md     # Complete guide
├── QUICK_START.md             # Quick setup
└── README.md                  # This file
```

---

## 🚀 Quick Start

### 1. Start the Stack
```bash
cd elk-stack
docker-compose up -d
```

### 2. Verify Services
```bash
docker-compose ps
```

### 3. View Logs
- **SIEM Dashboard**: http://localhost:5173
- **Kibana**: http://localhost:5601
- **Elasticsearch**: http://localhost:9200

---

## 📊 Data Flow

```
System Logs → Filebeat → Logstash → Elasticsearch → SIEM Dashboard
```

### Detailed Flow

1. **Filebeat** monitors log files
2. **Logstash** processes and enriches logs
3. **Elasticsearch** stores and indexes logs
4. **SIEM Dashboard** displays real-time data

---

## 🔧 Configuration Files

### Filebeat (`filebeat/filebeat.yml`)
- Monitors system logs, web server logs, Docker logs
- Sends to Logstash on port 5044
- Adds metadata (host, Docker, cloud)

### Logstash (`logstash/pipeline/logstash.conf`)
- Receives logs from Filebeat
- Extracts IP addresses
- Detects security events (failed logins, port scans, malware)
- Creates alerts for suspicious activity
- Sends to Elasticsearch

### Docker Compose (`docker-compose.yml`)
- Elasticsearch on port 9200
- Logstash on port 5044 (Beats) and 9600 (API)
- Filebeat (no exposed ports)
- Kibana on port 5601 (optional)

---

## 🎯 Detected Security Events

The pipeline automatically detects:

- ✅ Failed login attempts
- ✅ Successful logins
- ✅ Port scans
- ✅ Brute force attacks
- ✅ Malware/virus detection
- ✅ SQL injection attempts
- ✅ XSS attacks

---

## 📚 Documentation

- **LOG_INGESTION_GUIDE.md** - Complete beginner-friendly guide
- **QUICK_START.md** - 3-step quick setup
- **README.md** - This file

---

## 🛠️ Useful Commands

```bash
# Start services
docker-compose up -d

# Stop services
docker-compose stop

# View logs
docker-compose logs -f

# Restart a service
docker-compose restart filebeat

# Remove everything
docker-compose down -v

# Check service health
docker-compose ps
```

---

## 🧪 Testing

### Generate Test Logs

```bash
# Create test directory
mkdir -p /tmp/test-logs

# Failed login
echo "$(date) Failed login from 192.168.1.45" >> /tmp/test-logs/auth.log

# Port scan
echo "$(date) Port scan detected from 203.0.113.45" >> /tmp/test-logs/security.log

# Malware
echo "$(date) Malware detected: trojan.exe" >> /tmp/test-logs/security.log
```

### View in Elasticsearch

```bash
# Count logs
curl "http://localhost:9200/logs-*/_count?pretty"

# View recent logs
curl "http://localhost:9200/logs-*/_search?size=5&sort=@timestamp:desc&pretty"

# Search for alerts
curl "http://localhost:9200/alerts-*/_search?pretty"
```

---

## 🔍 Monitoring

### Check Pipeline Health

```bash
# Elasticsearch health
curl "http://localhost:9200/_cluster/health?pretty"

# Logstash stats
curl "http://localhost:9600/_node/stats?pretty"

# Filebeat metrics
curl "http://localhost:5066/stats"
```

### View Logs

```bash
# Filebeat logs
docker logs siem-filebeat

# Logstash logs
docker logs siem-logstash

# Elasticsearch logs
docker logs siem-elasticsearch
```

---

## 🎨 Customization

### Add New Log Sources

Edit `filebeat/filebeat.yml`:
```yaml
filebeat.inputs:
  - type: log
    enabled: true
    paths:
      - /path/to/your/logs/*.log
    fields:
      log_type: custom
```

### Add Custom Detection Rules

Edit `logstash/pipeline/logstash.conf`:
```conf
filter {
  if [message] =~ /your-pattern/ {
    mutate {
      add_field => {
        "alert.severity" => "high"
        "alert.name" => "Custom Alert"
      }
    }
  }
}
```

---

## 🚨 Troubleshooting

### Services Not Starting

```bash
# Check logs
docker-compose logs

# Restart
docker-compose restart

# Reset
docker-compose down -v
docker-compose up -d
```

### No Logs Appearing

```bash
# Check Filebeat
docker logs siem-filebeat

# Check Logstash
docker logs siem-logstash

# Check indices
curl "http://localhost:9200/_cat/indices?v"
```

### Permission Issues

```bash
# Fix Filebeat permissions
sudo chmod 644 filebeat/filebeat.yml

# Fix log directory permissions
sudo chmod -R 755 /var/log
```

---

## 📈 Performance Tips

1. **Adjust Batch Sizes**: Increase for higher throughput
2. **Add Workers**: Scale Logstash workers
3. **Optimize Filters**: Remove unnecessary processing
4. **Monitor Resources**: Watch CPU and memory usage

---

## 🔐 Security Best Practices

1. **Enable Elasticsearch Security**: Use authentication
2. **Use TLS**: Encrypt data in transit
3. **Restrict Access**: Firewall rules for ports
4. **Rotate Logs**: Implement log rotation
5. **Monitor Access**: Track who accesses logs

---

## 🎉 Success Checklist

- [ ] Docker Compose running
- [ ] Elasticsearch accessible (port 9200)
- [ ] Logstash processing logs (port 5044)
- [ ] Filebeat collecting logs
- [ ] Logs appearing in Elasticsearch
- [ ] SIEM Dashboard showing data
- [ ] Test logs flowing through pipeline

---

**Status**: ✅ Production-Ready Log Ingestion
**Components**: Filebeat + Logstash + Elasticsearch
**Difficulty**: Beginner-Friendly
**Setup Time**: ~5 minutes
