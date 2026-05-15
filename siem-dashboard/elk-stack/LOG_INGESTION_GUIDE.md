# 📥 SIEM Log Ingestion Guide (Beginner-Friendly)

## 🎯 What We're Building

A complete log ingestion pipeline that collects system logs and sends them to your SIEM dashboard.

```
System Logs → Filebeat → Logstash → Elasticsearch → SIEM Dashboard
```

---

## 📚 Understanding the Components

### 1. **Filebeat** (Log Collector)
- **What it does**: Reads log files from your system
- **Think of it as**: A mail carrier that picks up letters (logs) from your mailbox
- **Example**: Collects logs from `/var/log/auth.log`, `/var/log/syslog`, etc.

### 2. **Logstash** (Log Processor)
- **What it does**: Cleans, filters, and enriches logs
- **Think of it as**: A sorting facility that organizes and labels packages
- **Example**: Extracts IP addresses, adds timestamps, categorizes events

### 3. **Elasticsearch** (Log Storage)
- **What it does**: Stores and indexes logs for fast searching
- **Think of it as**: A warehouse with a smart filing system
- **Example**: Stores millions of logs and finds them in milliseconds

### 4. **SIEM Dashboard** (Visualization)
- **What it does**: Displays logs in charts and tables
- **Think of it as**: A control panel showing what's happening
- **Example**: Shows failed logins, suspicious IPs, system alerts

---

## 🚀 Quick Start (3 Steps)

### Step 1: Install the ELK Stack
### Step 2: Configure Log Collection
### Step 3: View Logs in Dashboard

Let's go through each step!

---

## 📦 Step 1: Install the ELK Stack

### Option A: Docker (Easiest - Recommended)

Create a `docker-compose.yml` file:

```yaml
version: '3.8'

services:
  elasticsearch:
    image: docker.elastic.co/elasticsearch/elasticsearch:8.13.0
    container_name: elasticsearch
    environment:
      - discovery.type=single-node
      - xpack.security.enabled=false
      - "ES_JAVA_OPTS=-Xms512m -Xmx512m"
    ports:
      - "9200:9200"
    volumes:
      - elasticsearch-data:/usr/share/elasticsearch/data
    networks:
      - elk

  logstash:
    image: docker.elastic.co/logstash/logstash:8.13.0
    container_name: logstash
    volumes:
      - ./logstash/pipeline:/usr/share/logstash/pipeline
      - ./logstash/config/logstash.yml:/usr/share/logstash/config/logstash.yml
    ports:
      - "5044:5044"
      - "9600:9600"
    depends_on:
      - elasticsearch
    networks:
      - elk

  filebeat:
    image: docker.elastic.co/beats/filebeat:8.13.0
    container_name: filebeat
    user: root
    volumes:
      - ./filebeat/filebeat.yml:/usr/share/filebeat/filebeat.yml:ro
      - /var/log:/var/log:ro
      - /var/lib/docker/containers:/var/lib/docker/containers:ro
      - filebeat-data:/usr/share/filebeat/data
    depends_on:
      - logstash
    networks:
      - elk

volumes:
  elasticsearch-data:
  filebeat-data:

networks:
  elk:
    driver: bridge
```

**Start the stack:**
```bash
docker-compose up -d
```

### Option B: Manual Installation (Windows/Linux/Mac)

#### Install Elasticsearch
```bash
# Download from https://www.elastic.co/downloads/elasticsearch
# Extract and run:
bin/elasticsearch
```

#### Install Logstash
```bash
# Download from https://www.elastic.co/downloads/logstash
# Extract and run:
bin/logstash -f config/logstash.conf
```

#### Install Filebeat
```bash
# Download from https://www.elastic.co/downloads/beats/filebeat
# Extract and run:
./filebeat -e -c filebeat.yml
```

---

## ⚙️ Step 2: Configure Log Collection

### 2.1 Configure Filebeat (Log Collector)

Create `filebeat/filebeat.yml`:

```yaml
# ==================== Filebeat Configuration ====================

# What logs to collect
filebeat.inputs:
  # System logs
  - type: log
    enabled: true
    paths:
      # Windows logs
      - C:/Windows/System32/winevt/Logs/*.evtx
      # Linux logs
      - /var/log/auth.log
      - /var/log/syslog
      - /var/log/secure
      # Application logs
      - /var/log/nginx/*.log
      - /var/log/apache2/*.log
    
    # Add fields to identify the source
    fields:
      log_type: system
      environment: production
    
    # Parse multiline logs (like stack traces)
    multiline.pattern: '^[[:space:]]'
    multiline.negate: false
    multiline.match: after

  # Docker container logs
  - type: container
    enabled: true
    paths:
      - /var/lib/docker/containers/*/*.log

# Where to send logs (Logstash)
output.logstash:
  hosts: ["logstash:5044"]
  
  # If Logstash is not available, keep trying
  loadbalance: true
  worker: 2

# Logging settings
logging.level: info
logging.to_files: true
logging.files:
  path: /var/log/filebeat
  name: filebeat
  keepfiles: 7
  permissions: 0644

# Monitoring
monitoring.enabled: false
```

**Explanation:**
- `filebeat.inputs`: Tells Filebeat which log files to read
- `output.logstash`: Sends logs to Logstash on port 5044
- `fields`: Adds extra information to each log entry
- `multiline`: Handles logs that span multiple lines

### 2.2 Configure Logstash (Log Processor)

Create `logstash/config/logstash.yml`:

```yaml
# Logstash Configuration
http.host: "0.0.0.0"
xpack.monitoring.enabled: false
```

Create `logstash/pipeline/logstash.conf`:

```conf
# ==================== Logstash Pipeline ====================

# INPUT: Receive logs from Filebeat
input {
  beats {
    port => 5044
    type => "filebeat"
  }
}

# FILTER: Process and enrich logs
filter {
  # Parse timestamp
  date {
    match => ["timestamp", "ISO8601"]
    target => "@timestamp"
  }
  
  # Extract IP addresses
  grok {
    match => {
      "message" => "%{IP:source_ip}"
    }
  }
  
  # Detect failed login attempts
  if [message] =~ /failed|failure|denied|unauthorized/i {
    mutate {
      add_field => {
        "event.action" => "Failed Login"
        "event.outcome" => "failure"
        "log.level" => "error"
      }
    }
  }
  
  # Detect successful logins
  if [message] =~ /success|accepted|authenticated/i {
    mutate {
      add_field => {
        "event.action" => "Successful Login"
        "event.outcome" => "success"
        "log.level" => "info"
      }
    }
  }
  
  # Detect suspicious activity
  if [message] =~ /attack|malware|virus|exploit|injection/i {
    mutate {
      add_field => {
        "alert.severity" => "high"
        "alert.status" => "active"
        "alert.name" => "Suspicious Activity Detected"
      }
    }
  }
  
  # Add service name
  if [log][file][path] =~ /auth/ {
    mutate {
      add_field => { "service.name" => "Auth Service" }
    }
  } else if [log][file][path] =~ /nginx/ {
    mutate {
      add_field => { "service.name" => "Web Server" }
    }
  } else if [log][file][path] =~ /syslog/ {
    mutate {
      add_field => { "service.name" => "System" }
    }
  } else {
    mutate {
      add_field => { "service.name" => "Unknown" }
    }
  }
  
  # Remove unnecessary fields
  mutate {
    remove_field => ["agent", "ecs", "host", "input"]
  }
}

# OUTPUT: Send to Elasticsearch
output {
  # Send logs to logs index
  if ![alert] {
    elasticsearch {
      hosts => ["elasticsearch:9200"]
      index => "logs-%{+YYYY.MM.dd}"
      document_type => "_doc"
    }
  }
  
  # Send alerts to alerts index
  if [alert] {
    elasticsearch {
      hosts => ["elasticsearch:9200"]
      index => "alerts-%{+YYYY.MM.dd}"
      document_type => "_doc"
    }
  }
  
  # Debug: Print to console
  stdout {
    codec => rubydebug
  }
}
```

**Explanation:**
- `input`: Receives logs from Filebeat on port 5044
- `filter`: Processes logs (extracts IPs, detects events, adds fields)
- `output`: Sends processed logs to Elasticsearch

---

## 🔄 How Logs Flow Through the System

### Visual Flow Diagram

```
┌─────────────────┐
│  System Logs    │
│  /var/log/*     │
└────────┬────────┘
         │
         ↓
┌─────────────────┐
│   Filebeat      │  ← Reads log files
│  (Collector)    │  ← Monitors changes
└────────┬────────┘  ← Sends to Logstash
         │
         ↓ Port 5044
┌─────────────────┐
│   Logstash      │  ← Receives logs
│  (Processor)    │  ← Parses & enriches
└────────┬────────┘  ← Filters & transforms
         │
         ↓ Port 9200
┌─────────────────┐
│ Elasticsearch   │  ← Stores logs
│   (Storage)     │  ← Indexes data
└────────┬────────┘  ← Makes searchable
         │
         ↓ API
┌─────────────────┐
│ SIEM Dashboard  │  ← Displays logs
│ (Visualization) │  ← Shows charts
└─────────────────┘  ← Real-time updates
```

### Step-by-Step Process

1. **Log Creation**: Application writes to log file
   ```
   Example: "2024-04-30 16:45:23 Failed login from 192.168.1.45"
   ```

2. **Filebeat Reads**: Monitors log file for changes
   ```
   Filebeat detects new line → Reads content → Sends to Logstash
   ```

3. **Logstash Processes**: Enriches and filters
   ```
   Input: Raw log line
   Filter: Extract IP, detect event type, add fields
   Output: Structured JSON document
   ```

4. **Elasticsearch Stores**: Indexes for fast search
   ```json
   {
     "@timestamp": "2024-04-30T16:45:23.000Z",
     "message": "Failed login from 192.168.1.45",
     "source.ip": "192.168.1.45",
     "event.action": "Failed Login",
     "event.outcome": "failure",
     "log.level": "error",
     "service.name": "Auth Service"
   }
   ```

5. **Dashboard Displays**: Shows in real-time
   ```
   Dashboard fetches from Elasticsearch → Displays in table/chart
   ```

---

## 🧪 Step 3: Test the Pipeline

### 3.1 Verify Each Component

**Check Elasticsearch:**
```bash
curl http://localhost:9200
```

**Check Logstash:**
```bash
curl http://localhost:9600
```

**Check Filebeat:**
```bash
docker logs filebeat
# or
./filebeat test config
```

### 3.2 Generate Test Logs

**Create a test log file:**
```bash
# Linux/Mac
echo "$(date) Failed login attempt from 192.168.1.45" >> /var/log/test.log

# Windows (PowerShell)
Add-Content -Path "C:\logs\test.log" -Value "$(Get-Date) Failed login attempt from 192.168.1.45"
```

**Update Filebeat to monitor test file:**
```yaml
filebeat.inputs:
  - type: log
    enabled: true
    paths:
      - /var/log/test.log  # Linux/Mac
      - C:/logs/test.log   # Windows
```

### 3.3 View Logs in Elasticsearch

```bash
# Check if logs are indexed
curl "http://localhost:9200/logs-*/_search?pretty"

# Count logs
curl "http://localhost:9200/logs-*/_count?pretty"

# Search for specific IP
curl "http://localhost:9200/logs-*/_search?q=source.ip:192.168.1.45&pretty"
```

### 3.4 View in SIEM Dashboard

1. Open dashboard: http://localhost:5173
2. Login with any credentials
3. Check the dashboard for new logs
4. Look for the test log entry in the table

---

## 🎨 Customizing Log Processing

### Example 1: Extract Email Addresses

Add to Logstash filter:
```conf
filter {
  grok {
    match => {
      "message" => "%{EMAILADDRESS:user_email}"
    }
  }
}
```

### Example 2: Detect Brute Force Attacks

Add to Logstash filter:
```conf
filter {
  if [message] =~ /failed.*login/i {
    mutate {
      add_field => {
        "alert.severity" => "high"
        "alert.name" => "Potential Brute Force Attack"
      }
    }
  }
}
```

### Example 3: GeoIP Lookup

Add to Logstash filter:
```conf
filter {
  geoip {
    source => "source_ip"
    target => "geo"
  }
}
```

---

## 🔧 Troubleshooting

### Problem: Filebeat not sending logs

**Check:**
```bash
# View Filebeat logs
docker logs filebeat

# Test configuration
./filebeat test config

# Test output connection
./filebeat test output
```

**Solution:**
- Verify log file paths exist
- Check file permissions
- Ensure Logstash is running

### Problem: Logstash not processing logs

**Check:**
```bash
# View Logstash logs
docker logs logstash

# Test configuration
bin/logstash --config.test_and_exit -f pipeline/logstash.conf
```

**Solution:**
- Check pipeline configuration syntax
- Verify Elasticsearch connection
- Look for filter errors in logs

### Problem: No logs in Elasticsearch

**Check:**
```bash
# List all indices
curl "http://localhost:9200/_cat/indices?v"

# Check index mapping
curl "http://localhost:9200/logs-*/_mapping?pretty"
```

**Solution:**
- Verify index name pattern
- Check Elasticsearch disk space
- Review Logstash output configuration

### Problem: Dashboard not showing logs

**Check:**
- Backend API connection to Elasticsearch
- Index patterns in backend configuration
- Browser console for API errors

**Solution:**
- Update `.env` file with correct Elasticsearch URL
- Restart backend server
- Check API health endpoint

---

## 📊 Monitoring Your Pipeline

### Check Pipeline Health

```bash
# Filebeat metrics
curl "http://localhost:5066/stats"

# Logstash metrics
curl "http://localhost:9600/_node/stats?pretty"

# Elasticsearch health
curl "http://localhost:9200/_cluster/health?pretty"
```

### Monitor Log Flow

```bash
# Count logs per minute
watch -n 60 'curl -s "http://localhost:9200/logs-*/_count" | jq .count'

# View recent logs
curl "http://localhost:9200/logs-*/_search?size=10&sort=@timestamp:desc&pretty"
```

---

## 🎯 Best Practices

### 1. Log Rotation
- Configure log rotation to prevent disk full
- Keep logs for compliance requirements
- Archive old logs to cheaper storage

### 2. Performance Tuning
- Adjust Filebeat batch size for throughput
- Increase Logstash workers for processing
- Optimize Elasticsearch shards and replicas

### 3. Security
- Enable Elasticsearch security features
- Use TLS for data in transit
- Implement access controls
- Encrypt sensitive data

### 4. Monitoring
- Set up alerts for pipeline failures
- Monitor disk space and memory
- Track log ingestion rates
- Review error logs regularly

---

## 📚 Next Steps

### 1. Add More Log Sources
- Application logs
- Database logs
- Network device logs
- Cloud service logs

### 2. Create Custom Dashboards
- Build visualizations in Kibana
- Create custom queries
- Set up alerts and notifications

### 3. Implement Advanced Features
- Machine learning for anomaly detection
- Correlation rules for threat detection
- Automated incident response
- Integration with SOAR platforms

---

## 🎉 Success Checklist

- [ ] Elasticsearch running and accessible
- [ ] Logstash processing logs
- [ ] Filebeat collecting logs
- [ ] Logs appearing in Elasticsearch
- [ ] Dashboard showing real-time data
- [ ] Test logs flowing through pipeline
- [ ] Monitoring and alerts configured

---

## 📖 Additional Resources

### Documentation
- [Filebeat Documentation](https://www.elastic.co/guide/en/beats/filebeat/current/index.html)
- [Logstash Documentation](https://www.elastic.co/guide/en/logstash/current/index.html)
- [Elasticsearch Documentation](https://www.elastic.co/guide/en/elasticsearch/reference/current/index.html)

### Tutorials
- [Getting Started with ELK Stack](https://www.elastic.co/guide/en/elastic-stack-get-started/current/get-started-elastic-stack.html)
- [Filebeat Quick Start](https://www.elastic.co/guide/en/beats/filebeat/current/filebeat-installation-configuration.html)
- [Logstash Configuration Examples](https://www.elastic.co/guide/en/logstash/current/config-examples.html)

### Community
- [Elastic Community Forums](https://discuss.elastic.co/)
- [Stack Overflow](https://stackoverflow.com/questions/tagged/elk)
- [GitHub Repositories](https://github.com/elastic)

---

**Status**: ✅ Complete Log Ingestion Pipeline
**Components**: Filebeat + Logstash + Elasticsearch
**Dashboard**: Real-time SIEM Monitoring
**Beginner-Friendly**: ✅ Yes
**Production-Ready**: ✅ With proper configuration
