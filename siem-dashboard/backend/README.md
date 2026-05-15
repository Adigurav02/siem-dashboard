# SIEM Dashboard Backend API

Backend API server for the SIEM Dashboard application built with Node.js and Express.

## Features

- RESTful API endpoints
- Mock data generation
- CORS enabled for frontend integration
- JSON response format
- Error handling
- Health check endpoint

## Installation

```bash
cd backend
npm install
```

## Running the Server

### Development Mode (with auto-reload)
```bash
npm run dev
```

### Production Mode
```bash
npm start
```

The server will start on `http://localhost:3001`

## API Endpoints

### Health Check
```
GET /api/health
```
Returns server health status and uptime.

### Dashboard Statistics
```
GET /api/stats
```
Returns dashboard summary statistics (Total Logs, Active Alerts, Suspicious IPs, System Status).

**Response:**
```json
{
  "success": true,
  "data": [
    {
      "title": "Total Logs",
      "value": "156,429",
      "change": "+8.2%",
      "trend": "up",
      "color": "#4A90E2",
      "icon": "📊"
    }
  ],
  "timestamp": "2024-04-30T16:45:23.000Z"
}
```

### System Logs
```
GET /api/logs?page=1&limit=50&level=error&source=Auth
```
Returns paginated system logs with optional filtering.

**Query Parameters:**
- `page` (optional): Page number (default: 1)
- `limit` (optional): Items per page (default: 50)
- `level` (optional): Filter by log level (error, warning, info, debug)
- `source` (optional): Filter by source system

**Response:**
```json
{
  "success": true,
  "data": [
    {
      "id": 1,
      "timestamp": "2024-04-30 16:45:23",
      "level": "error",
      "source": "Auth Service",
      "message": "Failed login attempt from IP (Error Code: 401)"
    }
  ],
  "pagination": {
    "page": 1,
    "limit": 50,
    "total": 100,
    "totalPages": 2
  },
  "timestamp": "2024-04-30T16:45:23.000Z"
}
```

### Recent Security Events
```
GET /api/logs/recent?limit=6
```
Returns recent security events for the dashboard table.

**Query Parameters:**
- `limit` (optional): Number of events to return (default: 6)

**Response:**
```json
{
  "success": true,
  "data": [
    {
      "id": 1,
      "timestamp": "2024-04-30 16:45:23",
      "ip": "192.168.1.45",
      "eventType": "Failed Login",
      "status": "blocked"
    }
  ],
  "timestamp": "2024-04-30T16:45:23.000Z"
}
```

### Security Alerts
```
GET /api/alerts?severity=high&status=active
```
Returns security alerts with optional filtering.

**Query Parameters:**
- `severity` (optional): Filter by severity (critical, high, medium, low)
- `status` (optional): Filter by status (active, investigating, resolved, pending)

**Response:**
```json
{
  "success": true,
  "data": [
    {
      "id": 1,
      "severity": "high",
      "title": "Brute Force Attack Detected",
      "source": "192.168.1.45",
      "time": "2 min ago",
      "timestamp": "2024-04-30T16:43:23.000Z",
      "status": "active"
    }
  ],
  "count": 1,
  "timestamp": "2024-04-30T16:45:23.000Z"
}
```

### Logs Timeline Chart Data
```
GET /api/charts/logs-timeline?hours=24
```
Returns time-series data for the line chart.

**Query Parameters:**
- `hours` (optional): Time period in hours (default: 24)

**Response:**
```json
{
  "success": true,
  "data": [
    {
      "hour": "00:00",
      "value": 1200,
      "timestamp": "2024-04-30T00:00:00.000Z"
    }
  ],
  "period": "24 hours",
  "timestamp": "2024-04-30T16:45:23.000Z"
}
```

### Alerts Severity Chart Data
```
GET /api/charts/alerts-severity
```
Returns alert distribution by severity for the bar chart.

**Response:**
```json
{
  "success": true,
  "data": [
    { "label": "Low", "value": 45, "color": "#3498DB" },
    { "label": "Medium", "value": 78, "color": "#F39C12" },
    { "label": "High", "value": 32, "color": "#E74C3C" }
  ],
  "timestamp": "2024-04-30T16:45:23.000Z"
}
```

## Response Format

All API responses follow this structure:

**Success Response:**
```json
{
  "success": true,
  "data": [...],
  "timestamp": "2024-04-30T16:45:23.000Z"
}
```

**Error Response:**
```json
{
  "success": false,
  "error": "Error message"
}
```

## CORS Configuration

CORS is enabled for all origins. In production, configure specific origins in `server.js`:

```javascript
app.use(cors({
  origin: 'http://localhost:5173'
}));
```

## Mock Data

The API uses mock data generators located in `mockData.js`. Data is randomly generated on each request to simulate real-time updates.

## Technology Stack

- **Node.js**: Runtime environment
- **Express**: Web framework
- **CORS**: Cross-origin resource sharing
- **ES Modules**: Modern JavaScript modules

## Development

The server uses Node.js `--watch` flag for auto-reload during development. Any changes to `.js` files will automatically restart the server.

## Port Configuration

Default port: `3001`

To change the port, modify the `PORT` constant in `server.js`:

```javascript
const PORT = 3001;
```

## Error Handling

All endpoints include try-catch blocks and return appropriate error responses with 500 status codes for server errors and 404 for unknown endpoints.

## Future Enhancements

- Database integration (MongoDB, PostgreSQL)
- Authentication and authorization
- WebSocket support for real-time updates
- Rate limiting
- Request logging
- Data validation
- Environment configuration
- Unit tests
