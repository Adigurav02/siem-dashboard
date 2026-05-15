# 🛡️ SIEM Dashboard

> A full-stack **Security Information & Event Management** platform built to simulate enterprise-grade cybersecurity architecture. Features real-time threat detection, role-based access control, incident case management, and advanced analytics.

![React](https://img.shields.io/badge/React-19-61dafb?style=flat-square&logo=react)
![Node.js](https://img.shields.io/badge/Node.js-22-68a063?style=flat-square&logo=node.js)
![Socket.io](https://img.shields.io/badge/Socket.io-4.8-010101?style=flat-square&logo=socket.io)
![License](https://img.shields.io/badge/License-MIT-green?style=flat-square)

---

## 📸 Screenshots

> Login page → Dashboard → Alerts → Investigation Panel → Analytics

*(Add screenshots here after deploying)*

---

## ✨ Features

### 🔐 Role-Based Access Control (RBAC)
Four enterprise roles with granular permission enforcement on both frontend and backend:

| Role | Permissions |
|------|-------------|
| **Admin** | Full access — settings, rules, engine control |
| **Manager** | Analytics, audit log, user management |
| **Analyst** | Investigate alerts, create & manage cases |
| **Viewer** | Read-only access to all views |

### 🚨 Real-Time Threat Detection
- Live alert stream via **WebSocket** (Socket.io)
- Rule-based detection engine with **10+ built-in rules**
- Correlation engine for multi-step attack chain detection
- Priority scoring system (0–100) with breakdown tooltip
- AI-detected alert tagging with confidence scores

### 📋 Incident Case Management
- Full case lifecycle: Open → Investigating → Resolved → Closed
- Comments, assignee tracking, and investigation notes
- **PDF incident report** generation per case
- Real-time case updates pushed to all connected clients

### 📊 Advanced Analytics
- Attack trends over time (1h / 6h / 24h / 7d)
- Top attacking IPs with geo-map visualisation
- Severity distribution donut chart
- Attack type breakdown

### 🌐 Threat Intelligence
- IP reputation enrichment via **AbuseIPDB** / **VirusTotal**
- Country flag, ISP, abuse category display
- Risk score bar per IP
- Built-in mock data when no API key is configured

### 🗂️ Investigation Panel
- Slide-in drawer with full SOC investigation view
- MITRE ATT&CK technique mapping
- Related logs timeline
- Correlated attack chain visualisation
- One-click case creation and alert resolution

### 🔍 Detection Engine
- JSON-driven rules — hot-reload without restart
- False positive tracking with per-rule accuracy stats
- Deduplication and cooldown management
- Manual engine trigger for testing

### 📝 Audit Log
- Immutable chain-of-custody record of all analyst actions
- Filterable by category, severity, actor, and time
- Login/logout, alert actions, case updates all tracked

---

## 🏗️ Tech Stack

| Layer | Technology |
|-------|-----------|
| **Frontend** | React 19, Vite 8, Socket.io-client |
| **Backend** | Node.js 22, Express 4, Socket.io 4 |
| **Real-time** | WebSocket via Socket.io |
| **Storage** | In-memory (mock) + Elasticsearch (optional) |
| **Auth** | Session-based tokens, RBAC middleware |
| **Charts** | Custom SVG — no chart library dependency |
| **Styling** | Pure CSS with design tokens (no Tailwind/MUI) |
| **Deployment** | Vercel (frontend) + Railway/Render (backend) |

---

## 🚀 Quick Start

### Prerequisites
- Node.js 18+
- npm

### 1. Clone the repo
```bash
git clone https://github.com/YOUR_USERNAME/siem-dashboard.git
cd siem-dashboard
```

### 2. Start the backend
```bash
cd siem-dashboard/backend
npm install
npm run dev
# API running at http://localhost:3001
```

### 3. Start the frontend
```bash
cd siem-dashboard
npm install
npm run dev
# App running at http://localhost:5173
```

### 4. Log in with a demo account

| Role | Email | Password |
|------|-------|----------|
| Admin | admin@siem.local | admin123 |
| Analyst | analyst@siem.local | analyst123 |
| Manager | manager@siem.local | manager123 |
| Viewer | viewer@siem.local | viewer123 |

---

## 🌍 Deployment

See [DEPLOYMENT.md](siem-dashboard/DEPLOYMENT.md) for full instructions.

**Frontend → Vercel**
- Build command: `npm run build`
- Output directory: `dist`
- Set `VITE_API_BASE_URL` and `VITE_WS_URL` to your backend URL

**Backend → Railway / Render**
- Start command: `npm start`
- Set `CORS_ORIGIN` to your Vercel frontend URL
- Set `ALLOW_MOCK_DATA=true` for demo mode (no Elasticsearch needed)

---

## 📁 Project Structure

```
siem-dashboard/
├── src/
│   ├── components/          # All UI components
│   │   ├── AlertsContent    # Alert triage with priority scoring
│   │   ├── InvestigationPanel # SOC investigation drawer
│   │   ├── CasesContent     # Incident case management
│   │   ├── AnalyticsContent # Charts and threat analytics
│   │   ├── AuditContent     # Audit log viewer
│   │   ├── UserManagement   # RBAC user & permission matrix
│   │   └── ...
│   ├── pages/
│   │   ├── LandingPage      # Public landing + login
│   │   └── DashboardPage    # Main app shell
│   ├── hooks/               # useInvestigation, useAlertSocket, useTheme
│   ├── services/            # API client with retry + timeout
│   └── auth.js              # RBAC roles and permission matrix
│
└── backend/
    ├── server.js            # Express + Socket.io server
    ├── detectionEngine/     # Rule + correlation engine
    ├── middleware/auth.js   # RBAC middleware (requirePermission)
    ├── threatIntel/         # AbuseIPDB / VirusTotal integration
    ├── logNormalizer/       # Multi-source log normalisation
    └── responseEngine.js    # Automated response actions
```

---

## 🔑 Environment Variables

### Frontend (`.env.production`)
```env
VITE_API_BASE_URL=https://your-backend.railway.app/api
VITE_WS_URL=https://your-backend.railway.app
VITE_GITHUB_URL=https://github.com/YOUR_USERNAME/siem-dashboard
VITE_DEMO_URL=https://your-app.vercel.app
```

### Backend (set in Railway/Render dashboard)
```env
NODE_ENV=production
PORT=3001
CORS_ORIGIN=https://your-app.vercel.app
ALLOW_MOCK_DATA=true
REQUIRE_AUTH=false
# Optional: ELASTICSEARCH_URL, ABUSEIPDB_API_KEY, SLACK_WEBHOOK_URL
```

---

## 🧠 Architecture Highlights

- **RBAC enforced at two layers** — frontend hides UI elements, backend rejects unauthorized API calls with `403 Forbidden`
- **Optimistic UI updates** — alert resolve and false-positive actions update the UI instantly, then sync with the backend
- **WebSocket deduplication** — sequence numbers and a 250ms debounce prevent duplicate alert cards
- **API retry with back-off** — all fetch calls retry up to 2× on 5xx errors with exponential delay
- **Code-split bundles** — React, Socket.io, and app code in separate chunks for fast initial load
- **Design token system** — full light/dark theme via CSS custom properties, no JS theme switching

---

## 📄 License

MIT — free to use, modify, and distribute.

---

## 🙋 Author

Built as a portfolio project to demonstrate full-stack development, security engineering concepts, and enterprise UI/UX design.

**Connect:** [LinkedIn](https://linkedin.com/in/YOUR_PROFILE) · [GitHub](https://github.com/YOUR_USERNAME)
