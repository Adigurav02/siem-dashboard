# Deployment Guide

This document covers deploying the SIEM Dashboard to **Vercel** (frontend) and **Railway** or **Render** (backend).

---

## Architecture

```
Browser
  │
  ├── HTTPS → Vercel (React SPA)
  │              │
  │              ├── REST  → Railway/Render (Node.js API)
  │              └── WSS   → Railway/Render (Socket.io)
  │
  └── (optional) Elasticsearch Cloud
```

---

## 1 — Deploy the Backend (Railway)

### Prerequisites
- [Railway account](https://railway.app) (free tier available)
- Git repository pushed to GitHub

### Steps

1. **Create a new project** in Railway → "Deploy from GitHub repo"
2. Select your repository and set the **root directory** to `siem-dashboard/backend`
3. Railway auto-detects Node.js and runs `npm start`
4. Set environment variables in Railway → Variables:

| Variable           | Value                                      |
|--------------------|--------------------------------------------|
| `NODE_ENV`         | `production`                               |
| `PORT`             | `3001`                                     |
| `CORS_ORIGIN`      | `https://your-app.vercel.app` *(fill after Vercel deploy)* |
| `ALLOW_MOCK_DATA`  | `true`                                     |
| `REQUIRE_AUTH`     | `false`                                    |
| `LOG_LEVEL`        | `warn`                                     |

5. **Optional** — add Elasticsearch, email, or Slack variables (see `backend/.env.production`)
6. Note your Railway public URL: `https://your-backend.railway.app`

### Alternative: Render

1. New Web Service → connect GitHub repo
2. Root directory: `siem-dashboard/backend`
3. Build command: `npm install --omit=dev`
4. Start command: `npm start`
5. Set the same environment variables as above
6. Health check path: `/api/health`

---

## 2 — Deploy the Frontend (Vercel)

### Prerequisites
- [Vercel account](https://vercel.com) (free tier)
- Backend already deployed (you need its URL)

### Steps

1. **Import project** in Vercel → select your GitHub repo
2. Set **Root Directory** to `siem-dashboard`
3. Framework preset: **Vite**
4. Build command: `npm run build`
5. Output directory: `dist`
6. Set environment variables in Vercel → Settings → Environment Variables:

| Variable              | Value                                          |
|-----------------------|------------------------------------------------|
| `VITE_API_BASE_URL`   | `https://your-backend.railway.app/api`         |
| `VITE_WS_URL`         | `https://your-backend.railway.app`             |
| `VITE_GITHUB_URL`     | `https://github.com/your-username/siem-dashboard` |
| `VITE_DEMO_URL`       | `https://your-app.vercel.app`                  |

7. Deploy — Vercel builds and publishes automatically
8. **Go back to Railway** and update `CORS_ORIGIN` to your Vercel URL

---

## 3 — Verify the Deployment

```bash
# Backend health check
curl https://your-backend.railway.app/api/health

# Expected response:
# { "status": "ok", ... }
```

Then open your Vercel URL, click a demo account, and confirm:
- Dashboard loads with mock data
- Real-time alerts fire (WebSocket connected — "Live" badge in navbar)
- Analytics page loads charts

---

## 4 — Custom Domain (optional)

- **Vercel**: Project → Settings → Domains → Add domain
- **Railway**: Service → Settings → Networking → Custom domain

Update `CORS_ORIGIN` and `VITE_API_BASE_URL` / `VITE_WS_URL` after changing domains.

---

## Environment Variable Reference

### Frontend (Vercel)

| Variable            | Required | Description                              |
|---------------------|----------|------------------------------------------|
| `VITE_API_BASE_URL` | ✅       | Backend REST API URL (ends with `/api`)  |
| `VITE_WS_URL`       | ✅       | Backend WebSocket URL (no `/api`)        |
| `VITE_GITHUB_URL`   | optional | GitHub repo link shown on landing page   |
| `VITE_DEMO_URL`     | optional | Live demo link shown on landing page     |

### Backend (Railway / Render)

| Variable                  | Required | Description                                    |
|---------------------------|----------|------------------------------------------------|
| `NODE_ENV`                | ✅       | Set to `production`                            |
| `PORT`                    | ✅       | `3001` (or platform-assigned)                  |
| `CORS_ORIGIN`             | ✅       | Your Vercel frontend URL (no trailing slash)   |
| `ALLOW_MOCK_DATA`         | ✅       | `true` for demo without Elasticsearch          |
| `REQUIRE_AUTH`            | optional | `true` to enforce token auth on all routes     |
| `ELASTICSEARCH_URL`       | optional | Elastic Cloud or self-hosted URL               |
| `ELASTICSEARCH_USERNAME`  | optional | Elasticsearch username                         |
| `ELASTICSEARCH_PASSWORD`  | optional | Elasticsearch password                         |
| `ABUSEIPDB_API_KEY`       | optional | Real IP reputation lookups                     |
| `VIRUSTOTAL_API_KEY`      | optional | Alternative threat intel provider              |
| `EMAIL_HOST` / `EMAIL_*`  | optional | Email alert notifications                      |
| `SLACK_WEBHOOK_URL`       | optional | Slack alert notifications                      |
| `TEAMS_WEBHOOK_URL`       | optional | Microsoft Teams notifications                  |

---

## Demo Accounts

| Role    | Email                    | Password     | Access                          |
|---------|--------------------------|--------------|----------------------------------|
| Admin   | admin@siem.local         | admin123     | Full access                      |
| Analyst | analyst@siem.local       | analyst123   | Investigate alerts, create cases |
| Manager | manager@siem.local       | manager123   | Analytics, audit log, users      |
| Viewer  | viewer@siem.local        | viewer123    | Read-only                        |

---

## Troubleshooting

**CORS errors in browser console**
→ Check `CORS_ORIGIN` in backend matches your Vercel URL exactly (no trailing slash, correct protocol).

**WebSocket shows "Offline"**
→ Ensure your hosting platform supports WebSocket (both Railway and Render do on paid plans; Render free tier may sleep).

**Blank page after deploy**
→ Check Vercel build logs. Ensure `VITE_API_BASE_URL` is set before building.

**Backend crashes on start**
→ Check Railway/Render logs. Common cause: missing `NODE_ENV=production` or port conflict.
