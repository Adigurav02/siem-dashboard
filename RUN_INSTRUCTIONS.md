# 🚀 How to Run the SIEM Dashboard

## Quick Start (3 Steps)

### Step 1: Navigate to the Project
```bash
cd siem-dashboard
```

### Step 2: Start the Development Server
```bash
npm run dev
```

### Step 3: Open in Browser
The terminal will show you the URL (usually `http://localhost:5173`)

Open your browser and visit that URL.

---

## What You'll See

### Login Page
- Enter any email (e.g., `admin@example.com`)
- Enter any password (e.g., `password123`)
- Click "Login"

### Dashboard
After login, you'll see:
- **Top Navigation Bar**: Purple gradient with SIEM Dashboard logo
- **Left Sidebar**: Navigation menu with 4 options
- **Main Content**: Statistics cards, alerts, and activity chart

---

## Navigation Guide

Click on the sidebar items to explore:

1. **📊 Dashboard** - Main overview with stats and recent alerts
2. **🚨 Alerts** - Security alerts table with filtering
3. **📝 Logs** - System logs with search functionality
4. **⚙️ Settings** - Configuration options

---

## Project Structure

```
siem-dashboard/
├── src/
│   ├── components/        # Reusable UI components
│   │   ├── Navbar         # Top navigation
│   │   ├── Sidebar        # Side menu
│   │   ├── StatCard       # Metric cards
│   │   ├── DashboardContent
│   │   ├── AlertsContent
│   │   ├── LogsContent
│   │   └── SettingsContent
│   ├── pages/            # Main page components
│   │   ├── LoginPage     # Authentication page
│   │   └── DashboardPage # Main dashboard layout
│   ├── App.jsx           # Root component
│   └── main.jsx          # Entry point
├── README.md             # Full documentation
├── QUICKSTART.md         # Quick start guide
├── FEATURES.md           # Detailed features list
└── package.json          # Dependencies
```

---

## Key Features

✅ **Clean Light Theme** - Professional white + blue + grey palette  
✅ **Responsive Design** - Works on desktop, tablet, and mobile  
✅ **Login Page** - Minimal, centered card UI  
✅ **Dashboard** - Real-time security monitoring  
✅ **Alerts Management** - Filter and view security alerts  
✅ **System Logs** - Search and filter log entries  
✅ **Settings** - Customize dashboard preferences  

---

## Technology Stack

- **React 18** - Modern UI library
- **Vite** - Fast build tool
- **CSS3** - Custom styling (no frameworks)
- **JavaScript** - ES6+ features

---

## Additional Commands

### Build for Production
```bash
npm run build
```
Creates optimized production files in `dist/` folder

### Preview Production Build
```bash
npm run preview
```
Test the production build locally

### Lint Code
```bash
npm run lint
```
Check code quality with ESLint

---

## Troubleshooting

**Problem**: Port 5173 is already in use  
**Solution**: Vite will automatically use the next available port (5174, 5175, etc.)

**Problem**: Dependencies not installed  
**Solution**: Run `npm install` in the siem-dashboard directory

**Problem**: Page not loading  
**Solution**: Check the terminal for any error messages and ensure the dev server is running

---

## Customization

Want to customize the dashboard?

1. **Colors**: Edit CSS files in `src/components/` and `src/pages/`
2. **Data**: Modify the mock data arrays in component files
3. **Layout**: Adjust grid layouts in CSS files
4. **Features**: Add new components or extend existing ones

---

## Browser Compatibility

✅ Chrome (latest)  
✅ Firefox (latest)  
✅ Safari (latest)  
✅ Edge (latest)  

---

## Need Help?

- Check `README.md` for full documentation
- Review `FEATURES.md` for detailed feature descriptions
- See `QUICKSTART.md` for quick reference

---

**Enjoy your SIEM Dashboard!** 🎉
