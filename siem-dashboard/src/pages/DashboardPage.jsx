import { useState, useEffect, useRef, lazy, Suspense, useMemo, useCallback } from 'react';
import Navbar from '../components/Navbar';
import Sidebar from '../components/Sidebar';
import { can } from '../auth';
import socket from '../services/socket';
import './DashboardPage.css';

const DashboardContent  = lazy(() => import('../components/DashboardContent'));
const AlertsContent     = lazy(() => import('../components/AlertsContent'));
const LogsContent       = lazy(() => import('../components/LogsContent'));
const RulesContent      = lazy(() => import('../components/RulesContent'));
const AnalyticsContent  = lazy(() => import('../components/AnalyticsContent'));
const IncidentTimeline  = lazy(() => import('../components/IncidentTimeline'));
const SettingsContent   = lazy(() => import('../components/SettingsContent'));
const CasesContent      = lazy(() => import('../components/CasesContent'));
const AuditContent      = lazy(() => import('../components/AuditContent'));
const UserManagement    = lazy(() => import('../components/UserManagement'));

// Map each view to the permission required to access it.
// null = any authenticated user.
const VIEW_PERMISSIONS = {
  dashboard: 'canViewDashboard',
  alerts:    'canViewAlerts',
  logs:      'canViewLogs',
  rules:     'canViewRules',
  analytics: 'canViewAnalytics',
  timeline:  'canViewTimeline',
  cases:     'canViewCases',
  audit:     'canViewAuditLog',
  users:     'canManageUsers',
  settings:  'canViewSettings',
};

function ContentFallback() {
  return (
    <div className="card" style={{ padding: 'var(--space-6)' }}>
      Loading view...
    </div>
  );
}

/** Shown when a user navigates to a view they don't have permission for. */
function AccessDenied({ view, userRole }) {
  return (
    <div className="access-denied-container">
      <div className="access-denied-icon">
        <svg width="48" height="48" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.5">
          <circle cx="12" cy="12" r="10"/>
          <line x1="4.93" y1="4.93" x2="19.07" y2="19.07"/>
        </svg>
      </div>
      <h2 className="access-denied-title">Access Denied</h2>
      <p className="access-denied-msg">
        Your role <strong>{userRole}</strong> does not have permission to view{' '}
        <strong>{view}</strong>.
      </p>
      <p className="access-denied-hint">
        Contact your administrator to request elevated access.
      </p>
    </div>
  );
}

function DashboardPage({ user, onLogout, onNewAlert, triggerTest, isDark, toggleTheme }) {
  const [activeView, setActiveView] = useState('dashboard');
  const [wsConnected, setWsConnected] = useState(socket.connected);
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  const onNavigate = useCallback((view) => setActiveView(view), []);

  useEffect(() => {
    const onConnect    = () => setWsConnected(true);
    const onDisconnect = () => setWsConnected(false);
    socket.on('connect',    onConnect);
    socket.on('disconnect', onDisconnect);
    return () => {
      socket.off('connect',    onConnect);
      socket.off('disconnect', onDisconnect);
    };
  }, []);

  // Close mobile menu on resize to desktop
  useEffect(() => {
    const handler = () => {
      if (window.innerWidth > 768) setMobileMenuOpen(false);
    };
    window.addEventListener('resize', handler);
    return () => window.removeEventListener('resize', handler);
  }, []);

  // Keep callbacks in refs so the memoized content never remounts
  const onNewAlertRef  = useRef(onNewAlert);
  const triggerTestRef = useRef(triggerTest);
  useEffect(() => { onNewAlertRef.current  = onNewAlert;  }, [onNewAlert]);
  useEffect(() => { triggerTestRef.current = triggerTest; }, [triggerTest]);

  const stableTriggerTest = useCallback(() => triggerTestRef.current?.(), []);
  const stableOnNewAlert  = useCallback((a) => onNewAlertRef.current?.(a), []);

  // Check if the user can access the requested view
  const requiredPerm = VIEW_PERMISSIONS[activeView];
  const hasAccess    = !requiredPerm || can(user, requiredPerm);

  const content = useMemo(() => {
    // Show access denied inline (don't redirect — let user see why)
    if (!hasAccess) {
      return <AccessDenied view={activeView} userRole={user?.role} />;
    }

    switch (activeView) {
      case 'dashboard': return <DashboardContent  user={user} onNavigate={onNavigate} />;
      case 'alerts':    return <AlertsContent     user={user} onNewAlert={stableOnNewAlert} triggerTest={stableTriggerTest} onNavigate={onNavigate} />;
      case 'logs':      return <LogsContent       user={user} />;
      case 'rules':     return <RulesContent      user={user} />;
      case 'analytics': return <AnalyticsContent  user={user} />;
      case 'timeline':  return <IncidentTimeline  user={user} />;
      case 'cases':     return <CasesContent      user={user} onNavigate={onNavigate} />;
      case 'audit':     return <AuditContent      user={user} />;
      case 'users':     return <UserManagement    user={user} />;
      case 'settings':  return <SettingsContent   user={user} />;
      default:          return <DashboardContent  user={user} />;
    }
  }, [activeView, hasAccess, user, stableOnNewAlert, onNavigate, stableTriggerTest]);

  return (
    <div className="dashboard-page">
      <Navbar
        user={user}
        onLogout={onLogout}
        wsConnected={wsConnected}
        isDark={isDark}
        toggleTheme={toggleTheme}
        onMenuToggle={() => setMobileMenuOpen((v) => !v)}
      />
      <div className="dashboard-layout">
        <Sidebar
          activeView={activeView}
          setActiveView={setActiveView}
          user={user}
          mobileOpen={mobileMenuOpen}
          onMobileClose={() => setMobileMenuOpen(false)}
        />
        <main className="main-content">
          <Suspense fallback={<ContentFallback />}>
            {content}
          </Suspense>
        </main>
      </div>
    </div>
  );
}

export default DashboardPage;
