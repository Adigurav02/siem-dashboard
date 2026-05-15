import { useState, useCallback } from 'react';
import LandingPage from './pages/LandingPage';
import DashboardPage from './pages/DashboardPage';
import ToastContainer from './components/ToastContainer';
import ErrorBoundary from './components/ErrorBoundary';
import { useAlertSocket } from './hooks/useAlertSocket';
import { useTheme } from './hooks/useTheme';
import { recordLogin, recordLogout } from './services/api';
import socket from './services/socket';
import './App.css';

let toastIdCounter = 0;

function App() {
  const [user,   setUser]   = useState(null);
  const [toasts, setToasts] = useState([]);
  const { isDark, toggleTheme } = useTheme();

  const handleNewAlert = useCallback((alert) => {
    setToasts((prev) => [
      { ...alert, id: ++toastIdCounter },
      ...prev.slice(0, 4),
    ]);
  }, []);

  const dismissToast = useCallback((id) => {
    setToasts((prev) => prev.filter((t) => t.id !== id));
  }, []);

  const { triggerTest } = useAlertSocket(handleNewAlert);

  const handleLogin = useCallback(async (loggedInUser) => {
    const result = await recordLogin(loggedInUser);
    if (result.success && result.data?.user) {
      setUser(result.data.user);
      socket.auth = { ...(socket.auth ?? {}), token: result.data.token ?? null };
      if (!socket.connected) socket.connect();
      return;
    }
    // Backend offline or auth not required — use local auth result
    setUser(loggedInUser);
    if (!socket.connected) socket.connect();
  }, []);

  const handleLogout = useCallback(() => {
    if (user) recordLogout(user);
    socket.auth = { ...(socket.auth ?? {}), token: null };
    socket.disconnect();
    setUser(null);
  }, [user]);

  return (
    <ErrorBoundary>
      <div className="app">
        {!user ? (
          <LandingPage
            onLogin={handleLogin}
            isDark={isDark}
            toggleTheme={toggleTheme}
          />
        ) : (
          <DashboardPage
            user={user}
            onLogout={handleLogout}
            onNewAlert={handleNewAlert}
            triggerTest={triggerTest}
            isDark={isDark}
            toggleTheme={toggleTheme}
          />
        )}

        <ToastContainer toasts={toasts} onDismiss={dismissToast} />
      </div>
    </ErrorBoundary>
  );
}

export default App;
