import { useState } from 'react';
import { authenticate, DEMO_CREDENTIALS } from '../auth';
import ThemeToggle from '../components/ThemeToggle';
import './LoginPage.css';

function LoginPage({ onLogin, isDark, toggleTheme }) {
  const [email, setEmail]     = useState('');
  const [password, setPassword] = useState('');
  const [loading, setLoading] = useState(false);
  const [error, setError]     = useState('');

  const handleSubmit = async (e) => {
    e.preventDefault();
    setError('');
    if (!email || !password) return;

    setLoading(true);
    await new Promise((r) => setTimeout(r, 500)); // brief UX delay

    const user = authenticate(email, password);
    setLoading(false);

    if (user) {
      onLogin({ ...user, password });
    } else {
      setError('Invalid email or password.');
    }
  };

  const fillDemo = (cred) => {
    setEmail(cred.email);
    setPassword(cred.password);
    setError('');
  };

  return (
    <div className="login-container">
      <div className="login-card">

        {/* Theme toggle — top-right corner */}
        <div className="login-theme-toggle">
          <ThemeToggle isDark={isDark} onToggle={toggleTheme} compact />
        </div>

        <div className="login-header">
          <div className="logo-icon">
            <svg width="28" height="28" viewBox="0 0 24 24" fill="none">
              <path d="M12 2L2 7L12 12L22 7L12 2Z" stroke="white" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"/>
              <path d="M2 17L12 22L22 17" stroke="white" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"/>
              <path d="M2 12L12 17L22 12" stroke="white" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"/>
            </svg>
          </div>
          <h1>SIEM Dashboard</h1>
          <p>Security Information &amp; Event Management</p>
        </div>

        <form onSubmit={handleSubmit} className="login-form">
          <div className="form-group">
            <label htmlFor="email">Email Address</label>
            <input
              id="email"
              type="email"
              value={email}
              onChange={(e) => { setEmail(e.target.value); setError(''); }}
              placeholder="admin@siem.local"
              required
              autoComplete="email"
            />
          </div>

          <div className="form-group">
            <label htmlFor="password">Password</label>
            <input
              id="password"
              type="password"
              value={password}
              onChange={(e) => { setPassword(e.target.value); setError(''); }}
              placeholder="••••••••"
              required
              autoComplete="current-password"
            />
          </div>

          {error && (
            <div className="login-error" role="alert">
              <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
                <circle cx="12" cy="12" r="10"/><line x1="12" y1="8" x2="12" y2="12"/>
                <line x1="12" y1="16" x2="12.01" y2="16"/>
              </svg>
              {error}
            </div>
          )}

          <button type="submit" className="login-button" disabled={loading}>
            {loading ? 'Signing in…' : 'Sign In'}
          </button>
        </form>

        {/* Demo credential quick-fill */}
        <div className="login-demo">
          <p className="login-demo-label">Demo accounts</p>
          <div className="login-demo-cards">
            {DEMO_CREDENTIALS.map((cred) => (
              <button
                key={cred.role}
                type="button"
                className="demo-card"
                onClick={() => fillDemo(cred)}
              >
                <span className={`demo-role-badge ${cred.role.toLowerCase()}`}>
                  {cred.role}
                </span>
                <span className="demo-email">{cred.email}</span>
              </button>
            ))}
          </div>
        </div>

      </div>
    </div>
  );
}

export default LoginPage;
