/**
 * LandingPage — public-facing page shown before login.
 *
 * Layout:
 *   Left  — hero copy, feature grid, tech stack, GitHub / demo links
 *   Right — login card with demo credential quick-fill
 */

import { useState } from 'react';
import { authenticate, DEMO_CREDENTIALS, ROLE_META } from '../auth';
import ThemeToggle from '../components/ThemeToggle';
import './LandingPage.css';

// ─── Feature list ─────────────────────────────────────────────────────────────

const FEATURES = [
  {
    icon: '🚨',
    title: 'Real-Time Alerts',
    desc:  'Live threat detection via WebSocket push. Critical events surface instantly.',
  },
  {
    icon: '🔐',
    title: 'RBAC Security',
    desc:  'Four-tier role system — Admin, Manager, Analyst, Viewer — with per-route enforcement.',
  },
  {
    icon: '📊',
    title: 'Advanced Analytics',
    desc:  'Attack trends, top attackers, severity distribution, and time-range filtering.',
  },
  {
    icon: '🗂️',
    title: 'Case Management',
    desc:  'Full incident lifecycle: open → investigate → resolve, with comments and PDF reports.',
  },
  {
    icon: '🌐',
    title: 'Threat Intelligence',
    desc:  'IP reputation enrichment via AbuseIPDB / VirusTotal with geo-map visualisation.',
  },
  {
    icon: '⚙️',
    title: 'Detection Engine',
    desc:  'Rule-based + correlation engine with hot-reload, dedup, and false-positive tracking.',
  },
];

// ─── Tech stack ───────────────────────────────────────────────────────────────

const STACK = [
  { label: 'React 19',    color: '#61dafb' },
  { label: 'Node.js',     color: '#68a063' },
  { label: 'Socket.io',   color: '#010101' },
  { label: 'Express',     color: '#000000' },
  { label: 'Vite',        color: '#646cff' },
  { label: 'Elasticsearch', color: '#f04e98' },
];

// ─── Sub-components ───────────────────────────────────────────────────────────

function FeatureCard({ icon, title, desc }) {
  return (
    <div className="lp-feature-card">
      <span className="lp-feature-icon">{icon}</span>
      <div>
        <h3 className="lp-feature-title">{title}</h3>
        <p  className="lp-feature-desc">{desc}</p>
      </div>
    </div>
  );
}

function StackBadge({ label, color }) {
  return (
    <span className="lp-stack-badge" style={{ '--badge-color': color }}>
      {label}
    </span>
  );
}

// ─── Login panel ─────────────────────────────────────────────────────────────

function LoginPanel({ onLogin }) {
  const [email,    setEmail]    = useState('');
  const [password, setPassword] = useState('');
  const [loading,  setLoading]  = useState(false);
  const [error,    setError]    = useState('');

  const handleSubmit = async (e) => {
    e.preventDefault();
    setError('');
    if (!email || !password) return;
    setLoading(true);
    await new Promise((r) => setTimeout(r, 400));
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
    <div className="lp-login-panel">
      <div className="lp-login-header">
        <div className="lp-login-logo">
          <svg width="22" height="22" viewBox="0 0 24 24" fill="none">
            <path d="M12 2L2 7L12 12L22 7L12 2Z"  stroke="white" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"/>
            <path d="M2 17L12 22L22 17"            stroke="white" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"/>
            <path d="M2 12L12 17L22 12"            stroke="white" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"/>
          </svg>
        </div>
        <div>
          <h2 className="lp-login-title">Sign In</h2>
          <p  className="lp-login-sub">Access the SOC dashboard</p>
        </div>
      </div>

      <form onSubmit={handleSubmit} className="lp-login-form">
        <div className="lp-form-group">
          <label htmlFor="lp-email">Email</label>
          <input
            id="lp-email"
            type="email"
            value={email}
            onChange={(e) => { setEmail(e.target.value); setError(''); }}
            placeholder="admin@siem.local"
            required
            autoComplete="email"
          />
        </div>

        <div className="lp-form-group">
          <label htmlFor="lp-password">Password</label>
          <input
            id="lp-password"
            type="password"
            value={password}
            onChange={(e) => { setPassword(e.target.value); setError(''); }}
            placeholder="••••••••"
            required
            autoComplete="current-password"
          />
        </div>

        {error && (
          <div className="lp-login-error" role="alert">
            <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
              <circle cx="12" cy="12" r="10"/>
              <line x1="12" y1="8" x2="12" y2="12"/>
              <line x1="12" y1="16" x2="12.01" y2="16"/>
            </svg>
            {error}
          </div>
        )}

        <button type="submit" className="lp-login-btn" disabled={loading}>
          {loading ? (
            <span className="lp-spinner" />
          ) : (
            <>
              <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
                <path d="M15 3h4a2 2 0 0 1 2 2v14a2 2 0 0 1-2 2h-4"/>
                <polyline points="10 17 15 12 10 7"/>
                <line x1="15" y1="12" x2="3" y2="12"/>
              </svg>
              Sign In
            </>
          )}
        </button>
      </form>

      {/* Demo credential quick-fill */}
      <div className="lp-demo-section">
        <p className="lp-demo-label">
          <span className="lp-demo-line" />
          Try a demo account
          <span className="lp-demo-line" />
        </p>
        <div className="lp-demo-grid">
          {DEMO_CREDENTIALS.map((cred) => {
            const meta = ROLE_META[cred.role.toLowerCase()] ?? {};
            return (
              <button
                key={cred.role}
                type="button"
                className="lp-demo-card"
                onClick={() => fillDemo(cred)}
                title={`Sign in as ${cred.role} — ${cred.hint}`}
              >
                <span
                  className="lp-demo-role"
                  style={{ color: meta.color, background: meta.bg }}
                >
                  {cred.role}
                </span>
                <span className="lp-demo-hint">{cred.hint}</span>
              </button>
            );
          })}
        </div>
      </div>
    </div>
  );
}

// ─── Main component ───────────────────────────────────────────────────────────

export default function LandingPage({ onLogin, isDark, toggleTheme }) {
  // Replace these with your real URLs before deploying
  const GITHUB_URL = import.meta.env.VITE_GITHUB_URL  ?? 'https://github.com';
  const DEMO_URL   = import.meta.env.VITE_DEMO_URL    ?? '#';

  return (
    <div className="lp-root">

      {/* ── Top bar ── */}
      <header className="lp-topbar">
        <div className="lp-topbar-brand">
          <div className="lp-topbar-logo">
            <svg width="18" height="18" viewBox="0 0 24 24" fill="none">
              <path d="M12 2L2 7L12 12L22 7L12 2Z"  stroke="white" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"/>
              <path d="M2 17L12 22L22 17"            stroke="white" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"/>
              <path d="M2 12L12 17L22 12"            stroke="white" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"/>
            </svg>
          </div>
          <span className="lp-topbar-name">SIEM Dashboard</span>
          <span className="lp-topbar-version">v2.1</span>
        </div>

        <div className="lp-topbar-right">
          <a
            href={GITHUB_URL}
            target="_blank"
            rel="noopener noreferrer"
            className="lp-topbar-link"
            aria-label="View source on GitHub"
          >
            {/* GitHub icon */}
            <svg width="16" height="16" viewBox="0 0 24 24" fill="currentColor">
              <path d="M12 2C6.477 2 2 6.484 2 12.017c0 4.425 2.865 8.18 6.839 9.504.5.092.682-.217.682-.483 0-.237-.008-.868-.013-1.703-2.782.605-3.369-1.343-3.369-1.343-.454-1.158-1.11-1.466-1.11-1.466-.908-.62.069-.608.069-.608 1.003.07 1.531 1.032 1.531 1.032.892 1.53 2.341 1.088 2.91.832.092-.647.35-1.088.636-1.338-2.22-.253-4.555-1.113-4.555-4.951 0-1.093.39-1.988 1.029-2.688-.103-.253-.446-1.272.098-2.65 0 0 .84-.27 2.75 1.026A9.564 9.564 0 0 1 12 6.844a9.59 9.59 0 0 1 2.504.337c1.909-1.296 2.747-1.027 2.747-1.027.546 1.379.202 2.398.1 2.651.64.7 1.028 1.595 1.028 2.688 0 3.848-2.339 4.695-4.566 4.943.359.309.678.92.678 1.855 0 1.338-.012 2.419-.012 2.747 0 .268.18.58.688.482A10.02 10.02 0 0 0 22 12.017C22 6.484 17.522 2 12 2z"/>
            </svg>
            GitHub
          </a>
          <ThemeToggle isDark={isDark} onToggle={toggleTheme} compact />
        </div>
      </header>

      {/* ── Main layout ── */}
      <main className="lp-main">

        {/* ── Left: hero + features ── */}
        <section className="lp-hero-section">

          {/* Hero */}
          <div className="lp-hero">
            <div className="lp-hero-badge">
              <span className="lp-live-dot" />
              Live Demo Available
            </div>

            <h1 className="lp-hero-title">
              Enterprise
              <span className="lp-hero-accent"> Security Operations</span>
              <br />Center Dashboard
            </h1>

            <p className="lp-hero-desc">
              A full-stack SIEM platform with real-time threat detection, role-based access
              control, incident case management, and advanced analytics — built to simulate
              enterprise-grade security architecture.
            </p>

            <div className="lp-hero-actions">
              <a
                href={GITHUB_URL}
                target="_blank"
                rel="noopener noreferrer"
                className="lp-btn-outline"
              >
                <svg width="15" height="15" viewBox="0 0 24 24" fill="currentColor">
                  <path d="M12 2C6.477 2 2 6.484 2 12.017c0 4.425 2.865 8.18 6.839 9.504.5.092.682-.217.682-.483 0-.237-.008-.868-.013-1.703-2.782.605-3.369-1.343-3.369-1.343-.454-1.158-1.11-1.466-1.11-1.466-.908-.62.069-.608.069-.608 1.003.07 1.531 1.032 1.531 1.032.892 1.53 2.341 1.088 2.91.832.092-.647.35-1.088.636-1.338-2.22-.253-4.555-1.113-4.555-4.951 0-1.093.39-1.988 1.029-2.688-.103-.253-.446-1.272.098-2.65 0 0 .84-.27 2.75 1.026A9.564 9.564 0 0 1 12 6.844a9.59 9.59 0 0 1 2.504.337c1.909-1.296 2.747-1.027 2.747-1.027.546 1.379.202 2.398.1 2.651.64.7 1.028 1.595 1.028 2.688 0 3.848-2.339 4.695-4.566 4.943.359.309.678.92.678 1.855 0 1.338-.012 2.419-.012 2.747 0 .268.18.58.688.482A10.02 10.02 0 0 0 22 12.017C22 6.484 17.522 2 12 2z"/>
                </svg>
                View Source
              </a>
              <a
                href={DEMO_URL}
                target="_blank"
                rel="noopener noreferrer"
                className="lp-btn-ghost"
              >
                <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
                  <circle cx="12" cy="12" r="10"/>
                  <polygon points="10 8 16 12 10 16 10 8"/>
                </svg>
                Live Demo
              </a>
            </div>
          </div>

          {/* Stats strip */}
          <div className="lp-stats-strip">
            {[
              { value: '10+',  label: 'Detection Rules'  },
              { value: '4',    label: 'RBAC Roles'       },
              { value: 'Live', label: 'WebSocket Alerts' },
              { value: 'PDF',  label: 'Incident Reports' },
            ].map(({ value, label }) => (
              <div key={label} className="lp-stat">
                <span className="lp-stat-value">{value}</span>
                <span className="lp-stat-label">{label}</span>
              </div>
            ))}
          </div>

          {/* Features */}
          <div className="lp-features-grid">
            {FEATURES.map((f) => <FeatureCard key={f.title} {...f} />)}
          </div>

          {/* Tech stack */}
          <div className="lp-stack-row">
            <span className="lp-stack-label">Built with</span>
            {STACK.map((s) => <StackBadge key={s.label} {...s} />)}
          </div>

        </section>

        {/* ── Right: login ── */}
        <aside className="lp-login-section">
          <LoginPanel onLogin={onLogin} />
        </aside>

      </main>

      {/* ── Footer ── */}
      <footer className="lp-footer">
        <span>SIEM Dashboard v2.1 — Portfolio Project</span>
        <a href={GITHUB_URL} target="_blank" rel="noopener noreferrer">
          View on GitHub →
        </a>
      </footer>

    </div>
  );
}
