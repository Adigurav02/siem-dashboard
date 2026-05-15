import { useState } from 'react';
import ThemeToggle from './ThemeToggle';
import { ROLE_META } from '../auth';
import './Navbar.css';

function Navbar({ user, onLogout, wsConnected, isDark, toggleTheme, onMenuToggle }) {
  const [searchOpen, setSearchOpen] = useState(false);
  const roleMeta = ROLE_META?.[user?.role] ?? { color: '#6b7280', bg: '#f3f4f6', label: user?.role };

  return (
    <nav className="navbar">
      {/* ── Left: hamburger + brand ── */}
      <div className="navbar-left">
        <button className="navbar-menu-btn" onClick={onMenuToggle} aria-label="Toggle menu">
          <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5" strokeLinecap="round">
            <line x1="3" y1="6"  x2="21" y2="6"/>
            <line x1="3" y1="12" x2="21" y2="12"/>
            <line x1="3" y1="18" x2="21" y2="18"/>
          </svg>
        </button>

        <div className="navbar-brand">
          <div className="navbar-logo">
            <svg width="18" height="18" viewBox="0 0 24 24" fill="none">
              <path d="M12 2L2 7L12 12L22 7L12 2Z"  stroke="white" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"/>
              <path d="M2 17L12 22L22 17"            stroke="white" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"/>
              <path d="M2 12L12 17L22 12"            stroke="white" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"/>
            </svg>
          </div>
          <div className="navbar-brand-text">
            <span className="navbar-title">SIEM Dashboard</span>
            <span className="navbar-subtitle">Security Operations Center</span>
          </div>
        </div>
      </div>

      {/* ── Center: search ── */}
      <div className={`navbar-search-wrap${searchOpen ? ' open' : ''}`}>
        <div className="navbar-search">
          <svg className="navbar-search-icon" width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
            <circle cx="11" cy="11" r="8"/>
            <line x1="21" y1="21" x2="16.65" y2="16.65"/>
          </svg>
          <input
            type="text"
            placeholder="Search alerts, IPs, events…"
            className="navbar-search-input"
            onFocus={() => setSearchOpen(true)}
            onBlur={() => setSearchOpen(false)}
            aria-label="Global search"
          />
          <kbd className="navbar-search-kbd">⌘K</kbd>
        </div>
      </div>

      {/* ── Right: status + actions + user ── */}
      <div className="navbar-right">
        {/* WS status */}
        <div className={`navbar-live-badge ${wsConnected ? 'live' : 'offline'}`}>
          <span className={`live-dot ${wsConnected ? '' : 'offline'}`} />
          <span className="live-label">{wsConnected ? 'Live' : 'Offline'}</span>
        </div>

        {/* Notification bell */}
        <button className="navbar-icon-btn" aria-label="Notifications" title="Notifications">
          <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
            <path d="M18 8A6 6 0 0 0 6 8c0 7-3 9-3 9h18s-3-2-3-9"/>
            <path d="M13.73 21a2 2 0 0 1-3.46 0"/>
          </svg>
          <span className="navbar-notif-dot" />
        </button>

        <div className="navbar-divider" />

        {/* Theme toggle */}
        <ThemeToggle isDark={isDark} onToggle={toggleTheme} />

        <div className="navbar-divider" />

        {/* User */}
        <div className="navbar-user">
          <div className="navbar-avatar" style={{ '--avatar-color': roleMeta.color }}>
            {user?.initials ?? 'U'}
          </div>
          <div className="navbar-user-info">
            <span className="navbar-username">{user?.name ?? 'User'}</span>
            <span className="navbar-role-badge" style={{ color: roleMeta.color, background: roleMeta.bg }}>
              {roleMeta.label ?? user?.role}
            </span>
          </div>
        </div>

        {/* Logout */}
        <button className="logout-button" onClick={onLogout} title="Sign out">
          <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
            <path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4"/>
            <polyline points="16 17 21 12 16 7"/>
            <line x1="21" y1="12" x2="9" y2="12"/>
          </svg>
          <span className="logout-text">Sign out</span>
        </button>
      </div>
    </nav>
  );
}

export default Navbar;
