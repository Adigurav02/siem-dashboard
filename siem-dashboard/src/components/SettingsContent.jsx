import { useState, useCallback, useEffect } from 'react';
import './SettingsContent.css';

const SECTIONS = [
  {
    title: 'General',
    desc: 'Display and data preferences',
    icon: { bg: 'var(--color-blue-light)', color: 'var(--color-blue)', emoji: '⚙️' },
    rows: [
      { id: 'refreshRate', label: 'Dashboard Refresh Rate', desc: 'How often to pull fresh data', type: 'select', options: ['30 seconds', '1 minute', '5 minutes', 'Manual'], defaultValue: '30 seconds' },
      { id: 'timezone',    label: 'Time Zone',              desc: 'Display timestamps in your local zone', type: 'select', options: ['UTC', 'EST (UTC-5)', 'PST (UTC-8)', 'GMT'], defaultValue: 'UTC' },
      { id: 'dateFormat',  label: 'Date Format',            desc: 'Choose your preferred date format', type: 'select', options: ['MM/DD/YYYY', 'DD/MM/YYYY', 'YYYY-MM-DD'], defaultValue: 'MM/DD/YYYY' },
    ],
  },
  {
    title: 'Notifications',
    desc: 'Alert and notification settings',
    icon: { bg: 'var(--color-amber-light)', color: 'var(--color-amber)', emoji: '🔔' },
    rows: [
      { id: 'emailNotif',   label: 'Email Notifications', desc: 'Receive security alerts via email',    type: 'toggle', defaultChecked: true  },
      { id: 'criticalOnly', label: 'Critical Alerts Only', desc: 'Only notify for critical severity',   type: 'toggle', defaultChecked: false },
      { id: 'soundNotif',   label: 'Sound Notifications',  desc: 'Play a sound when new alerts arrive', type: 'toggle', defaultChecked: true  },
    ],
  },
  {
    title: 'Security',
    desc: 'Account and access controls',
    icon: { bg: 'var(--color-red-light)', color: 'var(--color-red)', emoji: '🔒' },
    rows: [
      { id: 'twoFactor',      label: 'Two-Factor Authentication', desc: 'Add an extra layer of account security', type: 'action', actionLabel: 'Enable 2FA' },
      { id: 'sessionTimeout', label: 'Session Timeout',           desc: 'Auto-logout after inactivity',           type: 'select', options: ['15 minutes', '30 minutes', '1 hour', 'Never'], defaultValue: '30 minutes' },
      { id: 'changePassword', label: 'Change Password',           desc: 'Update your account password',           type: 'action', actionLabel: 'Change' },
    ],
  },
  {
    title: 'Data Retention',
    desc: 'Storage and history policies',
    icon: { bg: 'var(--color-green-light)', color: 'var(--color-green)', emoji: '🗄️' },
    rows: [
      { id: 'logRetention',   label: 'Log Retention Period', desc: 'How long to keep raw system logs',      type: 'select', options: ['7 days', '30 days', '90 days', '1 year'], defaultValue: '30 days' },
      { id: 'alertRetention', label: 'Alert History',        desc: 'Retention period for resolved alerts',  type: 'select', options: ['30 days', '90 days', '6 months', '1 year'], defaultValue: '90 days' },
    ],
  },
];

function SettingsContent() {
  // Initialize state from defaults
  const [settings, setSettings] = useState(() => {
    const initial = {};
    SECTIONS.forEach((section) => {
      section.rows.forEach((row) => {
        if (row.type === 'select') {
          initial[row.id] = row.defaultValue ?? row.options[0];
        } else if (row.type === 'toggle') {
          initial[row.id] = row.defaultChecked ?? false;
        }
      });
    });
    return initial;
  });

  const [toast, setToast] = useState(null); // { type, msg }
  const [hasChanges, setHasChanges] = useState(false);

  // Auto-dismiss toast after 3s
  useEffect(() => {
    if (!toast) return;
    const t = setTimeout(() => setToast(null), 3000);
    return () => clearTimeout(t);
  }, [toast]);

  const handleSelectChange = useCallback((id, value) => {
    setSettings((prev) => ({ ...prev, [id]: value }));
    setHasChanges(true);
  }, []);

  const handleToggleChange = useCallback((id, checked) => {
    setSettings((prev) => ({ ...prev, [id]: checked }));
    setHasChanges(true);
  }, []);

  const handleActionClick = useCallback((id) => {
    if (id === 'twoFactor') {
      setToast({ type: 'info', msg: '2FA setup would open here (not implemented in demo)' });
    } else if (id === 'changePassword') {
      setToast({ type: 'info', msg: 'Password change dialog would open here (not implemented in demo)' });
    }
  }, []);

  const handleSave = useCallback(() => {
    // In a real app, this would POST to /api/settings
    console.log('Saving settings:', settings);
    setToast({ type: 'success', msg: 'Settings saved successfully!' });
    setHasChanges(false);
    
    // Simulate API call
    setTimeout(() => {
      console.log('Settings persisted to backend');
    }, 500);
  }, [settings]);

  const handleCancel = useCallback(() => {
    // Reset to defaults (in a real app, fetch from backend)
    const initial = {};
    SECTIONS.forEach((section) => {
      section.rows.forEach((row) => {
        if (row.type === 'select') {
          initial[row.id] = row.defaultValue ?? row.options[0];
        } else if (row.type === 'toggle') {
          initial[row.id] = row.defaultChecked ?? false;
        }
      });
    });
    setSettings(initial);
    setHasChanges(false);
    setToast({ type: 'info', msg: 'Changes discarded' });
  }, []);

  return (
    <div className="settings-content">

      {/* ── Toast notification ── */}
      {toast && (
        <div className={`settings-toast settings-toast-${toast.type}`} role="alert">
          {toast.type === 'success' && (
            <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5">
              <polyline points="20 6 9 17 4 12"/>
            </svg>
          )}
          {toast.type === 'info' && (
            <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
              <circle cx="12" cy="12" r="10"/><line x1="12" y1="8" x2="12" y2="12"/>
              <line x1="12" y1="16" x2="12.01" y2="16"/>
            </svg>
          )}
          {toast.msg}
          <button className="settings-toast-close" onClick={() => setToast(null)}>×</button>
        </div>
      )}

      {/* ── Header ── */}
      <div className="page-header">
        <div className="page-header-text">
          <h1>Settings</h1>
          <p>Configure your SIEM dashboard preferences</p>
        </div>
      </div>

      {/* ── Cards ── */}
      <div className="settings-grid">
        {SECTIONS.map((section) => (
          <div key={section.title} className="settings-card">
            <div className="settings-card-header">
              <div
                className="settings-card-icon"
                style={{ background: section.icon.bg, color: section.icon.color }}
              >
                {section.icon.emoji}
              </div>
              <div>
                <h2>{section.title}</h2>
                <p>{section.desc}</p>
              </div>
            </div>

            <div className="settings-rows">
              {section.rows.map((row) => (
                <div key={row.id} className="setting-row">
                  <div className="setting-info">
                    <label>{row.label}</label>
                    <p>{row.desc}</p>
                  </div>

                  {row.type === 'select' && (
                    <select
                      className="setting-select"
                      value={settings[row.id] ?? row.defaultValue ?? row.options[0]}
                      onChange={(e) => handleSelectChange(row.id, e.target.value)}
                    >
                      {row.options.map((o) => <option key={o} value={o}>{o}</option>)}
                    </select>
                  )}

                  {row.type === 'toggle' && (
                    <label className="toggle">
                      <input
                        type="checkbox"
                        checked={settings[row.id] ?? row.defaultChecked ?? false}
                        onChange={(e) => handleToggleChange(row.id, e.target.checked)}
                      />
                      <span className="toggle-track" />
                    </label>
                  )}

                  {row.type === 'action' && (
                    <button
                      className="setting-action-btn"
                      onClick={() => handleActionClick(row.id)}
                    >
                      {row.actionLabel}
                    </button>
                  )}
                </div>
              ))}
            </div>
          </div>
        ))}
      </div>

      {/* ── Footer ── */}
      <div className="settings-footer">
        <button className="btn-cancel" onClick={handleCancel} disabled={!hasChanges}>
          Cancel
        </button>
        <button className="btn-save" onClick={handleSave} disabled={!hasChanges}>
          {hasChanges ? 'Save Changes' : 'No Changes'}
        </button>
      </div>

    </div>
  );
}

export default SettingsContent;
