import { useState, useEffect, useRef, memo, useCallback } from 'react';
import './ToastContainer.css';

const SEV_META = {
  critical: { color: 'var(--color-red)',    bg: 'var(--color-red-light)',    icon: '🔴', label: 'CRITICAL' },
  high:     { color: '#f97316',             bg: '#fff4ee',                   icon: '🟠', label: 'HIGH'     },
  medium:   { color: 'var(--color-amber)',  bg: 'var(--color-amber-light)',  icon: '🟡', label: 'MEDIUM'   },
  low:      { color: 'var(--color-blue)',   bg: 'var(--color-blue-light)',   icon: '🔵', label: 'LOW'      },
};

// Duration must match the CSS toastOut animation duration
const EXIT_DURATION_MS = 280;

const Toast = memo(function Toast({ toast, onDismiss }) {
  const meta       = SEV_META[toast.severity] || SEV_META.medium;
  const timerRef   = useRef(null);
  const [exiting, setExiting] = useState(false);

  // Trigger the exit animation, then call the real dismiss after it finishes
  const handleDismiss = useCallback(() => {
    if (exiting) return;
    setExiting(true);
    setTimeout(() => onDismiss(toast.id), EXIT_DURATION_MS);
  }, [exiting, onDismiss, toast.id]);

  useEffect(() => {
    timerRef.current = setTimeout(handleDismiss, 6000);
    return () => clearTimeout(timerRef.current);
  }, [handleDismiss]);

  return (
    <div
      className={`toast${exiting ? ' toast-exiting' : ''}`}
      style={{ '--toast-accent': meta.color, '--toast-bg': meta.bg }}
      role="alert"
      aria-live="assertive"
    >
      <div className="toast-accent-bar" />
      <div className="toast-icon">{meta.icon}</div>

      <div className="toast-body">
        <div className="toast-header">
          <span className="toast-badge" style={{ color: meta.color, background: meta.bg }}>
            {meta.label}
          </span>
          {toast.aiDetected && <span className="toast-ai-badge">🤖 AI</span>}
          <span className="toast-time">just now</span>
        </div>
        <p className="toast-title">{toast.title}</p>
        <p className="toast-source">{toast.source}</p>
      </div>

      <button className="toast-close" onClick={handleDismiss} aria-label="Dismiss">
        <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5">
          <line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/>
        </svg>
      </button>
    </div>
  );
});

export default function ToastContainer({ toasts, onDismiss }) {
  if (toasts.length === 0) return null;

  return (
    <div className="toast-container" aria-label="Notifications">
      {toasts.map((t) => (
        <Toast key={t.id} toast={t} onDismiss={onDismiss} />
      ))}
    </div>
  );
}
