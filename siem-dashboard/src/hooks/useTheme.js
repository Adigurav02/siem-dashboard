/**
 * useTheme
 * Manages light/dark theme preference.
 *
 * - Reads initial value from localStorage (key: "siem-theme")
 * - Falls back to the OS preference (prefers-color-scheme)
 * - Writes the chosen value to localStorage on every change
 * - Applies `data-theme="dark"` to <html> so CSS variables take effect
 *
 * Returns: { theme, toggleTheme, isDark }
 */

import { useState, useEffect, useCallback } from 'react';

const STORAGE_KEY = 'siem-theme';

function getInitialTheme() {
  try {
    const stored = localStorage.getItem(STORAGE_KEY);
    if (stored === 'dark' || stored === 'light') return stored;
  } catch { /* localStorage blocked */ }

  // Fall back to OS preference
  if (window.matchMedia?.('(prefers-color-scheme: dark)').matches) return 'dark';
  return 'light';
}

function applyTheme(theme) {
  document.documentElement.setAttribute('data-theme', theme);
}

export function useTheme() {
  const [theme, setTheme] = useState(() => {
    const t = getInitialTheme();
    applyTheme(t);
    return t;
  });

  // Keep <html data-theme> in sync whenever theme changes
  useEffect(() => {
    applyTheme(theme);
    try { localStorage.setItem(STORAGE_KEY, theme); } catch { /* ignore */ }
  }, [theme]);

  const toggleTheme = useCallback(() => {
    setTheme((t) => (t === 'light' ? 'dark' : 'light'));
  }, []);

  return { theme, toggleTheme, isDark: theme === 'dark' };
}
