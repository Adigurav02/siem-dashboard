import { useState, useCallback } from 'react';

/**
 * Manages tooltip state for SVG charts.
 * Returns { tooltip, showTooltip, hideTooltip }
 *
 * tooltip: { visible, x, y, content } | null
 */
export function useChartTooltip() {
  const [tooltip, setTooltip] = useState(null);

  const showTooltip = useCallback((e, content) => {
    const rect = e.currentTarget.closest('svg')?.getBoundingClientRect();
    if (!rect) return;
    setTooltip({
      visible: true,
      x: e.clientX - rect.left,
      y: e.clientY - rect.top,
      content,
    });
  }, []);

  const hideTooltip = useCallback(() => setTooltip(null), []);

  return { tooltip, showTooltip, hideTooltip };
}
