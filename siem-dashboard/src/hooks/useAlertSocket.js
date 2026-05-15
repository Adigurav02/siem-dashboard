import { useEffect, useCallback, useRef } from 'react';
import socket from '../services/socket';

/**
 * Subscribe to real-time alert events from the backend.
 *
 * @param {(alert: object) => void} onNewAlert  Called with each incoming alert
 * @param {(patch: object) => void} onAlertUpdated Called when an alert is deduplicated/updated
 * @returns {{ connected: boolean, triggerTest: () => void }}
 */
export function useAlertSocket(onNewAlert, onAlertUpdated = null) {
  const callbackRef = useRef(onNewAlert);
  const updateCallbackRef = useRef(onAlertUpdated);
  const seenSeqRef = useRef(new Set());
  const recentCreateRef = useRef(new Map());
  const recentUpdateRef = useRef(new Map());

  useEffect(() => { callbackRef.current = onNewAlert; }, [onNewAlert]);
  useEffect(() => { updateCallbackRef.current = onAlertUpdated; }, [onAlertUpdated]);

  useEffect(() => {
    const shouldProcess = (cacheMap, key) => {
      const now = Date.now();
      const last = cacheMap.get(key) ?? 0;
      cacheMap.set(key, now);
      for (const [k, ts] of cacheMap.entries()) {
        if (now - ts > 5000) cacheMap.delete(k);
      }
      return now - last > 250;
    };

    const handleCreated = (alert) => {
      const key = `create:${alert?.id ?? 'unknown'}`;
      if (!shouldProcess(recentCreateRef.current, key)) return;
      callbackRef.current?.(alert);
    };
    const handleUpdated = (patch) => {
      const key = `update:${patch?.id ?? 'unknown'}:${patch?.count ?? ''}`;
      if (!shouldProcess(recentUpdateRef.current, key)) return;
      updateCallbackRef.current?.(patch);
    };
    const handleEnvelope = (event) => {
      if (!event?.seq || seenSeqRef.current.has(event.seq)) return;
      seenSeqRef.current.add(event.seq);
      if (seenSeqRef.current.size > 1000) {
        const keep = [...seenSeqRef.current].slice(-500);
        seenSeqRef.current.clear();
        for (const seq of keep) seenSeqRef.current.add(seq);
      }
      if (event.kind === 'created' && event.alert) callbackRef.current?.(event.alert);
      if (event.kind === 'updated' && event.patch) updateCallbackRef.current?.(event.patch);
    };

    socket.on('new_alert', handleCreated);       // backward compatibility
    socket.on('alert_updated', handleUpdated);   // backward compatibility
    socket.on('alert_event', handleEnvelope);    // canonical scalable stream
    return () => {
      socket.off('new_alert', handleCreated);
      socket.off('alert_updated', handleUpdated);
      socket.off('alert_event', handleEnvelope);
    };
  }, []); // mount/unmount only

  const triggerTest = useCallback(() => {
    socket.emit('trigger_test_alert');
  }, []);

  return { triggerTest };
}
