import { useEffect, useRef } from 'react';
import socket from '../services/socket';

/**
 * Subscribe to real-time log events from the backend.
 *
 * Backend emits: { timestamp, log }
 *
 * @param {(log: object, envelope?: object) => void} onNewLog
 */
export function useLogSocket(onNewLog) {
  const cbRef = useRef(onNewLog);
  useEffect(() => { cbRef.current = onNewLog; }, [onNewLog]);

  useEffect(() => {
    const handle = (envelope) => {
      const log = envelope?.log ?? envelope;
      if (!log) return;
      cbRef.current?.(log, envelope);
    };
    socket.on('new_log', handle);
    return () => socket.off('new_log', handle);
  }, []);
}

