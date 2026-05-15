import { io } from 'socket.io-client';

// Use VITE_ env variable in production; fall back to localhost for dev
const WS_URL = import.meta.env.VITE_WS_URL ?? 'http://localhost:3001';

// Single shared socket instance for the whole app.
// autoConnect: false — we connect manually after login so the auth token
// is already set in socket.auth before the handshake.
const socket = io(WS_URL, {
  autoConnect: false,
  reconnectionDelay: 2000,
  reconnectionAttempts: 10,
  auth: {
    token: localStorage.getItem('siem_auth_token') ?? null,
  },
});

socket.on('connect',    () => console.log('🔌 WebSocket connected'));
socket.on('disconnect', () => console.log('🔌 WebSocket disconnected'));
socket.on('connect_error', (err) => console.warn('WebSocket error:', err.message));

export default socket;
