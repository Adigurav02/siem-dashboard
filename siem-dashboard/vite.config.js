import { defineConfig, loadEnv } from 'vite';
import react from '@vitejs/plugin-react';

export default defineConfig(({ mode }) => {
  const env = loadEnv(mode, process.cwd(), '');

  return {
    plugins: [react()],

    // ── Dev server ──────────────────────────────────────────────────────────
    server: {
      port: 5173,
      proxy: {
        '/api': {
          target: env.VITE_API_BASE_URL?.replace('/api', '') ?? 'http://localhost:3001',
          changeOrigin: true,
          secure: false,
        },
        '/socket.io': {
          target: env.VITE_WS_URL ?? 'http://localhost:3001',
          changeOrigin: true,
          ws: true,
        },
      },
    },

    // ── Production build ────────────────────────────────────────────────────
    build: {
      outDir:    'dist',
      sourcemap: false,       // no source leakage in prod
      minify:    'esbuild',
      target:    'es2020',
      chunkSizeWarningLimit: 600,

      rollupOptions: {
        output: {
          manualChunks(id) {
            if (id.includes('node_modules')) {
              if (id.includes('react') || id.includes('react-dom')) return 'react-vendor';
              if (id.includes('socket.io-client'))                   return 'socket-vendor';
              return 'vendor';
            }
          },
          entryFileNames: 'assets/[name]-[hash].js',
          chunkFileNames: 'assets/[name]-[hash].js',
          assetFileNames: 'assets/[name]-[hash][extname]',
        },
      },
    },

    // ── Preview server ──────────────────────────────────────────────────────
    preview: {
      port: 4173,
    },
  };
});
