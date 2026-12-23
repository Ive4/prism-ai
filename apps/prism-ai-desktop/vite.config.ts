import { defineConfig, loadEnv } from 'vite';
import react from '@vitejs/plugin-react';

export default defineConfig(({ mode }) => {
  const env = loadEnv(mode, process.cwd(), '');
  const apiTarget = env.VITE_PRISM_API_TARGET || process.env.VITE_PRISM_API_TARGET || 'http://127.0.0.1:41234';
  const apiToken = env.VITE_PRISM_API_TOKEN || process.env.VITE_PRISM_API_TOKEN || '';

  return {
    plugins: [react()],
    clearScreen: false,
    server: {
      port: 5173,
      strictPort: true,
      proxy: {
        '/v1': {
          target: apiTarget,
          changeOrigin: true,
          configure: (proxy) => {
            proxy.on('proxyReq', (proxyReq) => {
              // security.rs rejects any request containing an Origin header.
              proxyReq.removeHeader('origin');
              if (apiToken) {
                proxyReq.setHeader('authorization', `Bearer ${apiToken}`);
              }
            });
          },
        },
      },
    },
    build: {
      outDir: 'dist',
      emptyOutDir: true,
    },
  };
});
