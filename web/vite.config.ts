import { defineConfig } from 'vitest/config';
import react from '@vitejs/plugin-react';

// The manager is embedded into the Go binary (internal/webui, go:embed dist).
// Everything must be same-origin: no CDN, no web fonts, no data: URIs (the
// server CSP is default-src 'self').
export default defineConfig({
  plugins: [react()],
  base: '/',
  build: {
    outDir: '../internal/webui/dist',
    emptyOutDir: true,
    assetsInlineLimit: 0,
    sourcemap: false,
    modulePreload: { polyfill: false },
  },
  server: {
    proxy: {
      '/api': { target: 'https://localhost:8443', secure: false, changeOrigin: false },
    },
  },
  test: {
    environment: 'jsdom',
    setupFiles: ['./src/test/setup.ts'],
    include: ['src/**/*.test.{ts,tsx}'],
    css: false,
  },
});
