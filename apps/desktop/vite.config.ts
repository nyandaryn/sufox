import { fileURLToPath } from 'node:url';
import tailwindcss from '@tailwindcss/vite';
import react from '@vitejs/plugin-react';
import { defineConfig } from 'vite';

export default defineConfig({
  plugins: [react(), tailwindcss()],
  // Relative asset paths: the bundle is served by Tauri's own protocol.
  base: './',
  resolve: {
    alias: {
      // The only runtime code shared with the broker: how a command is rendered for a human.
      '@sufox/text': fileURLToPath(new URL('../../packages/shared/src/display.ts', import.meta.url)),
    },
  },
  server: { host: '127.0.0.1', port: 5199, strictPort: true },
  build: { target: 'es2022', outDir: 'dist', emptyOutDir: true, sourcemap: false },
});
