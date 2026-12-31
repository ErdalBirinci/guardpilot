import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';
import tailwindcss from '@tailwindcss/vite';

export default defineConfig({
  plugins: [react(), tailwindcss()],
  server: {
    host: '127.0.0.1',
    port: 5175,
    proxy: {
      // Local development only: forward API calls to the self-hosted Fleet server.
      '/api': { target: 'https://127.0.0.1:8443', secure: false, changeOrigin: true },
    },
  },
  build: { outDir: 'dist', emptyOutDir: true },
});
