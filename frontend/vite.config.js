import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';

export default defineConfig({
  plugins: [react()],
  build: { outDir: 'dist', chunkSizeWarningLimit: 4000 },
  server: {
    host: true,
    // Dev only: the backend uses a self-signed cert, so don't verify it here.
    proxy: { '/api': { target: process.env.API_TARGET || 'https://localhost:8443', secure: false } },
  },
});
