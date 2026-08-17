import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'

export default defineConfig({
  plugins: [react()],
  build: {
    outDir: '../internal/app/panel',
    emptyOutDir: true,
    rollupOptions: { output: { entryFileNames: 'assets/index.js', assetFileNames: 'assets/index.[ext]' } },
  },
  server: { proxy: { '/v1': 'http://127.0.0.1:3030' } },
})
