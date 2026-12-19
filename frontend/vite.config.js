import { defineConfig } from 'vite'
export default defineConfig({
  build: {
    assetsInlineLimit: 100000,
    chunkSizeWarningLimit: 900,
    modulePreload: false,
    rollupOptions: {
      output: { entryFileNames: 'app.js', assetFileNames: '[name][extname]' },
    },
  },
  esbuild: { jsx: 'automatic' },
})
