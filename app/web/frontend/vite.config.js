import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'

export default defineConfig({
  plugins: [react()],
  base: '/',
  server: {
    port: 3000,
    host: true,
    proxy: {
      '/api': {
        target: 'http://sast-backend:3000',
        changeOrigin: true,
      },
      '/ws': {
        target: 'http://sast-backend:3000',
        ws: true,
        changeOrigin: true,
      },
      '/rules': {
        target: 'http://sast-backend:3000',
        changeOrigin: true,
      },
      '/upload': {
        target: 'http://sast-backend:3000',
        changeOrigin: true,
      },
      '/report': {
        target: 'http://sast-backend:3000',
        changeOrigin: true,
      }
    }
  },
  build: {
    outDir: 'dist',
    sourcemap: false,
    chunkSizeWarningLimit: 700,
    rollupOptions: {
      output: {
        manualChunks(id) {
          if (!id.includes('node_modules')) {
            return undefined
          }
          if (id.includes('react-router')) {
            return 'router'
          }
          if (id.includes('react-markdown') || id.includes('remark-gfm')) {
            return 'markdown'
          }
          if (id.includes('react-icons')) {
            return 'icons'
          }
          if (id.includes('react') || id.includes('scheduler')) {
            return 'react-vendor'
          }
          if (id.includes('axios')) {
            return 'http'
          }
          return 'vendor'
        }
      }
    }
  },
  preview: {
    port: 3000,
    host: true
  }
})
