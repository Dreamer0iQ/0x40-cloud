import { createHash } from 'node:crypto'
import fs from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'

function computePublicSri(relativePath: string): string {
  try {
    const configDir = path.dirname(fileURLToPath(import.meta.url))
    const bytes = fs.readFileSync(path.resolve(configDir, relativePath))
    return `sha384-${createHash('sha384').update(bytes).digest('base64')}`
  } catch {
    return ''
  }
}

const wasmExecSri = computePublicSri('public/wasm_exec.js')
const wasmBinarySri = computePublicSri('public/0x40-crypto.wasm')

// https://vite.dev/config/
export default defineConfig({
  plugins: [react()],
  define: {
    __WASM_EXEC_SRI__: JSON.stringify(wasmExecSri),
    __WASM_BINARY_SRI__: JSON.stringify(wasmBinarySri),
  },
  build: {
    rollupOptions: {
      output: {
        manualChunks(id) {
          if (
            id.includes('/node_modules/react/') ||
            id.includes('/node_modules/react-dom/') ||
            id.includes('/node_modules/react-router/') ||
            id.includes('/node_modules/react-router-dom/') ||
            id.includes('/node_modules/scheduler/')
          ) {
            return 'react-vendor';
          }
        },
      },
    },
  },
  server: {
    proxy: {
      '/api': {
        target: 'http://localhost:8080',
        changeOrigin: true,
        secure: false,
      },
    },
  },
})
