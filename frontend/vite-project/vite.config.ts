import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'
import { computePublicSri, wasmExecVirtualPlugin } from './sriHelper.ts'

// https://vite.dev/config/
export default defineConfig(({ command }) => {
  const isBuild = command === 'build'
  const wasmExecSri = computePublicSri('public/wasm_exec.js', { required: isBuild })
  const wasmBinarySri = computePublicSri('public/0x40-crypto.wasm', { required: isBuild })

  return {
    plugins: [react(), wasmExecVirtualPlugin({ required: isBuild })],
    worker: {
      format: 'es',
      plugins: () => [wasmExecVirtualPlugin({ required: isBuild })],
    },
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
  }
})
