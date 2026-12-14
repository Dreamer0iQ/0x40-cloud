import react from '@vitejs/plugin-react';
import { defineConfig } from 'vitest/config';
import { computePublicSri, wasmExecVirtualPlugin } from './sriHelper.ts';

const wasmExecSri = computePublicSri('public/wasm_exec.js');
const wasmBinarySri = computePublicSri('public/0x40-crypto.wasm');

export default defineConfig({
  plugins: [react(), wasmExecVirtualPlugin()],
  define: {
    __WASM_EXEC_SRI__: JSON.stringify(wasmExecSri),
    __WASM_BINARY_SRI__: JSON.stringify(wasmBinarySri),
  },
  test: {
    environment: 'jsdom',
    include: ['src/**/*.test.ts', 'src/**/*.test.tsx'],
  },
});
