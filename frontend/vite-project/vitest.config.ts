import { createHash } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import react from '@vitejs/plugin-react';
import { defineConfig } from 'vitest/config';

function computePublicSri(relativePath: string): string {
  try {
    const configDir = path.dirname(fileURLToPath(import.meta.url));
    const bytes = fs.readFileSync(path.resolve(configDir, relativePath));
    return `sha384-${createHash('sha384').update(bytes).digest('base64')}`;
  } catch {
    return '';
  }
}

const wasmExecSri = computePublicSri('public/wasm_exec.js');
const wasmBinarySri = computePublicSri('public/0x40-crypto.wasm');

export default defineConfig({
  plugins: [react()],
  define: {
    __WASM_EXEC_SRI__: JSON.stringify(wasmExecSri),
    __WASM_BINARY_SRI__: JSON.stringify(wasmBinarySri),
  },
  test: {
    environment: 'jsdom',
    include: ['src/**/*.test.ts', 'src/**/*.test.tsx'],
  },
});
