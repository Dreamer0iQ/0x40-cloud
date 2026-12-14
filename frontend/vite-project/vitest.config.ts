import { createHash } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { defineConfig } from 'vitest/config';

function computeWasmExecSri(): string {
  try {
    const configDir = path.dirname(fileURLToPath(import.meta.url));
    const wasmExecBytes = fs.readFileSync(path.resolve(configDir, 'public/wasm_exec.js'));
    return `sha384-${createHash('sha384').update(wasmExecBytes).digest('base64')}`;
  } catch {
    return '';
  }
}

const wasmExecSri = computeWasmExecSri();

export default defineConfig({
  define: {
    __WASM_EXEC_SRI__: JSON.stringify(wasmExecSri),
  },
  test: {
    environment: 'jsdom',
    include: ['src/**/*.test.ts', 'src/**/*.test.tsx'],
  },
});
