import { createHash } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import type { Plugin } from 'vite';

export const VIRTUAL_WASM_EXEC_ID = 'virtual:wasm-exec';
const RESOLVED_VIRTUAL_WASM_EXEC_ID = '\0virtual:wasm-exec';

export function resolveFrontendPath(relativePath: string): string {
  const configDir = path.dirname(fileURLToPath(import.meta.url));
  return path.resolve(configDir, relativePath);
}

/**
 * Computes a SHA-384 Subresource Integrity digest for a public asset.
 * When `required` is true (e.g. during production `vite build`), missing or
 * empty files throw an error to fail closed instead of emitting an empty SRI.
 */
export function computePublicSri(
  relativePath: string,
  options: { required?: boolean } = {}
): string {
  const fullPath = resolveFrontendPath(relativePath);
  try {
    const bytes = fs.readFileSync(fullPath);
    if (bytes.byteLength === 0) {
      throw new Error(`Asset "${relativePath}" is empty`);
    }
    return `sha384-${createHash('sha384').update(bytes).digest('base64')}`;
  } catch (err) {
    if (options.required) {
      const detail = err instanceof Error ? err.message : String(err);
      throw new Error(
        `[0x40-cloud] Missing required asset "${relativePath}" for production build SRI (${detail})`
      );
    }
    return '';
  }
}

/**
 * Bundles `public/wasm_exec.js` directly into Vite module chunks via
 * `import 'virtual:wasm-exec'` so the WASM worker never uses `importScripts`
 * or `eval` (eliminating runtime TOCTOU while remaining strict-CSP compliant).
 */
export function wasmExecVirtualPlugin(options: { required?: boolean } = {}): Plugin {
  return {
    name: '0x40-wasm-exec-virtual',
    resolveId(id) {
      if (id === VIRTUAL_WASM_EXEC_ID) {
        return RESOLVED_VIRTUAL_WASM_EXEC_ID;
      }
      return null;
    },
    load(id) {
      if (id !== RESOLVED_VIRTUAL_WASM_EXEC_ID) {
        return null;
      }
      const fullPath = resolveFrontendPath('public/wasm_exec.js');
      try {
        const source = fs.readFileSync(fullPath, 'utf8');
        if (!source.trim()) {
          throw new Error('public/wasm_exec.js is empty');
        }
        return source;
      } catch (err) {
        if (options.required) {
          const detail = err instanceof Error ? err.message : String(err);
          throw new Error(
            `[0x40-cloud] Cannot bundle virtual:wasm-exec — missing public/wasm_exec.js (${detail})`
          );
        }
        return '/* wasm_exec.js unavailable in non-build environment */';
      }
    },
  };
}
