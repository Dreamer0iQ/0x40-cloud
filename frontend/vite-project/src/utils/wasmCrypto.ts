export interface PQKeypairResult {
  publicKey: string;
  privateKey: string;
  fingerprint: string;
  suite: string;
}

export interface PQEncryptResult {
  ciphertext: Uint8Array<ArrayBuffer>;
  plaintextSha256: string;
  encryptedSize: number;
}

export interface PQDecryptResult {
  plaintext: Uint8Array<ArrayBuffer>;
  sha256: string;
}

export interface ZKEncryptResult {
  ciphertext: Uint8Array<ArrayBuffer>;
  keyB64: string;
  plaintextSha256: string;
  encryptedSize: number;
}

export interface WasmTransferOptions {
  /**
   * When true and the caller's Uint8Array owns its entire underlying ArrayBuffer
   * (byteOffset === 0 && byteLength === buffer.byteLength), transfer it directly
   * to the worker without making an extra full-buffer copy.
   * Note: transferring detaches the caller's buffer.
   */
  transferInput?: boolean;
}

interface RawOx40Crypto {
  version: string;
  suite: string;
  generatePQKeypair(): PQKeypairResult & { error?: string };
  encryptPQFile(
    plaintext: Uint8Array,
    pqPublicKey: string,
    objectKey: string
  ): PQEncryptResult & { error?: string };
  decryptPQFile(
    ciphertext: Uint8Array,
    pqPrivateKey: string,
    objectKey: string
  ): PQDecryptResult & { error?: string };
  encryptZKFile(
    plaintext: Uint8Array,
    objectKey: string
  ): ZKEncryptResult & { error?: string };
  decryptZKFile(
    ciphertext: Uint8Array,
    keyB64: string,
    objectKey: string
  ): PQDecryptResult & { error?: string };
}

interface WorkerResponseMessage {
  id?: number;
  ok?: boolean;
  result?: unknown;
  error?: string;
  code?: string;
}

interface PendingRpc {
  resolve: (value: unknown) => void;
  reject: (err: Error) => void;
  timer: ReturnType<typeof setTimeout>;
}

interface CodedError extends Error {
  code?: string;
}

declare global {
  interface Window {
    Go?: new () => {
      importObject: WebAssembly.Imports;
      run(instance: WebAssembly.Instance): Promise<void>;
    };
    Ox40Crypto?: RawOx40Crypto;
  }
}

export const WASM_ASSET_VERSION = '2.12.0';
export const WASM_EXEC_SRI: string =
  typeof __WASM_EXEC_SRI__ === 'string' ? __WASM_EXEC_SRI__ : '';
export const WASM_BINARY_SRI: string =
  typeof __WASM_BINARY_SRI__ === 'string' ? __WASM_BINARY_SRI__ : '';

/**
 * Returns true when running in a non-secure browser context (plain non-loopback HTTP
 * where `window.isSecureContext === false`), where browsers disable `SubtleCrypto`
 * and cannot enforce runtime SHA-384 SRI verification on the WASM crypto module.
 */
export function isInsecureWasmContext(): boolean {
  return typeof window !== 'undefined' && window.isSecureContext === false;
}

const WASM_EXEC_URL = `/wasm_exec.js?v=${WASM_ASSET_VERSION}`;
const WASM_BINARY_URL = `/0x40-crypto.wasm?v=${WASM_ASSET_VERSION}`;
const WORKER_INIT_TIMEOUT_MS = 15000;
const WORKER_CALL_TIMEOUT_MS = 120000;

let loadPromise: Promise<RawOx40Crypto> | null = null;
let workerInstance: Worker | null = null;
let workerInitPromise: Promise<Worker> | null = null;
let workerDisabled = false;
let nextRpcId = 1;
const pendingRpc = new Map<number, PendingRpc>();

function isSriMismatchError(err: unknown): boolean {
  if (!err || typeof err !== 'object') return false;
  return (err as CodedError).code === 'SRI_MISMATCH';
}

function isWorkerSecurityError(err: unknown): boolean {
  if (!err || typeof err !== 'object') return false;
  const name = (err as { name?: string }).name || '';
  if (name === 'SecurityError') return true;
  const message = (err as { message?: string }).message || '';
  return /SecurityError|Content Security Policy|CSP/i.test(message);
}

function makeSriError(message: string): CodedError {
  const err: CodedError = new Error(message);
  err.code = 'SRI_MISMATCH';
  return err;
}

function bytesToBase64(bytes: Uint8Array): string {
  let binary = '';
  const chunkSize = 0x8000;
  for (let i = 0; i < bytes.length; i += chunkSize) {
    const chunk = bytes.subarray(i, i + chunkSize);
    binary += String.fromCharCode(...chunk);
  }
  return btoa(binary);
}

function constantTimeEqual(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

async function verifyWasmBinarySri(
  url: string,
  buffer: ArrayBuffer,
  expectedSri: string
): Promise<void> {
  if (!expectedSri) return;
  if (!expectedSri.startsWith('sha384-')) {
    throw makeSriError(`Unsupported SRI digest algorithm for ${url}`);
  }
  const subtle = typeof crypto !== 'undefined' ? crypto.subtle : undefined;
  if (!subtle || typeof subtle.digest !== 'function') {
    if (typeof window !== 'undefined' && window.location?.protocol === 'https:') {
      throw makeSriError(
        `Web Crypto SubtleCrypto unavailable over HTTPS; cannot verify SRI for ${url}`
      );
    }
    if (isInsecureWasmContext()) {
      console.warn(
        `[0x40-crypto] Insecure HTTP context detected: SubtleCrypto is unavailable, so SHA-384 SRI verification for ${url} is disabled. Serve over HTTPS for full integrity protection.`
      );
    }
    return;
  }
  const digest = await subtle.digest('SHA-384', buffer);
  const actualSri = `sha384-${bytesToBase64(new Uint8Array(digest))}`;
  if (!constantTimeEqual(actualSri, expectedSri)) {
    throw makeSriError(`SRI integrity mismatch for ${url}`);
  }
}

function zeroizeBytes(view: Uint8Array): void {
  if (view.byteLength > 0) {
    try {
      view.fill(0);
    } catch {
      // Buffer may already be detached after Transferable postMessage
    }
  }
}

function prepareBufferForTransfer(
  bytes: Uint8Array,
  transferInput = false
): Uint8Array<ArrayBuffer> {
  if (
    transferInput &&
    bytes.buffer instanceof ArrayBuffer &&
    bytes.byteOffset === 0 &&
    bytes.byteLength === bytes.buffer.byteLength
  ) {
    return bytes as Uint8Array<ArrayBuffer>;
  }
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  return copy;
}

function ensureUint8Array(value: unknown): Uint8Array<ArrayBuffer> {
  if (value instanceof Uint8Array) {
    if (
      value.buffer instanceof ArrayBuffer &&
      value.byteOffset === 0 &&
      value.byteLength === value.buffer.byteLength
    ) {
      return value as Uint8Array<ArrayBuffer>;
    }
    const copy = new Uint8Array(value.byteLength);
    copy.set(value);
    return copy;
  }
  if (value instanceof ArrayBuffer) {
    return new Uint8Array(value);
  }
  if (ArrayBuffer.isView(value)) {
    const view = new Uint8Array(value.buffer, value.byteOffset, value.byteLength);
    const copy = new Uint8Array(view.byteLength);
    copy.set(view);
    return copy;
  }
  throw new Error('Invalid binary response from WASM crypto worker');
}

function teardownWorker(reason?: Error): void {
  const err = reason ?? new Error('WASM crypto worker terminated');
  for (const [id, entry] of pendingRpc.entries()) {
    clearTimeout(entry.timer);
    pendingRpc.delete(id);
    entry.reject(err);
  }
  if (workerInstance) {
    try {
      workerInstance.terminate();
    } catch {
      // ignore terminate errors
    }
    workerInstance = null;
  }
  workerInitPromise = null;
}

function sendWorkerRpc<T>(
  worker: Worker,
  cmd: string,
  payload: Record<string, unknown>,
  transfer: Transferable[] = [],
  timeoutMs = WORKER_CALL_TIMEOUT_MS
): Promise<T> {
  return new Promise<T>((resolve, reject) => {
    const id = nextRpcId++;
    const timer = setTimeout(() => {
      pendingRpc.delete(id);
      const timeoutErr = new Error(`WASM worker timed out during ${cmd}`);
      const isActiveWorker = workerInstance === worker;
      teardownWorker(timeoutErr);
      if (!isActiveWorker) {
        try {
          worker.terminate();
        } catch {
          // ignore terminate errors
        }
      }
      reject(timeoutErr);
    }, timeoutMs);

    pendingRpc.set(id, {
      resolve: (value) => resolve(value as T),
      reject,
      timer,
    });

    try {
      if (transfer.length > 0) {
        worker.postMessage({ id, cmd, payload }, transfer);
      } else {
        worker.postMessage({ id, cmd, payload });
      }
    } catch (err) {
      clearTimeout(timer);
      pendingRpc.delete(id);
      reject(err instanceof Error ? err : new Error(String(err)));
    }
  });
}

function ensureWorker(): Promise<Worker> {
  if (workerDisabled || typeof Worker === 'undefined') {
    workerDisabled = true;
    return Promise.reject(new Error('Web Worker unavailable'));
  }
  if (workerInitPromise) {
    return workerInitPromise;
  }

  workerInitPromise = (async () => {
    let worker: Worker;
    try {
      worker = new Worker(new URL('../workers/wasm.worker.ts', import.meta.url), {
        type: 'module',
      });
    } catch (err) {
      if (isWorkerSecurityError(err)) {
        workerDisabled = true;
      }
      throw err instanceof Error ? err : new Error(String(err));
    }

    workerInstance = worker;

    worker.onmessage = (event: MessageEvent<WorkerResponseMessage>) => {
      const data = event?.data;
      if (!data || typeof data.id !== 'number') {
        return;
      }
      const entry = pendingRpc.get(data.id);
      if (!entry) {
        return;
      }
      clearTimeout(entry.timer);
      pendingRpc.delete(data.id);

      if (data.ok) {
        entry.resolve(data.result);
      } else {
        const err: CodedError = new Error(data.error || 'WASM crypto worker error');
        if (data.code) {
          err.code = data.code;
        }
        entry.reject(err);
      }
    };

    worker.onerror = (event: ErrorEvent) => {
      const msg = event?.message || 'WASM crypto worker failed';
      teardownWorker(new Error(msg));
    };

    worker.onmessageerror = () => {
      teardownWorker(new Error('WASM crypto worker message deserialization failed'));
    };

    await sendWorkerRpc(
      worker,
      'init',
      { version: WASM_ASSET_VERSION, wasmSri: WASM_BINARY_SRI },
      [],
      WORKER_INIT_TIMEOUT_MS
    );

    return worker;
  })().catch((err) => {
    teardownWorker(err instanceof Error ? err : new Error(String(err)));
    if (isWorkerSecurityError(err)) {
      workerDisabled = true;
    }
    throw err;
  });

  return workerInitPromise;
}

async function runWithWorkerFallback<T>(
  workerTask: (worker: Worker) => Promise<T>,
  mainThreadTask: (mod: RawOx40Crypto) => T
): Promise<T> {
  if (!workerDisabled && typeof Worker !== 'undefined') {
    let worker: Worker | null = null;
    try {
      worker = await ensureWorker();
    } catch (err) {
      if (isSriMismatchError(err)) {
        throw err;
      }
      worker = null;
    }

    if (worker) {
      return await workerTask(worker);
    }
  }

  const mod = await loadOx40Crypto();
  return mainThreadTask(mod);
}

function ensureWasmExecScript(): Promise<void> {
  if (typeof window !== 'undefined' && typeof window.Go === 'function') {
    return Promise.resolve();
  }
  return new Promise<void>((resolve, reject) => {
    const existing = document.querySelector<HTMLScriptElement>('script[data-ox40-wasm-exec="1"]');
    if (existing) {
      if (typeof window.Go === 'function') {
        resolve();
        return;
      }
      if (existing.dataset.ox40WasmState === 'error') {
        existing.remove();
      } else {
        existing.addEventListener('load', () => resolve(), { once: true });
        existing.addEventListener(
          'error',
          () => {
            existing.remove();
            reject(new Error('Failed to load wasm_exec.js'));
          },
          { once: true }
        );
        return;
      }
    }

    const script = document.createElement('script');
    script.src = WASM_EXEC_URL;
    script.async = true;
    if (WASM_EXEC_SRI) {
      script.integrity = WASM_EXEC_SRI;
      script.crossOrigin = 'anonymous';
    }
    script.dataset.ox40WasmExec = '1';
    script.dataset.ox40WasmState = 'loading';
    script.onload = () => {
      script.dataset.ox40WasmState = 'loaded';
      resolve();
    };
    script.onerror = () => {
      script.dataset.ox40WasmState = 'error';
      script.remove();
      reject(new Error(`Failed to load ${WASM_EXEC_URL}`));
    };
    document.head.appendChild(script);
  });
}

/**
 * Lazily loads and instantiates the 0x40 Cloud Go WebAssembly crypto module
 * (0X40V2 AES-256-GCM + X25519 + ML-KEM-768) on the main thread (used as
 * fallback when Web Workers are unavailable or blocked).
 */
export function loadOx40Crypto(): Promise<RawOx40Crypto> {
  if (typeof window === 'undefined') {
    return Promise.reject(new Error('Browser WebAssembly environment required'));
  }
  if (window.Ox40Crypto) {
    return Promise.resolve(window.Ox40Crypto);
  }
  if (loadPromise) {
    return loadPromise;
  }

  loadPromise = (async () => {
    await ensureWasmExecScript();
    if (typeof window.Go !== 'function') {
      throw new Error('Go WASM runtime unavailable after loading wasm_exec.js');
    }

    const go = new window.Go();
    const resp = await fetch(WASM_BINARY_URL, { credentials: 'same-origin' });
    if (!resp.ok) {
      throw new Error(`Failed to fetch ${WASM_BINARY_URL} (HTTP ${resp.status})`);
    }

    // Fetch once, verify SHA-384 over exact bytes, and instantiate that verified buffer (zero TOCTOU).
    const bytes = await resp.arrayBuffer();
    await verifyWasmBinarySri(WASM_BINARY_URL, bytes, WASM_BINARY_SRI);
    const instantiated = await WebAssembly.instantiate(bytes, go.importObject);
    const instance = instantiated.instance;

    // Start the Go runtime (select {} keeps exports alive).
    void go.run(instance);

    // Wait briefly for main() to register window.Ox40Crypto.
    const deadline = Date.now() + 5000;
    while (!window.Ox40Crypto && Date.now() < deadline) {
      await new Promise((r) => setTimeout(r, 10));
    }
    if (!window.Ox40Crypto) {
      throw new Error('0x40 WASM crypto module did not initialize');
    }
    return window.Ox40Crypto;
  })().catch((err) => {
    loadPromise = null;
    throw err;
  });

  return loadPromise;
}

export const wasmCrypto = {
  isInsecureContext: isInsecureWasmContext,

  async generatePQKeypair(): Promise<PQKeypairResult> {
    return runWithWorkerFallback(
      (worker) => sendWorkerRpc<PQKeypairResult>(worker, 'pqKeygen', {}),
      (mod) => {
        const res = mod.generatePQKeypair();
        if (res.error) throw new Error(res.error);
        return res;
      }
    );
  },

  async encryptPQFile(
    plaintext: Uint8Array,
    pqPublicKey: string,
    objectKey: string,
    options?: WasmTransferOptions
  ): Promise<PQEncryptResult> {
    return runWithWorkerFallback(
      async (worker) => {
        const transferBuf = prepareBufferForTransfer(plaintext, options?.transferInput);
        try {
          const res = await sendWorkerRpc<PQEncryptResult>(
            worker,
            'pqEncrypt',
            { plaintext: transferBuf, pqPublicKey, objectKey },
            [transferBuf.buffer]
          );
          return {
            ciphertext: ensureUint8Array(res.ciphertext),
            plaintextSha256: res.plaintextSha256,
            encryptedSize: res.encryptedSize,
          };
        } catch (err) {
          zeroizeBytes(transferBuf);
          throw err;
        }
      },
      (mod) => {
        const res = mod.encryptPQFile(plaintext, pqPublicKey, objectKey);
        if (res.error) throw new Error(res.error);
        return {
          ciphertext: ensureUint8Array(res.ciphertext),
          plaintextSha256: res.plaintextSha256,
          encryptedSize: res.encryptedSize,
        };
      }
    );
  },

  async decryptPQFile(
    ciphertext: Uint8Array,
    pqPrivateKey: string,
    objectKey: string,
    options?: WasmTransferOptions
  ): Promise<PQDecryptResult> {
    return runWithWorkerFallback(
      async (worker) => {
        const transferBuf = prepareBufferForTransfer(ciphertext, options?.transferInput);
        try {
          const res = await sendWorkerRpc<PQDecryptResult>(
            worker,
            'pqDecrypt',
            { ciphertext: transferBuf, pqPrivateKey, objectKey },
            [transferBuf.buffer]
          );
          return {
            plaintext: ensureUint8Array(res.plaintext),
            sha256: res.sha256,
          };
        } catch (err) {
          zeroizeBytes(transferBuf);
          throw err;
        }
      },
      (mod) => {
        const res = mod.decryptPQFile(ciphertext, pqPrivateKey, objectKey);
        if (res.error) throw new Error(res.error);
        return {
          plaintext: ensureUint8Array(res.plaintext),
          sha256: res.sha256,
        };
      }
    );
  },

  async encryptZKFile(
    plaintext: Uint8Array,
    objectKey: string,
    options?: WasmTransferOptions
  ): Promise<ZKEncryptResult> {
    return runWithWorkerFallback(
      async (worker) => {
        const transferBuf = prepareBufferForTransfer(plaintext, options?.transferInput);
        try {
          const res = await sendWorkerRpc<ZKEncryptResult>(
            worker,
            'zkEncrypt',
            { plaintext: transferBuf, objectKey },
            [transferBuf.buffer]
          );
          return {
            ciphertext: ensureUint8Array(res.ciphertext),
            keyB64: res.keyB64,
            plaintextSha256: res.plaintextSha256,
            encryptedSize: res.encryptedSize,
          };
        } catch (err) {
          zeroizeBytes(transferBuf);
          throw err;
        }
      },
      (mod) => {
        const res = mod.encryptZKFile(plaintext, objectKey);
        if (res.error) throw new Error(res.error);
        return {
          ciphertext: ensureUint8Array(res.ciphertext),
          keyB64: res.keyB64,
          plaintextSha256: res.plaintextSha256,
          encryptedSize: res.encryptedSize,
        };
      }
    );
  },

  async decryptZKFile(
    ciphertext: Uint8Array,
    keyB64: string,
    objectKey: string,
    options?: WasmTransferOptions
  ): Promise<PQDecryptResult> {
    return runWithWorkerFallback(
      async (worker) => {
        const transferBuf = prepareBufferForTransfer(ciphertext, options?.transferInput);
        try {
          const res = await sendWorkerRpc<PQDecryptResult>(
            worker,
            'zkDecrypt',
            { ciphertext: transferBuf, keyB64, objectKey },
            [transferBuf.buffer]
          );
          return {
            plaintext: ensureUint8Array(res.plaintext),
            sha256: res.sha256,
          };
        } catch (err) {
          zeroizeBytes(transferBuf);
          throw err;
        }
      },
      (mod) => {
        const res = mod.decryptZKFile(ciphertext, keyB64, objectKey);
        if (res.error) throw new Error(res.error);
        return {
          plaintext: ensureUint8Array(res.plaintext),
          sha256: res.sha256,
        };
      }
    );
  },
};
