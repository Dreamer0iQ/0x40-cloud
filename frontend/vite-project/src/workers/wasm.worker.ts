import 'virtual:wasm-exec';

const DEFAULT_VERSION = '2.13.0';
const INIT_POLL_INTERVAL_MS = 10;
const INIT_TIMEOUT_MS = 5000;
const BUILD_WASM_BINARY_SRI: string =
  typeof __WASM_BINARY_SRI__ === 'string' ? __WASM_BINARY_SRI__ : '';

interface GoRuntimeConstructor {
  new (): {
    importObject: WebAssembly.Imports;
    run(instance: WebAssembly.Instance): Promise<void>;
  };
}

interface WorkerOx40Crypto {
  version: string;
  suite: string;
  generatePQKeypair(): {
    publicKey: string;
    privateKey: string;
    fingerprint: string;
    suite: string;
    error?: string;
  };
  encryptPQFile(
    plaintext: Uint8Array,
    pqPublicKey: string,
    objectKey: string
  ): {
    ciphertext: Uint8Array;
    plaintextSha256: string;
    encryptedSize: number;
    error?: string;
  };
  decryptPQFile(
    ciphertext: Uint8Array,
    pqPrivateKey: string,
    objectKey: string
  ): {
    plaintext: Uint8Array;
    sha256: string;
    error?: string;
  };
  encryptZKFile(
    plaintext: Uint8Array,
    objectKey: string
  ): {
    ciphertext: Uint8Array;
    keyB64: string;
    plaintextSha256: string;
    encryptedSize: number;
    error?: string;
  };
  decryptZKFile(
    ciphertext: Uint8Array,
    keyB64: string,
    objectKey: string
  ): {
    plaintext: Uint8Array;
    sha256: string;
    error?: string;
  };
}

export interface WasmWorkerScope {
  Go?: GoRuntimeConstructor;
  Ox40Crypto?: WorkerOx40Crypto;
  crypto?: Crypto;
  location?: { protocol?: string };
  fetch: typeof fetch;
  instantiateWasm?: typeof WebAssembly.instantiate;
  postMessage(message: unknown, transfer?: Transferable[]): void;
}

export interface WorkerRequestMessage {
  id?: number;
  cmd?: string;
  payload?: Record<string, unknown>;
}

interface CodedError extends Error {
  code?: string;
}

function zeroize(view: Uint8Array | null | undefined): void {
  if (view && typeof view.fill === 'function' && view.byteLength > 0) {
    try {
      view.fill(0);
    } catch {
      // Ignore already-detached ArrayBuffer views
    }
  }
}

function toUint8Array(value: unknown): Uint8Array {
  if (value instanceof Uint8Array) {
    return value;
  }
  if (value instanceof ArrayBuffer) {
    return new Uint8Array(value);
  }
  if (ArrayBuffer.isView(value)) {
    return new Uint8Array(value.buffer, value.byteOffset, value.byteLength);
  }
  throw new Error('Expected Uint8Array or ArrayBuffer payload');
}

function toTransferableUint8Array(view: unknown): Uint8Array<ArrayBuffer> {
  const bytes = toUint8Array(view);
  if (
    bytes.buffer instanceof ArrayBuffer &&
    bytes.byteOffset === 0 &&
    bytes.byteLength === bytes.buffer.byteLength
  ) {
    return bytes as Uint8Array<ArrayBuffer>;
  }
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  zeroize(bytes);
  return copy;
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
  if (a.length !== b.length) {
    return false;
  }
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

function makeSriError(message: string): CodedError {
  const err: CodedError = new Error(message);
  err.code = 'SRI_MISMATCH';
  return err;
}

function canRunSubtleDigest(
  scope: WasmWorkerScope,
  url: string,
  expectedSri: string
): boolean {
  if (!expectedSri) {
    return false;
  }
  if (!expectedSri.startsWith('sha384-')) {
    throw makeSriError(`Unsupported SRI digest algorithm for ${url}`);
  }
  const subtle = scope.crypto?.subtle;
  if (!subtle || typeof subtle.digest !== 'function') {
    if (scope.location?.protocol === 'https:') {
      throw makeSriError(
        `Web Crypto SubtleCrypto unavailable over HTTPS; cannot verify SRI for ${url}`
      );
    }
    console.warn(
      `[0x40-crypto] Insecure HTTP context detected in worker: SubtleCrypto is unavailable, so SHA-384 SRI verification for ${url} is disabled. Serve over HTTPS for full integrity protection.`
    );
    return false;
  }
  return true;
}

async function verifyBufferSri(
  scope: WasmWorkerScope,
  url: string,
  buffer: ArrayBuffer,
  expectedSri: string
): Promise<void> {
  if (!canRunSubtleDigest(scope, url, expectedSri)) {
    return;
  }
  const digestBuffer = await scope.crypto!.subtle.digest('SHA-384', buffer);
  const actualSri = `sha384-${bytesToBase64(new Uint8Array(digestBuffer))}`;
  if (!constantTimeEqual(actualSri, expectedSri)) {
    throw makeSriError(`SRI integrity mismatch for ${url}`);
  }
}

export function createWasmWorkerHandler(scope: WasmWorkerScope) {
  let initPromise: Promise<{ version: string; suite: string }> | null = null;

  const initWasm = async (
    payload?: Record<string, unknown>
  ): Promise<{ version: string; suite: string }> => {
    if (scope.Ox40Crypto) {
      return {
        version: scope.Ox40Crypto.version,
        suite: scope.Ox40Crypto.suite,
      };
    }
    if (initPromise) {
      return initPromise;
    }

    initPromise = (async () => {
      const rawVersion =
        payload && typeof payload.version === 'string' && payload.version.trim()
          ? payload.version.trim()
          : DEFAULT_VERSION;
      const encodedVersion = encodeURIComponent(rawVersion);
      const wasmBinaryUrl = `/0x40-crypto.wasm?v=${encodedVersion}`;
      const expectedWasmSri =
        payload && typeof payload.wasmSri === 'string' && payload.wasmSri
          ? payload.wasmSri
          : BUILD_WASM_BINARY_SRI;

      // Go runtime is statically bundled via `virtual:wasm-exec` (zero importScripts, zero TOCTOU).
      const GoCtor = scope.Go ?? (globalThis as unknown as { Go?: GoRuntimeConstructor }).Go;
      if (typeof GoCtor !== 'function') {
        throw new Error('Bundled Go WASM runtime unavailable');
      }

      const go = new GoCtor();
      const resp = await scope.fetch(wasmBinaryUrl, { credentials: 'same-origin' });
      if (!resp.ok) {
        throw new Error(`Failed to fetch ${wasmBinaryUrl} (HTTP ${resp.status})`);
      }

      // Fetch once, verify SHA-384 over the exact bytes, and instantiate that verified buffer (zero TOCTOU).
      const wasmBytes = await resp.arrayBuffer();
      await verifyBufferSri(scope, wasmBinaryUrl, wasmBytes, expectedWasmSri);

      const instantiate = scope.instantiateWasm ?? WebAssembly.instantiate;
      const instantiated = await instantiate(wasmBytes, go.importObject);
      const instance = instantiated.instance;

      // Start the Go runtime (select {} keeps exports alive).
      Promise.resolve(go.run(instance)).catch(() => {});

      const deadline = Date.now() + INIT_TIMEOUT_MS;
      while (!scope.Ox40Crypto && Date.now() < deadline) {
        await new Promise((resolve) => setTimeout(resolve, INIT_POLL_INTERVAL_MS));
      }
      if (!scope.Ox40Crypto) {
        throw new Error('0x40 WASM crypto module did not initialize');
      }

      return {
        version: scope.Ox40Crypto.version,
        suite: scope.Ox40Crypto.suite,
      };
    })().catch((err) => {
      initPromise = null;
      throw err;
    });

    return initPromise;
  };

  const requireCryptoModule = async (): Promise<WorkerOx40Crypto> => {
    if (!scope.Ox40Crypto && initPromise) {
      await initPromise;
    }
    if (!scope.Ox40Crypto) {
      throw new Error('0x40 WASM crypto module is not initialized');
    }
    return scope.Ox40Crypto;
  };

  return async function handleMessage(event: { data?: WorkerRequestMessage }): Promise<void> {
    const data = event?.data ?? {};
    const { id, cmd, payload } = data;

    try {
      if (cmd === 'init') {
        const result = await initWasm(payload);
        scope.postMessage({ id, ok: true, result });
        return;
      }

      const mod = await requireCryptoModule();

      if (cmd === 'pqKeygen') {
        const res = mod.generatePQKeypair();
        if (res && res.error) {
          throw new Error(res.error);
        }
        scope.postMessage({
          id,
          ok: true,
          result: {
            publicKey: res.publicKey,
            privateKey: res.privateKey,
            fingerprint: res.fingerprint,
            suite: res.suite,
          },
        });
        return;
      }

      if (cmd === 'pqEncrypt') {
        const inputBytes = toUint8Array(payload?.plaintext);
        let outBytes: Uint8Array<ArrayBuffer> | null = null;
        try {
          const res = mod.encryptPQFile(
            inputBytes,
            String(payload?.pqPublicKey || ''),
            String(payload?.objectKey || '')
          );
          if (res && res.error) {
            throw new Error(res.error);
          }
          outBytes = toTransferableUint8Array(res.ciphertext);
          scope.postMessage(
            {
              id,
              ok: true,
              result: {
                ciphertext: outBytes,
                plaintextSha256: res.plaintextSha256,
                encryptedSize: res.encryptedSize,
              },
            },
            [outBytes.buffer]
          );
          outBytes = null;
        } catch (err) {
          zeroize(outBytes);
          throw err;
        } finally {
          zeroize(inputBytes);
        }
        return;
      }

      if (cmd === 'pqDecrypt') {
        const inputBytes = toUint8Array(payload?.ciphertext);
        let outBytes: Uint8Array<ArrayBuffer> | null = null;
        try {
          const res = mod.decryptPQFile(
            inputBytes,
            String(payload?.pqPrivateKey || ''),
            String(payload?.objectKey || '')
          );
          if (res && res.error) {
            throw new Error(res.error);
          }
          outBytes = toTransferableUint8Array(res.plaintext);
          scope.postMessage(
            {
              id,
              ok: true,
              result: {
                plaintext: outBytes,
                sha256: res.sha256,
              },
            },
            [outBytes.buffer]
          );
          outBytes = null;
        } catch (err) {
          zeroize(outBytes);
          throw err;
        } finally {
          zeroize(inputBytes);
        }
        return;
      }

      if (cmd === 'zkEncrypt') {
        const inputBytes = toUint8Array(payload?.plaintext);
        let outBytes: Uint8Array<ArrayBuffer> | null = null;
        try {
          const res = mod.encryptZKFile(inputBytes, String(payload?.objectKey || ''));
          if (res && res.error) {
            throw new Error(res.error);
          }
          outBytes = toTransferableUint8Array(res.ciphertext);
          scope.postMessage(
            {
              id,
              ok: true,
              result: {
                ciphertext: outBytes,
                keyB64: res.keyB64,
                plaintextSha256: res.plaintextSha256,
                encryptedSize: res.encryptedSize,
              },
            },
            [outBytes.buffer]
          );
          outBytes = null;
        } catch (err) {
          zeroize(outBytes);
          throw err;
        } finally {
          zeroize(inputBytes);
        }
        return;
      }

      if (cmd === 'zkDecrypt') {
        const inputBytes = toUint8Array(payload?.ciphertext);
        let outBytes: Uint8Array<ArrayBuffer> | null = null;
        try {
          const res = mod.decryptZKFile(
            inputBytes,
            String(payload?.keyB64 || ''),
            String(payload?.objectKey || '')
          );
          if (res && res.error) {
            throw new Error(res.error);
          }
          outBytes = toTransferableUint8Array(res.plaintext);
          scope.postMessage(
            {
              id,
              ok: true,
              result: {
                plaintext: outBytes,
                sha256: res.sha256,
              },
            },
            [outBytes.buffer]
          );
          outBytes = null;
        } catch (err) {
          zeroize(outBytes);
          throw err;
        } finally {
          zeroize(inputBytes);
        }
        return;
      }

      throw new Error(`Unknown WASM worker command: ${String(cmd)}`);
    } catch (err) {
      const message = err instanceof Error ? err.message : String(err);
      const code =
        err && typeof err === 'object' && 'code' in err
          ? (err as { code?: string }).code
          : undefined;
      scope.postMessage({ id, ok: false, error: message, code });
    }
  };
}

// Automatically attach message handler when executing inside a Web Worker global scope.
if (typeof self !== 'undefined' && typeof window === 'undefined' && typeof self.postMessage === 'function') {
  const workerGlobal = self as unknown as WasmWorkerScope & {
    onmessage: ((event: MessageEvent<WorkerRequestMessage>) => void) | null;
  };
  const handler = createWasmWorkerHandler(workerGlobal);
  workerGlobal.onmessage = (event: MessageEvent<WorkerRequestMessage>) => {
    void handler(event);
  };
}
