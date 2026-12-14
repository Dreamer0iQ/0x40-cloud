export interface PQKeypairResult {
  publicKey: string;
  privateKey: string;
  fingerprint: string;
  suite: string;
}

export interface PQEncryptResult {
  ciphertext: Uint8Array;
  plaintextSha256: string;
  encryptedSize: number;
}

export interface PQDecryptResult {
  plaintext: Uint8Array;
  sha256: string;
}

export interface ZKEncryptResult {
  ciphertext: Uint8Array;
  keyB64: string;
  plaintextSha256: string;
  encryptedSize: number;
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

declare global {
  interface Window {
    Go?: new () => {
      importObject: WebAssembly.Imports;
      run(instance: WebAssembly.Instance): Promise<void>;
    };
    Ox40Crypto?: RawOx40Crypto;
  }
}

export const WASM_ASSET_VERSION = '2.6.2';
const WASM_EXEC_URL = `/wasm_exec.js?v=${WASM_ASSET_VERSION}`;
const WASM_BINARY_URL = `/0x40-crypto.wasm?v=${WASM_ASSET_VERSION}`;

let loadPromise: Promise<RawOx40Crypto> | null = null;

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
 * (0X40V2 AES-256-GCM + X25519 + ML-KEM-768) once per browser tab.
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

    let instance: WebAssembly.Instance;
    if (
      typeof WebAssembly.instantiateStreaming === 'function' &&
      resp.headers.get('Content-Type')?.includes('application/wasm')
    ) {
      const instantiated = await WebAssembly.instantiateStreaming(resp, go.importObject);
      instance = instantiated.instance;
    } else {
      const bytes = await resp.arrayBuffer();
      const instantiated = await WebAssembly.instantiate(bytes, go.importObject);
      instance = instantiated.instance;
    }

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
  async generatePQKeypair(): Promise<PQKeypairResult> {
    const mod = await loadOx40Crypto();
    const res = mod.generatePQKeypair();
    if (res.error) throw new Error(res.error);
    return res;
  },

  async encryptPQFile(
    plaintext: Uint8Array,
    pqPublicKey: string,
    objectKey: string
  ): Promise<PQEncryptResult> {
    const mod = await loadOx40Crypto();
    const res = mod.encryptPQFile(plaintext, pqPublicKey, objectKey);
    if (res.error) throw new Error(res.error);
    return res;
  },

  async decryptPQFile(
    ciphertext: Uint8Array,
    pqPrivateKey: string,
    objectKey: string
  ): Promise<PQDecryptResult> {
    const mod = await loadOx40Crypto();
    const res = mod.decryptPQFile(ciphertext, pqPrivateKey, objectKey);
    if (res.error) throw new Error(res.error);
    return res;
  },

  async encryptZKFile(plaintext: Uint8Array, objectKey: string): Promise<ZKEncryptResult> {
    const mod = await loadOx40Crypto();
    const res = mod.encryptZKFile(plaintext, objectKey);
    if (res.error) throw new Error(res.error);
    return res;
  },

  async decryptZKFile(
    ciphertext: Uint8Array,
    keyB64: string,
    objectKey: string
  ): Promise<PQDecryptResult> {
    const mod = await loadOx40Crypto();
    const res = mod.decryptZKFile(ciphertext, keyB64, objectKey);
    if (res.error) throw new Error(res.error);
    return res;
  },
};
