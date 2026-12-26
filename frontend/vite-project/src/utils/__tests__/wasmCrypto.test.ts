import { createHash, webcrypto } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { computePublicSri } from '../../../sriHelper';

const TEST_DIR = path.dirname(fileURLToPath(import.meta.url));
const FRONTEND_ROOT = path.resolve(TEST_DIR, '../../..');
const WASM_EXEC_PATH = path.resolve(FRONTEND_ROOT, 'public/wasm_exec.js');
const WASM_BINARY_PATH = path.resolve(FRONTEND_ROOT, 'public/0x40-crypto.wasm');
const LEGACY_PUBLIC_WORKER_PATH = path.resolve(FRONTEND_ROOT, 'public/wasm-worker.js');

const REAL_WASM_EXEC_BYTES = fs.readFileSync(WASM_EXEC_PATH);
const REAL_WASM_BINARY_BYTES = fs.readFileSync(WASM_BINARY_PATH);

function toArrayBuffer(buf: Buffer): ArrayBuffer {
  return buf.buffer.slice(buf.byteOffset, buf.byteOffset + buf.byteLength) as ArrayBuffer;
}

interface WorkerPostCall {
  message: { id: number; cmd: string; payload?: Record<string, unknown> };
  transfer?: Transferable[];
}

describe('wasmCrypto v2.13.1 (Bundled Worker SRI, Pure-TS Plain-HTTP SRI, Immutable Worker SRI, Recovery & Timeout)', () => {
  const originalWorker = globalThis.Worker;

  beforeEach(() => {
    vi.resetModules();
    document.head.innerHTML = '';
    delete window.Go;
    delete window.Ox40Crypto;
    if (originalWorker === undefined) {
      Reflect.deleteProperty(globalThis, 'Worker');
    } else {
      globalThis.Worker = originalWorker;
    }
  });

  afterEach(() => {
    vi.useRealTimers();
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
    document.head.innerHTML = '';
    delete window.Go;
    delete window.Ox40Crypto;
    if (originalWorker === undefined) {
      Reflect.deleteProperty(globalThis, 'Worker');
    } else {
      globalThis.Worker = originalWorker;
    }
  });

  it('exposes build-time SHA-384 SRI digests matching public/, removes legacy public/wasm-worker.js, and fails closed on missing build assets', async () => {
    const expectedExecSri = `sha384-${createHash('sha384').update(REAL_WASM_EXEC_BYTES).digest('base64')}`;
    const expectedBinarySri = `sha384-${createHash('sha384').update(REAL_WASM_BINARY_BYTES).digest('base64')}`;

    const { WASM_ASSET_VERSION, WASM_EXEC_SRI, WASM_BINARY_SRI } = await import('../wasmCrypto');
    expect(WASM_ASSET_VERSION).toBe('2.13.1');
    expect(__WASM_EXEC_SRI__).toBe(expectedExecSri);
    expect(WASM_EXEC_SRI).toBe(expectedExecSri);
    expect(WASM_EXEC_SRI).toMatch(/^sha384-[A-Za-z0-9+/]{64}$/);

    expect(__WASM_BINARY_SRI__).toBe(expectedBinarySri);
    expect(WASM_BINARY_SRI).toBe(expectedBinarySri);
    expect(WASM_BINARY_SRI).toMatch(/^sha384-[A-Za-z0-9+/]{64}$/);

    // Legacy unverified public worker script must be removed
    expect(fs.existsSync(LEGACY_PUBLIC_WORKER_PATH)).toBe(false);

    // Production builds (required: true) must throw on missing WASM assets instead of failing open
    expect(() =>
      computePublicSri('public/nonexistent-crypto.wasm', { required: true })
    ).toThrow(/Missing required asset/);
    expect(
      computePublicSri('public/nonexistent-crypto.wasm', { required: false })
    ).toBe('');
  });

  it('removes failed wasm_exec.js script tag on error, sets SRI on main-thread load, and instantiates verified WASM buffer', async () => {
    const { loadOx40Crypto, WASM_ASSET_VERSION, WASM_EXEC_SRI } = await import('../wasmCrypto');
    expect(WASM_ASSET_VERSION).toBe('2.13.1');

    // First attempt: simulate transient network failure while loading wasm_exec.js
    const firstPromise = loadOx40Crypto();
    const firstScript = document.querySelector<HTMLScriptElement>(
      'script[data-ox40-wasm-exec="1"]'
    );
    expect(firstScript).not.toBeNull();
    expect(firstScript?.getAttribute('src')).toBe(`/wasm_exec.js?v=${WASM_ASSET_VERSION}`);
    expect(firstScript?.integrity).toBe(WASM_EXEC_SRI);
    expect(firstScript?.crossOrigin).toBe('anonymous');

    firstScript?.onerror?.(new Event('error'));
    await expect(firstPromise).rejects.toThrow(/Failed to load \/wasm_exec\.js/);

    // Broken script element MUST be removed so subsequent retries don't hang
    expect(document.querySelector('script[data-ox40-wasm-exec="1"]')).toBeNull();

    const mockCrypto = {
      version: WASM_ASSET_VERSION,
      suite: '0X40V2',
      generatePQKeypair: vi.fn(),
      encryptPQFile: vi.fn(),
      decryptPQFile: vi.fn(),
      encryptZKFile: vi.fn(),
      decryptZKFile: vi.fn(),
    };

    const verifiedBuf = toArrayBuffer(REAL_WASM_BINARY_BYTES);
    const fetchSpy = vi.spyOn(globalThis, 'fetch').mockResolvedValue({
      ok: true,
      status: 200,
      headers: new Headers({ 'Content-Type': 'application/wasm' }),
      arrayBuffer: async () => verifiedBuf,
    } as Response);

    const fakeInstance = {} as WebAssembly.Instance;
    const instantiateSpy = vi.spyOn(WebAssembly, 'instantiate').mockImplementation(
      (async () => ({
        instance: fakeInstance,
        module: {} as WebAssembly.Module,
      })) as unknown as typeof WebAssembly.instantiate
    );

    // Second attempt (retry): should inject a fresh script tag with SRI and succeed
    const retryPromise = loadOx40Crypto();
    const retryScript = document.querySelector<HTMLScriptElement>(
      'script[data-ox40-wasm-exec="1"]'
    );
    expect(retryScript).not.toBeNull();
    expect(retryScript).not.toBe(firstScript);
    expect(retryScript?.getAttribute('src')).toBe(`/wasm_exec.js?v=${WASM_ASSET_VERSION}`);
    expect(retryScript?.integrity).toBe(WASM_EXEC_SRI);
    expect(retryScript?.crossOrigin).toBe('anonymous');

    window.Go = class MockGo {
      importObject: WebAssembly.Imports = {};
      async run() {
        window.Ox40Crypto = mockCrypto;
      }
    };
    retryScript?.onload?.(new Event('load'));

    const loaded = await retryPromise;
    expect(loaded).toBe(mockCrypto);
    expect(fetchSpy).toHaveBeenCalledTimes(1);
    expect(fetchSpy).toHaveBeenCalledWith(
      `/0x40-crypto.wasm?v=${WASM_ASSET_VERSION}`,
      expect.objectContaining({ credentials: 'same-origin' })
    );
    // Exact verified ArrayBuffer passed directly into WebAssembly.instantiate (zero TOCTOU)
    expect(instantiateSpy).toHaveBeenCalledTimes(1);
    expect(instantiateSpy.mock.calls[0][0]).toBe(verifiedBuf);
  });

  it('fails closed with SRI_MISMATCH on main-thread when 0x40-crypto.wasm is tampered', async () => {
    const { loadOx40Crypto } = await import('../wasmCrypto');

    window.Go = class MockGo {
      importObject: WebAssembly.Imports = {};
      async run() {
        // should never execute
      }
    };

    vi.spyOn(globalThis, 'fetch').mockResolvedValue({
      ok: true,
      status: 200,
      headers: new Headers({ 'Content-Type': 'application/wasm' }),
      arrayBuffer: async () => new Uint8Array([0, 97, 115, 109, 1, 0, 0, 0]).buffer,
    } as Response);

    const instantiateSpy = vi.spyOn(WebAssembly, 'instantiate');

    await expect(loadOx40Crypto()).rejects.toMatchObject({
      code: 'SRI_MISMATCH',
      message: expect.stringMatching(/SRI integrity mismatch.*0x40-crypto\.wasm/),
    });
    expect(instantiateSpy).not.toHaveBeenCalled();
  });

  it('cleans up and allows retry when fetching 0x40-crypto.wasm fails transiently', async () => {
    const { loadOx40Crypto, WASM_ASSET_VERSION } = await import('../wasmCrypto');

    const mockCrypto = {
      version: WASM_ASSET_VERSION,
      suite: '0X40V2',
      generatePQKeypair: vi.fn(),
      encryptPQFile: vi.fn(),
      decryptPQFile: vi.fn(),
      encryptZKFile: vi.fn(),
      decryptZKFile: vi.fn(),
    };

    window.Go = class MockGo {
      importObject: WebAssembly.Imports = {};
      async run() {
        window.Ox40Crypto = mockCrypto;
      }
    };

    const fetchSpy = vi
      .spyOn(globalThis, 'fetch')
      .mockResolvedValueOnce({
        ok: false,
        status: 503,
        headers: new Headers(),
      } as Response)
      .mockResolvedValueOnce({
        ok: true,
        status: 200,
        headers: new Headers({ 'Content-Type': 'application/octet-stream' }),
        arrayBuffer: async () => toArrayBuffer(REAL_WASM_BINARY_BYTES),
      } as Response);

    vi.spyOn(WebAssembly, 'instantiate').mockImplementation(
      (async () => ({
        instance: {} as WebAssembly.Instance,
        module: {} as WebAssembly.Module,
      })) as unknown as typeof WebAssembly.instantiate
    );

    await expect(loadOx40Crypto()).rejects.toThrow(/HTTP 503/);
    const loaded = await loadOx40Crypto();
    expect(loaded).toBe(mockCrypto);
    expect(fetchSpy).toHaveBeenCalledTimes(2);
  });

  it('routes crypto operations through bundled module Web Worker RPC with optional zero-copy transferInput', async () => {
    const workerInvocations: Array<{ url: string | URL; opts?: WorkerOptions }> = [];
    const postCalls: WorkerPostCall[] = [];
    const terminateSpy = vi.fn();

    class MockWorker {
      onmessage: ((ev: MessageEvent) => void) | null = null;
      onerror: ((ev: ErrorEvent) => void) | null = null;
      onmessageerror: ((ev: MessageEvent) => void) | null = null;

      constructor(url: string | URL, opts?: WorkerOptions) {
        workerInvocations.push({ url, opts });
      }

      postMessage(
        message: { id: number; cmd: string; payload?: Record<string, unknown> },
        transfer?: Transferable[]
      ) {
        postCalls.push({ message, transfer });
        queueMicrotask(() => {
          const { id, cmd, payload } = message;
          if (cmd === 'init') {
            this.onmessage?.({
              data: { id, ok: true, result: { version: '2.13.1', suite: '0X40V2' } },
            } as MessageEvent);
          } else if (cmd === 'pqKeygen') {
            this.onmessage?.({
              data: {
                id,
                ok: true,
                result: {
                  publicKey: 'pub-1',
                  privateKey: 'priv-1',
                  fingerprint: 'fp-1',
                  suite: 'X25519 + ML-KEM-768',
                },
              },
            } as MessageEvent);
          } else if (cmd === 'pqEncrypt') {
            const plain = payload?.plaintext as Uint8Array;
            const ct = new Uint8Array(plain.map((b) => b ^ 0xaa));
            this.onmessage?.({
              data: {
                id,
                ok: true,
                result: { ciphertext: ct, plaintextSha256: 'sha-pq', encryptedSize: ct.byteLength },
              },
            } as MessageEvent);
          } else if (cmd === 'pqDecrypt') {
            const ct = payload?.ciphertext as Uint8Array;
            const pt = new Uint8Array(ct.map((b) => b ^ 0xaa));
            this.onmessage?.({
              data: { id, ok: true, result: { plaintext: pt, sha256: 'sha-pq' } },
            } as MessageEvent);
          } else if (cmd === 'zkEncrypt') {
            const plain = payload?.plaintext as Uint8Array;
            const ct = new Uint8Array(plain.map((b) => b ^ 0x55));
            this.onmessage?.({
              data: {
                id,
                ok: true,
                result: {
                  ciphertext: ct,
                  keyB64: 'zk-key-b64',
                  plaintextSha256: 'sha-zk',
                  encryptedSize: ct.byteLength,
                },
              },
            } as MessageEvent);
          } else if (cmd === 'zkDecrypt') {
            this.onmessage?.({
              data: { id, ok: false, error: 'ciphertext authentication failed' },
            } as MessageEvent);
          }
        });
      }

      terminate() {
        terminateSpy();
      }
    }

    globalThis.Worker = MockWorker as unknown as typeof Worker;

    const { wasmCrypto, WASM_ASSET_VERSION } = await import('../wasmCrypto');

    const keypair = await wasmCrypto.generatePQKeypair();
    expect(keypair.publicKey).toBe('pub-1');
    expect(keypair.fingerprint).toBe('fp-1');

    // Default (transferInput omitted): copies input buffer so caller keeps original intact
    const inputPlain = new Uint8Array([1, 2, 3, 4]);
    const pqEnc = await wasmCrypto.encryptPQFile(inputPlain, 'pub-1', 'users/1/file.enc');
    expect(Array.from(pqEnc.ciphertext)).toEqual([1 ^ 0xaa, 2 ^ 0xaa, 3 ^ 0xaa, 4 ^ 0xaa]);
    expect(pqEnc.plaintextSha256).toBe('sha-pq');
    expect(Array.from(inputPlain)).toEqual([1, 2, 3, 4]);

    // With transferInput: true on a standalone ArrayBuffer, passes caller buffer directly without copy
    const ownedCiphertext = new Uint8Array(pqEnc.ciphertext);
    const pqDec = await wasmCrypto.decryptPQFile(
      ownedCiphertext,
      'priv-1',
      'users/1/file.enc',
      { transferInput: true }
    );
    expect(Array.from(pqDec.plaintext)).toEqual([1, 2, 3, 4]);

    const zkEnc = await wasmCrypto.encryptZKFile(inputPlain, 'users/1/zk.enc');
    expect(zkEnc.keyB64).toBe('zk-key-b64');
    expect(Array.from(zkEnc.ciphertext)).toEqual([1 ^ 0x55, 2 ^ 0x55, 3 ^ 0x55, 4 ^ 0x55]);

    await expect(
      wasmCrypto.decryptZKFile(zkEnc.ciphertext, 'wrong-key', 'users/1/zk.enc')
    ).rejects.toThrow('ciphertext authentication failed');
    expect(document.querySelector('script[data-ox40-wasm-exec="1"]')).toBeNull();

    expect(workerInvocations).toHaveLength(1);
    expect(String(workerInvocations[0].url)).toMatch(/workers\/wasm\.worker\.ts(\?|$)/);
    expect(workerInvocations[0].opts).toEqual({ type: 'module' });

    expect(postCalls.map((c) => c.message.cmd)).toEqual([
      'init',
      'pqKeygen',
      'pqEncrypt',
      'pqDecrypt',
      'zkEncrypt',
      'zkDecrypt',
    ]);
    // Worker enforces its own compile-time BUILD_WASM_BINARY_SRI; main thread never passes wasmSri
    expect(postCalls[0].message.payload).toEqual({
      version: WASM_ASSET_VERSION,
    });

    const encCall = postCalls[2];
    const copiedBuf = (encCall.message.payload?.plaintext as Uint8Array).buffer;
    expect(encCall.transfer).toEqual([copiedBuf]);
    expect(copiedBuf).not.toBe(inputPlain.buffer);

    const decCall = postCalls[3];
    const directTransferredBuf = (decCall.message.payload?.ciphertext as Uint8Array).buffer;
    expect(decCall.transfer).toEqual([ownedCiphertext.buffer]);
    expect(directTransferredBuf).toBe(ownedCiphertext.buffer);
    expect(terminateSpy).not.toHaveBeenCalled();
  });

  it('recovers worker on subsequent calls after a transient worker init failure (non-sticky)', async () => {
    let workerAttempts = 0;
    const terminateSpy = vi.fn();

    class FlakyInitWorker {
      onmessage: ((ev: MessageEvent) => void) | null = null;
      onerror: ((ev: ErrorEvent) => void) | null = null;
      onmessageerror: ((ev: MessageEvent) => void) | null = null;
      private readonly attempt: number;

      constructor() {
        workerAttempts += 1;
        this.attempt = workerAttempts;
      }

      postMessage(message: { id: number; cmd: string }) {
        queueMicrotask(() => {
          if (message.cmd === 'init') {
            if (this.attempt === 1) {
              this.onmessage?.({
                data: { id: message.id, ok: false, error: 'Failed to fetch /0x40-crypto.wasm (HTTP 503)' },
              } as MessageEvent);
              return;
            }
            this.onmessage?.({
              data: { id: message.id, ok: true, result: { version: '2.13.1', suite: '0X40V2' } },
            } as MessageEvent);
            return;
          }
          if (message.cmd === 'pqKeygen') {
            this.onmessage?.({
              data: {
                id: message.id,
                ok: true,
                result: {
                  publicKey: 'worker-recovered-pub',
                  privateKey: 'worker-recovered-priv',
                  fingerprint: 'worker-recovered-fp',
                  suite: 'X25519 + ML-KEM-768',
                },
              },
            } as MessageEvent);
          }
        });
      }

      terminate() {
        terminateSpy();
      }
    }

    globalThis.Worker = FlakyInitWorker as unknown as typeof Worker;

    // Main-thread fallback during the first call also sees HTTP 503
    window.Go = class MockGo {
      importObject: WebAssembly.Imports = {};
      async run() {}
    };
    vi.spyOn(globalThis, 'fetch').mockResolvedValueOnce({
      ok: false,
      status: 503,
      headers: new Headers(),
    } as Response);

    const { wasmCrypto } = await import('../wasmCrypto');

    // First call fails transiently (worker init failed with 503, main-thread fallback also 503)
    await expect(wasmCrypto.generatePQKeypair()).rejects.toThrow(/HTTP 503/);
    expect(workerAttempts).toBe(1);
    expect(terminateSpy).toHaveBeenCalledTimes(1);

    // Second call MUST try the worker again instead of staying permanently disabled!
    const recovered = await wasmCrypto.generatePQKeypair();
    expect(recovered.publicKey).toBe('worker-recovered-pub');
    expect(workerAttempts).toBe(2);
  });

  it('permanently disables worker and falls back to main thread on SecurityError (CSP block)', async () => {
    let ctorCalls = 0;
    globalThis.Worker = class CspBlockedWorker {
      constructor() {
        ctorCalls += 1;
        const err = new Error('Blocked by Content Security Policy');
        err.name = 'SecurityError';
        throw err;
      }
    } as unknown as typeof Worker;

    const { wasmCrypto, WASM_ASSET_VERSION, WASM_EXEC_SRI } = await import('../wasmCrypto');

    const mockCrypto = {
      version: WASM_ASSET_VERSION,
      suite: '0X40V2',
      generatePQKeypair: vi.fn().mockReturnValue({
        publicKey: 'fallback-pub',
        privateKey: 'fallback-priv',
        fingerprint: 'fallback-fp',
        suite: 'X25519 + ML-KEM-768',
      }),
      encryptPQFile: vi.fn(),
      decryptPQFile: vi.fn(),
      encryptZKFile: vi.fn(),
      decryptZKFile: vi.fn(),
    };

    vi.spyOn(globalThis, 'fetch').mockResolvedValue({
      ok: true,
      status: 200,
      headers: new Headers({ 'Content-Type': 'application/wasm' }),
      arrayBuffer: async () => toArrayBuffer(REAL_WASM_BINARY_BYTES),
    } as Response);

    vi.spyOn(WebAssembly, 'instantiate').mockImplementation(
      (async () => ({
        instance: {} as WebAssembly.Instance,
        module: {} as WebAssembly.Module,
      })) as unknown as typeof WebAssembly.instantiate
    );

    const keypairPromise = wasmCrypto.generatePQKeypair();

    await Promise.resolve();
    await Promise.resolve();

    const script = document.querySelector<HTMLScriptElement>('script[data-ox40-wasm-exec="1"]');
    expect(script).not.toBeNull();
    expect(script?.getAttribute('src')).toBe(`/wasm_exec.js?v=${WASM_ASSET_VERSION}`);
    expect(script?.integrity).toBe(WASM_EXEC_SRI);
    expect(script?.crossOrigin).toBe('anonymous');

    window.Go = class MockGo {
      importObject: WebAssembly.Imports = {};
      async run() {
        window.Ox40Crypto = mockCrypto;
      }
    };
    script?.onload?.(new Event('load'));

    const res = await keypairPromise;
    expect(res.publicKey).toBe('fallback-pub');
    expect(ctorCalls).toBe(1);

    // Subsequent call must go straight to main-thread fallback without re-invoking blocked Worker
    const res2 = await wasmCrypto.generatePQKeypair();
    expect(res2.publicKey).toBe('fallback-pub');
    expect(ctorCalls).toBe(1);
    expect(mockCrypto.generatePQKeypair).toHaveBeenCalledTimes(2);
  });

  it('terminates hung worker on RPC timeout and respawns cleanly on next call', async () => {
    vi.useFakeTimers();
    let createdCount = 0;
    const terminateSpy = vi.fn();

    class HangingThenHealthyWorker {
      onmessage: ((ev: MessageEvent) => void) | null = null;
      onerror: ((ev: ErrorEvent) => void) | null = null;
      onmessageerror: ((ev: MessageEvent) => void) | null = null;
      private readonly instanceNum: number;

      constructor() {
        createdCount += 1;
        this.instanceNum = createdCount;
      }

      postMessage(message: { id: number; cmd: string }) {
        if (message.cmd === 'init') {
          queueMicrotask(() => {
            this.onmessage?.({
              data: { id: message.id, ok: true, result: { version: '2.13.1', suite: '0X40V2' } },
            } as MessageEvent);
          });
          return;
        }
        // First worker hangs forever on pqKeygen; second worker succeeds
        if (this.instanceNum === 2 && message.cmd === 'pqKeygen') {
          queueMicrotask(() => {
            this.onmessage?.({
              data: {
                id: message.id,
                ok: true,
                result: {
                  publicKey: 'recovered-pub',
                  privateKey: 'recovered-priv',
                  fingerprint: 'recovered-fp',
                  suite: 'X25519 + ML-KEM-768',
                },
              },
            } as MessageEvent);
          });
        }
      }

      terminate() {
        terminateSpy();
      }
    }

    globalThis.Worker = HangingThenHealthyWorker as unknown as typeof Worker;
    const { wasmCrypto } = await import('../wasmCrypto');

    const hungPromise = wasmCrypto.generatePQKeypair();
    const rejectionAssertion = expect(hungPromise).rejects.toThrow(
      /WASM worker timed out during pqKeygen/
    );

    await vi.advanceTimersByTimeAsync(120001);
    await rejectionAssertion;
    expect(terminateSpy).toHaveBeenCalledTimes(1);

    // Subsequent call should spawn a fresh worker rather than staying wedged
    const nextRes = await wasmCrypto.generatePQKeypair();
    expect(nextRes.publicKey).toBe('recovered-pub');
    expect(createdCount).toBe(2);
  });

  it('does not bypass SRI_MISMATCH from worker by falling back to main thread', async () => {
    const terminateSpy = vi.fn();
    class TamperedWorker {
      onmessage: ((ev: MessageEvent) => void) | null = null;
      onerror: ((ev: ErrorEvent) => void) | null = null;
      onmessageerror: ((ev: MessageEvent) => void) | null = null;

      postMessage(message: { id: number; cmd: string }) {
        queueMicrotask(() => {
          this.onmessage?.({
            data: {
              id: message.id,
              ok: false,
              error: 'SRI integrity mismatch for /0x40-crypto.wasm?v=2.13.1',
              code: 'SRI_MISMATCH',
            },
          } as MessageEvent);
        });
      }

      terminate() {
        terminateSpy();
      }
    }

    globalThis.Worker = TamperedWorker as unknown as typeof Worker;

    const { wasmCrypto } = await import('../wasmCrypto');
    await expect(wasmCrypto.generatePQKeypair()).rejects.toThrow(/SRI integrity mismatch/);
    expect(terminateSpy).toHaveBeenCalledTimes(1);
    expect(document.querySelector('script[data-ox40-wasm-exec="1"]')).toBeNull();
  });

  it('verifies bundled src/workers/wasm.worker.ts enforces compile-time SHA-384 SRI (even without SubtleCrypto on HTTP), ignores forged payload.wasmSri, fails closed on HTTPS without SubtleCrypto, and zeroizes inputs', async () => {
    const { createWasmWorkerHandler } = await import('../../workers/wasm.worker');

    // Importing the bundled worker module registers Go runtime on globalThis via virtual:wasm-exec
    expect(typeof (globalThis as unknown as { Go?: unknown }).Go).toBe('function');

    const createWorkerHarness = (opts: {
      wasmBytes: Buffer;
      crypto?: unknown;
      protocol?: string;
    }) => {
      const posted: Array<{ data: Record<string, unknown>; transfer?: Transferable[] }> = [];
      const wasmBuffer = toArrayBuffer(opts.wasmBytes);

      const fetchMock = vi.fn(async () => ({
        ok: true,
        status: 200,
        headers: new Headers({ 'Content-Type': 'application/wasm' }),
        arrayBuffer: async () => wasmBuffer,
      })) as unknown as typeof fetch;

      const instantiateMock = vi.fn(async (_buf: ArrayBuffer, _imports?: WebAssembly.Imports) => {
        void _buf;
        void _imports;
        return { instance: {} as WebAssembly.Instance, module: {} as WebAssembly.Module };
      }) as unknown as typeof WebAssembly.instantiate;

      const scope = {
        Go: class FakeGo {
          importObject: WebAssembly.Imports = {};
          async run() {
            scope.Ox40Crypto = {
              version: '2.13.1',
              suite: '0X40V2',
              generatePQKeypair: () => ({
                publicKey: 'w-pub',
                privateKey: 'w-priv',
                fingerprint: 'w-fp',
                suite: 'X25519 + ML-KEM-768',
              }),
              encryptPQFile: (plain: Uint8Array) => ({
                ciphertext: new Uint8Array(plain.map((b) => b ^ 0x33)),
                plaintextSha256: 'w-sha',
                encryptedSize: plain.byteLength,
              }),
              decryptPQFile: (ct: Uint8Array) => ({
                plaintext: new Uint8Array(ct.map((b) => b ^ 0x33)),
                sha256: 'w-sha',
              }),
              encryptZKFile: (plain: Uint8Array) => ({
                ciphertext: new Uint8Array(plain.map((b) => b ^ 0x77)),
                keyB64: 'w-zk-key',
                plaintextSha256: 'w-zk-sha',
                encryptedSize: plain.byteLength,
              }),
              decryptZKFile: (ct: Uint8Array) => ({
                plaintext: new Uint8Array(ct.map((b) => b ^ 0x77)),
                sha256: 'w-zk-sha',
              }),
            };
          }
        },
        Ox40Crypto: undefined as undefined | {
          version: string;
          suite: string;
          generatePQKeypair: () => {
            publicKey: string;
            privateKey: string;
            fingerprint: string;
            suite: string;
          };
          encryptPQFile: (plain: Uint8Array) => {
            ciphertext: Uint8Array;
            plaintextSha256: string;
            encryptedSize: number;
          };
          decryptPQFile: (ct: Uint8Array) => {
            plaintext: Uint8Array;
            sha256: string;
          };
          encryptZKFile: (plain: Uint8Array) => {
            ciphertext: Uint8Array;
            keyB64: string;
            plaintextSha256: string;
            encryptedSize: number;
          };
          decryptZKFile: (ct: Uint8Array) => {
            plaintext: Uint8Array;
            sha256: string;
          };
        },
        crypto: ('crypto' in opts ? opts.crypto : webcrypto) as Crypto | undefined,
        location: { protocol: opts.protocol ?? 'https:' },
        fetch: fetchMock,
        instantiateWasm: instantiateMock,
        postMessage(data: unknown, transfer?: Transferable[]) {
          posted.push({ data: data as Record<string, unknown>, transfer });
        },
      };

      const handler = createWasmWorkerHandler(scope);
      const dispatch = async (message: {
        id: number;
        cmd: string;
        payload?: Record<string, unknown>;
      }) => {
        await handler({ data: message });
        return posted[posted.length - 1];
      };

      return { dispatch, posted, fetchMock, instantiateMock, wasmBuffer };
    };

    // 1. Tampered 0x40-crypto.wasm MUST be rejected with SRI_MISMATCH before WebAssembly.instantiate
    const tamperedBytes = Buffer.from([0, 97, 115, 109, 99, 99]);
    const tamperedWasm = createWorkerHarness({
      wasmBytes: tamperedBytes,
    });
    const badWasmInit = await tamperedWasm.dispatch({
      id: 1,
      cmd: 'init',
      payload: { version: '2.13.1' },
    });
    expect(badWasmInit.data.ok).toBe(false);
    expect(badWasmInit.data.code).toBe('SRI_MISMATCH');
    expect(tamperedWasm.instantiateMock).not.toHaveBeenCalled();

    // 1b. Forged payload.wasmSri matching tampered bytes MUST be ignored (worker always enforces compile-time BUILD_WASM_BINARY_SRI)
    const forgedTamperedSri = `sha384-${createHash('sha384').update(tamperedBytes).digest('base64')}`;
    const forgedSriHarness = createWorkerHarness({
      wasmBytes: tamperedBytes,
    });
    const forgedInit = await forgedSriHarness.dispatch({
      id: 1,
      cmd: 'init',
      payload: { version: '2.13.1', wasmSri: forgedTamperedSri },
    });
    expect(forgedInit.data.ok).toBe(false);
    expect(forgedInit.data.code).toBe('SRI_MISMATCH');
    expect(forgedSriHarness.instantiateMock).not.toHaveBeenCalled();

    // 1c. Empty payload.wasmSri also MUST NOT weaken compile-time BUILD_WASM_BINARY_SRI
    const emptySriHarness = createWorkerHarness({
      wasmBytes: tamperedBytes,
    });
    const emptySriInit = await emptySriHarness.dispatch({
      id: 1,
      cmd: 'init',
      payload: { version: '2.13.1', wasmSri: '' },
    });
    expect(emptySriInit.data.ok).toBe(false);
    expect(emptySriInit.data.code).toBe('SRI_MISMATCH');
    expect(emptySriHarness.instantiateMock).not.toHaveBeenCalled();

    // 2. HTTPS with missing crypto.subtle MUST fail closed
    const missingSubtleHttps = createWorkerHarness({
      wasmBytes: REAL_WASM_BINARY_BYTES,
      crypto: undefined,
      protocol: 'https:',
    });
    const httpsFail = await missingSubtleHttps.dispatch({
      id: 1,
      cmd: 'init',
      payload: { version: '2.13.1' },
    });
    expect(httpsFail.data.ok).toBe(false);
    expect(httpsFail.data.code).toBe('SRI_MISMATCH');
    expect(missingSubtleHttps.instantiateMock).not.toHaveBeenCalled();

    // 3. Authentic WASM passes atomic SHA-384 SRI (even if caller passes a bogus payload.wasmSri),
    //    instantiates the exact verified buffer, transfers results, and zeroizes inputs
    const validHarness = createWorkerHarness({
      wasmBytes: REAL_WASM_BINARY_BYTES,
    });
    const okInit = await validHarness.dispatch({
      id: 1,
      cmd: 'init',
      payload: { version: '2.13.1', wasmSri: forgedTamperedSri },
    });
    expect(okInit.data.ok).toBe(true);
    expect(validHarness.fetchMock).toHaveBeenCalledTimes(1);
    expect(validHarness.fetchMock).toHaveBeenCalledWith(
      '/0x40-crypto.wasm?v=2.13.1',
      expect.objectContaining({ credentials: 'same-origin' })
    );
    expect(validHarness.instantiateMock).toHaveBeenCalledTimes(1);
    expect((validHarness.instantiateMock as ReturnType<typeof vi.fn>).mock.calls[0][0]).toBe(
      validHarness.wasmBuffer
    );

    const workerInput = new Uint8Array([10, 20, 30, 40]);
    const encReply = await validHarness.dispatch({
      id: 2,
      cmd: 'pqEncrypt',
      payload: { plaintext: workerInput, pqPublicKey: 'pk', objectKey: 'obj' },
    });
    expect(encReply.data.ok).toBe(true);
    const encResult = encReply.data.result as { ciphertext: Uint8Array; encryptedSize: number };
    expect(Array.from(encResult.ciphertext)).toEqual([10 ^ 0x33, 20 ^ 0x33, 30 ^ 0x33, 40 ^ 0x33]);
    expect(encReply.transfer).toEqual([encResult.ciphertext.buffer]);
    expect(Array.from(workerInput)).toEqual([0, 0, 0, 0]);

    // 4. Plain HTTP context without SubtleCrypto STILL verifies SHA-384 via pure-TS fallback:
    //    - authentic WASM passes and logs transport warning
    //    - tampered WASM FAILS CLOSED with SRI_MISMATCH
    const warnSpy = vi.spyOn(console, 'warn').mockImplementation(() => {});
    const insecureHttpHarness = createWorkerHarness({
      wasmBytes: REAL_WASM_BINARY_BYTES,
      crypto: undefined,
      protocol: 'http:',
    });
    const httpInit = await insecureHttpHarness.dispatch({
      id: 1,
      cmd: 'init',
      payload: { version: '2.13.1' },
    });
    expect(httpInit.data.ok).toBe(true);
    expect(insecureHttpHarness.instantiateMock).toHaveBeenCalledTimes(1);
    expect(warnSpy).toHaveBeenCalledWith(
      expect.stringMatching(/Insecure HTTP context detected in worker.*pure-TS fallback/i)
    );

    const insecureHttpTampered = createWorkerHarness({
      wasmBytes: tamperedBytes,
      crypto: { subtle: undefined },
      protocol: 'http:',
    });
    const httpTamperedInit = await insecureHttpTampered.dispatch({
      id: 1,
      cmd: 'init',
      payload: { version: '2.13.1' },
    });
    expect(httpTamperedInit.data.ok).toBe(false);
    expect(httpTamperedInit.data.code).toBe('SRI_MISMATCH');
    expect(insecureHttpTampered.instantiateMock).not.toHaveBeenCalled();
  });

  it('enforces pure-TS SHA-384 SRI on main-thread fallback when crypto.subtle is unavailable over plain HTTP (!isSecureContext)', async () => {
    const originalIsSecureContextDesc = Object.getOwnPropertyDescriptor(window, 'isSecureContext');
    Object.defineProperty(window, 'isSecureContext', {
      configurable: true,
      value: false,
    });
    vi.stubGlobal('crypto', { subtle: undefined });
    const warnSpy = vi.spyOn(console, 'warn').mockImplementation(() => {});

    try {
      const { loadOx40Crypto, isInsecureWasmContext, WASM_ASSET_VERSION } = await import('../wasmCrypto');
      expect(isInsecureWasmContext()).toBe(true);

      const mockCrypto = {
        version: WASM_ASSET_VERSION,
        suite: '0X40V2',
        generatePQKeypair: vi.fn(),
        encryptPQFile: vi.fn(),
        decryptPQFile: vi.fn(),
        encryptZKFile: vi.fn(),
        decryptZKFile: vi.fn(),
      };

      window.Go = class MockGo {
        importObject: WebAssembly.Imports = {};
        async run() {
          window.Ox40Crypto = mockCrypto;
        }
      };

      // 1. Tampered WASM bytes MUST FAIL CLOSED with SRI_MISMATCH even without crypto.subtle
      const tamperedFetch = vi.spyOn(globalThis, 'fetch').mockResolvedValueOnce({
        ok: true,
        status: 200,
        headers: new Headers({ 'Content-Type': 'application/wasm' }),
        arrayBuffer: async () => new Uint8Array([0, 97, 115, 109, 1, 2, 3, 4]).buffer,
      } as Response);
      const instantiateSpy = vi.spyOn(WebAssembly, 'instantiate').mockImplementation(
        (async () => ({
          instance: {} as WebAssembly.Instance,
          module: {} as WebAssembly.Module,
        })) as unknown as typeof WebAssembly.instantiate
      );

      await expect(loadOx40Crypto()).rejects.toMatchObject({
        code: 'SRI_MISMATCH',
        message: expect.stringMatching(/SRI integrity mismatch.*0x40-crypto\.wasm/),
      });
      expect(tamperedFetch).toHaveBeenCalledTimes(1);
      expect(instantiateSpy).not.toHaveBeenCalled();

      // 2. Authentic WASM bytes MUST PASS pure-TS SHA-384 SRI and instantiate
      const validBuf = toArrayBuffer(REAL_WASM_BINARY_BYTES);
      vi.spyOn(globalThis, 'fetch').mockResolvedValueOnce({
        ok: true,
        status: 200,
        headers: new Headers({ 'Content-Type': 'application/wasm' }),
        arrayBuffer: async () => validBuf,
      } as Response);

      const loaded = await loadOx40Crypto();
      expect(loaded).toBe(mockCrypto);
      expect(instantiateSpy).toHaveBeenCalledTimes(1);
      expect(instantiateSpy.mock.calls[0][0]).toBe(validBuf);
      expect(warnSpy).toHaveBeenCalledWith(
        expect.stringMatching(/Insecure HTTP context detected.*pure-TS fallback/i)
      );
    } finally {
      if (originalIsSecureContextDesc) {
        Object.defineProperty(window, 'isSecureContext', originalIsSecureContextDesc);
      } else {
        Reflect.deleteProperty(window, 'isSecureContext');
      }
    }
  });
});
