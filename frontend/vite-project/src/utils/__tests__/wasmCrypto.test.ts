import { createHash, webcrypto } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import vm from 'node:vm';
import { fileURLToPath } from 'node:url';
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';

const TEST_DIR = path.dirname(fileURLToPath(import.meta.url));
const FRONTEND_ROOT = path.resolve(TEST_DIR, '../../..');
const WASM_EXEC_PATH = path.resolve(FRONTEND_ROOT, 'public/wasm_exec.js');
const WASM_WORKER_PATH = path.resolve(FRONTEND_ROOT, 'public/wasm-worker.js');

interface WorkerPostCall {
  message: { id: number; cmd: string; payload?: Record<string, unknown> };
  transfer?: Transferable[];
}

describe('wasmCrypto SEC-43 (SRI + Web Worker offloading + main-thread fallback)', () => {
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

  it('exposes build-time __WASM_EXEC_SRI__ matching actual SHA-384 digest of public/wasm_exec.js', async () => {
    const actualBytes = fs.readFileSync(WASM_EXEC_PATH);
    const expectedSri = `sha384-${createHash('sha384').update(actualBytes).digest('base64')}`;

    const { WASM_ASSET_VERSION, WASM_EXEC_SRI } = await import('../wasmCrypto');
    expect(WASM_ASSET_VERSION).toBe('2.6.3');
    expect(__WASM_EXEC_SRI__).toBe(expectedSri);
    expect(WASM_EXEC_SRI).toBe(expectedSri);
    expect(WASM_EXEC_SRI).toMatch(/^sha384-[A-Za-z0-9+/]{64}$/);
  });

  it('removes failed wasm_exec.js script tag on error and sets integrity + crossOrigin on main-thread load', async () => {
    const { loadOx40Crypto, WASM_ASSET_VERSION, WASM_EXEC_SRI } = await import('../wasmCrypto');
    expect(WASM_ASSET_VERSION).toBe('2.6.3');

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

    // Prepare mocked WASM binary fetch + WebAssembly.instantiate + Go runtime
    const mockCrypto = {
      version: WASM_ASSET_VERSION,
      suite: '0X40V2',
      generatePQKeypair: vi.fn(),
      encryptPQFile: vi.fn(),
      decryptPQFile: vi.fn(),
      encryptZKFile: vi.fn(),
      decryptZKFile: vi.fn(),
    };

    const fetchSpy = vi.spyOn(globalThis, 'fetch').mockResolvedValue({
      ok: true,
      status: 200,
      headers: new Headers({ 'Content-Type': 'application/octet-stream' }),
      arrayBuffer: async () => new Uint8Array([0, 97, 115, 109]).buffer,
    } as Response);

    const fakeInstance = {} as WebAssembly.Instance;
    vi.spyOn(WebAssembly, 'instantiate').mockImplementation(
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
    expect(fetchSpy).toHaveBeenCalledWith(
      `/0x40-crypto.wasm?v=${WASM_ASSET_VERSION}`,
      expect.objectContaining({ credentials: 'same-origin' })
    );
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
        arrayBuffer: async () => new Uint8Array([0, 97, 115, 109]).buffer,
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

  it('routes crypto operations through Web Worker RPC with transferable buffers and preserves caller buffers', async () => {
    const workerUrls: Array<string | URL> = [];
    const postCalls: WorkerPostCall[] = [];
    const terminateSpy = vi.fn();

    class MockWorker {
      onmessage: ((ev: MessageEvent) => void) | null = null;
      onerror: ((ev: ErrorEvent) => void) | null = null;
      onmessageerror: ((ev: MessageEvent) => void) | null = null;

      constructor(url: string | URL) {
        workerUrls.push(url);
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
              data: { id, ok: true, result: { version: '2.6.3', suite: '0X40V2' } },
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

    const { wasmCrypto, WASM_ASSET_VERSION, WASM_EXEC_SRI } = await import('../wasmCrypto');

    const keypair = await wasmCrypto.generatePQKeypair();
    expect(keypair.publicKey).toBe('pub-1');
    expect(keypair.fingerprint).toBe('fp-1');

    const inputPlain = new Uint8Array([1, 2, 3, 4]);
    const pqEnc = await wasmCrypto.encryptPQFile(inputPlain, 'pub-1', 'users/1/file.enc');
    expect(Array.from(pqEnc.ciphertext)).toEqual([1 ^ 0xaa, 2 ^ 0xaa, 3 ^ 0xaa, 4 ^ 0xaa]);
    expect(pqEnc.plaintextSha256).toBe('sha-pq');
    // Caller's original Uint8Array must remain intact for caller's finally zeroization
    expect(Array.from(inputPlain)).toEqual([1, 2, 3, 4]);

    const pqDec = await wasmCrypto.decryptPQFile(pqEnc.ciphertext, 'priv-1', 'users/1/file.enc');
    expect(Array.from(pqDec.plaintext)).toEqual([1, 2, 3, 4]);

    const zkEnc = await wasmCrypto.encryptZKFile(inputPlain, 'users/1/zk.enc');
    expect(zkEnc.keyB64).toBe('zk-key-b64');
    expect(Array.from(zkEnc.ciphertext)).toEqual([1 ^ 0x55, 2 ^ 0x55, 3 ^ 0x55, 4 ^ 0x55]);

    // Domain error from Go WASM must reject directly without falling back to main thread
    await expect(
      wasmCrypto.decryptZKFile(zkEnc.ciphertext, 'wrong-key', 'users/1/zk.enc')
    ).rejects.toThrow('ciphertext authentication failed');
    expect(document.querySelector('script[data-ox40-wasm-exec="1"]')).toBeNull();

    // Only one Worker created, and init sent only once
    expect(workerUrls).toEqual([`/wasm-worker.js?v=${WASM_ASSET_VERSION}`]);
    expect(postCalls.map((c) => c.message.cmd)).toEqual([
      'init',
      'pqKeygen',
      'pqEncrypt',
      'pqDecrypt',
      'zkEncrypt',
      'zkDecrypt',
    ]);
    expect(postCalls[0].message.payload).toEqual({
      version: WASM_ASSET_VERSION,
      sri: WASM_EXEC_SRI,
    });
    // Binary commands pass Transferable ArrayBuffer matching the copied Uint8Array
    const encCall = postCalls[2];
    const transferredBuf = (encCall.message.payload?.plaintext as Uint8Array).buffer;
    expect(encCall.transfer).toEqual([transferredBuf]);
    expect(transferredBuf).not.toBe(inputPlain.buffer);
    expect(terminateSpy).not.toHaveBeenCalled();
  });

  it('falls back cleanly to main-thread WASM with SRI script integrity when Worker constructor throws', async () => {
    globalThis.Worker = class BlockedWorker {
      constructor() {
        throw new Error('Worker blocked by policy');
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
      headers: new Headers({ 'Content-Type': 'application/octet-stream' }),
      arrayBuffer: async () => new Uint8Array([0, 97, 115, 109]).buffer,
    } as Response);

    vi.spyOn(WebAssembly, 'instantiate').mockImplementation(
      (async () => ({
        instance: {} as WebAssembly.Instance,
        module: {} as WebAssembly.Module,
      })) as unknown as typeof WebAssembly.instantiate
    );

    const keypairPromise = wasmCrypto.generatePQKeypair();

    // Flush microtasks so fallback injects the script tag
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
    expect(mockCrypto.generatePQKeypair).toHaveBeenCalledTimes(1);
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
              error: 'SRI integrity mismatch for /wasm_exec.js?v=2.6.3',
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

  it('verifies public/wasm-worker.js enforces SHA-384 SRI, transfers results, and zeroizes input copies', async () => {
    const workerSource = fs.readFileSync(WASM_WORKER_PATH, 'utf8');
    const realWasmExecBytes = fs.readFileSync(WASM_EXEC_PATH);
    const validSri = `sha384-${createHash('sha384').update(realWasmExecBytes).digest('base64')}`;

    const createWorkerHarness = (execBytes: Buffer) => {
      const posted: Array<{ data: Record<string, unknown>; transfer?: Transferable[] }> = [];
      const importedScripts: string[] = [];

      const workerSelf: Record<string, unknown> = {
        crypto: webcrypto,
        postMessage(data: Record<string, unknown>, transfer?: Transferable[]) {
          posted.push({ data, transfer });
        },
        importScripts(url: string) {
          importedScripts.push(url);
          workerSelf.Go = class FakeGo {
            importObject = {};
            async run() {
              workerSelf.Ox40Crypto = {
                version: '2.6.3',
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
          };
        },
      };

      const sandbox = {
        self: workerSelf,
        fetch: vi.fn(async (url: string) => {
          if (url.startsWith('/wasm_exec.js')) {
            return {
              ok: true,
              status: 200,
              headers: new Headers({ 'Content-Type': 'application/javascript' }),
              arrayBuffer: async () =>
                execBytes.buffer.slice(
                  execBytes.byteOffset,
                  execBytes.byteOffset + execBytes.byteLength
                ),
            };
          }
          return {
            ok: true,
            status: 200,
            headers: new Headers({ 'Content-Type': 'application/octet-stream' }),
            arrayBuffer: async () => new Uint8Array([0, 97, 115, 109]).buffer,
          };
        }),
        WebAssembly: {
          instantiate: vi.fn(async () => ({ instance: {} })),
        },
        btoa: globalThis.btoa,
        setTimeout,
        clearTimeout,
        Uint8Array,
        ArrayBuffer,
        Date,
        Promise,
        Error,
        String,
        encodeURIComponent,
      };

      vm.runInNewContext(workerSource, sandbox);
      const dispatch = async (message: Record<string, unknown>) => {
        const onmessage = workerSelf.onmessage as (ev: { data: Record<string, unknown> }) => Promise<void>;
        await onmessage({ data: message });
        return posted[posted.length - 1];
      };

      return { dispatch, importedScripts, posted };
    };

    // 1. Tampered wasm_exec.js MUST be rejected before importScripts runs
    const tamperedHarness = createWorkerHarness(Buffer.from('/* tampered */'));
    const badInit = await tamperedHarness.dispatch({
      id: 1,
      cmd: 'init',
      payload: { version: '2.6.3', sri: validSri },
    });
    expect(badInit.data.ok).toBe(false);
    expect(badInit.data.code).toBe('SRI_MISMATCH');
    expect(tamperedHarness.importedScripts).toEqual([]);

    // 2. Authentic wasm_exec.js passes SRI, runs crypto, transfers ArrayBuffer, and zeroizes input
    const validHarness = createWorkerHarness(realWasmExecBytes);
    const okInit = await validHarness.dispatch({
      id: 1,
      cmd: 'init',
      payload: { version: '2.6.3', sri: validSri },
    });
    expect(okInit.data.ok).toBe(true);
    expect(validHarness.importedScripts).toEqual(['/wasm_exec.js?v=2.6.3']);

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
    // Worker MUST zeroize its input copy after encryption
    expect(Array.from(workerInput)).toEqual([0, 0, 0, 0]);
  });
});
