import { createHash, webcrypto } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import vm from 'node:vm';
import { fileURLToPath } from 'node:url';
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';

const TEST_DIR = path.dirname(fileURLToPath(import.meta.url));
const FRONTEND_ROOT = path.resolve(TEST_DIR, '../../..');
const WASM_EXEC_PATH = path.resolve(FRONTEND_ROOT, 'public/wasm_exec.js');
const WASM_BINARY_PATH = path.resolve(FRONTEND_ROOT, 'public/0x40-crypto.wasm');
const WASM_WORKER_PATH = path.resolve(FRONTEND_ROOT, 'public/wasm-worker.js');

const REAL_WASM_EXEC_BYTES = fs.readFileSync(WASM_EXEC_PATH);
const REAL_WASM_BINARY_BYTES = fs.readFileSync(WASM_BINARY_PATH);

function toArrayBuffer(buf: Buffer): ArrayBuffer {
  return buf.buffer.slice(buf.byteOffset, buf.byteOffset + buf.byteLength) as ArrayBuffer;
}

interface WorkerPostCall {
  message: { id: number; cmd: string; payload?: Record<string, unknown> };
  transfer?: Transferable[];
}

describe('wasmCrypto SEC-43 (Full SHA-384 SRI + Web Worker offloading + timeout termination)', () => {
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

  it('exposes build-time __WASM_EXEC_SRI__ and __WASM_BINARY_SRI__ matching actual SHA-384 digests in public/', async () => {
    const expectedExecSri = `sha384-${createHash('sha384').update(REAL_WASM_EXEC_BYTES).digest('base64')}`;
    const expectedBinarySri = `sha384-${createHash('sha384').update(REAL_WASM_BINARY_BYTES).digest('base64')}`;

    const { WASM_ASSET_VERSION, WASM_EXEC_SRI, WASM_BINARY_SRI } = await import('../wasmCrypto');
    expect(WASM_ASSET_VERSION).toBe('2.7.0');
    expect(__WASM_EXEC_SRI__).toBe(expectedExecSri);
    expect(WASM_EXEC_SRI).toBe(expectedExecSri);
    expect(WASM_EXEC_SRI).toMatch(/^sha384-[A-Za-z0-9+/]{64}$/);

    expect(__WASM_BINARY_SRI__).toBe(expectedBinarySri);
    expect(WASM_BINARY_SRI).toBe(expectedBinarySri);
    expect(WASM_BINARY_SRI).toMatch(/^sha384-[A-Za-z0-9+/]{64}$/);
  });

  it('removes failed wasm_exec.js script tag on error, sets SRI on main-thread load, and instantiates verified WASM buffer', async () => {
    const { loadOx40Crypto, WASM_ASSET_VERSION, WASM_EXEC_SRI } = await import('../wasmCrypto');
    expect(WASM_ASSET_VERSION).toBe('2.7.0');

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

  it('routes crypto operations through Web Worker RPC with transferable buffers and passes both SRI hashes on init', async () => {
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
              data: { id, ok: true, result: { version: '2.7.0', suite: '0X40V2' } },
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

    const { wasmCrypto, WASM_ASSET_VERSION, WASM_EXEC_SRI, WASM_BINARY_SRI } = await import(
      '../wasmCrypto'
    );

    const keypair = await wasmCrypto.generatePQKeypair();
    expect(keypair.publicKey).toBe('pub-1');
    expect(keypair.fingerprint).toBe('fp-1');

    const inputPlain = new Uint8Array([1, 2, 3, 4]);
    const pqEnc = await wasmCrypto.encryptPQFile(inputPlain, 'pub-1', 'users/1/file.enc');
    expect(Array.from(pqEnc.ciphertext)).toEqual([1 ^ 0xaa, 2 ^ 0xaa, 3 ^ 0xaa, 4 ^ 0xaa]);
    expect(pqEnc.plaintextSha256).toBe('sha-pq');
    expect(Array.from(inputPlain)).toEqual([1, 2, 3, 4]);

    const pqDec = await wasmCrypto.decryptPQFile(pqEnc.ciphertext, 'priv-1', 'users/1/file.enc');
    expect(Array.from(pqDec.plaintext)).toEqual([1, 2, 3, 4]);

    const zkEnc = await wasmCrypto.encryptZKFile(inputPlain, 'users/1/zk.enc');
    expect(zkEnc.keyB64).toBe('zk-key-b64');
    expect(Array.from(zkEnc.ciphertext)).toEqual([1 ^ 0x55, 2 ^ 0x55, 3 ^ 0x55, 4 ^ 0x55]);

    await expect(
      wasmCrypto.decryptZKFile(zkEnc.ciphertext, 'wrong-key', 'users/1/zk.enc')
    ).rejects.toThrow('ciphertext authentication failed');
    expect(document.querySelector('script[data-ox40-wasm-exec="1"]')).toBeNull();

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
      wasmSri: WASM_BINARY_SRI,
    });

    const encCall = postCalls[2];
    const transferredBuf = (encCall.message.payload?.plaintext as Uint8Array).buffer;
    expect(encCall.transfer).toEqual([transferredBuf]);
    expect(transferredBuf).not.toBe(inputPlain.buffer);
    expect(terminateSpy).not.toHaveBeenCalled();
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
              data: { id: message.id, ok: true, result: { version: '2.7.0', suite: '0X40V2' } },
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
    // Attach rejection assertion before advancing fake timers so no unhandled rejection warning occurs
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

  it('falls back cleanly to main-thread WASM with SRI script & binary integrity when Worker constructor throws', async () => {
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
    expect(mockCrypto.generatePQKeypair).toHaveBeenCalledTimes(1);
  });

  it('does not bypass SRI_MISMATCH from worker by falling back to main thread (exec or wasm)', async () => {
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
              error: 'SRI integrity mismatch for /0x40-crypto.wasm?v=2.7.0',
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

  it('verifies public/wasm-worker.js enforces atomic SHA-384 SRI for wasm_exec.js and 0x40-crypto.wasm, fails closed on HTTPS without SubtleCrypto, and zeroizes inputs', async () => {
    const workerSource = fs.readFileSync(WASM_WORKER_PATH, 'utf8');
    const validExecSri = `sha384-${createHash('sha384').update(REAL_WASM_EXEC_BYTES).digest('base64')}`;
    const validBinarySri = `sha384-${createHash('sha384').update(REAL_WASM_BINARY_BYTES).digest('base64')}`;

    const createWorkerHarness = (opts: {
      execBytes: Buffer;
      wasmBytes: Buffer;
      crypto?: unknown;
      protocol?: string;
    }) => {
      const posted: Array<{ data: Record<string, unknown>; transfer?: Transferable[] }> = [];
      const importedScripts: string[] = [];
      const wasmBuffer = toArrayBuffer(opts.wasmBytes);

      const workerSelf: Record<string, unknown> = {
        crypto: 'crypto' in opts ? opts.crypto : webcrypto,
        location: { protocol: opts.protocol ?? 'https:' },
        postMessage(data: Record<string, unknown>, transfer?: Transferable[]) {
          posted.push({ data, transfer });
        },
        importScripts(url: string) {
          importedScripts.push(url);
          workerSelf.Go = class FakeGo {
            importObject = {};
            async run() {
              workerSelf.Ox40Crypto = {
                version: '2.7.0',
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

      const fetchMock = vi.fn(async (url: string) => {
        if (url.startsWith('/wasm_exec.js')) {
          return {
            ok: true,
            status: 200,
            headers: new Headers({ 'Content-Type': 'application/javascript' }),
            arrayBuffer: async () => toArrayBuffer(opts.execBytes),
          };
        }
        return {
          ok: true,
          status: 200,
          headers: new Headers({ 'Content-Type': 'application/wasm' }),
          arrayBuffer: async () => wasmBuffer,
        };
      });

      const instantiateMock = vi.fn(async (_buf: ArrayBuffer, _imports?: unknown) => {
        void _buf;
        void _imports;
        return { instance: {} };
      });

      const sandbox = {
        self: workerSelf,
        fetch: fetchMock,
        WebAssembly: {
          instantiate: instantiateMock,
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
        const onmessage = workerSelf.onmessage as (ev: {
          data: Record<string, unknown>;
        }) => Promise<void>;
        await onmessage({ data: message });
        return posted[posted.length - 1];
      };

      return { dispatch, importedScripts, posted, fetchMock, instantiateMock, wasmBuffer };
    };

    // 1. Tampered wasm_exec.js MUST be rejected before importScripts runs
    const tamperedExec = createWorkerHarness({
      execBytes: Buffer.from('/* tampered */'),
      wasmBytes: REAL_WASM_BINARY_BYTES,
    });
    const badExecInit = await tamperedExec.dispatch({
      id: 1,
      cmd: 'init',
      payload: { version: '2.7.0', sri: validExecSri, wasmSri: validBinarySri },
    });
    expect(badExecInit.data.ok).toBe(false);
    expect(badExecInit.data.code).toBe('SRI_MISMATCH');
    expect(tamperedExec.importedScripts).toEqual([]);
    expect(tamperedExec.instantiateMock).not.toHaveBeenCalled();

    // 2. Tampered 0x40-crypto.wasm MUST be rejected with SRI_MISMATCH before WebAssembly.instantiate
    const tamperedWasm = createWorkerHarness({
      execBytes: REAL_WASM_EXEC_BYTES,
      wasmBytes: Buffer.from([0, 97, 115, 109, 99, 99]),
    });
    const badWasmInit = await tamperedWasm.dispatch({
      id: 1,
      cmd: 'init',
      payload: { version: '2.7.0', sri: validExecSri, wasmSri: validBinarySri },
    });
    expect(badWasmInit.data.ok).toBe(false);
    expect(badWasmInit.data.code).toBe('SRI_MISMATCH');
    expect(tamperedWasm.instantiateMock).not.toHaveBeenCalled();

    // 3. HTTPS with missing crypto.subtle MUST fail closed when expectedSri is provided
    const missingSubtleHttps = createWorkerHarness({
      execBytes: REAL_WASM_EXEC_BYTES,
      wasmBytes: REAL_WASM_BINARY_BYTES,
      crypto: undefined,
      protocol: 'https:',
    });
    const httpsFail = await missingSubtleHttps.dispatch({
      id: 1,
      cmd: 'init',
      payload: { version: '2.7.0', sri: validExecSri, wasmSri: validBinarySri },
    });
    expect(httpsFail.data.ok).toBe(false);
    expect(httpsFail.data.code).toBe('SRI_MISMATCH');
    expect(missingSubtleHttps.importedScripts).toEqual([]);

    // 4. Authentic assets pass atomic SHA-384 SRI, instantiate the exact verified buffer, transfer results, and zeroize inputs
    const validHarness = createWorkerHarness({
      execBytes: REAL_WASM_EXEC_BYTES,
      wasmBytes: REAL_WASM_BINARY_BYTES,
    });
    const okInit = await validHarness.dispatch({
      id: 1,
      cmd: 'init',
      payload: { version: '2.7.0', sri: validExecSri, wasmSri: validBinarySri },
    });
    expect(okInit.data.ok).toBe(true);
    expect(validHarness.importedScripts).toEqual(['/wasm_exec.js?v=2.7.0']);
    const wasmFetches = validHarness.fetchMock.mock.calls.filter(([u]) =>
      String(u).startsWith('/0x40-crypto.wasm')
    );
    expect(wasmFetches).toHaveLength(1);
    expect(validHarness.instantiateMock).toHaveBeenCalledTimes(1);
    expect(validHarness.instantiateMock.mock.calls[0][0]).toBe(validHarness.wasmBuffer);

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
  });
});
