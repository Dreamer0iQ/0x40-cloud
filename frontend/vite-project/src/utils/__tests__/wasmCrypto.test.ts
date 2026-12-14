import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';

describe('wasmCrypto script cleanup and retry', () => {
  beforeEach(() => {
    vi.resetModules();
    document.head.innerHTML = '';
    delete window.Go;
    delete window.Ox40Crypto;
  });

  afterEach(() => {
    vi.restoreAllMocks();
    document.head.innerHTML = '';
    delete window.Go;
    delete window.Ox40Crypto;
  });

  it('removes failed wasm_exec.js script tag on error so a retry succeeds cleanly', async () => {
    const { loadOx40Crypto, WASM_ASSET_VERSION } = await import('../wasmCrypto');
    expect(WASM_ASSET_VERSION).toBe('2.6.2');

    // First attempt: simulate transient network failure while loading wasm_exec.js
    const firstPromise = loadOx40Crypto();
    const firstScript = document.querySelector<HTMLScriptElement>(
      'script[data-ox40-wasm-exec="1"]'
    );
    expect(firstScript).not.toBeNull();
    expect(firstScript?.getAttribute('src')).toBe(`/wasm_exec.js?v=${WASM_ASSET_VERSION}`);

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

    // Second attempt (retry): should inject a fresh script tag and succeed
    const retryPromise = loadOx40Crypto();
    const retryScript = document.querySelector<HTMLScriptElement>(
      'script[data-ox40-wasm-exec="1"]'
    );
    expect(retryScript).not.toBeNull();
    expect(retryScript).not.toBe(firstScript);
    expect(retryScript?.getAttribute('src')).toBe(`/wasm_exec.js?v=${WASM_ASSET_VERSION}`);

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
});
