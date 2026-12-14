'use strict';

(() => {
  const DEFAULT_VERSION = '2.7.0';
  const INIT_POLL_INTERVAL_MS = 10;
  const INIT_TIMEOUT_MS = 5000;

  let initPromise = null;

  function zeroize(view) {
    if (view && typeof view.fill === 'function' && view.byteLength > 0) {
      try {
        view.fill(0);
      } catch {
        // Ignore already-detached ArrayBuffer views
      }
    }
  }

  function toUint8Array(value) {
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

  function toTransferableUint8Array(view) {
    const bytes = toUint8Array(view);
    if (bytes.byteOffset === 0 && bytes.byteLength === bytes.buffer.byteLength) {
      return bytes;
    }
    const copy = new Uint8Array(bytes.byteLength);
    copy.set(bytes);
    zeroize(bytes);
    return copy;
  }

  function bytesToBase64(bytes) {
    let binary = '';
    const chunkSize = 0x8000;
    for (let i = 0; i < bytes.length; i += chunkSize) {
      binary += String.fromCharCode.apply(null, bytes.subarray(i, i + chunkSize));
    }
    return btoa(binary);
  }

  function constantTimeEqual(a, b) {
    if (typeof a !== 'string' || typeof b !== 'string' || a.length !== b.length) {
      return false;
    }
    let diff = 0;
    for (let i = 0; i < a.length; i++) {
      diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
    }
    return diff === 0;
  }

  function makeSriError(message) {
    const err = new Error(message);
    err.code = 'SRI_MISMATCH';
    return err;
  }

  function canRunSubtleDigest(url, expectedSri) {
    if (!expectedSri || typeof expectedSri !== 'string') {
      return false;
    }
    if (!expectedSri.startsWith('sha384-')) {
      throw makeSriError('Unsupported SRI digest algorithm for ' + url);
    }
    if (!self.crypto || !self.crypto.subtle || typeof self.crypto.subtle.digest !== 'function') {
      if (self.location && self.location.protocol === 'https:') {
        throw makeSriError(
          'Web Crypto SubtleCrypto unavailable over HTTPS; cannot verify SRI for ' + url
        );
      }
      return false;
    }
    return true;
  }

  async function verifyBufferSri(url, buffer, expectedSri) {
    if (!canRunSubtleDigest(url, expectedSri)) {
      return;
    }
    const digestBuffer = await self.crypto.subtle.digest('SHA-384', buffer);
    const actualSri = 'sha384-' + bytesToBase64(new Uint8Array(digestBuffer));
    if (!constantTimeEqual(actualSri, expectedSri)) {
      throw makeSriError('SRI integrity mismatch for ' + url);
    }
  }

  async function verifyScriptSri(wasmExecUrl, expectedSri) {
    if (!canRunSubtleDigest(wasmExecUrl, expectedSri)) {
      return;
    }
    const resp = await fetch(wasmExecUrl, { credentials: 'same-origin' });
    if (!resp.ok) {
      throw new Error('Failed to fetch ' + wasmExecUrl + ' (HTTP ' + resp.status + ')');
    }
    const scriptBytes = await resp.arrayBuffer();
    await verifyBufferSri(wasmExecUrl, scriptBytes, expectedSri);
  }

  async function initWasm(payload) {
    if (self.Ox40Crypto) {
      return {
        version: self.Ox40Crypto.version,
        suite: self.Ox40Crypto.suite,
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
      const wasmExecUrl = '/wasm_exec.js?v=' + encodedVersion;
      const wasmBinaryUrl = '/0x40-crypto.wasm?v=' + encodedVersion;
      const expectedSri = payload && typeof payload.sri === 'string' ? payload.sri : '';
      const expectedWasmSri =
        payload && typeof payload.wasmSri === 'string' ? payload.wasmSri : '';

      if (typeof self.Go !== 'function') {
        await verifyScriptSri(wasmExecUrl, expectedSri);
        self.importScripts(wasmExecUrl);
      }
      if (typeof self.Go !== 'function') {
        throw new Error('Go WASM runtime unavailable after loading ' + wasmExecUrl);
      }

      const go = new self.Go();
      const resp = await fetch(wasmBinaryUrl, { credentials: 'same-origin' });
      if (!resp.ok) {
        throw new Error('Failed to fetch ' + wasmBinaryUrl + ' (HTTP ' + resp.status + ')');
      }

      // Fetch once, verify SHA-384 over the exact bytes, and instantiate that verified buffer (zero TOCTOU).
      const wasmBytes = await resp.arrayBuffer();
      await verifyBufferSri(wasmBinaryUrl, wasmBytes, expectedWasmSri);

      const instantiated = await WebAssembly.instantiate(wasmBytes, go.importObject);
      const instance = instantiated.instance;

      // Start the Go runtime (select {} keeps exports alive).
      Promise.resolve(go.run(instance)).catch(() => {});

      const deadline = Date.now() + INIT_TIMEOUT_MS;
      while (!self.Ox40Crypto && Date.now() < deadline) {
        await new Promise((resolve) => setTimeout(resolve, INIT_POLL_INTERVAL_MS));
      }
      if (!self.Ox40Crypto) {
        throw new Error('0x40 WASM crypto module did not initialize');
      }

      return {
        version: self.Ox40Crypto.version,
        suite: self.Ox40Crypto.suite,
      };
    })().catch((err) => {
      initPromise = null;
      throw err;
    });

    return initPromise;
  }

  async function requireCryptoModule() {
    if (!self.Ox40Crypto && initPromise) {
      await initPromise;
    }
    if (!self.Ox40Crypto) {
      throw new Error('0x40 WASM crypto module is not initialized');
    }
    return self.Ox40Crypto;
  }

  self.onmessage = async (event) => {
    const data = event && event.data ? event.data : {};
    const { id, cmd, payload } = data;

    try {
      if (cmd === 'init') {
        const result = await initWasm(payload);
        self.postMessage({ id, ok: true, result });
        return;
      }

      const mod = await requireCryptoModule();

      if (cmd === 'pqKeygen') {
        const res = mod.generatePQKeypair();
        if (res && res.error) {
          throw new Error(res.error);
        }
        self.postMessage({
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
        const inputBytes = toUint8Array(payload && payload.plaintext);
        let outBytes = null;
        try {
          const res = mod.encryptPQFile(
            inputBytes,
            String((payload && payload.pqPublicKey) || ''),
            String((payload && payload.objectKey) || '')
          );
          if (res && res.error) {
            throw new Error(res.error);
          }
          outBytes = toTransferableUint8Array(res.ciphertext);
          self.postMessage(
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
        const inputBytes = toUint8Array(payload && payload.ciphertext);
        let outBytes = null;
        try {
          const res = mod.decryptPQFile(
            inputBytes,
            String((payload && payload.pqPrivateKey) || ''),
            String((payload && payload.objectKey) || '')
          );
          if (res && res.error) {
            throw new Error(res.error);
          }
          outBytes = toTransferableUint8Array(res.plaintext);
          self.postMessage(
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
        const inputBytes = toUint8Array(payload && payload.plaintext);
        let outBytes = null;
        try {
          const res = mod.encryptZKFile(
            inputBytes,
            String((payload && payload.objectKey) || '')
          );
          if (res && res.error) {
            throw new Error(res.error);
          }
          outBytes = toTransferableUint8Array(res.ciphertext);
          self.postMessage(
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
        const inputBytes = toUint8Array(payload && payload.ciphertext);
        let outBytes = null;
        try {
          const res = mod.decryptZKFile(
            inputBytes,
            String((payload && payload.keyB64) || ''),
            String((payload && payload.objectKey) || '')
          );
          if (res && res.error) {
            throw new Error(res.error);
          }
          outBytes = toTransferableUint8Array(res.plaintext);
          self.postMessage(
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

      throw new Error('Unknown WASM worker command: ' + String(cmd));
    } catch (err) {
      const message = err instanceof Error ? err.message : String(err);
      const code = err && typeof err === 'object' && 'code' in err ? err.code : undefined;
      self.postMessage({ id, ok: false, error: message, code });
    }
  };
})();
