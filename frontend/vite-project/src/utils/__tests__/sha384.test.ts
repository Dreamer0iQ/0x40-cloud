// @vitest-environment node
import { createHash, randomBytes, webcrypto } from 'node:crypto';
import { describe, it, expect, vi, afterEach } from 'vitest';
import { sha384, computeSha384Base64 } from '../sha384';

function toHex(bytes: Uint8Array): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

describe('sha384 (pure-TS FIPS 180-4 implementation & computeSha384Base64)', () => {
  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it('matches official NIST FIPS 180-4 SHA-384 test vectors', () => {
    const enc = new TextEncoder();

    // Empty message ("")
    expect(toHex(sha384(enc.encode('')))).toBe(
      '38b060a751ac96384cd9327eb1b1e36a21fdb71114be07434c0cc7bf63f6e1da274edebfe76f65fbd51ad2f14898b95b'
    );

    // Single-block short message ("abc")
    expect(toHex(sha384(enc.encode('abc')))).toBe(
      'cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7'
    );

    // 112-byte two-block message (exact FIPS 180-4 2-block boundary vector)
    const msg112 =
      'abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu';
    expect(msg112.length).toBe(112);
    expect(toHex(sha384(enc.encode(msg112)))).toBe(
      '09330c33f71147e83d192fc782cd1b4753111b173b3b05d22fa08086e3b0f712fcc7c71a557e2db966c3e9fa91746039'
    );
  });

  it('matches node:crypto across block-padding boundaries and non-zero byteOffset views', () => {
    const lengths = [0, 1, 63, 64, 111, 112, 113, 127, 128, 129, 239, 240, 255, 256, 513];
    for (const len of lengths) {
      const payload = randomBytes(len);
      const expected = createHash('sha384').update(payload).digest('hex');
      const actual = toHex(sha384(new Uint8Array(payload.buffer, payload.byteOffset, payload.byteLength)));
      expect(actual).toBe(expected);
    }

    // Verify non-zero byteOffset subarray view hashes only the slice, not the backing buffer
    const backing = randomBytes(320);
    const slice = new Uint8Array(backing.buffer, backing.byteOffset + 37, 199);
    const expectedSlice = createHash('sha384').update(slice).digest('hex');
    expect(toHex(sha384(slice))).toBe(expectedSlice);
  });

  it('matches node:crypto on random multi-block payloads including 256 KiB', () => {
    for (const size of [1024, 16384, 65537, 256 * 1024]) {
      const data = randomBytes(size);
      const expectedHex = createHash('sha384').update(data).digest('hex');
      const digest = sha384(new Uint8Array(data.buffer, data.byteOffset, data.byteLength));
      expect(digest.byteLength).toBe(48);
      expect(toHex(digest)).toBe(expectedHex);
    }
  });

  it('computeSha384Base64 uses native SubtleCrypto when available and falls back cleanly when unavailable', async () => {
    const payload = randomBytes(4096);
    const expectedB64 = createHash('sha384').update(payload).digest('base64');
    const arrayBuffer = payload.buffer.slice(
      payload.byteOffset,
      payload.byteOffset + payload.byteLength
    ) as ArrayBuffer;

    // 1. Native SubtleCrypto path (ArrayBuffer and sliced Uint8Array)
    const digestSpy = vi.spyOn(webcrypto.subtle, 'digest');
    const nativeB64 = await computeSha384Base64(arrayBuffer, webcrypto.subtle as unknown as SubtleCrypto);
    expect(nativeB64).toBe(expectedB64);
    expect(digestSpy).toHaveBeenCalledTimes(1);
    digestSpy.mockRestore();

    const padded = new Uint8Array(payload.byteLength + 16);
    padded.set(payload, 9);
    const sliceView = padded.subarray(9, 9 + payload.byteLength);
    expect(await computeSha384Base64(sliceView, webcrypto.subtle as unknown as SubtleCrypto)).toBe(
      expectedB64
    );

    // 2. Explicit null subtleOverride -> pure-TS fallback
    expect(await computeSha384Base64(arrayBuffer, null)).toBe(expectedB64);
    expect(await computeSha384Base64(sliceView, null)).toBe(expectedB64);

    // 3. Global crypto.subtle absent (plain HTTP !isSecureContext) -> transparent pure-TS fallback
    vi.stubGlobal('crypto', { subtle: undefined });
    expect(await computeSha384Base64(arrayBuffer)).toBe(expectedB64);
    expect(await computeSha384Base64(sliceView)).toBe(expectedB64);

    // 4. Global crypto completely absent -> transparent pure-TS fallback
    vi.stubGlobal('crypto', undefined);
    expect(await computeSha384Base64(arrayBuffer)).toBe(expectedB64);
  });
});
