/**
 * Zero-dependency FIPS 180-4 SHA-384 implementation, plus an async helper that
 * prefers native Web Crypto `crypto.subtle.digest('SHA-384', ...)` and
 * transparently falls back to the pure-TypeScript implementation when
 * `crypto.subtle` is unavailable (e.g. plain HTTP LAN deployments where
 * `window.isSecureContext === false`).
 */

// FIPS 180-4 Section 5.3.4 — SHA-384 Initial Hash Values (H0..H7)
const SHA384_IV_64: readonly bigint[] = [
  0xcbbb9d5dc1059ed8n,
  0x629a292a367cd507n,
  0x9159015a3070dd17n,
  0x152fecd8f70e5939n,
  0x67332667ffc00b31n,
  0x8eb44a8768581511n,
  0xdb0c2e0d64f98fa7n,
  0x47b5481dbefa4fa4n,
];

// FIPS 180-4 Section 4.2.3 — SHA-384 / SHA-512 80 Round Constants
const SHA512_K_64: readonly bigint[] = [
  0x428a2f98d728ae22n, 0x7137449123ef65cdn, 0xb5c0fbcfec4d3b2fn, 0xe9b5dba58189dbbcn,
  0x3956c25bf348b538n, 0x59f111f1b605d019n, 0x923f82a4af194f9bn, 0xab1c5ed5da6d8118n,
  0xd807aa98a3030242n, 0x12835b0145706fben, 0x243185be4ee4b28cn, 0x550c7dc3d5ffb4e2n,
  0x72be5d74f27b896fn, 0x80deb1fe3b1696b1n, 0x9bdc06a725c71235n, 0xc19bf174cf692694n,
  0xe49b69c19ef14ad2n, 0xefbe4786384f25e3n, 0x0fc19dc68b8cd5b5n, 0x240ca1cc77ac9c65n,
  0x2de92c6f592b0275n, 0x4a7484aa6ea6e483n, 0x5cb0a9dcbd41fbd4n, 0x76f988da831153b5n,
  0x983e5152ee66dfabn, 0xa831c66d2db43210n, 0xb00327c898fb213fn, 0xbf597fc7beef0ee4n,
  0xc6e00bf33da88fc2n, 0xd5a79147930aa725n, 0x06ca6351e003826fn, 0x142929670a0e6e70n,
  0x27b70a8546d22ffcn, 0x2e1b21385c26c926n, 0x4d2c6dfc5ac42aedn, 0x53380d139d95b3dfn,
  0x650a73548baf63den, 0x766a0abb3c77b2a8n, 0x81c2c92e47edaee6n, 0x92722c851482353bn,
  0xa2bfe8a14cf10364n, 0xa81a664bbc423001n, 0xc24b8b70d0f89791n, 0xc76c51a30654be30n,
  0xd192e819d6ef5218n, 0xd69906245565a910n, 0xf40e35855771202an, 0x106aa07032bbd1b8n,
  0x19a4c116b8d2d0c8n, 0x1e376c085141ab53n, 0x2748774cdf8eeb99n, 0x34b0bcb5e19b48a8n,
  0x391c0cb3c5c95a63n, 0x4ed8aa4ae3418acbn, 0x5b9cca4f7763e373n, 0x682e6ff3d6b2b8a3n,
  0x748f82ee5defb2fcn, 0x78a5636f43172f60n, 0x84c87814a1f0ab72n, 0x8cc702081a6439ecn,
  0x90befffa23631e28n, 0xa4506cebde82bde9n, 0xbef9a3f7b2c67915n, 0xc67178f2e372532bn,
  0xca273eceea26619cn, 0xd186b8c721c0c207n, 0xeada7dd6cde0eb1en, 0xf57d4f7fee6ed178n,
  0x06f067aa72176fban, 0x0a637dc5a2c898a6n, 0x113f9804bef90daen, 0x1b710b35131c471bn,
  0x28db77f523047d84n, 0x32caab7b40c72493n, 0x3c9ebe0a15c9bebcn, 0x431d67c49c100d4cn,
  0x4cc5d4becb3e42b6n, 0x597f299cfc657e2an, 0x5fcb6fab3ad6faecn, 0x6c44198c4a475817n,
];

// Pre-split 64-bit constants into signed 32-bit high/low halves so the inner
// compression loop executes in unboxed 32-bit integer ops (~30x faster on 4 MiB WASM).
const IV_HI = new Int32Array(8);
const IV_LO = new Int32Array(8);
for (let i = 0; i < 8; i++) {
  IV_HI[i] = Number(SHA384_IV_64[i] >> 32n) | 0;
  IV_LO[i] = Number(SHA384_IV_64[i] & 0xffffffffn) | 0;
}

const K_HI = new Int32Array(80);
const K_LO = new Int32Array(80);
for (let i = 0; i < 80; i++) {
  K_HI[i] = Number(SHA512_K_64[i] >> 32n) | 0;
  K_LO[i] = Number(SHA512_K_64[i] & 0xffffffffn) | 0;
}

const TWO32 = 0x100000000;

function bytesToBase64(bytes: Uint8Array): string {
  let binary = '';
  const chunkSize = 0x8000;
  for (let i = 0; i < bytes.length; i += chunkSize) {
    const chunk = bytes.subarray(i, i + chunkSize);
    binary += String.fromCharCode(...chunk);
  }
  return btoa(binary);
}

/**
 * Computes the FIPS 180-4 SHA-384 digest (48 bytes) of `data` in pure TypeScript.
 */
export function sha384(data: Uint8Array): Uint8Array {
  let h0h = IV_HI[0];
  let h0l = IV_LO[0];
  let h1h = IV_HI[1];
  let h1l = IV_LO[1];
  let h2h = IV_HI[2];
  let h2l = IV_LO[2];
  let h3h = IV_HI[3];
  let h3l = IV_LO[3];
  let h4h = IV_HI[4];
  let h4l = IV_LO[4];
  let h5h = IV_HI[5];
  let h5l = IV_LO[5];
  let h6h = IV_HI[6];
  let h6l = IV_LO[6];
  let h7h = IV_HI[7];
  let h7l = IV_LO[7];

  const wh = new Int32Array(80);
  const wl = new Int32Array(80);

  const compressBlock = (view: DataView, blockOffset: number): void => {
    for (let t = 0; t < 16; t++) {
      wh[t] = view.getInt32(blockOffset + t * 8, false);
      wl[t] = view.getInt32(blockOffset + t * 8 + 4, false);
    }

    for (let t = 16; t < 80; t++) {
      const xh = wh[t - 15];
      const xl = wl[t - 15];
      // sigma0(x) = ROTR(1) ^ ROTR(8) ^ SHR(7)
      const s0h = ((xh >>> 1) | (xl << 31)) ^ ((xh >>> 8) | (xl << 24)) ^ (xh >>> 7);
      const s0l = ((xl >>> 1) | (xh << 31)) ^ ((xl >>> 8) | (xh << 24)) ^ ((xl >>> 7) | (xh << 25));

      const yh = wh[t - 2];
      const yl = wl[t - 2];
      // sigma1(y) = ROTR(19) ^ ROTR(61) ^ SHR(6)
      const s1h = ((yh >>> 19) | (yl << 13)) ^ ((yl >>> 29) | (yh << 3)) ^ (yh >>> 6);
      const s1l = ((yl >>> 19) | (yh << 13)) ^ ((yh >>> 29) | (yl << 3)) ^ ((yl >>> 6) | (yh << 26));

      const suml = (wl[t - 16] >>> 0) + (s0l >>> 0) + (wl[t - 7] >>> 0) + (s1l >>> 0);
      wl[t] = suml | 0;
      wh[t] = (wh[t - 16] + s0h + wh[t - 7] + s1h + Math.floor(suml / TWO32)) | 0;
    }

    let ah = h0h;
    let al = h0l;
    let bh = h1h;
    let bl = h1l;
    let ch = h2h;
    let cl = h2l;
    let dh = h3h;
    let dl = h3l;
    let eh = h4h;
    let el = h4l;
    let fh = h5h;
    let fl = h5l;
    let gh = h6h;
    let gl = h6l;
    let hh = h7h;
    let hl = h7l;

    for (let t = 0; t < 80; t++) {
      // Sigma1(e) = ROTR(14) ^ ROTR(18) ^ ROTR(41)
      const S1h = ((eh >>> 14) | (el << 18)) ^ ((eh >>> 18) | (el << 14)) ^ ((el >>> 9) | (eh << 23));
      const S1l = ((el >>> 14) | (eh << 18)) ^ ((el >>> 18) | (eh << 14)) ^ ((eh >>> 9) | (el << 23));
      // Ch(e, f, g) = (e & f) ^ (~e & g) = g ^ (e & (f ^ g))
      const chh = gh ^ (eh & (fh ^ gh));
      const chl = gl ^ (el & (fl ^ gl));

      const t1l = (hl >>> 0) + (S1l >>> 0) + (chl >>> 0) + (K_LO[t] >>> 0) + (wl[t] >>> 0);
      const t1h = (hh + S1h + chh + K_HI[t] + wh[t] + Math.floor(t1l / TWO32)) | 0;

      // Sigma0(a) = ROTR(28) ^ ROTR(34) ^ ROTR(39)
      const S0h = ((ah >>> 28) | (al << 4)) ^ ((al >>> 2) | (ah << 30)) ^ ((al >>> 7) | (ah << 25));
      const S0l = ((al >>> 28) | (ah << 4)) ^ ((ah >>> 2) | (al << 30)) ^ ((ah >>> 7) | (al << 25));
      // Maj(a, b, c)
      const majh = (ah & bh) ^ (ah & ch) ^ (bh & ch);
      const majl = (al & bl) ^ (al & cl) ^ (bl & cl);

      const t2l = (S0l >>> 0) + (majl >>> 0);
      const t2h = (S0h + majh + Math.floor(t2l / TWO32)) | 0;

      hh = gh;
      hl = gl;
      gh = fh;
      gl = fl;
      fh = eh;
      fl = el;
      const nel = (dl >>> 0) + (t1l >>> 0);
      el = nel | 0;
      eh = (dh + t1h + Math.floor(nel / TWO32)) | 0;
      dh = ch;
      dl = cl;
      ch = bh;
      cl = bl;
      bh = ah;
      bl = al;
      const nal = (t1l >>> 0) + (t2l >>> 0);
      al = nal | 0;
      ah = (t1h + t2h + Math.floor(nal / TWO32)) | 0;
    }

    let s = (h0l >>> 0) + (al >>> 0);
    h0l = s | 0;
    h0h = (h0h + ah + Math.floor(s / TWO32)) | 0;

    s = (h1l >>> 0) + (bl >>> 0);
    h1l = s | 0;
    h1h = (h1h + bh + Math.floor(s / TWO32)) | 0;

    s = (h2l >>> 0) + (cl >>> 0);
    h2l = s | 0;
    h2h = (h2h + ch + Math.floor(s / TWO32)) | 0;

    s = (h3l >>> 0) + (dl >>> 0);
    h3l = s | 0;
    h3h = (h3h + dh + Math.floor(s / TWO32)) | 0;

    s = (h4l >>> 0) + (el >>> 0);
    h4l = s | 0;
    h4h = (h4h + eh + Math.floor(s / TWO32)) | 0;

    s = (h5l >>> 0) + (fl >>> 0);
    h5l = s | 0;
    h5h = (h5h + fh + Math.floor(s / TWO32)) | 0;

    s = (h6l >>> 0) + (gl >>> 0);
    h6l = s | 0;
    h6h = (h6h + gh + Math.floor(s / TWO32)) | 0;

    s = (h7l >>> 0) + (hl >>> 0);
    h7l = s | 0;
    h7h = (h7h + hh + Math.floor(s / TWO32)) | 0;
  };

  const len = data.byteLength;
  const rem = len % 128;
  const fullBlocksEnd = len - rem;

  if (fullBlocksEnd > 0) {
    const dataView = new DataView(data.buffer, data.byteOffset, data.byteLength);
    for (let offset = 0; offset < fullBlocksEnd; offset += 128) {
      compressBlock(dataView, offset);
    }
  }

  // Final 1- or 2-block padded tail (0x80 + zero padding + 128-bit big-endian bit length)
  const tailLen = rem < 112 ? 128 : 256;
  const tail = new Uint8Array(tailLen);
  if (rem > 0) {
    tail.set(data.subarray(fullBlocksEnd), 0);
  }
  tail[rem] = 0x80;

  const bitLen = BigInt(len) * 8n;
  const tailView = new DataView(tail.buffer);
  tailView.setBigUint64(tailLen - 16, bitLen >> 64n, false);
  tailView.setBigUint64(tailLen - 8, BigInt.asUintN(64, bitLen), false);

  for (let offset = 0; offset < tailLen; offset += 128) {
    compressBlock(tailView, offset);
  }

  // SHA-384 outputs the first 6 words (48 bytes) in big-endian byte order
  const out = new Uint8Array(48);
  const outView = new DataView(out.buffer);
  outView.setInt32(0, h0h, false);
  outView.setInt32(4, h0l, false);
  outView.setInt32(8, h1h, false);
  outView.setInt32(12, h1l, false);
  outView.setInt32(16, h2h, false);
  outView.setInt32(20, h2l, false);
  outView.setInt32(24, h3h, false);
  outView.setInt32(28, h3l, false);
  outView.setInt32(32, h4h, false);
  outView.setInt32(36, h4l, false);
  outView.setInt32(40, h5h, false);
  outView.setInt32(44, h5l, false);

  return out;
}

/**
 * Computes the base64-encoded SHA-384 digest of `buffer`.
 * Prefers native Web Crypto `crypto.subtle.digest('SHA-384', ...)` when available
 * and transparently falls back to the pure-TS `sha384()` implementation when
 * `SubtleCrypto` is unavailable (e.g., plain HTTP LAN contexts).
 */
export async function computeSha384Base64(
  buffer: ArrayBuffer | Uint8Array,
  subtleOverride?: SubtleCrypto | null
): Promise<string> {
  const subtle =
    subtleOverride !== undefined
      ? subtleOverride
      : typeof crypto !== 'undefined'
        ? crypto.subtle
        : undefined;

  if (subtle && typeof subtle.digest === 'function') {
    let digestInput: BufferSource;
    if (ArrayBuffer.isView(buffer)) {
      if (typeof SharedArrayBuffer !== 'undefined' && buffer.buffer instanceof SharedArrayBuffer) {
        const copy = new Uint8Array(buffer.byteLength);
        copy.set(buffer);
        digestInput = copy;
      } else {
        digestInput = buffer as Uint8Array<ArrayBuffer>;
      }
    } else {
      digestInput = buffer;
    }
    const digestBuffer = await subtle.digest('SHA-384', digestInput);
    return bytesToBase64(new Uint8Array(digestBuffer));
  }

  const bytes = ArrayBuffer.isView(buffer) ? buffer : new Uint8Array(buffer);
  return bytesToBase64(sha384(bytes));
}
