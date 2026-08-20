/**
 * Crypto primitives for 3Shape CE-schema ".dcm" scans.
 *
 * CE files hold the same HPS geometry as CA and CC, except the vertex payload
 * is Blowfish encrypted. Everything here is plain JavaScript with no
 * dependencies and no network calls, so it runs unchanged in Node and in the
 * browser. SubtleCrypto is not used: it offers neither MD5 nor Blowfish.
 *
 * What the module provides:
 *   md5 / md5Hex        RFC 1321 digest, needed for the key derivation
 *   Blowfish            Bruce Schneier's 1993 cipher, ECB block operations
 *   adler32             RFC 1950 checksum, used to prove a decrypt succeeded
 *   deriveCeKey         the 3Shape CE key derivation
 *   decryptCePayload    decrypt one base64-decoded CE buffer
 *
 * The CE scheme is documented by the Open3SDCM project
 * (https://github.com/Nosenzor/Open3SDCM, Boost Software License 1.0). This is
 * an independent implementation written from that description, not a port of
 * their code. Note that Open3SDCM's README describes CBC with a zero IV and
 * PKCS#7 padding; its actual source does something different, and the source
 * is what real files match. See CE_NOTES in this file.
 */

/* ------------------------------------------------------------------ */
/* small helpers                                                       */
/* ------------------------------------------------------------------ */

const B64_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';

/** Decode base64 to bytes. Local copy so this module stands alone. */
function b64(text) {
  const table = new Int16Array(256).fill(-1);
  for (let i = 0; i < B64_ALPHABET.length; i++) table[B64_ALPHABET.charCodeAt(i)] = i;
  const out = [];
  let acc = 0;
  let bits = 0;
  for (let i = 0; i < text.length; i++) {
    const code = table[text.charCodeAt(i) & 0xff];
    if (code < 0) continue;
    acc = (acc << 6) | code;
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      out.push((acc >> bits) & 0xff);
    }
  }
  return Uint8Array.from(out);
}

/** Encode a string as UTF-8 bytes. */
function utf8(text) {
  if (typeof TextEncoder !== 'undefined') return new TextEncoder().encode(text);
  const out = [];
  for (let i = 0; i < text.length; i++) {
    const c = text.charCodeAt(i);
    if (c < 0x80) out.push(c);
    else if (c < 0x800) out.push(0xc0 | (c >> 6), 0x80 | (c & 0x3f));
    else out.push(0xe0 | (c >> 12), 0x80 | ((c >> 6) & 0x3f), 0x80 | (c & 0x3f));
  }
  return Uint8Array.from(out);
}

/* ------------------------------------------------------------------ */
/* MD5 (RFC 1321)                                                      */
/* ------------------------------------------------------------------ */

/** Per-round left-rotation amounts. */
const MD5_SHIFT = [
  7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22,
  5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20,
  4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
  6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
];

/**
 * Round constants, floor(abs(sin(i + 1)) * 2^32).
 * Written out rather than computed, because Math.sin is allowed to differ by
 * an ulp between engines and that would silently change every digest.
 */
const MD5_K = [
  0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613, 0xfd469501,
  0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193, 0xa679438e, 0x49b40821,
  0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d, 0x02441453, 0xd8a1e681, 0xe7d3fbc8,
  0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed, 0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a,
  0xfffa3942, 0x8771f681, 0x6d9d6122, 0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70,
  0x289b7ec6, 0xeaa127fa, 0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665,
  0xf4292244, 0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
  0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb, 0xeb86d391,
];

function rotl32(x, n) {
  return ((x << n) | (x >>> (32 - n))) >>> 0;
}

/**
 * MD5 digest.
 * @param {Uint8Array|string} input
 * @returns {Uint8Array} 16 bytes
 */
export function md5(input) {
  const msg = typeof input === 'string' ? utf8(input) : input;
  const len = msg.length;

  // Pad to 56 mod 64, then append the bit length as little-endian uint64.
  const padded = new Uint8Array((((len + 8) >>> 6) + 1) << 6);
  padded.set(msg);
  padded[len] = 0x80;
  const view = new DataView(padded.buffer);
  view.setUint32(padded.length - 8, (len * 8) >>> 0, true);
  view.setUint32(padded.length - 4, Math.floor(len / 536870912) >>> 0, true);

  let a0 = 0x67452301;
  let b0 = 0xefcdab89;
  let c0 = 0x98badcfe;
  let d0 = 0x10325476;

  const m = new Uint32Array(16);
  for (let chunk = 0; chunk < padded.length; chunk += 64) {
    for (let i = 0; i < 16; i++) m[i] = view.getUint32(chunk + i * 4, true);

    let a = a0;
    let b = b0;
    let c = c0;
    let d = d0;

    for (let i = 0; i < 64; i++) {
      let f;
      let g;
      if (i < 16) {
        f = (b & c) | (~b & d);
        g = i;
      } else if (i < 32) {
        f = (d & b) | (~d & c);
        g = (5 * i + 1) & 15;
      } else if (i < 48) {
        f = b ^ c ^ d;
        g = (3 * i + 5) & 15;
      } else {
        f = c ^ (b | ~d);
        g = (7 * i) & 15;
      }
      const sum = (f + a + MD5_K[i] + m[g]) >>> 0;
      a = d;
      d = c;
      c = b;
      b = (b + rotl32(sum, MD5_SHIFT[i])) >>> 0;
    }

    a0 = (a0 + a) >>> 0;
    b0 = (b0 + b) >>> 0;
    c0 = (c0 + c) >>> 0;
    d0 = (d0 + d) >>> 0;
  }

  const out = new Uint8Array(16);
  const outView = new DataView(out.buffer);
  outView.setUint32(0, a0, true);
  outView.setUint32(4, b0, true);
  outView.setUint32(8, c0, true);
  outView.setUint32(12, d0, true);
  return out;
}

/**
 * MD5 digest as hex text.
 * @param {Uint8Array|string} input
 * @param {{upper?: boolean}} [options]
 * @returns {string} 32 hex characters
 */
export function md5Hex(input, { upper = false } = {}) {
  let hex = '';
  for (const byte of md5(input)) hex += byte.toString(16).padStart(2, '0');
  return upper ? hex.toUpperCase() : hex;
}

/* ------------------------------------------------------------------ */
/* Adler-32 (RFC 1950)                                                 */
/* ------------------------------------------------------------------ */

/**
 * Adler-32 checksum. CE files carry one over the decrypted vertex bytes, which
 * is how a decrypt can prove itself without a reference mesh.
 * @param {Uint8Array} bytes
 * @returns {number} unsigned 32-bit
 */
export function adler32(bytes) {
  let a = 1;
  let b = 0;
  // 5552 is the largest run that cannot overflow a 32-bit accumulator.
  for (let i = 0; i < bytes.length; ) {
    const end = Math.min(i + 5552, bytes.length);
    for (; i < end; i++) {
      a += bytes[i];
      b += a;
    }
    a %= 65521;
    b %= 65521;
  }
  return ((b << 16) | a) >>> 0;
}

/* ------------------------------------------------------------------ */
/* Blowfish                                                            */
/* ------------------------------------------------------------------ */

/**
 * Initial P-array (18 words) followed by the four S-boxes (256 words each),
 * base64 of 1042 big-endian uint32. These are the first 8336 hexadecimal
 * digits of the fractional part of pi, exactly as Blowfish specifies. The
 * test suite recomputes them from pi and compares, so the blob is checkable.
 */
const BLOWFISH_PI_B64 = [
  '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',
].join('');

/**
 * The initial table as 1042 uint32: P-array then the four S-boxes. Exported so
 * the test suite can recompute pi and compare every word.
 */
export const BLOWFISH_INIT_WORDS = (() => {
  const bytes = b64(BLOWFISH_PI_B64);
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const words = new Uint32Array(1042);
  for (let i = 0; i < 1042; i++) words[i] = view.getUint32(i * 4, false);
  return words;
})();

const PI_WORDS = BLOWFISH_INIT_WORDS;

export const BLOWFISH_ROUNDS = 16;

/**
 * A Blowfish key schedule: the P-array and S-boxes after key expansion.
 * Build one with `blowfishKey`, then use `blowfishDecryptBlock`.
 */
export class BlowfishKey {
  /**
   * @param {Uint8Array} keyBytes 1 to 56 bytes
   */
  constructor(keyBytes) {
    if (!(keyBytes instanceof Uint8Array) || keyBytes.length === 0) {
      throw new Error('Blowfish key must be a non-empty Uint8Array');
    }
    // Keys longer than the P-array (72 bytes) cannot contribute more material.
    const key = keyBytes.length > 72 ? keyBytes.subarray(0, 72) : keyBytes;

    this.P = PI_WORDS.slice(0, 18);
    this.S = [
      PI_WORDS.slice(18, 18 + 256),
      PI_WORDS.slice(18 + 256, 18 + 512),
      PI_WORDS.slice(18 + 512, 18 + 768),
      PI_WORDS.slice(18 + 768, 18 + 1024),
    ];

    // Fold the key into the P-array as big-endian words, cycling the key.
    let k = 0;
    for (let i = 0; i < 18; i++) {
      let word = 0;
      for (let j = 0; j < 4; j++) {
        word = ((word << 8) | key[k]) >>> 0;
        k = (k + 1) % key.length;
      }
      this.P[i] = (this.P[i] ^ word) >>> 0;
    }

    // Re-key by encrypting a running all-zero block through every entry.
    let l = 0;
    let r = 0;
    for (let i = 0; i < 18; i += 2) {
      [l, r] = this.encryptWords(l, r);
      this.P[i] = l;
      this.P[i + 1] = r;
    }
    for (let box = 0; box < 4; box++) {
      const s = this.S[box];
      for (let i = 0; i < 256; i += 2) {
        [l, r] = this.encryptWords(l, r);
        s[i] = l;
        s[i + 1] = r;
      }
    }
  }

  /** The Feistel function F. */
  f(x) {
    const [s0, s1, s2, s3] = this.S;
    let h = (s0[(x >>> 24) & 0xff] + s1[(x >>> 16) & 0xff]) >>> 0;
    h = (h ^ s2[(x >>> 8) & 0xff]) >>> 0;
    return (h + s3[x & 0xff]) >>> 0;
  }

  /**
   * Encrypt one block held as two 32-bit words.
   * @returns {[number, number]}
   */
  encryptWords(left, right) {
    let l = left >>> 0;
    let r = right >>> 0;
    for (let i = 0; i < BLOWFISH_ROUNDS; i++) {
      l = (l ^ this.P[i]) >>> 0;
      r = (r ^ this.f(l)) >>> 0;
      const t = l;
      l = r;
      r = t;
    }
    // Undo the final swap, then apply the two output whitening words.
    const t = l;
    l = r;
    r = t;
    r = (r ^ this.P[16]) >>> 0;
    l = (l ^ this.P[17]) >>> 0;
    return [l, r];
  }

  /**
   * Decrypt one block held as two 32-bit words.
   * @returns {[number, number]}
   */
  decryptWords(left, right) {
    let l = left >>> 0;
    let r = right >>> 0;
    for (let i = BLOWFISH_ROUNDS + 1; i > 1; i--) {
      l = (l ^ this.P[i]) >>> 0;
      r = (r ^ this.f(l)) >>> 0;
      const t = l;
      l = r;
      r = t;
    }
    const t = l;
    l = r;
    r = t;
    r = (r ^ this.P[1]) >>> 0;
    l = (l ^ this.P[0]) >>> 0;
    return [l, r];
  }
}

/**
 * Build a Blowfish key schedule.
 * @param {Uint8Array} keyBytes
 * @returns {BlowfishKey}
 */
export function blowfishKey(keyBytes) {
  return new BlowfishKey(keyBytes);
}

/**
 * Decrypt whole 8-byte blocks in ECB mode.
 *
 * `wordOrder` picks how each block's two 32-bit words are read from and
 * written back to the byte stream. Textbook Blowfish, and every published test
 * vector, is 'big'. 3Shape's writer is 'little'.
 *
 * @param {Uint8Array} data length must be a multiple of 8
 * @param {BlowfishKey} key
 * @param {{wordOrder?: 'big'|'little'}} [options]
 * @returns {Uint8Array} a new array of the same length
 */
export function blowfishDecryptECB(data, key, { wordOrder = 'big' } = {}) {
  if (data.length % 8 !== 0) {
    throw new Error(`Blowfish ECB needs whole 8-byte blocks, got ${data.length} bytes`);
  }
  const little = wordOrder === 'little';
  const out = new Uint8Array(data.length);
  const inView = new DataView(data.buffer, data.byteOffset, data.byteLength);
  const outView = new DataView(out.buffer);
  for (let i = 0; i < data.length; i += 8) {
    const [l, r] = key.decryptWords(inView.getUint32(i, little), inView.getUint32(i + 4, little));
    outView.setUint32(i, l, little);
    outView.setUint32(i + 4, r, little);
  }
  return out;
}

/**
 * Encrypt whole 8-byte blocks in ECB mode. Present so the test suite can check
 * this implementation against the published Blowfish vectors, which are stated
 * as encryptions.
 * @param {Uint8Array} data
 * @param {BlowfishKey} key
 * @param {{wordOrder?: 'big'|'little'}} [options]
 * @returns {Uint8Array}
 */
export function blowfishEncryptECB(data, key, { wordOrder = 'big' } = {}) {
  if (data.length % 8 !== 0) {
    throw new Error(`Blowfish ECB needs whole 8-byte blocks, got ${data.length} bytes`);
  }
  const little = wordOrder === 'little';
  const out = new Uint8Array(data.length);
  const inView = new DataView(data.buffer, data.byteOffset, data.byteLength);
  const outView = new DataView(out.buffer);
  for (let i = 0; i < data.length; i += 8) {
    const [l, r] = key.encryptWords(inView.getUint32(i, little), inView.getUint32(i + 4, little));
    outView.setUint32(i, l, little);
    outView.setUint32(i + 4, r, little);
  }
  return out;
}

/* ------------------------------------------------------------------ */
/* 3Shape CE key derivation                                            */
/* ------------------------------------------------------------------ */

/**
 * How CE encryption actually works, as observed in real files.
 *
 * 1. The key starts from a fixed 16-byte value shared by every CE writer. It
 *    is stored here the way Open3SDCM stores it, base64 of the bytes masked
 *    with 0x55, so the raw key is not sitting in the source as a literal.
 * 2. If the file's EKID property is "1" (the default when absent), the 32
 *    uppercase hex characters of MD5(canonical PackageLockList) are appended
 *    to the key as ASCII. Files with no PackageLockList append nothing and use
 *    the 16-byte base key alone.
 * 3. The canonical form of PackageLockList splits on ";", drops empty items,
 *    sorts what is left and removes duplicates, then re-joins with a trailing
 *    ";" after every item.
 * 4. Texture coordinate blocks that carry a Key attribute use a scrambled
 *    variant: the key bytes reversed, then each XORed with 0x7B.
 * 5. The cipher is Blowfish in ECB, not CBC, and there is no IV. Each 8-byte
 *    block's two words are read and written little-endian.
 * 6. Payloads are zero-padded up to a multiple of 8 before decrypting, not
 *    PKCS#7 padded, and the result is cut back to the expected byte count.
 *
 * Only the vertex block is encrypted. The facet instruction stream is stored
 * in the clear even in CE files.
 */
export const CE_NOTES = 'See the comment above CE_BASE_KEY in crypto.mjs.';

const CE_BASE_KEY_B64 = 'YcVXxg16HMEjV0yKbgMRSQ==';
const CE_BASE_KEY_MASK = 0x55;
const CE_SCRAMBLE_MASK = 0x7b;

function ceBaseKey() {
  const masked = b64(CE_BASE_KEY_B64);
  const key = new Uint8Array(masked.length);
  for (let i = 0; i < masked.length; i++) key[i] = masked[i] ^ CE_BASE_KEY_MASK;
  return key;
}

/** Compare two byte arrays the way C++ orders std::string, by unsigned byte. */
function compareBytes(a, b) {
  const n = Math.min(a.length, b.length);
  for (let i = 0; i < n; i++) {
    if (a[i] !== b[i]) return a[i] - b[i];
  }
  return a.length - b.length;
}

/**
 * Canonical form of the PackageLockList property: non-empty items, sorted and
 * de-duplicated, each followed by ";".
 * @param {string} value
 * @returns {string}
 */
export function canonicalPackageLockList(value) {
  const items = [];
  const seen = new Set();
  for (const item of String(value).split(';')) {
    if (item.length === 0 || seen.has(item)) continue;
    seen.add(item);
    items.push(item);
  }
  if (items.length === 0) return '';
  items.sort((a, b) => compareBytes(utf8(a), utf8(b)));
  return items.map((item) => item + ';').join('');
}

/**
 * MD5 of the canonical PackageLockList, as 32 uppercase hex characters.
 * Returns '' when the property is missing or contributes no items.
 * @param {Object<string,string>} properties
 * @returns {string}
 */
export function packageLockHash(properties) {
  const value = properties && properties.PackageLockList;
  if (!value) return '';
  const canonical = canonicalPackageLockList(value);
  if (canonical === '') return '';
  return md5Hex(utf8(canonical), { upper: true });
}

/**
 * Derive the Blowfish key for a CE file from its properties.
 * @param {Object<string,string>} properties the file's <Property> map
 * @param {{scramble?: boolean}} [options] scrambled variant, for keyed texture blocks
 * @returns {{key: Uint8Array, packageHash: string, ekid: string, scrambled: boolean}}
 */
export function deriveCeKey(properties, { scramble = false } = {}) {
  const base = ceBaseKey();
  const ekid = (properties && properties.EKID) != null ? String(properties.EKID) : '1';
  const packageHash = packageLockHash(properties);

  const parts = Array.from(base);
  if (ekid === '1' && packageHash !== '') {
    for (let i = 0; i < packageHash.length; i++) parts.push(packageHash.charCodeAt(i) & 0xff);
  }

  if (scramble) {
    parts.reverse();
    for (let i = 0; i < parts.length; i++) parts[i] ^= CE_SCRAMBLE_MASK;
  }

  return { key: Uint8Array.from(parts), packageHash, ekid, scrambled: scramble };
}

/**
 * Decrypt one CE payload.
 *
 * @param {Uint8Array} data base64-decoded payload bytes
 * @param {Uint8Array|BlowfishKey} key from `deriveCeKey`
 * @param {{expectedBytes?: number}} [options] trim the result to this length
 * @returns {Uint8Array}
 */
export function decryptCePayload(data, key, { expectedBytes = 0 } = {}) {
  const schedule = key instanceof BlowfishKey ? key : blowfishKey(key);

  // Zero-pad to a whole number of blocks. 3Shape writes payloads whose length
  // is the exact plaintext size, so the tail block is usually short.
  let blocks = data;
  if (data.length % 8 !== 0) {
    blocks = new Uint8Array(data.length + (8 - (data.length % 8)));
    blocks.set(data);
  }

  const plain = blowfishDecryptECB(blocks, schedule, { wordOrder: 'little' });
  if (expectedBytes > 0 && plain.length > expectedBytes) return plain.subarray(0, expectedBytes);
  return plain;
}
