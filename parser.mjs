/**
 * Pure-JS parser for 3Shape ".dcm" scans.
 *
 * These files are NOT DICOM. They are HPS (HIMSA Packed Standard, format 501)
 * XML documents that carry the mesh as base64-encoded binary payloads:
 *
 *   <HPS version="1.1">
 *     <Packed_geometry>
 *       <Schema>CA</Schema>
 *       <Binary_data>
 *         <CA version="1.0">
 *           <Facets facet_count="15510" color="8421504">base64...</Facets>
 *           <Vertices vertex_count="7755">base64...</Vertices>
 *         </CA>
 *       </Binary_data>
 *     </Packed_geometry>
 *   </HPS>
 *
 * Vertices are three little-endian float32 per vertex. Facets are a stream of
 * mesh-creation instructions that walk an edge list, one instruction per byte
 * (upper nibble zero), some with 16- or 32-bit vertex-index payloads.
 *
 * Supported schemas: CA, CC and CE. CA and CC share a payload layout and are
 * stored in the clear. CE holds the same geometry with the vertex block
 * Blowfish-encrypted; crypto.mjs derives the key from the file's own
 * properties and decrypts it, and the file's Adler-32 check value proves the
 * result was right. CB is defined by the spec but no public sample exists, so
 * it is rejected.
 *
 * Runs unchanged in Node and the browser. No dependencies.
 */

import { adler32, decryptCePayload, deriveCeKey } from './crypto.mjs';

export const SCHEMAS = ['CA', 'CB', 'CC', 'CE'];

/** Schemas this parser can decode. */
export const SUPPORTED_SCHEMAS = ['CA', 'CC', 'CE'];

/** Schemas that store the vertex payload encrypted. */
export const ENCRYPTED_SCHEMAS = ['CE'];

/** Face (facet) instruction opcodes, HPS 501 "full" 4-bit instruction set. */
export const FaceOp = {
  VERTEX_LIST: 0,
  PREVIOUS: 1,
  NEXT: 2,
  IGNORE: 3,
  RESTART: 4,
  RESTART_16: 5,
  RESTART_32: 6,
  ABSOLUTE_16: 7,
  ABSOLUTE_32: 8,
  REMOVE: 9,
  INCREASE_VERTEX_LIST_POINTER: 10,
};

export class HPSError extends Error {
  constructor(message, code) {
    super(message);
    this.name = 'HPSError';
    this.code = code;
  }
}

/* ------------------------------------------------------------------ */
/* base64                                                              */
/* ------------------------------------------------------------------ */

const B64_LOOKUP = (() => {
  const table = new Int16Array(256).fill(-1);
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
  for (let i = 0; i < alphabet.length; i++) table[alphabet.charCodeAt(i)] = i;
  table['='.charCodeAt(0)] = -2;
  return table;
})();

/**
 * Decode base64 text to bytes. Tolerates embedded whitespace and missing padding.
 * @param {string} text
 * @returns {Uint8Array}
 */
export function base64Decode(text) {
  const len = text.length;
  // First pass: count real symbol characters so the output is exactly sized.
  let symbols = 0;
  for (let i = 0; i < len; i++) {
    const code = B64_LOOKUP[text.charCodeAt(i) & 0xff];
    if (code >= 0) symbols++;
  }
  const out = new Uint8Array(Math.floor((symbols * 3) / 4));

  let acc = 0;
  let bits = 0;
  let o = 0;
  for (let i = 0; i < len; i++) {
    const code = B64_LOOKUP[text.charCodeAt(i) & 0xff];
    if (code < 0) continue;
    acc = (acc << 6) | code;
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      out[o++] = (acc >> bits) & 0xff;
    }
  }
  return o === out.length ? out : out.subarray(0, o);
}

/* ------------------------------------------------------------------ */
/* minimal XML scanning                                                */
/* ------------------------------------------------------------------ */

const ATTR_RE = /([\w:.\-]+)\s*=\s*"([^"]*)"/g;

function parseAttributes(text) {
  const attrs = {};
  ATTR_RE.lastIndex = 0;
  let m;
  while ((m = ATTR_RE.exec(text)) !== null) attrs[m[1]] = m[2];
  return attrs;
}

function isNameBoundary(ch) {
  return ch === '>' || ch === '/' || ch === ' ' || ch === '\t' || ch === '\n' || ch === '\r';
}

/**
 * Find the first element with the given tag name at or after `from`.
 * Returns `{ tag, attrs, text, start, end }` or null. `text` is the raw inner
 * text (empty for self-closing elements).
 */
export function findElement(xml, tag, from = 0) {
  const open = '<' + tag;
  let i = from;
  for (;;) {
    i = xml.indexOf(open, i);
    if (i < 0) return null;
    const after = xml[i + open.length];
    if (after !== undefined && isNameBoundary(after)) break;
    i += open.length;
  }
  const gt = xml.indexOf('>', i + open.length);
  if (gt < 0) return null;

  const rawAttrs = xml.slice(i + open.length, gt);
  const selfClosing = rawAttrs.trimEnd().endsWith('/');
  const attrs = parseAttributes(rawAttrs);

  if (selfClosing) {
    return { tag, attrs, text: '', start: i, end: gt + 1 };
  }

  const close = xml.indexOf('</' + tag, gt + 1);
  if (close < 0) {
    throw new HPSError(`Element <${tag}> is never closed`, 'PARSE_ERROR');
  }
  const closeEnd = xml.indexOf('>', close);
  return {
    tag,
    attrs,
    text: xml.slice(gt + 1, close),
    start: i,
    end: closeEnd < 0 ? close : closeEnd + 1,
  };
}

/** Find every element with the given tag name. */
export function findElements(xml, tag, from = 0, limit = Infinity) {
  const found = [];
  let cursor = from;
  while (found.length < limit) {
    const el = findElement(xml, tag, cursor);
    if (!el) break;
    found.push(el);
    cursor = el.end;
  }
  return found;
}

/* ------------------------------------------------------------------ */
/* input normalisation                                                 */
/* ------------------------------------------------------------------ */

function toText(input) {
  if (typeof input === 'string') return input;

  let bytes;
  if (input instanceof Uint8Array) bytes = input;
  else if (input instanceof ArrayBuffer) bytes = new Uint8Array(input);
  else if (ArrayBuffer.isView(input)) bytes = new Uint8Array(input.buffer, input.byteOffset, input.byteLength);
  else throw new HPSError('Input must be an ArrayBuffer, a typed array, or a string', 'BAD_INPUT');

  // The XML body and every base64 payload are ASCII. Property values can carry
  // stray non-UTF-8 bytes, so decode leniently rather than failing the file.
  return new TextDecoder('utf-8', { fatal: false }).decode(bytes);
}

/* ------------------------------------------------------------------ */
/* colors                                                              */
/* ------------------------------------------------------------------ */

/**
 * Expand a Windows/Delphi TColor integer (0x00BBGGRR) into RGB.
 * 3Shape writes these with a Delphi toolchain, so the low byte is red.
 */
export function colorFromInt(value) {
  return {
    raw: value,
    r: value & 0xff,
    g: (value >> 8) & 0xff,
    b: (value >> 16) & 0xff,
  };
}

/* ------------------------------------------------------------------ */
/* binary reader                                                       */
/* ------------------------------------------------------------------ */

class ByteReader {
  constructor(bytes) {
    this.bytes = bytes;
    this.view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    this.pos = 0;
  }
  get eof() {
    return this.pos >= this.bytes.length;
  }
  u8() {
    if (this.pos + 1 > this.bytes.length) throw new HPSError('Unexpected end of facet stream', 'PARSE_ERROR');
    return this.bytes[this.pos++];
  }
  u16() {
    if (this.pos + 2 > this.bytes.length) throw new HPSError('Unexpected end of facet stream', 'PARSE_ERROR');
    const v = this.view.getUint16(this.pos, true);
    this.pos += 2;
    return v;
  }
  u32() {
    if (this.pos + 4 > this.bytes.length) throw new HPSError('Unexpected end of facet stream', 'PARSE_ERROR');
    const v = this.view.getUint32(this.pos, true);
    this.pos += 4;
    return v;
  }
}

/* ------------------------------------------------------------------ */
/* facet instruction machine                                           */
/* ------------------------------------------------------------------ */

/**
 * Decode the facet instruction stream into triangles.
 *
 * The decoder keeps an edge list plus a "current edge" pointer and a global
 * vertex pointer. Most instructions add one triangle by attaching a vertex to
 * the current edge and then rewriting the edge list around it.
 *
 * @param {Uint8Array} data facet payload
 * @param {number} vertexCount total vertices, for bounds checks
 * @param {32|16} indexBits payload width used by the 16-bit-opcode variants
 * @returns {{indices: Uint32Array, opCounts: Object}}
 */
function decodeFacets(data, vertexCount, indexBits) {
  const reader = new ByteReader(data);

  /** @type {number[]} flat triangle list */
  const faces = [];
  /** edge list stored as two parallel arrays of vertex indices */
  let edgeStart = [];
  let edgeEnd = [];
  let cur = 0;
  let vertexPtr = 0;
  const opCounts = {};

  const bounds = (v) => {
    if (v < 0 || v >= vertexCount) {
      throw new HPSError(`Vertex index ${v} out of bounds (0..${vertexCount - 1})`, 'PARSE_ERROR');
    }
  };

  const nextVertex = () => {
    const v = vertexPtr++;
    return v;
  };

  const restartFace = (v0, v1, v2) => {
    faces.push(v0, v1, v2);
    edgeStart = [v0, v1, v2];
    edgeEnd = [v1, v2, v0];
    cur = 0;
  };

  const advance = (n) => {
    if (edgeStart.length === 0) throw new HPSError('Edge list is empty', 'PARSE_ERROR');
    cur = (cur + n) % edgeStart.length;
  };

  const extendCurrentEdge = (v) => {
    if (edgeStart.length === 0) throw new HPSError('No edges available to extend', 'PARSE_ERROR');
    const s = edgeStart[cur];
    const e = edgeEnd[cur];
    faces.push(v, e, s);
    // Replace the current edge with (s -> v) and (v -> e).
    edgeStart.splice(cur, 1, s, v);
    edgeEnd.splice(cur, 1, v, e);
  };

  const usePrevious = () => {
    const n = edgeStart.length;
    if (n < 2) throw new HPSError('Cannot apply Previous with fewer than 2 edges', 'PARSE_ERROR');
    const prev = (cur - 1 + n) % n;
    faces.push(edgeStart[cur], edgeStart[prev], edgeEnd[cur]);
    const newStart = edgeStart[prev];
    const newEnd = edgeEnd[cur];
    const high = Math.max(cur, prev);
    const low = Math.min(cur, prev);
    edgeStart.splice(high, 1);
    edgeEnd.splice(high, 1);
    edgeStart.splice(low, 1, newStart);
    edgeEnd.splice(low, 1, newEnd);
    cur = (low + 1) % edgeStart.length;
  };

  const useNext = () => {
    const n = edgeStart.length;
    if (n < 2) throw new HPSError('Cannot apply Next with fewer than 2 edges', 'PARSE_ERROR');
    const nxt = (cur + 1) % n;
    faces.push(edgeStart[cur], edgeEnd[nxt], edgeEnd[cur]);
    const newStart = edgeStart[cur];
    const newEnd = edgeEnd[nxt];
    const high = Math.max(cur, nxt);
    const low = Math.min(cur, nxt);
    edgeStart.splice(high, 1);
    edgeEnd.splice(high, 1);
    edgeStart.splice(low, 1, newStart);
    edgeEnd.splice(low, 1, newEnd);
    cur = (low + 1) % edgeStart.length;
  };

  const removeCurrentEdge = () => {
    const n = edgeStart.length;
    if (n === 0) throw new HPSError('Cannot remove edge: edge list is empty', 'PARSE_ERROR');
    const prev = (cur - 1 + n) % n;

    if (edgeStart[prev] === edgeEnd[cur] && n > 2) {
      // The current edge doubles back on the previous one: drop both.
      const high = Math.max(cur, prev);
      const low = Math.min(cur, prev);
      edgeStart.splice(high, 1);
      edgeEnd.splice(high, 1);
      edgeStart.splice(low, 1);
      edgeEnd.splice(low, 1);
      if (edgeStart.length > 0) {
        const m = edgeStart.length;
        const newPrev = (low - 1 + m) % m;
        const newCur = low % m;
        edgeEnd[newPrev] = edgeStart[newCur];
        cur = newCur;
      } else {
        cur = 0;
      }
    } else {
      edgeEnd[prev] = edgeEnd[cur];
      edgeStart.splice(cur, 1);
      edgeEnd.splice(cur, 1);
      cur = edgeStart.length > 0 ? cur % edgeStart.length : 0;
    }
  };

  while (!reader.eof) {
    const byte = reader.u8();
    if (byte >> 4 !== 0) {
      throw new HPSError(
        `Upper 4 bits of facet instruction must be zero (got 0x${byte.toString(16)} at offset ${reader.pos - 1})`,
        'PARSE_ERROR',
      );
    }
    const op = byte & 0x0f;
    opCounts[op] = (opCounts[op] || 0) + 1;

    switch (op) {
      case FaceOp.VERTEX_LIST:
        extendCurrentEdge(nextVertex());
        advance(2);
        break;
      case FaceOp.PREVIOUS:
        usePrevious();
        break;
      case FaceOp.NEXT:
        useNext();
        break;
      case FaceOp.IGNORE:
        advance(1);
        break;
      case FaceOp.RESTART: {
        const v0 = nextVertex();
        const v1 = nextVertex();
        const v2 = nextVertex();
        restartFace(v0, v1, v2);
        break;
      }
      case FaceOp.RESTART_16:
      case FaceOp.RESTART_32: {
        // Some writers emit the 16-bit opcode with a 32-bit payload; the caller
        // retries the whole stream in the other width when this misparses.
        const wide = op === FaceOp.RESTART_32 || indexBits === 32;
        const v0 = wide ? reader.u32() : reader.u16();
        const v1 = wide ? reader.u32() : reader.u16();
        const v2 = wide ? reader.u32() : reader.u16();
        bounds(v0);
        bounds(v1);
        bounds(v2);
        restartFace(v0, v1, v2);
        break;
      }
      case FaceOp.ABSOLUTE_16:
      case FaceOp.ABSOLUTE_32: {
        const wide = op === FaceOp.ABSOLUTE_32 || indexBits === 32;
        const v = wide ? reader.u32() : reader.u16();
        bounds(v);
        extendCurrentEdge(v);
        advance(2);
        break;
      }
      case FaceOp.REMOVE:
        removeCurrentEdge();
        break;
      case FaceOp.INCREASE_VERTEX_LIST_POINTER:
        nextVertex();
        break;
      default:
        throw new HPSError(`Unknown facet opcode ${op} at offset ${reader.pos - 1}`, 'PARSE_ERROR');
    }
  }

  return { indices: Uint32Array.from(faces), opCounts, vertexPtr };
}

/* ------------------------------------------------------------------ */
/* CE decryption                                                       */
/* ------------------------------------------------------------------ */

/**
 * Decrypt a CE vertex payload and prove the result.
 *
 * The key comes from the file's own properties, so no outside secret is
 * needed. A CE file also carries an Adler-32 of its plaintext vertex bytes in
 * the `check_value` attribute, byte-swapped. That checksum is the honest test
 * of whether the key was right: a wrong key gives noise, and noise will not
 * hit a 32-bit checksum. When it fails, the file wants a key this parser
 * cannot derive, and saying so is better than handing back a garbage mesh.
 *
 * @param {Uint8Array} cipherBytes base64-decoded payload
 * @param {Object<string,string>} properties the file's Property map
 * @param {number} declaredVertexCount from the `vertex_count` attribute
 * @param {number|null} checkValue from the `check_value` attribute
 * @param {string} schema
 * @param {number} [payloadBytes] from the `base64_encoded_bytes` attribute
 * @returns {{bytes: Uint8Array, keyBytes: number, ekid: string, packageHash: string|null,
 *   checkValue: number|null, computedCheckValue: number|null, verified: boolean}}
 */
function decryptVertices(cipherBytes, properties, declaredVertexCount, checkValue, schema, payloadBytes = 0) {
  const { key, packageHash, ekid } = deriveCeKey(properties);
  // base64_encoded_bytes is the plaintext length. It normally equals
  // vertex_count * 12, but when the two disagree it is the one that is right.
  const expectedBytes =
    payloadBytes > 0 && payloadBytes % 12 === 0 && payloadBytes <= cipherBytes.length
      ? payloadBytes
      : declaredVertexCount > 0 ? declaredVertexCount * 12 : 0;
  const bytes = decryptCePayload(cipherBytes, key, { expectedBytes });

  // The stored check value is byte-swapped relative to a plain Adler-32.
  const computed = adler32(bytes);
  const computedCheckValue =
    (((computed & 0xff000000) >>> 24) |
      ((computed & 0x00ff0000) >>> 8) |
      ((computed & 0x0000ff00) << 8) |
      ((computed & 0x000000ff) << 24)) >>> 0;

  const verified = checkValue != null && computedCheckValue === checkValue;
  if (checkValue != null && !verified) {
    throw new HPSError(
      `Schema ${schema} decryption did not check out. The key derived from this file's own ` +
        'properties produced a checksum of ' +
        `${computedCheckValue} where the file says ${checkValue}. This scan was written with a key ` +
        'held by 3Shape\'s Key Exchange service, which no offline reader can obtain.',
      'DECRYPT_FAILED',
    );
  }

  return {
    bytes,
    keyBytes: key.length,
    ekid,
    packageHash: packageHash === '' ? null : packageHash,
    checkValue,
    computedCheckValue,
    verified,
  };
}

/* ------------------------------------------------------------------ */
/* public API                                                          */
/* ------------------------------------------------------------------ */

/**
 * Parse a 3Shape HPS ".dcm" file.
 *
 * @param {ArrayBuffer|Uint8Array|string} input
 * @returns {{vertices: Float32Array, indices: Uint32Array, colors: Uint8Array|null, meta: Object}}
 * @throws {HPSError} with `code` set to NOT_HPS, UNSUPPORTED_SCHEMA,
 *   DECRYPT_FAILED, BAD_INPUT, or PARSE_ERROR.
 */
export function parse(input) {
  const started = now();
  const xml = toText(input);
  const byteLength = typeof input === 'string' ? input.length : input.byteLength;

  if (xml.lastIndexOf('<HPS', 4096) < 0 && xml.indexOf('<Packed_geometry') < 0) {
    throw new HPSError(
      'Not an HPS packed scan. 3Shape ".dcm" files are HPS XML, not DICOM; this file has no <HPS> root.',
      'NOT_HPS',
    );
  }

  const schemaEl = findElement(xml, 'Schema');
  if (!schemaEl) throw new HPSError('No <Schema> element found', 'NOT_HPS');
  const schema = schemaEl.text.trim().toUpperCase();

  if (!SUPPORTED_SCHEMAS.includes(schema)) {
    throw new HPSError(
      `Schema ${schema} is not supported. This parser reads ` +
        `${SUPPORTED_SCHEMAS.slice(0, -1).join(', ')} and ${SUPPORTED_SCHEMAS[SUPPORTED_SCHEMAS.length - 1]}.`,
      'UNSUPPORTED_SCHEMA',
    );
  }

  const dataEl = findElement(xml, schema);
  if (!dataEl) throw new HPSError(`No <${schema}> payload element found`, 'PARSE_ERROR');

  const verticesEl = findElement(dataEl.text, 'Vertices');
  const facetsEl = findElement(dataEl.text, 'Facets');
  if (!verticesEl) throw new HPSError('No <Vertices> element found', 'PARSE_ERROR');
  if (!facetsEl) throw new HPSError('No <Facets> element found', 'PARSE_ERROR');

  const declaredVertexCount = Number(verticesEl.attrs.vertex_count ?? 0);
  const declaredFaceCount = Number(facetsEl.attrs.facet_count ?? 0);
  const checkValue = verticesEl.attrs.check_value != null ? Number(verticesEl.attrs.check_value) : null;

  /* properties: read before the payload, because CE derives its key from them */
  const properties = {};
  const propsEl = findElement(xml, 'Properties');
  if (propsEl) {
    for (const p of findElements(propsEl.text, 'Property')) {
      if (p.attrs.name != null && p.attrs.value != null) properties[p.attrs.name] = p.attrs.value;
    }
  }

  /* vertices: three little-endian float32 each, decrypted first for CE */
  let vertexBytes = base64Decode(verticesEl.text);
  let decryption = null;
  if (ENCRYPTED_SCHEMAS.includes(schema)) {
    const payloadBytes = Number(verticesEl.attrs.base64_encoded_bytes ?? 0);
    decryption = decryptVertices(vertexBytes, properties, declaredVertexCount, checkValue, schema, payloadBytes);
    vertexBytes = decryption.bytes;
  }
  if (vertexBytes.length % 12 !== 0) {
    throw new HPSError(
      `Vertex payload is ${vertexBytes.length} bytes, not a multiple of 12 (3 x float32)`,
      'PARSE_ERROR',
    );
  }
  const vertexCount = vertexBytes.length / 12;
  // Some scanner exports (seen on a TRIOS 3 file, ss3SD700) write a
  // vertex_count larger than the vertices they actually pack: 90152 declared,
  // 90138 stored. The stored block is the real one: its Adler-32 matches the
  // file's check_value and the facet stream uses exactly those vertices. So a
  // header that overstates the count is tolerated, but only once the facet
  // stream below proves the payload complete. Anything else is still an error.
  const vertexCountMismatch = declaredVertexCount > 0 && vertexCount !== declaredVertexCount;
  const mismatchMessage = `Vertex count mismatch: header says ${declaredVertexCount}, payload holds ${vertexCount}`;
  if (vertexCountMismatch) {
    const payloadProven = decryption ? decryption.verified : true;
    if (vertexCount > declaredVertexCount || !payloadProven) {
      throw new HPSError(mismatchMessage, 'PARSE_ERROR');
    }
  }
  const vertices = new Float32Array(vertexBytes.buffer, vertexBytes.byteOffset, vertexCount * 3);

  /* facets: instruction stream, retried in the other index width on failure */
  const facetBytes = base64Decode(facetsEl.text);
  let decoded = null;
  const attempts = [];
  for (const indexBits of [16, 32]) {
    try {
      const result = decodeFacets(facetBytes, vertexCount, indexBits);
      const faceCount = result.indices.length / 3;
      if (declaredFaceCount && faceCount !== declaredFaceCount) {
        throw new HPSError(
          `Face count mismatch: header says ${declaredFaceCount}, stream produced ${faceCount}`,
          'PARSE_ERROR',
        );
      }
      decoded = { ...result, indexBits };
      break;
    } catch (err) {
      attempts.push(`${indexBits}-bit indices: ${err.message}`);
    }
  }
  if (!decoded) {
    if (vertexCountMismatch) throw new HPSError(mismatchMessage, 'PARSE_ERROR');
    throw new HPSError(`Could not decode the facet stream.\n  ${attempts.join('\n  ')}`, 'PARSE_ERROR');
  }
  if (vertexCountMismatch) {
    let maxIndex = -1;
    for (const i of decoded.indices) if (i > maxIndex) maxIndex = i;
    const consistent =
      declaredFaceCount > 0 &&
      decoded.indices.length / 3 === declaredFaceCount &&
      decoded.vertexPtr === vertexCount &&
      maxIndex === vertexCount - 1;
    if (!consistent) throw new HPSError(mismatchMessage, 'PARSE_ERROR');
  }

  /* colors */
  const defaultVertexColor = verticesEl.attrs.color != null ? colorFromInt(Number(verticesEl.attrs.color)) : null;
  const defaultFaceColor = facetsEl.attrs.color != null ? colorFromInt(Number(facetsEl.attrs.color)) : null;

  let colors = null;
  let colorSource = null;
  const colorSetEl = findElement(xml, 'VertexColorSet');
  if (colorSetEl && colorSetEl.text.trim().length > 0) {
    const colorBytes = base64Decode(colorSetEl.text);
    const perVertex = Math.floor(colorBytes.length / vertexCount);
    if (perVertex === 3 || perVertex === 4) {
      colors = new Uint8Array(vertexCount * 3);
      for (let i = 0; i < vertexCount; i++) {
        colors[i * 3] = colorBytes[i * perVertex];
        colors[i * 3 + 1] = colorBytes[i * perVertex + 1];
        colors[i * 3 + 2] = colorBytes[i * perVertex + 2];
      }
      colorSource = perVertex === 4 ? 'per-vertex RGBA' : 'per-vertex RGB';
    }
  }
  const uniformColor = defaultVertexColor ?? defaultFaceColor;
  if (!colors && uniformColor) {
    colorSource = defaultVertexColor ? 'default vertex color' : 'default facet color';
  }

  /* metadata */
  const hpsEl = findElement(xml, 'HPS');
  const splinesEl = findElement(xml, 'Splines');
  const textureImageCount = findElements(xml, 'TextureImage').length;

  const meta = {
    schema,
    hpsVersion: hpsEl ? hpsEl.attrs.version ?? null : null,
    schemaVersion: dataEl.attrs.version ?? null,
    vertexCount,
    faceCount: decoded.indices.length / 3,
    declaredVertexCount,
    declaredFaceCount,
    vertexCountMismatch,
    indexBits: decoded.indexBits,
    opCounts: decoded.opCounts,
    checkValue,
    encrypted: decryption !== null,
    decryption,
    defaultVertexColor,
    defaultFaceColor,
    colorSource,
    hasTextureCoords: xml.indexOf('<PerVertexTextureCoord') >= 0,
    textureImageCount,
    splineCount: splinesEl ? findElements(splinesEl.text, 'Object').length : 0,
    sourceApp: properties.SourceApp ?? null,
    properties,
    fileBytes: byteLength,
    parseMs: now() - started,
  };

  return { vertices, indices: decoded.indices, colors, meta };
}

/**
 * Read only the schema identifier. Cheap enough to run on a dropped file
 * before committing to a full parse.
 * @param {ArrayBuffer|Uint8Array|string} input
 * @returns {string|null}
 */
export function detectSchema(input) {
  const head = toText(input).slice(0, 8192);
  const el = findElement(head, 'Schema');
  return el ? el.text.trim().toUpperCase() : null;
}

function now() {
  return typeof performance !== 'undefined' && performance.now ? performance.now() : Date.now();
}

/* ------------------------------------------------------------------ */
/* explain: the same decode, narrated                                  */
/* ------------------------------------------------------------------ */

/**
 * Name and plain-language effect for every facet opcode, keyed by opcode.
 * Wording is taken from the HPS 501 instruction set, not invented.
 */
export const FACE_OP_INFO = {
  [FaceOp.VERTEX_LIST]: {
    name: 'VertexList',
    short: 'add vertex',
    effect: 'Attach the next unused vertex from the vertex list to the current edge. One byte, one triangle.',
  },
  [FaceOp.PREVIOUS]: {
    name: 'Previous',
    short: 'reuse edge',
    effect: 'Reuse the vertex that starts the previous edge, then merge the two edges. No new vertex is read.',
  },
  [FaceOp.NEXT]: {
    name: 'Next',
    short: 'reuse edge',
    effect: 'Reuse the vertex that ends the next edge, then merge the two edges. No new vertex is read.',
  },
  [FaceOp.IGNORE]: {
    name: 'Ignore',
    short: 'move pointer',
    effect: 'Step the current-edge pointer forward by one. Makes no triangle.',
  },
  [FaceOp.RESTART]: {
    name: 'Restart',
    short: 'start triangle',
    effect: 'Start a fresh triangle from the next three unused vertices, and reset the edge list to its three edges.',
  },
  [FaceOp.RESTART_16]: {
    name: 'Restart16',
    short: 'start triangle',
    effect: 'Start a fresh triangle from three vertex numbers written out in the stream.',
  },
  [FaceOp.RESTART_32]: {
    name: 'Restart32',
    short: 'start triangle',
    effect: 'Start a fresh triangle from three vertex numbers written out in the stream.',
  },
  [FaceOp.ABSOLUTE_16]: {
    name: 'Absolute16',
    short: 'add vertex',
    effect: 'Attach one vertex, numbered explicitly in the stream, to the current edge.',
  },
  [FaceOp.ABSOLUTE_32]: {
    name: 'Absolute32',
    short: 'add vertex',
    effect: 'Attach one vertex, numbered explicitly in the stream, to the current edge.',
  },
  [FaceOp.REMOVE]: {
    name: 'Remove',
    short: 'drop edge',
    effect: 'Drop the current edge and stitch its neighbours together. Closes a hole, makes no triangle.',
  },
  [FaceOp.INCREASE_VERTEX_LIST_POINTER]: {
    name: 'IncreaseVertexListPointer',
    short: 'skip vertex',
    effect: 'Skip one vertex in the vertex list without making a triangle.',
  },
};

/** Number of vertices each opcode takes off the vertex list. */
function opVertexCost(op) {
  if (op === FaceOp.RESTART) return 3;
  if (op === FaceOp.VERTEX_LIST || op === FaceOp.INCREASE_VERTEX_LIST_POINTER) return 1;
  return 0;
}

/**
 * Walk the head of a facet instruction stream and describe what each byte
 * means. This reads the same bytes `parse` reads; it just narrates instead of
 * building geometry, so nothing here can drift from the real decode.
 *
 * @param {Uint8Array} data facet payload bytes
 * @param {{limit?: number, indexBits?: 16|32}} options
 * @returns {Array<{offset:number, hex:string, byte:number, op:number, name:string,
 *   short:string, effect:string, operandHex:string|null, operands:number[],
 *   consumes:number[], size:number}>}
 */
export function describeFaceOps(data, { limit = 4, indexBits = 32 } = {}) {
  const reader = new ByteReader(data);
  const out = [];
  let vertexPtr = 0;

  while (out.length < limit && !reader.eof) {
    const offset = reader.pos;
    const byte = reader.u8();
    if (byte >> 4 !== 0) break;
    const op = byte & 0x0f;
    const info = FACE_OP_INFO[op];
    if (!info) break;

    let count = 0;
    if (op === FaceOp.RESTART_16 || op === FaceOp.RESTART_32) count = 3;
    else if (op === FaceOp.ABSOLUTE_16 || op === FaceOp.ABSOLUTE_32) count = 1;
    const wide = op === FaceOp.RESTART_32 || op === FaceOp.ABSOLUTE_32 || indexBits === 32;

    const operandStart = reader.pos;
    const operands = [];
    for (let i = 0; i < count; i++) operands.push(wide ? reader.u32() : reader.u16());

    const consumes = [];
    for (let i = 0; i < opVertexCost(op); i++) consumes.push(vertexPtr++);

    out.push({
      offset,
      byte,
      hex: hexByte(byte),
      op,
      name: info.name,
      short: info.short,
      effect: info.effect,
      operands,
      operandHex: count > 0 ? hexBytes(data.subarray(operandStart, reader.pos)) : null,
      consumes,
      size: reader.pos - offset,
    });
  }
  return out;
}

function hexByte(b) {
  return b.toString(16).padStart(2, '0');
}

function hexBytes(bytes) {
  let s = '';
  for (let i = 0; i < bytes.length; i++) s += (i ? ' ' : '') + hexByte(bytes[i]);
  return s;
}

/** Split a raw XML tag into typed tokens so a page can colour it without re-parsing. */
function tokenizeTag(raw) {
  const m = /^<\/?([\w:.\-]+)/.exec(raw);
  if (!m) return [{ t: 'text', v: raw }];

  const tokens = [
    { t: 'punct', v: raw.startsWith('</') ? '</' : '<' },
    { t: 'tag', v: m[1] },
  ];
  const rest = raw.slice(m[0].length);
  const attrRe = /([\w:.\-]+)\s*=\s*"([^"]*)"/g;
  let consumed = 0;
  let a;
  while ((a = attrRe.exec(rest)) !== null) {
    tokens.push({ t: 'attr', v: a[1] }, { t: 'punct', v: '=' }, { t: 'value', v: a[2] });
    consumed = attrRe.lastIndex;
  }
  tokens.push({ t: 'punct', v: rest.slice(consumed).trim() || '>' });
  return tokens;
}

/** Raw text of an element's opening tag, exactly as written in the file. */
function openTagOf(xml, el) {
  const gt = xml.indexOf('>', el.start);
  return gt < 0 ? `<${el.tag}>` : xml.slice(el.start, gt + 1);
}

function tagLine(xml, el, depth) {
  return { depth, tokens: tokenizeTag(openTagOf(xml, el)) };
}

function closeLine(tag, depth) {
  return { depth, tokens: tokenizeTag(`</${tag}>`) };
}

function inlineLine(xml, el, depth) {
  return {
    depth,
    tokens: [...tokenizeTag(openTagOf(xml, el)), { t: 'text', v: el.text.trim() }, ...tokenizeTag(`</${el.tag}>`)],
  };
}

/**
 * Decode a file and narrate the decode: the real XML shape, the real base64,
 * the real bytes, the real opcodes, and the real millimetre coordinates of the
 * first triangle. Everything returned is read out of `input`; nothing is
 * canned. Built for the landing page's reverse-engineering section and for the
 * Node check that keeps that section honest.
 *
 * @param {ArrayBuffer|Uint8Array|string} input
 * @param {{b64Chars?: number, hexBytes?: number, opLimit?: number, vertexLimit?: number}} options
 * @returns {Object}
 * @throws {HPSError} the same codes `parse` throws
 */
export function explain(input, options = {}) {
  const b64Chars = options.b64Chars ?? 48;
  const hexCount = options.hexBytes ?? 12;
  const opLimit = options.opLimit ?? 4;
  const vertexLimit = options.vertexLimit ?? 3;

  const xml = toText(input);
  const result = parse(xml);
  const { meta } = result;

  const schemaEl = findElement(xml, 'Schema');
  const dataEl = findElement(xml, meta.schema);
  const dataStart = dataEl ? dataEl.start : 0;
  const facetsEl = findElement(xml, 'Facets', dataStart);
  const verticesEl = findElement(xml, 'Vertices', dataStart);
  const hpsEl = findElement(xml, 'HPS');
  const packedEl = findElement(xml, 'Packed_geometry');
  const binaryEl = findElement(xml, 'Binary_data');
  const propsEl = findElement(xml, 'Properties');
  const sourceEl = propsEl ? findElement(xml, 'Property', propsEl.start) : null;

  /* the two base64 payloads, whitespace stripped, exactly as stored */
  const facetB64 = facetsEl.text.replace(/\s+/g, '');
  const vertexB64 = verticesEl.text.replace(/\s+/g, '');

  /* XML excerpt: real tags, real attributes, payloads elided */
  const lines = [];
  if (hpsEl) lines.push(tagLine(xml, hpsEl, 0));
  if (packedEl) lines.push(tagLine(xml, packedEl, 1));
  if (schemaEl) lines.push(inlineLine(xml, schemaEl, 2));
  if (binaryEl) lines.push(tagLine(xml, binaryEl, 2));
  if (dataEl) lines.push(tagLine(xml, dataEl, 3));

  const payloadLines = (el, b64) => {
    lines.push(tagLine(xml, el, 4));
    lines.push({
      depth: 5,
      payload: true,
      tokens: [
        { t: 'b64', v: b64.slice(0, b64Chars) },
        { t: 'elide', v: `... ${(b64.length - b64Chars).toLocaleString('en-US')} more base64 characters ...` },
      ],
    });
    lines.push(closeLine(el.tag, 4));
  };
  payloadLines(facetsEl, facetB64);
  payloadLines(verticesEl, vertexB64);

  if (dataEl) lines.push(closeLine(dataEl.tag, 3));
  if (binaryEl) lines.push(closeLine('Binary_data', 2));
  if (packedEl) lines.push(closeLine('Packed_geometry', 1));
  if (sourceEl) {
    lines.push({ depth: 1, tokens: tokenizeTag('<Properties>') });
    lines.push(tagLine(xml, sourceEl, 2));
    lines.push({ depth: 1, tokens: tokenizeTag('</Properties>') });
  }
  if (hpsEl) lines.push(closeLine('HPS', 0));

  /* base64 -> bytes, for both payloads. Slicing on a multiple of 4 is exact. */
  const headBytes = (b64, count) => base64Decode(b64.slice(0, Math.ceil(count / 3) * 4)).subarray(0, count);
  const decodedLength = (b64) =>
    Math.floor((b64.length * 3) / 4) - (b64.endsWith('==') ? 2 : b64.endsWith('=') ? 1 : 0);
  const facetHead = headBytes(facetB64, Math.max(hexCount, 64));
  const vertexHead = headBytes(vertexB64, vertexLimit * 12);

  const ops = describeFaceOps(facetHead, { limit: opLimit, indexBits: meta.indexBits });

  /* first vertices, straight out of the parsed Float32Array */
  const firstVertices = [];
  for (let i = 0; i < Math.min(vertexLimit, meta.vertexCount); i++) {
    firstVertices.push({
      index: i,
      x: result.vertices[i * 3],
      y: result.vertices[i * 3 + 1],
      z: result.vertices[i * 3 + 2],
      hex: hexBytes(vertexHead.subarray(i * 12, i * 12 + 12)),
      b64: vertexB64.slice(i * 16, i * 16 + 16),
    });
  }

  /* triangle zero, as the decoder actually built it */
  const tri = [result.indices[0], result.indices[1], result.indices[2]];
  const point = (v) => [result.vertices[v * 3], result.vertices[v * 3 + 1], result.vertices[v * 3 + 2]];

  /* bounding box, so the last step can say how big the thing is in mm */
  const min = [Infinity, Infinity, Infinity];
  const max = [-Infinity, -Infinity, -Infinity];
  for (let i = 0; i < result.vertices.length; i += 3) {
    for (let k = 0; k < 3; k++) {
      const value = result.vertices[i + k];
      if (value < min[k]) min[k] = value;
      if (value > max[k]) max[k] = value;
    }
  }

  return {
    meta,
    /* the decoded mesh, so a caller that narrates does not have to parse twice */
    mesh: { vertices: result.vertices, indices: result.indices, colors: result.colors },
    xml: {
      rootTag: hpsEl ? hpsEl.tag : null,
      hpsVersion: meta.hpsVersion,
      schema: meta.schema,
      lines,
      totalChars: xml.length,
    },
    facets: {
      attrs: facetsEl.attrs,
      b64Length: facetB64.length,
      b64Head: facetB64.slice(0, b64Chars),
      byteLength: decodedLength(facetB64),
      hex: hexBytes(facetHead.subarray(0, hexCount)),
      ops,
    },
    vertices: {
      attrs: verticesEl.attrs,
      b64Length: vertexB64.length,
      b64Head: vertexB64.slice(0, b64Chars),
      byteLength: decodedLength(vertexB64),
      hex: hexBytes(vertexHead.subarray(0, hexCount)),
      first: firstVertices,
    },
    triangle: {
      face: 0,
      indices: tri,
      points: tri.map(point),
    },
    bounds: {
      min,
      max,
      size: max.map((v, k) => v - min[k]),
    },
  };
}

/* ------------------------------------------------------------------ */
/* exporters                                                           */
/* ------------------------------------------------------------------ */

/**
 * Build a binary STL from a parsed mesh.
 * @returns {ArrayBuffer}
 */
export function toSTL(vertices, indices, header = 'binary STL from 3Shape HPS .dcm') {
  const faceCount = indices.length / 3;
  const buffer = new ArrayBuffer(84 + faceCount * 50);
  const view = new DataView(buffer);
  const bytes = new Uint8Array(buffer);

  for (let i = 0; i < Math.min(header.length, 79); i++) bytes[i] = header.charCodeAt(i) & 0x7f;
  view.setUint32(80, faceCount, true);

  let offset = 84;
  for (let f = 0; f < faceCount; f++) {
    const a = indices[f * 3] * 3;
    const b = indices[f * 3 + 1] * 3;
    const c = indices[f * 3 + 2] * 3;

    const ax = vertices[a], ay = vertices[a + 1], az = vertices[a + 2];
    const bx = vertices[b], by = vertices[b + 1], bz = vertices[b + 2];
    const cx = vertices[c], cy = vertices[c + 1], cz = vertices[c + 2];

    let nx = (by - ay) * (cz - az) - (bz - az) * (cy - ay);
    let ny = (bz - az) * (cx - ax) - (bx - ax) * (cz - az);
    let nz = (bx - ax) * (cy - ay) - (by - ay) * (cx - ax);
    const len = Math.hypot(nx, ny, nz);
    if (len > 0) {
      nx /= len;
      ny /= len;
      nz /= len;
    }

    view.setFloat32(offset, nx, true);
    view.setFloat32(offset + 4, ny, true);
    view.setFloat32(offset + 8, nz, true);
    view.setFloat32(offset + 12, ax, true);
    view.setFloat32(offset + 16, ay, true);
    view.setFloat32(offset + 20, az, true);
    view.setFloat32(offset + 24, bx, true);
    view.setFloat32(offset + 28, by, true);
    view.setFloat32(offset + 32, bz, true);
    view.setFloat32(offset + 36, cx, true);
    view.setFloat32(offset + 40, cy, true);
    view.setFloat32(offset + 44, cz, true);
    view.setUint16(offset + 48, 0, true);
    offset += 50;
  }
  return buffer;
}

/**
 * Build a binary little-endian PLY from a parsed mesh.
 * Layout matches the golden files: float x/y/z, optional uchar rgb, then
 * `uchar 3` + three int32 indices per face.
 * @returns {ArrayBuffer}
 */
export function toPLY(vertices, indices, colors = null) {
  const vertexCount = vertices.length / 3;
  const faceCount = indices.length / 3;
  const hasColors = colors != null && colors.length >= vertexCount * 3;

  const headerLines = [
    'ply',
    'format binary_little_endian 1.0',
    'comment 3Shape HPS .dcm viewer',
    `element vertex ${vertexCount}`,
    'property float x',
    'property float y',
    'property float z',
  ];
  if (hasColors) {
    headerLines.push('property uchar red', 'property uchar green', 'property uchar blue');
  }
  headerLines.push(`element face ${faceCount}`, 'property list uchar int vertex_indices', 'end_header');
  const header = headerLines.join('\n') + '\n';

  const vertexStride = hasColors ? 15 : 12;
  const buffer = new ArrayBuffer(header.length + vertexCount * vertexStride + faceCount * 13);
  const bytes = new Uint8Array(buffer);
  const view = new DataView(buffer);

  for (let i = 0; i < header.length; i++) bytes[i] = header.charCodeAt(i);

  let offset = header.length;
  for (let v = 0; v < vertexCount; v++) {
    view.setFloat32(offset, vertices[v * 3], true);
    view.setFloat32(offset + 4, vertices[v * 3 + 1], true);
    view.setFloat32(offset + 8, vertices[v * 3 + 2], true);
    offset += 12;
    if (hasColors) {
      bytes[offset] = colors[v * 3];
      bytes[offset + 1] = colors[v * 3 + 1];
      bytes[offset + 2] = colors[v * 3 + 2];
      offset += 3;
    }
  }
  for (let f = 0; f < faceCount; f++) {
    bytes[offset] = 3;
    view.setInt32(offset + 1, indices[f * 3], true);
    view.setInt32(offset + 5, indices[f * 3 + 1], true);
    view.setInt32(offset + 9, indices[f * 3 + 2], true);
    offset += 13;
  }
  return buffer;
}

export default {
  parse,
  detectSchema,
  explain,
  describeFaceOps,
  toSTL,
  toPLY,
  base64Decode,
  HPSError,
  SUPPORTED_SCHEMAS,
};
