/**
 * Node test harness for parser.mjs.
 *
 *   node test.mjs
 *
 * 0. Crypto primitives: MD5, Adler-32 and Blowfish against published vectors,
 *    plus a re-derivation of the Blowfish tables from pi.
 * 1. Golden test: parse the hpsdecode example CA scan and compare vertex count,
 *    face count, and the first 10 vertices against the reference PLY that ships
 *    with it (written by the independent dcm2stl tool).
 * 2. Golden test: decrypt the CE scan and compare it against the same kind of
 *    reference mesh, which is the only honest proof that decryption works.
 * 3. Survey: run the parser over every Open3SDCM sample and report the schema,
 *    counts, and timing, or the error the parser raised.
 */

import { readFileSync, existsSync, readdirSync, statSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import path from 'node:path';

import { parse, detectSchema, toPLY, toSTL, SUPPORTED_SCHEMAS } from './parser.mjs';
import {
  md5Hex,
  adler32,
  blowfishKey,
  blowfishEncryptECB,
  blowfishDecryptECB,
  BLOWFISH_INIT_WORDS,
  canonicalPackageLockList,
  packageLockHash,
  deriveCeKey,
} from './crypto.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const SAMPLES = path.join(HERE, 'samples');

const GOLDEN_DCM = path.join(SAMPLES, 'example_ca.dcm');
const GOLDEN_PLY = path.join(SAMPLES, 'example_ca.ply');
const GOLDEN_CE_DCM = path.join(SAMPLES, 'example_ce.dcm');
const GOLDEN_CE_PLY = path.join(SAMPLES, 'example_ce.ply');
const OPEN3SDCM = path.join(SAMPLES, 'Open3SDCM-TestData');

let failures = 0;

/* ------------------------------------------------------------------ */
/* a small binary PLY reader                                           */
/* ------------------------------------------------------------------ */

const PLY_TYPE_SIZE = {
  char: 1, uchar: 1, int8: 1, uint8: 1,
  short: 2, ushort: 2, int16: 2, uint16: 2,
  int: 4, uint: 4, int32: 4, uint32: 4, float: 4, float32: 4,
  double: 8, float64: 8,
};

function readScalar(view, offset, type, little) {
  switch (type) {
    case 'char': case 'int8': return view.getInt8(offset);
    case 'uchar': case 'uint8': return view.getUint8(offset);
    case 'short': case 'int16': return view.getInt16(offset, little);
    case 'ushort': case 'uint16': return view.getUint16(offset, little);
    case 'int': case 'int32': return view.getInt32(offset, little);
    case 'uint': case 'uint32': return view.getUint32(offset, little);
    case 'float': case 'float32': return view.getFloat32(offset, little);
    case 'double': case 'float64': return view.getFloat64(offset, little);
    default: throw new Error(`Unsupported PLY scalar type '${type}'`);
  }
}

/** Parse a binary little/big-endian or ASCII PLY into vertices + indices. */
function readPLY(buffer) {
  const bytes = new Uint8Array(buffer);
  const headText = new TextDecoder('ascii').decode(bytes.subarray(0, Math.min(bytes.length, 8192)));
  const endHeader = headText.indexOf('end_header');
  if (endHeader < 0) throw new Error('PLY header has no end_header');
  const bodyStart = headText.indexOf('\n', endHeader) + 1;

  const lines = headText.slice(0, endHeader).split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
  if (lines[0] !== 'ply') throw new Error('Not a PLY file');

  let format = null;
  const elements = [];
  for (const line of lines.slice(1)) {
    const parts = line.split(/\s+/);
    if (parts[0] === 'format') format = parts[1];
    else if (parts[0] === 'element') elements.push({ name: parts[1], count: Number(parts[2]), props: [] });
    else if (parts[0] === 'property') {
      const el = elements[elements.length - 1];
      if (parts[1] === 'list') el.props.push({ list: true, countType: parts[2], itemType: parts[3], name: parts[4] });
      else el.props.push({ list: false, type: parts[1], name: parts[2] });
    }
  }
  if (format !== 'binary_little_endian' && format !== 'binary_big_endian') {
    throw new Error(`Only binary PLY is handled here (got '${format}')`);
  }
  const little = format === 'binary_little_endian';

  const view = new DataView(buffer);
  let offset = bodyStart;

  let vertices = null;
  let indices = null;

  for (const el of elements) {
    if (el.name === 'vertex') {
      vertices = new Float32Array(el.count * 3);
      const xi = el.props.findIndex((p) => p.name === 'x');
      const yi = el.props.findIndex((p) => p.name === 'y');
      const zi = el.props.findIndex((p) => p.name === 'z');
      for (let i = 0; i < el.count; i++) {
        let o = offset;
        const values = [];
        for (const prop of el.props) {
          values.push(readScalar(view, o, prop.type, little));
          o += PLY_TYPE_SIZE[prop.type];
        }
        vertices[i * 3] = values[xi];
        vertices[i * 3 + 1] = values[yi];
        vertices[i * 3 + 2] = values[zi];
        offset = o;
      }
    } else if (el.name === 'face') {
      const out = [];
      for (let i = 0; i < el.count; i++) {
        for (const prop of el.props) {
          if (!prop.list) {
            offset += PLY_TYPE_SIZE[prop.type];
            continue;
          }
          const n = readScalar(view, offset, prop.countType, little);
          offset += PLY_TYPE_SIZE[prop.countType];
          const items = [];
          for (let k = 0; k < n; k++) {
            items.push(readScalar(view, offset, prop.itemType, little));
            offset += PLY_TYPE_SIZE[prop.itemType];
          }
          if (prop.name === 'vertex_indices' || prop.name === 'vertex_index') {
            // Fan-triangulate anything wider than a triangle.
            for (let k = 2; k < items.length; k++) out.push(items[0], items[k - 1], items[k]);
          }
        }
      }
      indices = Uint32Array.from(out);
    } else {
      throw new Error(`Unhandled PLY element '${el.name}'`);
    }
  }
  return { vertices, indices };
}

/* ------------------------------------------------------------------ */
/* helpers                                                             */
/* ------------------------------------------------------------------ */

function fmt(n) {
  return n.toLocaleString('en-US');
}

function check(label, actual, expected) {
  const ok = actual === expected;
  console.log(`  ${ok ? 'PASS' : 'FAIL'}  ${label}: got ${fmt(actual)}, expected ${fmt(expected)}`);
  if (!ok) failures++;
  return ok;
}

function listSamples(dir) {
  const out = [];
  for (const entry of readdirSync(dir)) {
    const full = path.join(dir, entry);
    if (statSync(full).isDirectory()) out.push(...listSamples(full));
    else if (entry.toLowerCase().endsWith('.dcm')) out.push(full);
  }
  return out.sort();
}

/* ------------------------------------------------------------------ */
/* 0. crypto primitives against published vectors                      */
/* ------------------------------------------------------------------ */

console.log('=== Crypto primitives ===\n');

function hexToBytes(hex) {
  return Uint8Array.from(hex.match(/../g).map((h) => parseInt(h, 16)));
}
function bytesToHex(bytes) {
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('')
    .toUpperCase();
}
function ok(label, condition) {
  console.log(`  ${condition ? 'PASS' : 'FAIL'}  ${label}`);
  if (!condition) failures++;
  return condition;
}

// MD5: the seven test values printed in RFC 1321, appendix A.5.
const MD5_VECTORS = [
  ['', 'd41d8cd98f00b204e9800998ecf8427e'],
  ['a', '0cc175b9c0f1b6a831c399e269772661'],
  ['abc', '900150983cd24fb0d6963f7d28e17f72'],
  ['message digest', 'f96b697d7cb7938d525a2f31aaf161d0'],
  ['abcdefghijklmnopqrstuvwxyz', 'c3fcd3d76192e4007dfb496cca67e13b'],
  ['ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789', 'd174ab98d277d9f5a5611c2c9f419d9f'],
  ['1234567890'.repeat(8), '57edf4a22be3c955ac49da2e2107b67a'],
];
let md5Bad = 0;
for (const [input, expected] of MD5_VECTORS) {
  if (md5Hex(input) !== expected) md5Bad++;
}
ok(`MD5 matches all ${MD5_VECTORS.length} RFC 1321 test vectors`, md5Bad === 0);

// A digest longer than one block, to exercise the multi-chunk path.
ok(
  'MD5 of 1,000,000 "a" is 7707d6ae4e027c70eea2a935c2296f21',
  md5Hex('a'.repeat(1000000)) === '7707d6ae4e027c70eea2a935c2296f21',
);

// Adler-32 against the two values quoted in every reference of RFC 1950.
const enc = new TextEncoder();
ok('Adler-32 of "abc" is 0x024d0127', adler32(enc.encode('abc')) === 0x024d0127);
ok('Adler-32 of "Wikipedia" is 0x11e60398', adler32(enc.encode('Wikipedia')) === 0x11e60398);

// Blowfish: Eric Young's published ECB vector set (key, plaintext, ciphertext).
const BLOWFISH_VECTORS = [
  ['0000000000000000', '0000000000000000', '4EF997456198DD78'],
  ['FFFFFFFFFFFFFFFF', 'FFFFFFFFFFFFFFFF', '51866FD5B85ECB8A'],
  ['3000000000000000', '1000000000000001', '7D856F9A613063F2'],
  ['1111111111111111', '1111111111111111', '2466DD878B963C9D'],
  ['0123456789ABCDEF', '1111111111111111', '61F9C3802281B096'],
  ['1111111111111111', '0123456789ABCDEF', '7D0CC630AFDA1EC7'],
  ['FEDCBA9876543210', '0123456789ABCDEF', '0ACEAB0FC6A0A28D'],
  ['7CA110454A1A6E57', '01A1D6D039776742', '59C68245EB05282B'],
  ['0131D9619DC1376E', '5CD54CA83DEF57DA', 'B1B8CC0B250F09A0'],
  ['07A1133E4A0B2686', '0248D43806F67172', '1730E5778BEA1DA4'],
  ['3849674C2602319E', '51454B582DDF440A', 'A25E7856CF2651EB'],
  ['04B915BA43FEB5B6', '42FD443059577FA2', '353882B109CE8F1A'],
  ['0113B970FD34F2CE', '059B5E0851CF143A', '48F4D0884C379918'],
  ['0170F175468FB5E6', '0756D8E0774761D2', '432193B78951FC98'],
  ['43297FAD38E373FE', '762514B829BF486A', '13F04154D69D1AE5'],
];
let bfEncBad = 0;
let bfDecBad = 0;
for (const [key, plain, cipher] of BLOWFISH_VECTORS) {
  const schedule = blowfishKey(hexToBytes(key));
  if (bytesToHex(blowfishEncryptECB(hexToBytes(plain), schedule)) !== cipher) bfEncBad++;
  if (bytesToHex(blowfishDecryptECB(hexToBytes(cipher), schedule)) !== plain) bfDecBad++;
}
ok(`Blowfish encrypts all ${BLOWFISH_VECTORS.length} published vectors correctly`, bfEncBad === 0);
ok(`Blowfish decrypts all ${BLOWFISH_VECTORS.length} published vectors correctly`, bfDecBad === 0);

// Every published vector above uses an 8-byte key, but CE uses 16 bytes, or 48
// once a PackageLockList hash is appended. These cover the key-expansion path
// at those lengths. They were produced by calling OpenSSL's own BF_set_key and
// BF_ecb_encrypt from C, since the `openssl enc` command line silently clamps
// -K to 16 bytes and cannot express a longer key. Key bytes are 3, 10, 17, ...
// (7n + 3 mod 256), plaintext is 0011223344556677.
const LONG_KEY_VECTORS = [
  [8, '030A11181F262D34', '2EA9C335C4678BA6'],
  [16, '030A11181F262D343B424950575E656C', 'B7A1CCD9C5932031'],
  [24, '030A11181F262D343B424950575E656C737A81888F969DA4', '2EBF11B1B64CC7DB'],
  [32, '030A11181F262D343B424950575E656C737A81888F969DA4ABB2B9C0C7CED5DC', '7502835A2DA33D52'],
  [48, '030A11181F262D343B424950575E656C737A81888F969DA4ABB2B9C0C7CED5DCE3EAF1F8FF060D141B222930373E454C', '3A3E324192932CB5'],
  [56, '030A11181F262D343B424950575E656C737A81888F969DA4ABB2B9C0C7CED5DCE3EAF1F8FF060D141B222930373E454C535A61686F767D84', '9A3C649D6721B53F'],
];
for (const [length, key, cipher] of LONG_KEY_VECTORS) {
  const schedule = blowfishKey(hexToBytes(key));
  const got = bytesToHex(blowfishEncryptECB(hexToBytes('0011223344556677'), schedule));
  const roundTrip = bytesToHex(blowfishDecryptECB(hexToBytes(cipher), schedule));
  ok(`Blowfish with a ${String(length).padStart(2)}-byte key matches OpenSSL${length === 16 || length === 48 ? ' (a length CE uses)' : ''}`,
    got === cipher && roundTrip === '0011223344556677');
}

// The P-array and S-boxes must be the fractional hex digits of pi. Recompute
// them here with exact integer arithmetic so the embedded table is checkable
// rather than trusted.
{
  const NEED = 18 + 4 * 256;
  const DIGITS = NEED * 8;
  const D = DIGITS + 64;
  const SCALE = 1n << BigInt(4 * D);
  const arctanInv = (n) => {
    const x = BigInt(n);
    const x2 = x * x;
    let power = SCALE / x;
    let sum = 0n;
    let k = 0;
    while (power !== 0n) {
      const term = power / BigInt(2 * k + 1);
      if (k % 2 === 0) sum += term;
      else sum -= term;
      power /= x2;
      k++;
    }
    return sum;
  };
  const frac = 4n * (4n * arctanInv(5) - arctanInv(239)) - 3n * SCALE;
  const digits = frac.toString(16).padStart(D, '0').slice(0, DIGITS);

  const piWords = [];
  for (let i = 0; i < NEED; i++) piWords.push(parseInt(digits.slice(i * 8, i * 8 + 8), 16));

  // The first 18 are the P-array every Blowfish reference prints, so a match
  // there anchors the pi computation itself.
  const PUBLISHED_P = [
    0x243f6a88, 0x85a308d3, 0x13198a2e, 0x03707344, 0xa4093822, 0x299f31d0,
    0x082efa98, 0xec4e6c89, 0x452821e6, 0x38d01377, 0xbe5466cf, 0x34e90c6c,
    0xc0ac29b7, 0xc97c50dd, 0x3f84d5b5, 0xb5470917, 0x9216d5d9, 0x8979fb1b,
  ];
  ok("Machin's formula for pi reproduces the published Blowfish P-array",
    PUBLISHED_P.every((w, i) => piWords[i] === w));

  const mismatches = piWords.filter((w, i) => w !== BLOWFISH_INIT_WORDS[i]).length;
  ok(`all ${fmt(NEED)} embedded table words are the hex digits of pi (${mismatches} mismatches)`,
    mismatches === 0 && BLOWFISH_INIT_WORDS.length === NEED);
}

/* ------------------------------------------------------------------ */
/* 0b. CE key derivation                                               */
/* ------------------------------------------------------------------ */

console.log('\n=== CE key derivation ===\n');

// Canonicalisation: split on ";", drop empties, sort, de-duplicate, re-join
// with a trailing ";" on every item.
ok("canonical('b;a;;a;c') is 'a;b;c;'", canonicalPackageLockList('b;a;;a;c') === 'a;b;c;');
ok("canonical('') is ''", canonicalPackageLockList('') === '');
ok("canonical(';;;') is ''", canonicalPackageLockList(';;;') === '');
ok("canonical('one') is 'one;'", canonicalPackageLockList('one') === 'one;');

// The hash is MD5 of that canonical text, in uppercase hex. Cross-checked
// against md5Hex on the same string, so the two paths cannot drift apart.
ok(
  'packageLockHash hashes the canonical form, not the raw property',
  packageLockHash({ PackageLockList: 'b;a;;a;c' }) === md5Hex('a;b;c;', { upper: true }),
);
ok('packageLockHash of a missing property is empty', packageLockHash({}) === '');

// Key shape: 16 bytes alone with no PackageLockList, 48 bytes once the 32 hex
// characters of the hash are appended.
{
  const plain = deriveCeKey({ EKID: '1' });
  const withLock = deriveCeKey({ EKID: '1', PackageLockList: 'a;b' });
  const otherEkid = deriveCeKey({ EKID: '2', PackageLockList: 'a;b' });
  ok('no PackageLockList gives a 16-byte key', plain.key.length === 16);
  ok('a PackageLockList gives a 48-byte key', withLock.key.length === 16 + 32);
  ok('EKID other than "1" does not append the hash', otherEkid.key.length === 16);
  ok('the appended bytes are the ASCII hash', bytesToHex(withLock.key.subarray(16)) ===
    Array.from(md5Hex('a;b;', { upper: true })).map((c) => c.charCodeAt(0).toString(16).padStart(2, '0')).join('').toUpperCase());

  // The scrambled variant is the key reversed and XORed with 0x7B.
  const scrambled = deriveCeKey({ EKID: '1' }, { scramble: true });
  const expected = Array.from(plain.key).reverse().map((b) => b ^ 0x7b);
  ok('the scrambled variant reverses and XORs with 0x7B',
    Array.from(scrambled.key).every((b, i) => b === expected[i]));
}

/* ------------------------------------------------------------------ */
/* 1. golden comparison                                                */
/* ------------------------------------------------------------------ */

console.log('\n=== Golden test: example_ca.dcm vs example_ca.ply ===\n');

if (!existsSync(GOLDEN_DCM) || !existsSync(GOLDEN_PLY)) {
  console.log(`  FAIL  missing golden fixtures under ${SAMPLES}`);
  failures++;
} else {
  const dcmBuffer = readFileSync(GOLDEN_DCM);
  const plyBuffer = readFileSync(GOLDEN_PLY);

  const mesh = parse(dcmBuffer.buffer.slice(dcmBuffer.byteOffset, dcmBuffer.byteOffset + dcmBuffer.byteLength));
  const golden = readPLY(plyBuffer.buffer.slice(plyBuffer.byteOffset, plyBuffer.byteOffset + plyBuffer.byteLength));

  console.log(`  schema ${mesh.meta.schema}, ${mesh.meta.indexBits}-bit indices, parsed in ${mesh.meta.parseMs.toFixed(1)} ms`);
  check('vertex count', mesh.vertices.length / 3, golden.vertices.length / 3);
  check('face count', mesh.indices.length / 3, golden.indices.length / 3);

  // First 10 vertices, exact float32 equality: the payload is raw float32 in
  // both files, so any difference is a real bug rather than rounding.
  let vertexMismatches = 0;
  const compare = Math.min(10, golden.vertices.length / 3);
  for (let i = 0; i < compare; i++) {
    const a = [mesh.vertices[i * 3], mesh.vertices[i * 3 + 1], mesh.vertices[i * 3 + 2]];
    const b = [golden.vertices[i * 3], golden.vertices[i * 3 + 1], golden.vertices[i * 3 + 2]];
    const same = a[0] === b[0] && a[1] === b[1] && a[2] === b[2];
    if (!same) vertexMismatches++;
    console.log(
      `  ${same ? 'PASS' : 'FAIL'}  vertex ${String(i).padStart(2)}: ` +
        `(${a.map((v) => v.toFixed(5)).join(', ')})` +
        (same ? '' : `  expected (${b.map((v) => v.toFixed(5)).join(', ')})`),
    );
  }
  if (vertexMismatches > 0) failures += vertexMismatches;

  // Extra credit, not part of the required checks: do the full arrays agree?
  let allVertexMismatches = 0;
  for (let i = 0; i < golden.vertices.length; i++) {
    if (mesh.vertices[i] !== golden.vertices[i]) allVertexMismatches++;
  }
  let faceMismatches = 0;
  for (let i = 0; i < golden.indices.length; i++) {
    if (mesh.indices[i] !== golden.indices[i]) faceMismatches++;
  }
  console.log(`\n  (extra) full vertex array mismatches: ${fmt(allVertexMismatches)} of ${fmt(golden.vertices.length)}`);
  console.log(`  (extra) full index array mismatches:  ${fmt(faceMismatches)} of ${fmt(golden.indices.length)}`);

  // Round trip: our own PLY writer must read back identically.
  const roundTrip = readPLY(toPLY(mesh.vertices, mesh.indices));
  const rtOk =
    roundTrip.vertices.length === mesh.vertices.length &&
    roundTrip.indices.length === mesh.indices.length &&
    roundTrip.vertices.every((v, i) => v === mesh.vertices[i]) &&
    roundTrip.indices.every((v, i) => v === mesh.indices[i]);
  console.log(`  ${rtOk ? 'PASS' : 'FAIL'}  PLY export round trip`);
  if (!rtOk) failures++;

  const stl = toSTL(mesh.vertices, mesh.indices);
  const stlOk = stl.byteLength === 84 + (mesh.indices.length / 3) * 50 &&
    new DataView(stl).getUint32(80, true) === mesh.indices.length / 3;
  console.log(`  ${stlOk ? 'PASS' : 'FAIL'}  STL export size and triangle count`);
  if (!stlOk) failures++;
}

/* ------------------------------------------------------------------ */
/* 1b. second golden: Open3SDCM Handle vs its dcm2stl STL              */
/* ------------------------------------------------------------------ */

console.log('\n=== Golden test: HandleAngledLarge.dcm vs dcm2stlapp_HandleAngledLarge.stl ===\n');

const HANDLE_DCM = path.join(OPEN3SDCM, 'Handle/HandleAngledLarge.dcm');
const HANDLE_STL = path.join(OPEN3SDCM, 'Handle/dcm2stlapp_HandleAngledLarge.stl');

if (!existsSync(HANDLE_DCM) || !existsSync(HANDLE_STL)) {
  console.log('  SKIP  Open3SDCM Handle fixtures are not present');
} else {
  const dcm = readFileSync(HANDLE_DCM);
  const mesh = parse(dcm.buffer.slice(dcm.byteOffset, dcm.byteOffset + dcm.byteLength));

  const stl = readFileSync(HANDLE_STL);
  const stlView = new DataView(stl.buffer, stl.byteOffset, stl.byteLength);
  const stlTriangles = stlView.getUint32(80, true);

  console.log(`  schema ${mesh.meta.schema}, ${mesh.meta.indexBits}-bit indices, parsed in ${mesh.meta.parseMs.toFixed(1)} ms`);
  check('triangle count', mesh.indices.length / 3, stlTriangles);

  // Compare every triangle corner, exact float32 equality and in the same
  // winding order. This golden was produced by a separate tool (dcm2stl).
  let cornerMismatches = 0;
  const triangles = Math.min(stlTriangles, mesh.indices.length / 3);
  for (let f = 0; f < triangles; f++) {
    const base = 84 + f * 50 + 12;
    for (let k = 0; k < 3; k++) {
      const vi = mesh.indices[f * 3 + k] * 3;
      for (let axis = 0; axis < 3; axis++) {
        const expected = stlView.getFloat32(base + k * 12 + axis * 4, true);
        if (mesh.vertices[vi + axis] !== expected) cornerMismatches++;
      }
    }
  }
  const cornerOk = cornerMismatches === 0;
  console.log(`  ${cornerOk ? 'PASS' : 'FAIL'}  all ${fmt(triangles * 9)} triangle coordinates match exactly (${fmt(cornerMismatches)} mismatches)`);
  if (!cornerOk) failures++;
}

/* ------------------------------------------------------------------ */
/* 1c. CE golden: decrypt example_ce.dcm and compare against its PLY   */
/* ------------------------------------------------------------------ */

console.log('\n=== Golden test: example_ce.dcm (encrypted) vs example_ce.ply ===\n');

if (!existsSync(GOLDEN_CE_DCM) || !existsSync(GOLDEN_CE_PLY)) {
  console.log('  SKIP  the CE fixtures are not present');
} else {
  const dcm = readFileSync(GOLDEN_CE_DCM);
  const ply = readFileSync(GOLDEN_CE_PLY);

  const mesh = parse(dcm.buffer.slice(dcm.byteOffset, dcm.byteOffset + dcm.byteLength));
  const golden = readPLY(ply.buffer.slice(ply.byteOffset, ply.byteOffset + ply.byteLength));

  const d = mesh.meta.decryption;
  console.log(`  schema ${mesh.meta.schema}, ${mesh.meta.indexBits}-bit indices, parsed in ${mesh.meta.parseMs.toFixed(1)} ms`);
  console.log(`  key ${d.keyBytes} bytes, EKID ${d.ekid}, PackageLockList hash ${d.packageHash ?? 'none'}`);

  ok('the file reports itself encrypted', mesh.meta.encrypted === true);
  ok(`the decrypted vertex bytes match the file's own Adler-32 check value (${fmt(d.checkValue)})`, d.verified === true);

  check('vertex count', mesh.vertices.length / 3, golden.vertices.length / 3);
  check('face count', mesh.indices.length / 3, golden.indices.length / 3);

  // Exact float32 equality over every coordinate. The PLY was written by
  // dcm2stl, a separate tool that holds the key, so agreement here is proof
  // the decryption is right rather than merely plausible.
  let vertexMismatches = 0;
  for (let i = 0; i < golden.vertices.length; i++) {
    if (mesh.vertices[i] !== golden.vertices[i]) vertexMismatches++;
  }
  ok(`all ${fmt(golden.vertices.length)} decrypted coordinates match the reference exactly (${fmt(vertexMismatches)} mismatches)`,
    vertexMismatches === 0);

  let faceMismatches = 0;
  for (let i = 0; i < golden.indices.length; i++) {
    if (mesh.indices[i] !== golden.indices[i]) faceMismatches++;
  }
  ok(`all ${fmt(golden.indices.length)} triangle indices match the reference (${fmt(faceMismatches)} mismatches)`,
    faceMismatches === 0);

  // Bounding box, as a plain sanity read on the geometry: this is a full
  // dental arch, so it should be a few centimetres across, not noise.
  const min = [Infinity, Infinity, Infinity];
  const max = [-Infinity, -Infinity, -Infinity];
  let nonFinite = 0;
  for (let i = 0; i < mesh.vertices.length; i++) {
    const v = mesh.vertices[i];
    if (!Number.isFinite(v)) nonFinite++;
    const axis = i % 3;
    if (v < min[axis]) min[axis] = v;
    if (v > max[axis]) max[axis] = v;
  }
  const size = max.map((v, i) => v - min[i]);
  console.log(`  bounding box ${size.map((v) => v.toFixed(1)).join(' x ')} mm`);
  ok('every decrypted coordinate is a finite number', nonFinite === 0);
  ok('the bounding box is arch-sized (every side between 10 and 120 mm)',
    size.every((v) => v > 10 && v < 120));
  ok('the mesh has two triangles per vertex, as a closed scan should',
    Math.abs(mesh.indices.length / 3 / (mesh.vertices.length / 3) - 2) < 0.05);
}

/* ------------------------------------------------------------------ */
/* 1d. CE golden: Open3SDCM Scan-01 and Hole3x5 against their STLs     */
/* ------------------------------------------------------------------ */

console.log('\n=== Golden test: encrypted CE scans vs their dcm2stl STLs ===\n');

for (const [name, dcmPath, stlPath] of [
  ['Scan-01', path.join(OPEN3SDCM, 'Scan-01/Scan.dcm'), path.join(OPEN3SDCM, 'Scan-01/dcm2stlapp_Scan.stl')],
  ['Hole3x5', path.join(OPEN3SDCM, 'Hole3x5/Hole 3x5.dcm'), path.join(OPEN3SDCM, 'Hole3x5/dcm2stlapp_Hole 3x5.stl')],
]) {
  if (!existsSync(dcmPath) || !existsSync(stlPath)) {
    console.log(`  SKIP  ${name} fixtures are not present`);
    continue;
  }
  const dcm = readFileSync(dcmPath);
  const mesh = parse(dcm.buffer.slice(dcm.byteOffset, dcm.byteOffset + dcm.byteLength));
  const stl = readFileSync(stlPath);
  const stlView = new DataView(stl.buffer, stl.byteOffset, stl.byteLength);
  const stlTriangles = stlView.getUint32(80, true);

  console.log(`  ${name}: schema ${mesh.meta.schema}, ${fmt(mesh.vertices.length / 3)} vertices, check value ${mesh.meta.decryption.verified ? 'verified' : 'NOT verified'}`);
  check(`${name} triangle count`, mesh.indices.length / 3, stlTriangles);

  let cornerMismatches = 0;
  const triangles = Math.min(stlTriangles, mesh.indices.length / 3);
  for (let f = 0; f < triangles; f++) {
    const base = 84 + f * 50 + 12;
    for (let k = 0; k < 3; k++) {
      const vi = mesh.indices[f * 3 + k] * 3;
      for (let axis = 0; axis < 3; axis++) {
        if (mesh.vertices[vi + axis] !== stlView.getFloat32(base + k * 12 + axis * 4, true)) cornerMismatches++;
      }
    }
  }
  ok(`${name}: all ${fmt(triangles * 9)} triangle coordinates match exactly (${fmt(cornerMismatches)} mismatches)`,
    cornerMismatches === 0);
}

/* ------------------------------------------------------------------ */
/* 1e. regression: every fixture decodes to exactly what it did before */
/* ------------------------------------------------------------------ */

console.log('\n=== Regression: pinned output for every fixture ===\n');

// [file under samples/, schema, vertices, faces, md5 of vertex bytes,
//  md5 of index bytes, md5 of colour bytes or null]. Any change to what the
// parser hands back for a file that already worked shows up here.
const FIXTURES = [
  ["example_ca.dcm","CA",7755,15510,"9e2ab5808d6800f74435041df25adf1c","72f3d7be5926bc2314d91a242b3445da",null],
  ["Open3SDCM-TestData/Handle/HandleAngledLarge.dcm","CA",3776,7548,"f01a7307fef8629224480bf06b692128","e73e65ac6b062038d43f5215572c3ed6",null],
  ["derived/cc_from_example_ca.dcm","CC",7755,15510,"9e2ab5808d6800f74435041df25adf1c","72f3d7be5926bc2314d91a242b3445da","6f452564d8e8b48349640bc8d80d175f"],
  ["derived/cc_from_scan_040.dcm","CC",50648,101292,"13ada0032ff2dd5e879ba78f7f7937c4","2795c1afd6d719b90266df77fcc11c19","93f49663272a939278aad4c48bec2376"],
  ["example_ce.dcm","CE",59091,118178,"88dff5a400671a74944551aa6d59e732","9ffd8650bd02e72aeee4d96c6c2426eb",null],
  ["Open3SDCM-TestData/Hole3x5/Hole 3x5.dcm","CE",376,748,"da6818b45e16f6f47cce39a9e4da68d4","1e220650fefe1eb0bdf59a6980c2a2bc",null],
  ["Open3SDCM-TestData/real-world/scan_012.dcm","CE",60117,120230,"7f9f9a21066069f18a84ae2c6f9e6e2c","5e9278bde509f744a237e2273cd0742b",null],
  ["Open3SDCM-TestData/real-world/scan_039.dcm","CE",68698,136995,"7e53b98aaf17c5b7f4c90243cfb1e0b9","18582616a2536801f96f125ce2ff27e2",null],
  ["Open3SDCM-TestData/real-world/scan_040.dcm","CE",50648,101292,"13ada0032ff2dd5e879ba78f7f7937c4","2795c1afd6d719b90266df77fcc11c19",null],
];

const asBytes = (a) => new Uint8Array(a.buffer, a.byteOffset, a.byteLength);
const fixtureText = {};
for (const [file, schema, vertexCount, faceCount, vMd5, iMd5, cMd5] of FIXTURES) {
  const full = path.join(SAMPLES, file);
  if (!existsSync(full)) {
    ok(`${file} is present`, false);
    continue;
  }
  const bytes = readFileSync(full);
  fixtureText[schema] ??= [];
  fixtureText[schema].push([file, bytes.toString('latin1')]);
  let mesh;
  try {
    mesh = parse(bytes);
  } catch (err) {
    ok(`${file} parses (${err.code}: ${err.message.split('\n')[0]})`, false);
    continue;
  }
  const same =
    mesh.meta.schema === schema &&
    mesh.vertices.length / 3 === vertexCount &&
    mesh.indices.length / 3 === faceCount &&
    md5Hex(asBytes(mesh.vertices)) === vMd5 &&
    md5Hex(asBytes(mesh.indices)) === iMd5 &&
    (mesh.colors ? md5Hex(mesh.colors) : null) === cMd5;
  ok(`${schema}  ${file}: ${fmt(vertexCount)} vertices, ${fmt(faceCount)} faces, unchanged`, same);
}

for (const schema of SUPPORTED_SCHEMAS) {
  const count = FIXTURES.filter((f) => f[1] === schema).length;
  ok(`${schema} has at least two fixtures (${count})`, count >= 2);
}

// The smallest CC mesh hpsdecode tests with (MIT): three vertices, one face,
// and an RGB colour per vertex.
{
  const mesh = parse(`<HPS version="1.1"><Packed_geometry><Schema>CC</Schema><Binary_data><CC version="1.0">
    <Vertices base64_encoded_bytes="36" vertex_count="3">AAAAAAAAAAAAAAAAAACAPwAAAAAAAAAAAAAAAAAAgD8AAAAA</Vertices>
    <Facets base64_encoded_bytes="1" facet_count="1" color="16744512">BA==</Facets>
    </CC></Binary_data></Packed_geometry>
    <VertexColorSets><VertexColorSet Id="fluorescence" Base64EncodedBytes="9">/wAAAP8AAAD/</VertexColorSet></VertexColorSets></HPS>`);
  ok('hpsdecode\'s three-vertex CC mesh: one face, red/green/blue vertices',
    mesh.indices.length === 3 && Array.from(mesh.colors).join() === '255,0,0,0,255,0,0,0,255');
}

/* ------------------------------------------------------------------ */
/* 1f. headers whose vertex_count disagrees with the payload           */
/* ------------------------------------------------------------------ */

console.log('\n=== Regression: vertex_count that disagrees with the payload ===\n');

// A TRIOS 3 export (ScanItDental 2.1.3) declared 90152 vertices and packed
// 90138. Its checksum and facet stream both agree on 90138, so it must open.
// A header that understates the count is still an error. Checked for every
// schema, on a real fixture, by editing only the vertex_count attribute.
for (const schema of SUPPORTED_SCHEMAS) {
  const [file, text] = fixtureText[schema]?.[0] ?? [];
  if (!text) continue;
  const reference = parse(Buffer.from(text, 'latin1'));
  const n = reference.vertices.length / 3;
  const withCount = (count) => Buffer.from(text.replace(/vertex_count="\d+"/, `vertex_count="${count}"`), 'latin1');

  let over;
  try { over = parse(withCount(n + 14)); } catch (err) { over = err; }
  ok(
    `${schema}  ${file} with vertex_count ${n + 14}: opens, same mesh, flagged`,
    over?.meta?.vertexCountMismatch === true &&
      md5Hex(asBytes(over.vertices)) === md5Hex(asBytes(reference.vertices)) &&
      md5Hex(asBytes(over.indices)) === md5Hex(asBytes(reference.indices)),
  );
  let under;
  try { parse(withCount(n - 14)); } catch (err) { under = err; }
  ok(`${schema}  ${file} with vertex_count ${n - 14}: rejected with PARSE_ERROR`, under?.code === 'PARSE_ERROR');
}

/* ------------------------------------------------------------------ */
/* 2. sample survey                                                    */
/* ------------------------------------------------------------------ */

console.log('\n=== Sample survey ===\n');

const surveyFiles = [];
if (existsSync(OPEN3SDCM)) surveyFiles.push(...listSamples(OPEN3SDCM));
for (const extra of [GOLDEN_DCM, path.join(SAMPLES, 'example_ce.dcm')]) {
  if (existsSync(extra)) surveyFiles.push(extra);
}

const rows = [];
for (const file of surveyFiles) {
  const buffer = readFileSync(file);
  const arrayBuffer = buffer.buffer.slice(buffer.byteOffset, buffer.byteOffset + buffer.byteLength);
  const name = path.relative(SAMPLES, file);
  const sizeMB = (buffer.byteLength / 1048576).toFixed(2) + ' MB';

  let schema = '?';
  try {
    schema = detectSchema(arrayBuffer) ?? '?';
  } catch { /* fall through to the parse attempt */ }

  try {
    const mesh = parse(arrayBuffer);
    rows.push({
      name,
      size: sizeMB,
      schema: mesh.meta.schema,
      vertices: fmt(mesh.vertices.length / 3),
      faces: fmt(mesh.indices.length / 3),
      result:
        `OK (${mesh.meta.indexBits}-bit, ${mesh.meta.parseMs.toFixed(0)} ms` +
        `${mesh.meta.encrypted ? ', decrypted and check value verified' : ''})`,
    });
  } catch (err) {
    rows.push({
      name,
      size: sizeMB,
      schema,
      vertices: '-',
      faces: '-',
      result: `${err.code ?? 'ERROR'}: ${err.message.split('\n')[0]}`,
    });
  }
}

const columns = ['name', 'size', 'schema', 'vertices', 'faces', 'result'];
const widths = columns.map((c) => Math.max(c.length, ...rows.map((r) => String(r[c]).length)));
const line = (cells) => cells.map((c, i) => String(c).padEnd(widths[i])).join('  ');
console.log(line(columns.map((c) => c.toUpperCase())));
console.log(widths.map((w) => '-'.repeat(w)).join('  '));
for (const r of rows) console.log(line(columns.map((c) => r[c])));

const decoded = rows.filter((r) => r.result.startsWith('OK')).length;
const decrypted = rows.filter((r) => r.result.includes('decrypted')).length;
console.log(`\n${decoded} of ${rows.length} decoded, ${decrypted} of them CE files that decrypted and verified.`);

/* ------------------------------------------------------------------ */
/* 3. error-path checks                                                */
/* ------------------------------------------------------------------ */

console.log('\n=== Error handling ===\n');

function expectCode(label, fn, code) {
  try {
    fn();
    console.log(`  FAIL  ${label}: no error thrown`);
    failures++;
  } catch (err) {
    const ok = err.code === code;
    console.log(`  ${ok ? 'PASS' : 'FAIL'}  ${label}: ${err.code} - ${err.message.split('\n')[0]}`);
    if (!ok) failures++;
  }
}

// A CE file this parser cannot unlock must say so, not hand back noise shaped
// like a mesh. Corrupting the ciphertext stands in for the case the code is
// really guarding against: a file whose key lives in 3Shape's Key Exchange
// service, where what comes out of Blowfish is meaningless either way.
if (existsSync(GOLDEN_CE_DCM)) {
  const text = readFileSync(GOLDEN_CE_DCM, 'latin1');
  const open = text.indexOf('>', text.indexOf('<Vertices')) + 1;
  const damaged = text.slice(0, open) + (text[open] === 'A' ? 'B' : 'A') + text.slice(open + 1);
  expectCode(
    'a CE file that will not decrypt is reported, not decoded as garbage',
    () => parse(Uint8Array.from(damaged, (c) => c.charCodeAt(0) & 0xff)),
    'DECRYPT_FAILED',
  );
}
expectCode('a non-HPS file is rejected', () => parse('DICM not really a dental scan'), 'NOT_HPS');
expectCode(
  'an unknown schema is rejected',
  () => parse('<HPS version="1.1"><Packed_geometry><Schema>CZ</Schema></Packed_geometry></HPS>'),
  'UNSUPPORTED_SCHEMA',
);
expectCode(
  'CB is reported as unsupported',
  () => parse('<HPS version="1.1"><Packed_geometry><Schema>CB</Schema></Packed_geometry></HPS>'),
  'UNSUPPORTED_SCHEMA',
);

console.log(`\n${failures === 0 ? 'ALL CHECKS PASSED' : `${failures} CHECK(S) FAILED`}`);
process.exit(failures === 0 ? 0 : 1);
