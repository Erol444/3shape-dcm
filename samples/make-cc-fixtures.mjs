/**
 * Builds the CC fixtures in samples/derived/.
 *
 *   node samples/make-cc-fixtures.mjs
 *
 * No public CC scan exists to test against, so these are made from real scans
 * that already decode: the plain vertex block of the source, its facet stream
 * copied byte for byte, and a per-vertex RGB colour set worked out from each
 * vertex's height, so the colour path has real data to read. The output is
 * fixed, so the tests can pin exact checksums.
 */
import { readFileSync, writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import path from 'node:path';
import { parse, findElement } from '../parser.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));

const SOURCES = [
  ['Open3SDCM-TestData/real-world/scan_040.dcm', 'derived/cc_from_scan_040.dcm'],
  ['example_ca.dcm', 'derived/cc_from_example_ca.dcm'],
];

const b64 = (bytes) => Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength).toString('base64');

for (const [from, to] of SOURCES) {
  const text = readFileSync(path.join(HERE, from), 'latin1');
  const mesh = parse(readFileSync(path.join(HERE, from)));
  const n = mesh.vertices.length / 3;
  const facets = findElement(text, 'Facets');

  let zMin = Infinity;
  let zMax = -Infinity;
  for (let i = 2; i < mesh.vertices.length; i += 3) {
    zMin = Math.min(zMin, mesh.vertices[i]);
    zMax = Math.max(zMax, mesh.vertices[i]);
  }
  const colors = new Uint8Array(n * 3);
  for (let i = 0; i < n; i++) {
    const t = (mesh.vertices[i * 3 + 2] - zMin) / (zMax - zMin || 1);
    colors[i * 3] = Math.round(255 * t);
    colors[i * 3 + 1] = 160;
    colors[i * 3 + 2] = Math.round(255 * (1 - t));
  }

  const xml = [
    '<HPS version="1.1">',
    '  <Packed_geometry>',
    '    <Schema>CC</Schema>',
    '    <Binary_data>',
    '      <CC version="1.0">',
    `        <Vertices vertex_count="${n}" base64_encoded_bytes="${n * 12}">${b64(mesh.vertices)}</Vertices>`,
    `        <Facets facet_count="${mesh.indices.length / 3}" base64_encoded_bytes="${facets.attrs.base64_encoded_bytes}">${facets.text.trim()}</Facets>`,
    '      </CC>',
    '    </Binary_data>',
    '  </Packed_geometry>',
    '  <VertexColorSets>',
    `    <VertexColorSet Id="derived" Base64EncodedBytes="${colors.length}">${b64(colors)}</VertexColorSet>`,
    '  </VertexColorSets>',
    '  <Properties>',
    `    <Property name="DerivedFrom" value="${from}"/>`,
    '  </Properties>',
    '</HPS>',
    '',
  ].join('\r\n');
  writeFileSync(path.join(HERE, to), xml);
  console.log(`${to}: ${n} vertices, ${mesh.indices.length / 3} faces, from ${from}`);
}
