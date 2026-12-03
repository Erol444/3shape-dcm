# Sample files

Real scans, kept so `node test.mjs` runs with nothing to download. None of them
are patient data. Each one is redistributed under its own license, not the MIT
license on the code.

| File | What it is | From | License |
| --- | --- | --- | --- |
| `example_ca.dcm` | A ShapeDesigner bench part. Plain CA schema. | hpsdecode | MIT |
| `example_ca.ply` | The reference mesh for the file above. | hpsdecode | MIT |
| `example_ce.dcm` | A full dental arch, 59,091 points. Encrypted CE schema. | hpsdecode | MIT |
| `example_ce.ply` | The reference mesh for the file above, written by dcm2stl. | hpsdecode | MIT |
| `Open3SDCM-TestData/Handle/` | A scanner handle part, CA, with its STL. | Open3SDCM | BSL-1.0 |
| `Open3SDCM-TestData/Hole3x5/` | A small test block, CE, with its STL. | Open3SDCM | BSL-1.0 |
| `Open3SDCM-TestData/real-world/` | Three real TRIOS arch scans, CE, from ScanItDental 2.1.9. No patient details in them. | Open3SDCM | BSL-1.0 |
| `derived/cc_from_*.dcm` | CC fixtures, made by `make-cc-fixtures.mjs`. No public CC scan exists, so these repack a real mesh (`scan_040.dcm`, `example_ca.dcm`) unencrypted as CC, with a per-vertex colour set worked out from height. | made here | as their sources |

`example_ce.dcm` and `example_ce.ply` are the same object. The PLY was made by
3Shape's own dcm2stl, which gets the key another way. So when the parser
decrypts the `.dcm` and all 177,273 coordinates land on the PLY exactly, that is
proof the key derivation is right, not just plausible.

`test.mjs` pins the exact output (counts and MD5 of the vertex, index and
colour arrays) of every file above, and requires at least two files per
supported schema, so a change that alters any mesh fails the run.

License texts are in `hpsdecode-LICENSE.txt` and `Open3SDCM-LICENSE.txt`.

Sources:

- https://github.com/HeadTriXz/hpsdecode
- https://github.com/Nosenzor/Open3SDCM
