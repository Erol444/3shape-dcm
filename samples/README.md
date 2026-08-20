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

`example_ce.dcm` and `example_ce.ply` are the same object. The PLY was made by
3Shape's own dcm2stl, which gets the key another way. So when the parser
decrypts the `.dcm` and all 177,273 coordinates land on the PLY exactly, that is
proof the key derivation is right, not just plausible.

License texts are in `hpsdecode-LICENSE.txt` and `Open3SDCM-LICENSE.txt`.

Sources:

- https://github.com/HeadTriXz/hpsdecode
- https://github.com/Nosenzor/Open3SDCM
