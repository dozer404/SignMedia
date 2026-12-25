# Legacy `.smed` samples

These files never change. They show that every later version still reads what older
versions wrote.

| File | What it is |
| --- | --- |
| `original-v2.smed` | H.264 video with B-frames and AAC sound, 4 seconds |
| `clip-v2.smed` | Seconds 1 to 4 of it |
| `nested-v2.smed` | A clip of `clip-v2.smed` |
| `nested-extracted.mp4` | `nested-v2.smed` after `extract` |
| `original-v1.smed`, `clip-v1.smed` | The same manifests and media in the older v1 layout |
| `unknown-sections-v2.smed` | `original-v2.smed` with two sections of unknown type |
| `ttp.pub` | Public key of the Trusted Third Party that co-signed them |
| `expected.json` | Tables, Merkle roots and signature inputs |

The v2 files were written by SignMedia at commit `a99cc7f`, before this format was
frozen. No released version wrote v1 files, so those were put together by hand. Commit
`a99cc7f` accepts all of them.

`expected.json` was not written by SignMedia. It is the output of
`tests/conformance/reference.py`, a separate reader that follows `SPEC.md`. The keys that
signed the samples were thrown away.
