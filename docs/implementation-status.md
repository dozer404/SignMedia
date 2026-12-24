# Implementation status

This follows the [standards roadmap (#21)](https://github.com/dozer404/SignMedia/issues/21).
[requirements-matrix.csv](requirements-matrix.csv) lists the single requirements with
their tests.

- **Done**: implemented, documented and covered by tests that run in CI.
- **Experimental**: works in tests, is off by default or outside the CLI, and may change.
- **Open**: not done, or needs a decision that code cannot make.

| Issue | Subject | Status | Remark |
| --- | --- | --- | --- |
| [#22](https://github.com/dozer404/SignMedia/issues/22) | Freeze and specify `.smed` | Done |  |
| [#23](https://github.com/dozer404/SignMedia/issues/23) | One provenance model and one validation path | Done |  |
| [#24](https://github.com/dozer404/SignMedia/issues/24) | Separate capture, authorship, edit and publication | Done |  |
| [#25](https://github.com/dozer404/SignMedia/issues/25) | Versioned, hardened hash tree | Done |  |
| [#26](https://github.com/dozer404/SignMedia/issues/26) | Official C2PA SDK and commands | Done |  |
| [#27](https://github.com/dozer404/SignMedia/issues/27) | Certificates and trust configuration instead of a TTP | Done |  |
| [#28](https://github.com/dozer404/SignMedia/issues/28) | Lineage as C2PA ingredients and actions | Done |  |
| [#29](https://github.com/dozer404/SignMedia/issues/29) | Chunk lineage assertion | Done | The label's name is provisional until the project confirms that it owns `signmedia.org` |
| [#30](https://github.com/dozer404/SignMedia/issues/30) | Trusted timestamps | Done |  |
| [#31](https://github.com/dozer404/SignMedia/issues/31) | Revocation and old signatures | Done | The transparency log is a design only |
| [#32](https://github.com/dozer404/SignMedia/issues/32) | Fingerprints of decoded pictures | Done | Measured on drawn pictures, not photographs |
| [#33](https://github.com/dozer404/SignMedia/issues/33) | Archives | Done |  |
| [#34](https://github.com/dozer404/SignMedia/issues/34) | Capture devices that sign | Experimental | Tested with a software token, not with a camera |
| [#35](https://github.com/dozer404/SignMedia/issues/35) | Post-quantum receipts | Experimental | Not part of C2PA |
| [#36](https://github.com/dozer404/SignMedia/issues/36) | Conformance | Open | Comparison and documents done. Files from other generators and formal acceptance are open |

## Changes of direction

The roadmap was written before the first implementation. These points changed on purpose:

- **C2PA only.** Everything new lives inside standard C2PA files. The custom assertions
  cover only what C2PA cannot express. There is no version 3 of `.smed`.
- **Archives are BagIt bags**, a common format, and not a new kind of `.smed` file.
- **People's names use CAWG assertions**, which other tools know, and not an own format.
- **No assertion label ends in `.v1`**, because C2PA removes that suffix.
- **Revocation of a leaked key is a status record**, since certificates have OCSP already.

`src/zk.rs` proves that someone knows a square root. It is a demonstration, has nothing to
do with media, and is not on the roadmap as evidence.

## Changes that affect existing users

- `sign` and `clip` write C2PA files if the output is not named `.smed`. They then need
  `--cert`. With a `.smed` output they work as before.
- `c2pa-sign` and `c2pa-verify` still work, as other names for `sign` and `verify`.
- `archive-pack` writes a `.tar` file. Old archives can still be read.
- C2PA files from earlier versions still verify, and can be clipped. They hold no packet
  index, so the clip names its source without an exact proof. Sign the media again to get one.
- Rust 1.96 is needed, because the C2PA SDK needs it.
