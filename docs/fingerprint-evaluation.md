# Fingerprints: finding copies that look alike

A fingerprint describes how a picture looks. Copies that were compressed again or resized
keep almost the same one, so it can help find the original of a file that lost its
credentials.

**It is a hint, never a proof.** No fingerprint changes the result of `verify`.

```bash
signmedia fingerprint --input found.mp4 --compare original.mp4
```

After a match, check the original's credentials with `verify`, and compare the two files
yourself. The copy itself stays unproven.

## How it works (`io.github.dozer404.signmedia.gradient-256.v1`)

1. Decode the picture. For JPEG, turn it upright as its EXIF tag says. PNG and JPEG are
   decoded by the `image` crate, and video by ffmpeg.
2. For video, take one frame per second, or 300 spread over longer videos, from the first
   video track, by presentation time. Shrink each to 128 by 128 pixels.
3. Leave out frames that are nearly one color (standard deviation of brightness below 2
   of 255). Those would match everything. A file without any other frame is an error.
4. Shrink to 17 by 16 gray cells. Each of the 256 bits says whether a cell is brighter
   than its neighbor. The `img_hash` crate 3.2 does this, and the bits are stored in Base64.

Two files are *similar* if at least half of the shorter one's frames have a frame in the
other that differs in **at most 48 of 256 bits**. This also finds clips. Sound, documents
and damaged files give an error and no fingerprint.

`sign --fingerprint` stores the result in a `io.github.dozer404.signmedia.fingerprint` assertion. This is
a custom assertion and not a C2PA soft binding, since the algorithm is not on C2PA's list.
SignMedia has no index to search in. An index would only suggest a candidate, whose
credentials then have to be verified.

Old `.smed` files have a `perceptual_hash`. It was calculated from compressed bytes and
says nothing about the picture. The two kinds cannot be compared.

## Measurement

`cargo run --release --example fingerprint_evaluation` draws 400 different scenes (light,
shapes and grain) from fixed random numbers and edits each. The columns show how many
pairs are within a distance. 48 is in use.

| Compared | Pairs | Lowest / median / highest distance | ≤ 32 | ≤ 48 | ≤ 64 | ≤ 80 |
| --- | --- | --- | --- | --- | --- | --- |
| **Should match** | | | | | | |
| JPEG, quality 75 | 400 | 0 / 9 / 33 | 99.50% | 100% | 100% | 100% |
| JPEG, quality 20 | 400 | 0 / 12 / 36 | 98.75% | 100% | 100% | 100% |
| Half size | 400 | 0 / 5 / 22 | 100% | 100% | 100% | 100% |
| Quarter size, then JPEG 50 | 400 | 0 / 11 / 36 | 99.00% | 100% | 100% | 100% |
| Squeezed to a square | 400 | 0 / 3 / 18 | 100% | 100% | 100% | 100% |
| Black and white | 400 | 0 / 0 / 0 | 100% | 100% | 100% | 100% |
| Brighter | 400 | 0 / 1 / 23 | 100% | 100% | 100% | 100% |
| More contrast | 400 | 0 / 13 / 37 | 97.50% | 100% | 100% | 100% |
| Black bar over the lowest 15% | 400 | 3 / 18 / 33 | 99.75% | 100% | 100% | 100% |
| 4% cut off | 400 | 4 / 23 / 48 | 89.25% | 100% | 100% | 100% |
| **Often missed** | | | | | | |
| 10% cut off | 400 | 18 / 45 / 85 | 9.75% | 59.00% | 92.00% | 99.50% |
| 20% cut off | 400 | 30 / 76 / 122 | 0.25% | 3.25% | 20.75% | 64.50% |
| Mirrored | 400 | 87 / 136 / 217 | 0% | 0% | 0% | 0% |
| Turned by 90 degrees | 400 | 91 / 130 / 166 | 0% | 0% | 0% | 0% |
| **Should not match** | | | | | | |
| Different scenes | 79,800 | 62 / 124 / 191 | 0% | 0% | 0.003% or less | 0.19% |
| Different pages of text | 4,950 | 70 / 96 / 123 | 0% | 0% | 0% | 2.08% |
| Same scene, other small object | 4,950 | 0 / 8 / 17 | 100% | 100% | 100% | 100% |

48 is the smallest listed limit that kept every ordinary copy, and it leaves a gap to the
closest different pair (62).

## Limits

- **Small changes are invisible.** The last row matters most: another object, a changed
  sign or a different face in the same scene still gives a match. A match does not mean
  "unchanged".
- The scenes are drawn, not photographed. Real collections have more similar pictures,
  such as many shots of one speaker, so expect more false matches there. Measure with
  your own material before relying on the limit.
- No false match in 84,750 pairs does not mean that there are none. The pairs reuse the
  same 500 pictures, so they are not independent.
- It is easy to defeat on purpose. Mirroring is enough. It is also possible to construct
  a different picture with the same fingerprint, because the method is public.
- The result can change with another decoder. Compare fingerprints that the same version
  made, if the last few bits matter.
