# What SignMedia writes and reads

SignMedia signs with the official C2PA SDK for Rust. The SDK builds the claim, the COSE
signature and the content hash. SignMedia chooses what is stated, and adds custom
assertions only where C2PA has nothing to offer.

SignMedia has **not** been through the C2PA conformance program and claims no
certification. See [conformance-readiness.md](conformance-readiness.md).

## Versions

| Part | Version |
| --- | --- |
| Specification read for this profile | C2PA 2.3 |
| SDK | `c2pa` crate `=0.92.10`, with OpenSSL 3 built in |
| Claims written | Version 2 (`c2pa.claim.v2`) |
| Rust | 1.96 or newer |
| Media tools | ffmpeg and ffprobe 6.1 or newer, run as separate programs |

The SDK version is exact on purpose. Before raising it, run the whole test suite and
`tests/conformance/run.py`, since validation results can change between releases.

## Formats

| Format | Sign | Clip | Verify | Tested with |
| --- | --- | --- | --- | --- |
| MP4 | Yes | Yes | Yes | H.264 (B-frames, open GOP, one keyframe), H.265, AV1, AAC, several audio tracks, sound only |
| JPEG, PNG | Yes | No | Yes | |
| MKV, WebM, MOV, others ffmpeg reads | Copied into an MP4, without re-encoding | After signing | No | MKV with H.264 and AAC |
| `.smed` | [Legacy](../SPEC.md) | Legacy | Yes | v1 and v2 |

The SDK cannot sign MKV or WebM. Codecs that MP4 cannot hold give an error. Detached
manifests (`.c2pa` files next to the media) and fragmented MP4 are not supported.
Subtitle and data tracks are left out, with a note.

## Statements

| Situation | C2PA actions | Parent ingredient |
| --- | --- | --- |
| `sign` | `c2pa.opened` | The input file |
| `sign` of another container | `c2pa.opened`, `c2pa.repackaged` | The input file, by name and hash |
| `sign --new-creation TYPE` | `c2pa.created` with that digital source type | None |
| `sign --parent FILE` | `c2pa.opened` | `FILE`, with its credentials |
| `clip` | `c2pa.opened`, `c2pa.edited` | The signed source, with its credentials |
| `convert` | `c2pa.opened`, `c2pa.repackaged` | The `.smed` file, by name and manifest hash |

A `.smed` file's `created_at` is only the signer's clock at signing. It is never turned
into a creation or capture statement. Every output gets its own content hash from the
SDK, whatever happened to the packets.

If a source is damaged or its credentials are invalid, that result is stored with the
ingredient, and later checks report the history as `broken`. The trust configuration is
applied to each signer in the history separately. A trusted editor does not make an
unknown source trusted.

| Assertion | Standard | Contents |
| --- | --- | --- |
| `cawg.metadata` | CAWG | Names given with `--author`, `--editor`, `--publisher`, `--captured-by` |
| `cawg.identity` | CAWG | A person's own signature over those names |
| [`io.github.dozer404.signmedia.chunk-lineage`](assertions/chunk-lineage-v1.md) | SignMedia | Packet proofs, in every MP4 |
| [`io.github.dozer404.signmedia.fingerprint`](fingerprint-evaluation.md) | SignMedia | With `--fingerprint` |
| [`io.github.dozer404.signmedia.capture-attestation`](experiments/capture-attestation.md) | SignMedia, experimental | Through the library only |
| `io.github.dozer404.signmedia.smed-evidence` | SignMedia | The old manifest, in converted files |

The custom assertions have no `.v1` in their labels, because C2PA treats version 1 as the
unmarked default. The version is a field inside. A future incompatible version would be
labelled `.v2`.

`io.github.dozer404.signmedia.smed-evidence` holds `version` (1), `content_hash` (hex, the signature
input from [SPEC.md](../SPEC.md)) and `manifest_b64` (the complete signed manifest as
JSON, in Base64). `verify` checks its signatures and that its hashes cover the audio and
video in the file. Old keys and names are reported as `key-signed`. They do not become
certificates.

## Checking

`verify` works offline. It never downloads manifests, and asks certificate authorities
about revocation only with `--allow-network` or `"allow_network": true`. Signing contacts
the timestamp server that you name, and nothing else.

| Situation | `outcome` | Also |
| --- | --- | --- |
| Pixels, sound or signed statements changed | `invalid` | `media_binding` or `content_integrity` is `invalid` |
| Damaged credentials | `invalid` | |
| Packet proof does not fit | `invalid` | `inclusion.result` is `invalid` |
| Signer not under your anchors | `policy-failed` | `signer_trust` is `untrusted` |
| Certificate revoked, or expired without a trusted time | `policy-failed` | |
| No credentials | `absent` | |
| Format unknown to the SDK | `unsupported` | |
| Custom assertion of a newer or unknown kind | Not affected | Listed in `unsupported` |

SignMedia is stricter than the SDK in two places. It refuses certificates for timestamp
servers or OCSP responders as media signers, and it treats a revoked signer as a policy
failure where the SDK's overall state stays valid.
