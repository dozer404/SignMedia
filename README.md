<div align="center">

# SignMedia: Cryptographically Verifiable Media Codec & Provenance Container

<h2>Donations</h2>
<p>
  <img src="./Donations.png" alt="Donations Logo" width="200">
</p>
<p><strong>XMR:</strong></p>
<p>
  <sub>87wqyoRwNdJaCpR9gvXwuQaBYAJtuytEw9NV8Rz2j31AJfhqkjxSSkogRLgB7zKcoDbwE2MAY9MdNZKNQRWmkNRJPNz2qXD</sub>
</p>
</div>


## Overview

**SignMedia** is a next-generation media container and provenance
system designed for long-term digital media authenticity.
It is **not a real-time codec**, but a **digital preservation,
attribution, and derivative‑tracking format** designed to ensure that:

-   Every media file can be cryptographically proven to originate from a
    specific author.
-   Any clipped or remixed version can still be cryptographically tied
    to the original.
-   The lineage of edits forms an unbroken, verifiable **chain of
    signatures**, allowing attribution even for small segments.
-   Existing codecs (H.264/AV1, AAC/Opus, etc.) can operate inside the
    SignMedia container.

SignMedia provides a **trustable, verifiable, future‑proof format for
digital evidence, archival footage, research media, journalism assets,
and long-term cultural preservation**.

------------------------------------------------------------------------

## Core Features

### ✔ Original Work Digital Signatures

Each stored media asset contains an **Original Work Descriptor (OWD)**:

-   Title, author identity, creation timestamp
-   Codec and track metadata
-   A Merkle-tree root hash for each track
-   A cryptographic signature (Ed25519 by default)

This signature guarantees the authenticity and integrity of the original
media.

------------------------------------------------------------------------

### ✔ Derivative/Clip Provenance (Chained Signatures)

Derived works embed a **Derivative Work Descriptor (DWD)**:

-   Reference to original work ID
-   Chunk-range mapping (which portions were used)
-   Merkle proofs showing those chunks exist in the original
-   Optional additional creator signature for the editor or clipper
-   New Merkle-root hash for the derived content

This supports a cryptographically traceable edit lineage:

    Original Author → Work A
                           ↳ Editor 1 → Clip A1
                                     ↳ Editor 2 → Clip A1.1

Any viewer can validate the full ancestry.

------------------------------------------------------------------------

### ✔ Codec-Agnostic Compression Layer

SignMedia does **not** define new audio/video transforms. The provenance
system treats media payloads as opaque binary chunks.

| Input | Signed as | Can be clipped |
| --- | --- | --- |
| H.264, H.265, AAC, FLAC, Opus (in MP4/MKV/WEBM) | One track per stream | Yes |
| Bare H.264 or AAC streams | One track | Yes, if the stream carries timing |
| Bare H.265 streams | One track | No (no timing); sign an MP4/MKV instead |
| Containers with any other audio/video codec (VP9, AV1, ...) | The whole file, as one opaque track | No |
| Images and other files | The whole file, as one opaque track | No |

Subtitle, data and cover-art streams are not signed. `sign` prints a warning
when it leaves one out.

------------------------------------------------------------------------

### ✔ Cryptographic Chunking & Merkle Trees

Every media file is chunked (video at keyframes, audio about every second,
and at most 1 MB by default), then hashed.
Hashes become the leaves of a Merkle tree, enabling:

-   Segment-level integrity checks
-   Fast attribution for clips (verify only the referenced chunks)
-   Extremely compact proofs stored inside the DWD

This allows clips to remain lightweight while retaining cryptographic
traceability.

------------------------------------------------------------------------

### ✔ Simple, Modern Container Format

SignMedia introduces a `.smed` container with:

-   A binary header
-   Track table
-   Media payload chunks
-   OWD / DWD metadata blocks
-   Signature blocks
-   Optional embedded key/cert bundles

Decoders can extract embedded bitstreams and pipe them to standard
decoders like FFmpeg. SignMedia handles multi-track alignment and
frame-accurate (or GOP-accurate) clipping for both video and audio.

------------------------------------------------------------------------

## Architecture

SignMedia is structured into **three layers**:

### 1. Essence Layer (Existing Codecs)

Stores raw compressed bytes: - `VTRACK0`: H.264 bitstream
- `ATRACK0`: Opus bitstream

These bytes are chunked but not modified.

------------------------------------------------------------------------

### 2. Provenance Layer

Handles hashing, signatures, identity, and mapping.

Key concepts: - **Chunk** --- uniform block of video/audio bytes
- **Hash** --- SHA-256 or BLAKE3
- **Merkle Tree** --- one per trac
- **OWD** --- Original Work Descriptor
- **DWD** --- Derivative Work Descriptor
- **Signatures** --- Ed25519

------------------------------------------------------------------------

### 3. Container Layer

Defines: - Header structures
- Track metadata
- Embedded manifests
- Navigation tables
- Payload alignment

------------------------------------------------------------------------

## CLI tool

```
Usage: signmedia <COMMAND>

Commands:
  gen-key          Generate a new Ed25519 keypair
  sign             Sign one or more media files and create a .smed container
  clip             Create a clip from a .smed file
  extract          Extract tracks from a .smed file into a container (MP4/MKV/WEBM)
  verify-smed      Show information and verify cryptographic integrity of a .smed file
  verify-metadata  Verify that an extracted media file is the signed content it claims to be
  c2pa-sign        Sign a file and embed C2PA Content Credentials
  c2pa-verify      Verify C2PA Content Credentials in a file
  inspect          Inspect C2PA manifest store and metadata
  archive-pack     Pack playable media and C2PA manifest store into an archival package (.smed)
  archive-unpack   Unpack an archival package (.smed)
  archive-verify   Verify inventory integrity of an archival package (.smed)
  help             Print this message or the help of the given subcommand(s)

Options:
  -h, --help  Print help
```

### Build

You need [Rust](https://rustup.rs) and [ffmpeg](https://ffmpeg.org) (`ffmpeg`
and `ffprobe` on your `PATH`). Version 6.1 or newer is recommended: older
versions cannot restore B-frame display times when extracting H.264.

```bash
cargo build --release
export PATH="$PWD/target/release:$PATH"
```

### Set up keys

SMED signing and clipping need two signatures: yours, and one from a Trusted
Third Party (TTP). To try it out you can play both roles:

```bash
signmedia gen-key --private author.priv
signmedia gen-key --private ttp.priv --public ttp.pub

cp .env.example .env
# In .env, set SMED_TTP_PUBLIC_KEY to the contents of ttp.pub
```

`.env` is read from the current directory:

| Variable | Needed for | Value |
| --- | --- | --- |
| `SMED_TTP_PRIVATE_KEY_FILE` | `sign`, `clip` | Path of the TTP private key made by `gen-key` |
| `SMED_TTP_PRIVATE_KEY` | `sign`, `clip` | The same key as 64 hex characters, instead of a file |
| `SMED_TTP_PUBLIC_KEY` | Everything | TTP public key in hex. A built-in default is used if unset |
| `SMED_TTP_NAME` | `sign`, `clip` | Display name for the TTP (optional) |

Keep private keys secret and backed up. `gen-key` will not replace an existing
key file unless you pass `--force`.

------------------------------------------------------------------------

## Example Workflow

### Create a signed original

Inputs may be elementary streams (H.264/H.265/AAC) or containers
(MP4/MKV/WEBM), which are split into their streams before signing.

```bash
signmedia sign --inputs original.mp4 --key author.priv --output original.smed \
  --author-name "Waldo" --title "My Work"
```

### Verify it and show its details

```bash
signmedia verify-smed --input original.smed
```

### Create a clip (00:10 to 00:25)

```bash
signmedia gen-key --private editor.priv
signmedia clip --input original.smed --key editor.priv --clipper-name "Editor" \
  --output clip.smed --start-time 10 --end-time 25
```

The clip starts at the keyframe at or before the start time. `--start` and
`--end` select by chunk number instead of seconds.

### Extract a playable file

```bash
signmedia extract --input clip.smed --output clip.mp4
```

The `.smed` file is verified first, and extraction stops if that fails.
`--allow-unverified` extracts anyway, without SignMedia metadata. A track that
was signed as a whole file can only be extracted to its original file type.

### Verify the extracted file

```bash
signmedia verify-metadata --input clip.mp4
```

This checks the signatures **and** that the audio and video are the signed
content, so metadata copied onto another video is rejected. Re-encoding a file
always breaks the match. Muxing also rewrites the framing of Opus audio in
MP4 files and in clips; `extract` tells you when a copy cannot be confirmed, and the
`.smed` file remains the proof.

------------------------------------------------------------------------

## File Format Specification (High-Level)

    +-------------------------------------------------------+
    | SignMedia Header                                     |
    +-------------------------------------------------------+
    | Track Table                                           |
    +-------------------------------------------------------+
    | Chunk Table                                           |
    +-------------------------------------------------------+
    | Media Payload                                         |
    +-------------------------------------------------------+
    | Provenance Section (OWD / DWD)                        |
    +-------------------------------------------------------+
    | Signature Blocks                                      |
    +-------------------------------------------------------+

### OWD Example (CBOR/JSON)

``` json
{
  "version": 1,
  "work_id": "6abd...91fe",
  "author_pubkey": "ed25519:8fbb...",
  "created_utc": "2026-01-01T12:00:00Z",
  "tracks": [
    {
      "id": 0,
      "type": "video",
      "codec": "H264",
      "merkle_root": "abcd..."
    }
  ]
}
```

------------------------------------------------------------------------

## Security Model

SignMedia defends against:

-   Bitstream tampering, including reordered, removed or added chunks
-   Metadata tampering
-   Clip forgery, including clips that hide a cut inside their claimed range
-   Signed metadata being copied onto different media
-   Long-term archival corruption

It does not:

-   Prove that a key belongs to a particular person. Names are self-declared, so
    compare the key itself with one you got from the author
-   Recognise media whose metadata was stripped, or that was re-encoded
-   Prove when something was made. Creation times come from the signer's clock

------------------------------------------------------------------------

## Implementation Notes

-   Written in **Rust** for safety and performance
-   Uses **Ed25519** for signatures
-   Uses **BLAKE3** for Merkle leaves
-   Uses **CBOR** for compact metadata
-   Compatible with FFmpeg for decoding

------------------------------------------------------------------------

## Roadmap

### v1.0

-   Original signing
-   Clip provenance
-   SMED container
-   Rust-based reference decoder
-   CLI tools

### v1.5

-   Streaming verification API
-   Multi-track support (subtitles, metadata, multi-angle video)
-   Optional watermarking layer

### v2.0

-   Extended provenance graph (collabs, remixes, overlays)
-   Hardware-backed signature verification (TPM/TEE)
-   Zero-knowledge clip proofs (experimental)

------------------------------------------------------------------------

## Why SignMedia Matters

Digital media manipulation is accelerating.
SignMedia is built to ensure:

-   **Artists get credit.**
-   **Journalism stays verifiable.**
-   **Court evidence remains uncompromised.**
-   **Historical records remain immutable.**
-   **Clips & remixes preserve lineage.**

It's a codec+container for the authenticity-first era.

------------------------------------------------------------------------
