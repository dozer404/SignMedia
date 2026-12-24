# SignMedia (.smed) Format Specification

> **Frozen legacy format.** Versions 1 and 2 never change. New work uses
> [C2PA files](docs/c2pa-profile.md). `signmedia convert` turns a `.smed` file into one.
> An incompatible change would need a new version number, and none is planned.

## Version 1 and Version 2 Specification

This specification defines the physical layout, serialization, schema, and cryptographic conventions for SignMedia (`.smed`) v1 and v2 containers.

---

## 1. Binary Container Layout

All integer fields in header and section structures are stored in **little-endian** byte order.

### 1.1 Header

| Offset (Bytes) | Field Name | Type | Description |
| --- | --- | --- | --- |
| `0x00 .. 0x04` | `magic` | `[u8; 4]` | Fixed ASCII magic bytes: `b"SMED"` (`0x53 0x4D 0x45 0x44`) |
| `0x04 .. 0x08` | `version` | `u32` | Container version (`1` for Legacy v1, `2` for Sectioned v2) |

---

### 1.2 Legacy Container (Version 1)

In Version 1, the manifest JSON is written immediately after the header length, followed directly by concatenated media chunks.

```
+-------------------+-------------------+-------------------+-----------------------+
| Magic ("SMED")    | Version (u32 = 1) | Manifest Len (u64)| SignedManifest (JSON) | ... Track Payload
+-------------------+-------------------+-------------------+-----------------------+
```

1. **Manifest Length**: `u64` (little-endian) representing the byte count of the UTF-8 JSON payload.
2. **Manifest Payload**: JSON serialization of `SignedManifest`.
3. **Track Payload Data**: Concatenated raw binary chunk data without section framing. It ends with the file.

Version 1 has no index. Section 2.3 says where the chunks are.

---

### 1.3 Sectioned Container (Version 2)

Version 2 defines a repeated stream of section headers and payload blocks following the magic and version header.

```
+-------------------+-------------------+-------------------+--------------------+ ...
| Magic ("SMED")    | Version (u32 = 2) | Section Header    | Section Payload    |
+-------------------+-------------------+-------------------+--------------------+
```

#### Section Header Format

| Field Name | Type | Description |
| --- | --- | --- |
| `section_type` | `u32` | Identifier for payload structure |
| `length` | `u64` | Byte length of payload |

#### Defined Section Types

| Type ID | Name | Description |
| --- | --- | --- |
| `1` | `MANIFEST` | `SignedManifest` serialized as UTF-8 JSON |
| `2` | `TRACK_DATA` | Concatenated raw media chunk binary payloads |
| `3` | `TRACK_TABLE` | Binary table defining tracks and chunk metadata |
| `4` | `INDEX_DATA` | Binary index mapping chunks to byte offsets and PTS |
| `5` | `EXTRA_METADATA` | Reserved. Never written, and treated like an unknown section |

#### Standard Section Writer Order
1. Section 1 (`MANIFEST`)
2. Section 3 (`TRACK_TABLE`)
3. Section 4 (`INDEX_DATA`)
4. Section 2 (`TRACK_DATA`)

`MANIFEST` and `TRACK_DATA` are required. `TRACK_TABLE` and `INDEX_DATA` are optional. Readers MUST accept sections in any order.

Readers MUST skip unknown sections using `length`, and SHOULD report them. No signature covers them, so their content MUST NOT be presented as verified.

---

## 2. Binary Metadata Payload Encoding

### 2.1 Track Table Payload (Section Type 3)

| Field Name | Type | Description |
| --- | --- | --- |
| `count` | `u32` | Number of track entries |
| *Repeated per track*: | | |
| `track_id` | `u32` | Unique track identifier |
| `codec_len` | `u32` | Byte length of UTF-8 codec name |
| `codec` | `[u8; codec_len]` | UTF-8 codec string, the same as in the manifest |
| `total_chunks` | `u64` | Total number of chunks in track |
| `chunk_size` | `u64` | Largest chunk size that the signer allowed |
| `chunk_index_count` | `u64` | Number of indexed chunk entries |

### 2.2 Index Data Payload (Section Type 4)

| Field Name | Type | Description |
| --- | --- | --- |
| `count` | `u64` | Number of index entries |
| *Repeated per chunk*: | | |
| `track_id` | `u32` | Track identifier |
| `chunk_index` | `u64` | Zero-based chunk index within track |
| `pts` | `i64` | Presentation Time Stamp (or `i64::MIN` if None) |
| `offset` | `u64` | Byte offset relative to start of `TRACK_DATA` payload |
| `size` | `u64` | Byte length of chunk |

A table with bytes after its last entry is malformed.

### 2.3 Chunk layout without an index
For every version 1 file, and version 2 files without `INDEX_DATA`:

- **Original, track has `chunk_index` entries**: use their `offset` and `size`.
- **Original with one track and no entries**: every chunk is `chunk_size` long, except that the last may be shorter. Chunk `i` starts at `i * chunk_size`. Several tracks without entries are malformed.
- **Derivative**: chunks follow each other in the order of `clip_mappings`, and in each mapping in the order of `proofs`. Sizes and times come from `chunk_size` and `pts` of each proof.

### 2.4 Codecs and time
| `codec` | Chunks |
| --- | --- |
| `h264`, `h265` | Annex B stream, cut at keyframes |
| `aac` | ADTS frames, about one second |
| `opus` | Ogg pages, about one second |
| `flac` | FLAC frames, about one second |
| `raw` | A whole file of any type. `container_type` names it |

Readers compare codec names without regard to case, and treat `hevc` as `h265`. Chunks are at most as large as the signer chose (1 MiB by default), so a long group of pictures can span several.

`pts * timebase_num / timebase_den` is the time of a chunk in seconds. It is absent if the input had no timing. Such a track can only be cut by chunk number.

---

## 3. Manifest JSON Schemas & Signatures

### 3.1 Serialization
- Manifests are formatted as UTF-8 JSON using `serde_json`.
- `ManifestContent` is tagged using `"type"`: `"Original"` or `"Derivative"`. The tag comes first.
- There is no canonical form. The signature covers the bytes that `serde_json` writes: no spaces, fields in the order of the tables below, non-ASCII characters as they are, and optional fields as `null`. A reader that parses and writes the JSON again MUST keep the order of the fields and the text of numbers and times.
- It is JSON, not CBOR.

`SignedManifest`: `content` (`ManifestContent`), `signatures` (list of `SignatureEntry`).

`SignatureEntry`: `signature` (hex, 64 bytes), `public_key` (hex, 32 bytes), `display_name` (optional, left out if absent).

**`Original`**, after `type`:

| Field | Type |
| --- | --- |
| `work_id` | UUID |
| `title` | text |
| `authors` | list of `author_id` (public key, hex), `name`, `role` |
| `authorship_fingerprint` | hex or `null` |
| `created_at` | RFC 3339, from the signer's clock |
| `tracks` | list of tracks |

Each track: `track_id`, `codec`, `container_type`\*, `codec_extradata`\* (hex), `width`\*, `height`\*, `sample_rate`\*, `channel_count`\*, `timebase_num`\*, `timebase_den`\*, `merkle_root` (hex), `perceptual_hash` (Base64 or `null`, calculated from encoded bytes, so it says nothing about how the media looks), `total_chunks`, `chunk_size`, `chunk_index`\* (list of `chunk_index`, `pts`, `offset`, `size`).

**`Derivative`**, after `type`:

| Field | Type |
| --- | --- |
| `derivative_id` | UUID |
| `original_owd` | the original's fields, without `type` |
| `original_signature` | hex, the author's signature over the original |
| `ancestry`\* | list of `SignedManifest` |
| `clipper_id` | public key, hex |
| `authorship_fingerprint` | hex or `null` |
| `created_at` | RFC 3339 |
| `clip_mappings` | list of `track_id`, `start_chunk_index`, `end_chunk_index` (not included), `proofs` |

Each proof: `chunk_index`, `hash` (hex, the leaf), `path` (list of `is_left`, `hash`), `chunk_size` (size of this chunk in bytes), `pts`\*. `is_left` is true if the sibling goes on the left. `path` runs from the leaf to the root.

\* May be missing in older files. A missing one means `null`, or an empty list. For the signature input it is then written as that value.

### 3.2 Signature Input & Calculation
Signature input bytes are computed as:
$$\text{SignatureInput} = \text{BLAKE3}(\text{serde\_json::to\_vec}(\text{content}))$$

`original_signature` covers the original's content with `"type":"Original"` in front.

For each required signer (Author, Clipper, TTP), an Ed25519 signature is computed over the 32-byte `SignatureInput`.

### 3.3 Authorship Fingerprint
Authorship fingerprints are computed as:
$$\text{AuthorshipFingerprint} = \text{hex}(\text{BLAKE3}(\text{concat}(\text{author\_id}, \text{name}, \text{role})))$$

The fields have no separators, so different authors can have the same value (`"ab"` + `"c"` and `"a"` + `"bc"`). It is informative only. In a clip it is the BLAKE3 hash of `clipper_id`.

---

## 4. Cryptographic Chunking & Merkle Trees (Legacy Profile v1)

1. **Leaf Hashes**: Each leaf is $\text{BLAKE3}(\text{chunk\_bytes})$.
2. **Internal Nodes**: $\text{BLAKE3}(\text{left\_hash} \parallel \text{right\_hash})$.
3. **Odd Leaves**: An odd node at any level is promoted to the parent level without rehashing.
4. **Empty Roots**: An empty leaf array produces a root of 32 zero bytes (`[0u8; 32]`).

---

## 5. Verification Requirements

A signature only counts for what it is checked against. A conforming verifier MUST reject a file unless all of the following hold.

**Signatures**
1. Every listed signature is valid, and the key of every named author (original) or the clipper (derivative) is among them.
2. The TTP key configured by the verifier is among them.
3. `display_name` in a signature entry is not signed. It MUST NOT be presented as verified.

**Container (unsigned) data**
1. Known sections appear at most once, and every section fits in the file. `MANIFEST`, `TRACK_TABLE` and `INDEX_DATA` are at most 100 MiB; `TRACK_DATA` has no fixed limit.
2. Chunk sizes and PTS in `INDEX_DATA` equal the signed ones, where the manifest has them.
3. The indexed chunks fill `TRACK_DATA` exactly, with no gaps, overlaps or extra bytes.
4. Chunks are played in `chunk_index` order, whatever their offsets.

**Merkle proofs**
1. All hashes decode to exactly 32 bytes.
2. Proof directions and length match `chunk_index` in a tree of `total_chunks` leaves. Without this check a valid proof can be relabelled as a different chunk.
3. A clip mapping has exactly one proof for each chunk from `start_chunk_index` up to `end_chunk_index`, in order.

**Lineage**
1. The original author's signature covers `original_owd`, which is identical in every ancestor.
2. The last `ancestry` entry is the direct parent, and it carries its own ancestry. Writers SHOULD store only the parent. Older files repeat all earlier ancestors as well; those entries MUST equal the parent's own `ancestry`.
3. A clip uses only chunks that its parent contains.

## 6. Malformed files

Readers MUST refuse these, without a crash and without allocating memory for a length they have not checked: another magic, an unknown version, a section or table that is cut short, a length over its limit, a second copy of a known section, offsets that overflow or leave the file, two tracks with the same ID, and chunk numbers that are missing or appear twice.

Versions before the format was frozen accepted some of these. That was a fault, not a feature of the format.

## 7. Samples and an independent reader

`tests/fixtures/legacy/` has original and derivative files of both versions, with several tracks, times, a clip of a clip, and unknown sections. `expected.json` lists their tables, roots and signature inputs.

`tests/conformance/reference.py` reads them. It follows this document, uses only the Python standard library, and shares no code with SignMedia:

```bash
python3 tests/conformance/reference.py smed tests/fixtures/legacy/clip-v2.smed
```
