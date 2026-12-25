# `io.github.dozer404.signmedia.chunk-lineage`, version 1

A C2PA custom assertion for MP4 files. It proves that every audio and video packet of a
clip is an exact copy of a packet in its C2PA parent, and in the parent's parents,
**without needing their media**.

C2PA already records which file a clip was made from and who signed it. It can only say
"this was the source". It cannot show that nothing was replaced on the way.

C2PA asks for labels that start with a domain name of their owner, in reverse. This one
stands for `dozer404.github.io`, which belongs to the GitHub account that publishes
SignMedia. The label is only a name, and no website is needed. It must not change once
files are in use, even if the project moves.

- Schema: [`schemas/chunk-lineage-v1.json`](../../schemas/chunk-lineage-v1.json)
- Hash tree: [packet tree](../merkle-profile.md)
- The label has no `.v1`, because C2PA drops that suffix. `version` is inside.
- It is a *created* assertion, so the signer vouches for it.

## Example

```json
{
  "version": 1,
  "packet_hash": "sha-256",
  "tree": "blake3-rfc6962-v1",
  "tracks": [
    { "track_id": 0, "codec": "h264", "timebase": [1, 15360],
      "packet_count": 90, "root": "9f0c..." }
  ],
  "sources": [
    { "manifest": "urn:c2pa:3a5e...",
      "tracks": [
        { "track_id": 0, "source_track_id": 0, "first_packet": 30, "packet_count": 90,
          "pts_offset": 15360, "proof": ["77ab...", "c01d..."] }
      ] }
  ],
  "requested_range": { "start_us": 1400000, "end_us": 3600000 }
}
```

| Field | Meaning |
| --- | --- |
| `tracks` | This file's own packets, one entry per audio or video track in file order. Clips made from this file prove themselves against these |
| `tracks[].codec` | ffmpeg's codec name, such as `h264`, `hevc`, `aac` |
| `tracks[].timebase` | Unit of timestamps in seconds, as an exact fraction |
| `sources` | The C2PA parent first, then its parent, and so on. Absent if nothing is claimed |
| `sources[].manifest` | Label of the C2PA manifest whose `tracks` hold the root to compare with |
| `first_packet`, `packet_count` | Which run of the source's packets this track is |
| `pts_offset` | Add this to a timestamp here to get the one in the source |
| `proof` | Hashes for the range, as defined for the packet tree |
| `requested_range` | What the editor asked for, in microseconds. The cut is wider, because it starts at a keyframe |

A *packet* is one coded picture or one audio frame, as ffmpeg reads it from the file. The
hash covers its stored bytes. Decoder settings (`avcC` and similar) are not packets. The
C2PA content hash covers them.

## Verification

1. Verify the C2PA signature and content hash, and the C2PA parents. Stop if this fails.
2. Refuse the assertion if `version`, `packet_hash` or `tree` is unknown. Report this as
   *unsupported*, not as invalid.
3. Compute `tracks` from the file. Every value must be the same.
4. For each source, at position `n`: `manifest` must be the label of the file's `n`th
   C2PA ancestor, and that ancestor must have this assertion.
5. The source must have one entry for each track of the file. Codec and timebase must be
   the same as in the ancestor's track, and `packet_count` the same as in this file.
6. Add `pts_offset` to every timestamp, compute the leaves with the ancestor's
   `track_id`, codec and timebase, counting from `first_packet`, and apply the proof. The
   result must be the ancestor's `root`.
7. The starts of all tracks (`pts_offset` in seconds) must be at most 100 ms apart.
   Otherwise sound could be moved against the picture.

Limits: 64 tracks, 32 sources, and those of the packet tree.

| Result | When |
| --- | --- |
| `proven` | All steps passed, for every listed source |
| `unavailable` | There is a parent but no `sources`. Normal after re-encoding, or if the parent has no such assertion |
| `not-applicable` | There is no C2PA parent |
| `invalid` | Any check from step 3 on failed. The file as a whole is then invalid |
| `unsupported` | Another version |

## What it shows, and what not

*Proven* means that the clip has one unbroken run of packets per track from the source,
with the same timing. It does not mean that the clip is fair. What was cut away is
missing, and nothing says what it was.

- **Re-encoding** changes every packet, so there is no proof afterwards, and SignMedia
  does not claim one. A look-alike test never counts as a proof.
- **Other tools** that copy packets into a new MP4 usually keep them unchanged. The new
  file is `proven` if it is signed with the source as its parent. Some formats, such as
  raw PCM sound, have no fixed packets, and a tool may split them differently. Then no
  proof is possible, though the sound is the same.
- **Different ffmpeg versions** should list the same packets for the codecs in the
  [format table](../c2pa-profile.md#formats). Tests in CI would show a change.

## Privacy

The assertion reveals how long the source was (its packet count) and where in it the clip
was. The hashes do not reveal the content, but someone who has a candidate for the source
can confirm it.
