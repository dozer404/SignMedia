# Packet tree, version 1

This is the hash tree behind [`io.github.dozer404.signmedia.chunk-lineage`](assertions/chunk-lineage-v1.md).
Its name in the assertion is `blake3-rfc6962-v1`. The tree inside `.smed` files is older
and different. [SPEC.md](../SPEC.md) describes that one, and it does not change.

It commits to the packets of one track. It is **in addition to** the C2PA content hash,
which covers the file as a whole.

## Definitions

`H` is BLAKE3 with 32 bytes of output. `||` joins bytes. Integers are little-endian, with
the size given. All hashes in JSON are 64 lowercase hex digits.

```
context = H("io.github.dozer404.signmedia.chunk-lineage" || 0x00 || track_id:u32
            || length of codec:u64 || codec (UTF-8) || timebase numerator:u32
            || timebase denominator:u32)

leaf(i) = H(0x00 || context || i:u64 || has_pts:u8 || pts:i64
            || packet size:u64 || SHA-256(packet))

node    = H(0x01 || left || right)

root    = H(0x02 || context || packet count:u64 || top)
```

- `i` counts the packets of the track from 0, in file order.
- `has_pts` is 1 if the packet has a presentation time, else 0, and then `pts` is 0.
- `top` is the hash of the tree over all leaves. An empty track has no `top`, and the
  hash ends after the packet count.
- The tree has the shape of RFC 6962: one leaf is its own hash. For `n > 1` leaves, the
  left side has the largest power of two smaller than `n`, and the right side the rest.

The prefix bytes keep leaves, nodes and roots apart. The packet count is inside the root,
so a proof cannot be reused with a tree of another shape. No leaf is ever repeated to
fill a level, so repeating the last packet changes the root.

## Proof for a range

A proof shows that packets `start..end` (not empty, `end` excluded) belong to a root.
Walk the tree from the top, left before right:

- A subtree outside the range: take the next hash from the proof.
- A subtree inside the range: compute it from the packets.
- Otherwise: go into its left side, then its right side, and join them with `node`.

The proof must be used up exactly. There are no direction flags, because the packet count
and the range fix the order.

Someone who has only the clip and its proof can make a proof for a part of that clip
against the same root. This is how a clip of a clip reaches the original.

## Limits

A verifier must refuse tracks of more than 2^26 packets (over 300 hours at 60 pictures
per second), proofs with more than 52 hashes, hashes that are not 32 bytes, and ranges
outside the packet count.

## Test vectors

`tests/fixtures/merkle/vectors-v1.json` covers 0, 1, 2, 3, 5 and more leaves, two tracks,
and packets without a time. It was written by `tests/conformance/reference.py`, which
follows this document and uses only the Python standard library:

```bash
python3 tests/conformance/reference.py vectors
```

`cargo test --test merkle_profile_tests` checks the Rust code against the same file.
