#!/usr/bin/env python3
"""Independent reader for SignMedia's own formats, written from the documents alone.

It shares no code with the Rust program and needs only the Python standard library:

    reference.py smed FILE [TTP_KEY]     check a .smed file (SPEC.md) and describe it
    reference.py vectors                 print the packet tree vectors
                                         (docs/merkle-profile.md)

It is slow and meant for tests, not for use on real media.
"""

import hashlib
import json
import struct
import sys

# --- BLAKE3 (https://github.com/BLAKE3-team/BLAKE3-specs), hash mode only -------------

IV = (0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
      0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19)
PERMUTATION = (2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8)
CHUNK_START, CHUNK_END, PARENT, ROOT = 1, 2, 4, 8
MIXES = ((0, 4, 8, 12), (1, 5, 9, 13), (2, 6, 10, 14), (3, 7, 11, 15),
         (0, 5, 10, 15), (1, 6, 11, 12), (2, 7, 8, 13), (3, 4, 9, 14))


def compress(cv, block, counter, flags):
    m = list(struct.unpack("<16I", block.ljust(64, b"\0")))
    s = list(cv) + list(IV[:4]) + [counter & 0xFFFFFFFF, counter >> 32, len(block), flags]
    for _ in range(7):
        for i, (a, b, c, d) in enumerate(MIXES):
            for word, r1, r2 in ((m[2 * i], 16, 12), (m[2 * i + 1], 8, 7)):
                s[a] = (s[a] + s[b] + word) & 0xFFFFFFFF
                x = s[d] ^ s[a]
                s[d] = (x >> r1 | x << (32 - r1)) & 0xFFFFFFFF
                s[c] = (s[c] + s[d]) & 0xFFFFFFFF
                x = s[b] ^ s[c]
                s[b] = (x >> r2 | x << (32 - r2)) & 0xFFFFFFFF
        m = [m[p] for p in PERMUTATION]
    return [s[i] ^ s[i + 8] for i in range(8)]


def blake3(data):
    def subtree(part, index, flags):
        if len(part) <= 1024:
            cv = IV
            blocks = [part[i:i + 64] for i in range(0, len(part), 64)] or [b""]
            for i, block in enumerate(blocks):
                last = i == len(blocks) - 1
                extra = (CHUNK_START if i == 0 else 0) | (CHUNK_END | flags if last else 0)
                cv = compress(cv, block, index, extra)
            return cv
        size = 1024
        while size * 2 < len(part):
            size *= 2
        left = subtree(part[:size], index, 0)
        right = subtree(part[size:], index + size // 1024, 0)
        return compress(IV, struct.pack("<16I", *left, *right), 0, PARENT | flags)

    return struct.pack("<8I", *subtree(data, 0, ROOT))


# --- Ed25519 verification (RFC 8032) ---------------------------------------------------

P = 2**255 - 19
L = 2**252 + 27742317777372353535851937790883648493
D = -121665 * pow(121666, P - 2, P) % P


def add(a, b):
    x1, y1, z1, t1 = a
    x2, y2, z2, t2 = b
    e, f = (y1 - x1) * (y2 - x2) % P, (y1 + x1) * (y2 + x2) % P
    c, d = 2 * t1 * t2 * D % P, 2 * z1 * z2 % P
    g, h, i, j = f - e, d - c, d + c, f + e
    return g * h % P, i * j % P, h * i % P, g * j % P


def multiply(n, point):
    result = (0, 1, 1, 0)
    while n:
        if n & 1:
            result = add(result, point)
        point = add(point, point)
        n >>= 1
    return result


def decompress(data):
    y = int.from_bytes(data, "little")
    sign, y = y >> 255, y & (2**255 - 1)
    x2 = (y * y - 1) * pow(D * y * y + 1, P - 2, P) % P
    x = pow(x2, (P + 3) // 8, P)
    if (x * x - x2) % P:
        x = x * pow(2, (P - 1) // 4, P) % P
    if (x * x - x2) % P or y >= P:
        raise ValueError("not a point")
    if x & 1 != sign:
        x = P - x
    return x, y, 1, x * y % P


BASE = decompress(bytes.fromhex("58" + "66" * 31))


def ed25519_verify(key, message, signature):
    a, r = decompress(key), decompress(signature[:32])
    s = int.from_bytes(signature[32:], "little")
    k = int.from_bytes(hashlib.sha512(signature[:32] + key + message).digest(), "little") % L
    left, right = multiply(s, BASE), add(r, multiply(k, a))
    return s < L and (left[0] * right[2] - right[0] * left[2]) % P == 0 \
        and (left[1] * right[2] - right[1] * left[2]) % P == 0


# --- .smed v1 and v2 (SPEC.md) ----------------------------------------------------------

NO_PTS = -2**63


class Cursor:
    def __init__(self, data):
        self.data, self.at = data, 0

    def take(self, count):
        part = self.data[self.at:self.at + count]
        assert len(part) == count, "the file is cut short"
        self.at += count
        return part

    def number(self, code):
        return struct.unpack("<" + code, self.take(struct.calcsize(code)))[0]


def read_track_table(payload):
    cursor, tracks = Cursor(payload), []
    for _ in range(cursor.number("I")):
        track_id = cursor.number("I")
        codec = cursor.take(cursor.number("I")).decode()
        tracks.append({"track_id": track_id, "codec": codec, "total_chunks": cursor.number("Q"),
                       "chunk_size": cursor.number("Q"), "indexed": cursor.number("Q")})
    assert cursor.at == len(payload)
    return tracks


def read_index(payload):
    cursor, rows = Cursor(payload), []
    for _ in range(cursor.number("Q")):
        row = {"track_id": cursor.number("I"), "chunk_index": cursor.number("Q"),
               "pts": cursor.number("q"), "offset": cursor.number("Q"),
               "size": cursor.number("Q")}
        row["pts"] = None if row["pts"] == NO_PTS else row["pts"]
        rows.append(row)
    assert cursor.at == len(payload)
    return rows


def legacy_root(leaves):
    level = leaves or [bytes(32)]
    while len(level) > 1:
        level = [blake3(b"".join(level[i:i + 2])) if i + 1 < len(level) else level[i]
                 for i in range(0, len(level), 2)]
    return level[0]


def follow_proof(proof):
    current = bytes.fromhex(proof["hash"])
    for step in proof["path"]:
        sibling = bytes.fromhex(step["hash"])
        current = blake3(sibling + current if step["is_left"] else current + sibling)
    return current


def signature_input(content):
    text = json.dumps(content, separators=(",", ":"), ensure_ascii=False)
    return blake3(text.encode())


def check_manifest(manifest, ttp):
    """Checks signatures and ancestry. Returns the tracks of the original work."""
    content = manifest["content"]
    message = signature_input(content)
    for entry in manifest["signatures"]:
        assert ed25519_verify(bytes.fromhex(entry["public_key"]), message,
                              bytes.fromhex(entry["signature"])), "bad signature"
    signers = {entry["public_key"] for entry in manifest["signatures"]}
    assert ttp is None or ttp in signers, "no TTP signature"
    if content["type"] == "Original":
        assert {author["author_id"] for author in content["authors"]} <= signers
        return content
    assert content["clipper_id"] in signers
    original = content["original_owd"]
    first = {"type": "Original", **original}
    assert ed25519_verify(bytes.fromhex(original["authors"][0]["author_id"]),
                          signature_input(first), bytes.fromhex(content["original_signature"]))
    for parent in content["ancestry"]:
        assert check_manifest(parent, ttp)["work_id"] == original["work_id"]
    return original


def manifest_layout(content, tracks, media_length):
    """Where the chunks are if the file has no index section, as in every v1 file."""
    rows, offset = [], 0
    if content["type"] == "Derivative":
        for mapping in content["clip_mappings"]:
            for proof in mapping["proofs"]:
                rows.append({"track_id": mapping["track_id"], "pts": proof["pts"],
                             "chunk_index": proof["chunk_index"], "offset": offset,
                             "size": proof["chunk_size"]})
                offset += proof["chunk_size"]
        return rows
    for key, track in tracks.items():
        if track["chunk_index"]:
            rows += [dict(row, track_id=key) for row in track["chunk_index"]]
            continue
        assert len(tracks) == 1, "several tracks need an index"
        for i in range(track["total_chunks"]):
            size = min(track["chunk_size"], media_length - offset)
            rows.append({"track_id": key, "pts": None, "chunk_index": i, "offset": offset,
                         "size": size})
            offset += size
    return rows


def read_manifest(data):
    """The manifest alone, without any checks."""
    cursor = Cursor(data[4:])
    if cursor.number("I") == 1:
        return json.loads(cursor.take(cursor.number("Q")))
    while cursor.number("I") != 1:
        cursor.take(cursor.number("Q"))
    return json.loads(cursor.take(cursor.number("Q")))


def read_smed(data, ttp=None):
    cursor = Cursor(data)
    assert cursor.take(4) == b"SMED"
    version = cursor.number("I")
    report = {"version": version, "sections": []}
    table = None
    if version == 1:
        manifest = json.loads(cursor.take(cursor.number("Q")))
        media = data[cursor.at:]
    else:
        assert version == 2, "unknown version"
        sections = {}
        while cursor.at < len(data):
            kind, length = cursor.number("I"), cursor.number("Q")
            report["sections"].append([kind, length])
            sections[kind] = cursor.take(length)
        manifest, media = json.loads(sections[1]), sections[2]
        report["track_table"] = read_track_table(sections[3]) if 3 in sections else None
        table = read_index(sections[4]) if 4 in sections else None
        report["index"] = table
    original = check_manifest(manifest, ttp)
    content = manifest["content"]
    report["signature_input"] = signature_input(content).hex()
    report["type"] = content["type"]

    tracks = {track["track_id"]: track for track in original["tracks"]}
    report["roots"] = {str(key): track["merkle_root"] for key, track in tracks.items()}
    proofs = {}
    for mapping in content.get("clip_mappings", []):
        root = bytes.fromhex(tracks[mapping["track_id"]]["merkle_root"])
        wanted = list(range(mapping["start_chunk_index"], mapping["end_chunk_index"]))
        assert [proof["chunk_index"] for proof in mapping["proofs"]] == wanted
        for proof in mapping["proofs"]:
            assert follow_proof(proof) == root, "bad proof"
            proofs[mapping["track_id"], proof["chunk_index"]] = proof
    if table is None:
        table = manifest_layout(content, tracks, len(media))
    leaves, end = {}, 0
    for row in sorted(table, key=lambda row: row["offset"]):
        assert row["offset"] == end, "gap or overlap in the media"
        end += row["size"]
        leaf = blake3(media[row["offset"]:end])
        leaves[row["track_id"], row["chunk_index"]] = leaf
        if proofs:
            assert proofs[row["track_id"], row["chunk_index"]]["hash"] == leaf.hex()
    assert end == len(media), "extra media bytes"
    if not proofs:
        for key, track in tracks.items():
            own = [leaves[key, i] for i in range(track["total_chunks"])]
            assert legacy_root(own).hex() == track["merkle_root"], "wrong root"
    return report


# --- Packet tree (docs/merkle-profile.md) -------------------------------------------------

def tree_context(track):
    codec = track["codec"].encode()
    domain = b"io.github.dozer404.signmedia.chunk-lineage\0"
    return blake3(domain + struct.pack("<IQ", track["track_id"], len(codec))
                  + codec + struct.pack("<II", *track["timebase"]))


def tree_leaf(context, index, packet):
    pts = packet["pts"]
    return blake3(b"\0" + context + struct.pack("<QBqQ", index, pts is not None, pts or 0,
                                                packet["size"]) + bytes.fromhex(packet["sha256"]))


def tree_hash(leaves):
    if len(leaves) == 1:
        return leaves[0]
    size = 1
    while size * 2 < len(leaves):
        size *= 2
    return blake3(b"\1" + tree_hash(leaves[:size]) + tree_hash(leaves[size:]))


def tree_proof(leaves, start, end, offset=0):
    """Hashes of the largest subtrees outside start..end, from left to right."""
    if offset + len(leaves) <= start or offset >= end:
        return [tree_hash(leaves)]
    if offset >= start and offset + len(leaves) <= end:
        return []
    size = 1
    while size * 2 < len(leaves):
        size *= 2
    return tree_proof(leaves[:size], start, end, offset) \
        + tree_proof(leaves[size:], start, end, offset + size)


def tree_vector(track, packets):
    context = tree_context(track)
    leaves = [tree_leaf(context, i, packet) for i, packet in enumerate(packets)]
    top = tree_hash(leaves) if leaves else b""
    count = len(packets)
    ranges = {(0, count), (0, 1), (count - 1, count), (count // 3, count // 2 + 1)}
    return {
        **track, "packets": packets, "context": context.hex(),
        "leaves": [leaf.hex() for leaf in leaves],
        "root": blake3(b"\2" + context + struct.pack("<Q", count) + top).hex(),
        "proofs": [{"first": a, "count": b - a,
                    "hashes": [h.hex() for h in tree_proof(leaves, a, b)]}
                   for a, b in sorted(ranges) if 0 <= a < b <= count],
    }


def vectors():
    video = {"track_id": 0, "codec": "h264", "timebase": [1, 15360]}
    audio = {"track_id": 1, "codec": "aac", "timebase": [1, 48000]}

    def packet(name, pts):
        data = name.encode()
        return {"pts": pts, "size": len(data), "sha256": hashlib.sha256(data).hexdigest()}

    cases = []
    for count in (0, 1, 2, 3, 5, 7, 8, 13):
        # B-frames are stored out of display order, so timestamps go back and forth.
        packets = [packet(f"video {i}", 512 * (i ^ 1)) for i in range(count)]
        cases.append((f"video-{count}", video, packets))
    cases.append(("audio-negative-start", audio,
                  [packet(f"audio {i}", 1024 * i - 1024) for i in range(6)]))
    cases.append(("no-timestamps", audio, [packet(f"audio {i}", None) for i in range(3)]))
    cases.append(("repeated-packets", audio, [packet("silence", 1024 * i) for i in range(4)]))
    return {"profile": "io.github.dozer404.signmedia.chunk-lineage",
            "cases": [{"name": name, **tree_vector(track, packets)}
                      for name, track, packets in cases]}


def main():
    if sys.argv[1:2] == ["vectors"]:
        print(json.dumps(vectors(), indent=1))
    elif sys.argv[1:2] == ["smed"] and len(sys.argv) in (3, 4):
        with open(sys.argv[2], "rb") as file:
            print(json.dumps(read_smed(file.read(), *sys.argv[3:]), indent=1))
    else:
        sys.exit(__doc__)


if __name__ == "__main__":
    assert blake3(b"").hex().startswith("af1349b9f5f9a1a6a0404dea36dcc949")
    main()
