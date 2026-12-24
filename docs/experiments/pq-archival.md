# Experiment: post-quantum receipts for archives

**Status: experiment.** Off by default (`--features experimental-pq`), and only in the
library. C2PA defines no post-quantum signature today, and no C2PA tool knows this one.
Nothing in `sign`, `verify` or `archive-verify` depends on it.

## Goal

A large quantum computer could one day forge the ECDSA and RSA signatures that C2PA uses.
Archives are kept for decades. A receipt is a **second** signature over the same C2PA
data, made today with an algorithm that is expected to resist such computers.

It helps only if it is made *before* the old algorithms fall, and if verifiers know the
receipt's key from a source they trust.

## Choice

| | |
| --- | --- |
| Algorithm | ML-DSA-65 ([FIPS 204](https://csrc.nist.gov/pubs/fips/204/final)), pure, deterministic, empty context |
| Library | [`ml-dsa`](https://crates.io/crates/ml-dsa) 0.1.3, in Rust. Its authors say it has had no independent audit |
| Second implementation | OpenSSL 3.6. The tests check keys and signatures in both directions |

## Receipt

```json
{
  "profile": "io.github.dozer404.signmedia.pq-receipt.v1",
  "algorithm": "ML-DSA-65",
  "key_id": "<SHA-256 of the public key, hex>",
  "public_key": "<Base64>",
  "manifest_store_sha256": "<hex>",
  "signature": "<Base64>"
}
```

The signature is over this text, each line ending with a line feed:

```
io.github.dozer404.signmedia.pq-receipt.v1
algorithm: ML-DSA-65
key: <key_id>
manifest-store-sha256: <manifest_store_sha256>
```

- **It is a separate file**, because a signature inside the manifest store would have to
  cover itself. Archive it with `--attach pq-receipt.json`. The store it covers is
  `data/c2pa/manifest-store.c2pa` in the archive. `archive-verify` mentions a receipt and
  says that it was not checked.
- Profile, algorithm and key are part of the text, so none can be swapped.
- The store holds the hash of the media, so the receipt covers the media too.

## Rules

A verifier in this profile needs **both**: a valid C2PA signature and a valid receipt. A
receipt never makes an invalid file valid. The key must come from the verifier's own
list. The one inside the receipt only says which key was used.

```rust
let receipt = signer.sign(&store)?;             // PqSigner
receipt.verify(&store, &key_i_trust)?;          // and verify the media as usual
```

There is no certificate, revocation or time for receipt keys. To limit the damage of a
leaked key, put the receipt into an archive that is signed and timestamped now, and list
the key's ID in your own records.

## Cost

`cargo run --release --features experimental-pq --example pq_benchmark`, average of 300
rounds over 50 kB of C2PA data, on an Intel Xeon at 2.1 GHz:

| | ML-DSA-65 | ECDSA P-256 (OpenSSL) |
| --- | --- | --- |
| Public key | 1,952 bytes | 65 bytes |
| Signature | 3,309 bytes | about 71 bytes |
| Complete receipt file | 7,319 bytes | |
| Sign | 0.47 ms | 0.07 ms |
| Verify | 0.18 ms | 0.12 ms |

The cost is negligible next to any video. The library is written in Rust without assembly
and was tested on Linux x86-64 only.

## Threats

| Threat | Answer |
| --- | --- |
| Quantum computer forges the C2PA signature | The receipt still fits only the original data |
| ML-DSA turns out to be weak | The C2PA signature is still required |
| Receipt is moved to other data | Its hash does not fit |
| Attacker adds a receipt with their own key | The key is not on the verifier's list |
| Receipt is removed | Only a verifier that expects one will notice |
| Old hashes become weak | SHA-256 is expected to hold against quantum computers |

**Not to be confused** with `src/zk.rs`, a demonstration that proves knowledge of a square
root. It is neither post-quantum nor about media.
